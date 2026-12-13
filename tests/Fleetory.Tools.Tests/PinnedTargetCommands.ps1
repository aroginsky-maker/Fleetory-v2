# The same worker owns source, SDK, target and stopped copy. Replace only
# process I/O. Expected argument vectors come from the Python guardian.
function Get-CommandCases($Prefix){
    $first=$Prefix+',open,base-0'
    $built=$first+',base-1,base-2,probe-build'
    $created=$built+',probe-state,copy-create'
    $removed=$created+',copy-rm,copy-gone'
    $readback=$created+',copy-state,copy-bytes,copy-rm,copy-gone'
    $end=',probe-rm,probe-gone,closed'
    return [ordered]@{
        'commands-ok'=($readback+',consumer'+$end)
        'base-error'=($first+',closed')
        'base-duplicate'=($first+',closed')
        'base-reused'=($built+',closed')
        'commands-reused-copy'=($created+$end)
        'commands-loss'=($removed+$end)
        'commands-absence'=($readback+$end)
        'commands-ack'=($readback+',consumer'+$end)
    }
}
function Initialize-CommandClient($Model,$Dispatch){
    $data=$script:trialPayload
    $Model.Image='sha256:'+('f'*64)
    $Model.DispatchModel=$Dispatch
    $Model.Expected=$data.commands.Clone()
    $Model.Expected['copy-create']=$data.creates[$Model.Fault]
    $Model.CommandLease=$null
    $Model.Config=Join-Path $FixtureRoot ('private-'+$data.nonces[$Model.Fault])
    $docker=Join-Path $FixtureRoot $(if($IsWindows){'docker.exe'}else{'docker'})
    $Model.Native=New-PublicBuildDockerClient $docker $data.clientPin $Model.Config
}
function Get-CommandReply($Model,$Step,[byte[]]$Bytes){
    $data=$script:trialPayload
    $fault=$Model.Fault
    if($Step.StartsWith('base-')){
        $Model.Trace.Add($Step)
        $raw=$data.baseReplies[$Step]
        if($fault -ceq 'base-error'){return [Tuple]::Create(0,[Text.Encoding]::UTF8.GetBytes($raw),[byte[]]@(42))}
        if($fault -ceq 'base-duplicate'){$raw='{"labels":{},'+$raw.Substring(1)}
        return New-ImageReply ($raw+"`n")
    }
    if($Step -ceq 'probe-build'){
        $Model.Intent=[Text.Encoding]::UTF8.GetString($Model.Pub.TargetIntent())|ConvertFrom-Json -AsHashtable
        $Model.Store=@{Name='fleetory-probe-copy-'+$data.nonces[$fault]}
        Assert-Model ($Model.Intent.probeSha256 -ceq $data.target.probePin) 'probe pin'
    }
    $reply=Invoke-TargetReply $Step $Bytes
    if($fault -ceq 'base-reused' -and $Step -ceq 'probe-build'){return New-ImageReply ('sha256:'+('a'*64)+"`n")}
    if($fault -ceq 'commands-reused-copy' -and $Step -ceq 'copy-create'){return New-ImageReply ($Model.ContainerId+"`n")}
    if($fault -ceq 'commands-absence' -and $Step -ceq 'copy-gone'){
        return New-ImageReply '' ("Error: no such container: "+$Model.ContainerId+"`n")
    }
    return $reply
}
function Invoke-NativeBytes($Executable,[string[]]$Arguments,[byte[]]$InputBytes,[int]$TimeoutSeconds,
    [switch]$ClassicDockerEnvironment,$ExecutableLease,[int]$OutputLimit,[scriptblock]$ObserveProcess){
    $m=$script:probe
    $ExecutableLease.ValidateRequest($Executable)
    if($null -eq $m.CommandLease){$m.CommandLease=$ExecutableLease}
    $endpoint=if($IsWindows){'npipe:////./pipe/dockerDesktopLinuxEngine'}else{'unix:///var/run/docker.sock'}
    Assert-Model ($ClassicDockerEnvironment -and [object]::ReferenceEquals($m.CommandLease,$ExecutableLease) -and
        ($Arguments[0..3] -join "`0") -ceq (@('--config',$m.Config,'--host',$endpoint) -join "`0")) 'client identity'
    $argv=$Arguments[4..($Arguments.Length-1)]
    if($TimeoutSeconds -eq 120){
        if($argv[0] -ceq 'create'){
            $m.Trace.Add('bind')
            $m.Session=[guid]::ParseExact($argv[2].Substring('fleetory-public-build-'.Length),'N').ToString('D')
            $m.Context=@{SourceContextSha256=$ContextSha256}
        }
        $reply=& $m.DispatchModel $argv $InputBytes
    }else{
        $matched=@(foreach($key in $m.Expected.Keys){
            if([string]::Equals(($argv -join "`0"),($m.Expected[$key] -join "`0"),[StringComparison]::Ordinal)){$key}
        })
        Assert-Model ($matched.Count -eq 1 -and $TimeoutSeconds -eq 15) 'unexpected target command or deadline'
        $step=$matched[0]
        $m.Expected.Remove($step)
        $cleanup=$step -cmatch '-(rm|gone)$'
        $limit=if($step -ceq 'copy-bytes'){16777216}else{8192}
        Assert-Model ($OutputLimit -eq $limit -and ($null -eq $ObserveProcess) -eq $cleanup -and
            ($null -ne $InputBytes) -eq ($step -ceq 'probe-build')) 'target call bounds'
        $reply=Get-CommandReply $m $step $InputBytes
        if(-not $cleanup){
            # Simulate loss during create, with connectivity back before return.
            if($step -ceq 'copy-create' -and $m.Fault -ceq 'commands-loss'){$m.Active=$false}
            try{& $ObserveProcess}finally{$m.Active=$true}
        }
    }
    return @{ExitCode=$reply.Item1;StdoutBytes=$reply.Item2;StderrBytes=$reply.Item3}
}
function Invoke-TargetCommands($Publication){
    $m=$script:probe
    $m.Pub=$Publication
    $profile=[Convert]::FromBase64String($script:trialPayload.target.profile)
    $consume={param($Target,$Client,[byte[]]$Receipt)
        $m=$script:probe
        Assert-Model ($m.Trace[-1] -ceq 'copy-gone' -and (Get-DeliveryDigest $Receipt) -ceq $script:trialPayload.receiptPin) 'early or incorrect receipt'
        Assert-Model ([object]::ReferenceEquals($Client,$m.Native.Invoke) -and
            [Fleetory.Pilot.AuditImageCustody]::Id($Target,$Client) -ceq $script:trialPayload.target.image.id) 'live target client'
        $m.Target=$Target
        $m.Pub.RequireVerifiedTarget($Target,$Client)
        Assert-PinnedRefusal {$m.Pub.RequireVerifiedTarget($Target.Clone(),$Client)} 'SDK publication private pipe refused.'
        Assert-PinnedRefusal {$m.Pub.RequireVerifiedTarget($Target,{})} 'SDK publication private pipe refused.'
        $m.Trace.Add('consumer')
        if($m.Fault -ceq 'commands-ack'){return 1}
        return $true
    }
    try{
        $result=& $m.Native.UseTarget $Publication $profile $consume
        Assert-Model ($result -is [bool] -and $result) 'target transaction result'
    }catch{
        # A consumer error must still block SDK delivery if an outer caller swallows it.
        if($m.Fault -cne 'commands-ack' -or $_.Exception.GetBaseException().Message -cne 'Target consumer acknowledgement refused.'){throw}
    }finally{
        Assert-PinnedRefusal {& $m.Native.UseTarget $Publication $profile $consume} 'Target worker unavailable.'
    }
}
function Assert-CommandOutcome($Model,$Reason){
    Assert-Model ($null -ne $Model.PeerExit -and $Model.PeerExit -eq 0) 'target peer exit'
    if($Model.Trace.Contains('consumer')){
        Assert-Model ([Fleetory.Pilot.AuditImageCustody]::Closed($Model.Target,$Model.Native.Invoke)) 'live target after use'
    }
    $expected=switch -CaseSensitive ($Model.Fault){
        'commands-ok' {Assert-Model ($Model.Expected.Count -eq 0) 'skipped command';''}
        'base-error' {'Target base inspection failed.'}
        'base-duplicate' {'Duplicate target base field.'}
        'base-reused' {'Target image identity reused.'}
        'commands-reused-copy' {'Target copy identity reused.'}
        'commands-loss' {'Target owner lost.'}
        'commands-absence' {'Audit container live custody refused: reply.'}
        'commands-ack' {'Public SDK output handoff refused.'}
    }
    Assert-Model ($Reason -ceq $expected) "wrong command refusal $Reason"
}
