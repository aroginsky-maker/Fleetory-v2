# The same worker owns source, SDK, target and stopped copy. Replace only
# process I/O. Expected argument vectors come from the Python guardian.
function Get-CommandCases($Prefix){
    $first=$Prefix+',open,base-0'
    $built=$first+',base-1,base-2,probe-build'
    $created=$built+',probe-state,copy-create'
    $removed=$created+',copy-rm,copy-gone'
    $readback=$created+',copy-state,copy-bytes,copy-rm,copy-gone'
    $end=',probe-rm,probe-gone,closed'
    if($script:trialPayload.Contains('schema')){
        $create=$readback+',schema-create'
        $state=$create+',schema-state'
        $start=$state+',schema-start'
        $cleanup=',schema-rm,schema-gone'
        if($script:trialPayload.target.group -ceq 'postgres'){
            return [ordered]@{'postgres-sql-mismatch'=($start+$cleanup+$end)}
        }
        $consumed=$start+$cleanup+',consumer'+$end
        if($script:trialPayload.target.group -ceq 'schema-cleanup'){
            return [ordered]@{
                'schema-skip'=$consumed
                'schema-throw'=$consumed
                'schema-two'=$consumed
                'schema-disposed'=$consumed
                'schema-reused-copy'=($create+$end)
                'schema-diagnostic'=($create+$cleanup+$end)
                'schema-start-loss'=($start+$cleanup+$end)
                'schema-absence'=($start+$cleanup+$end)
            }
        }
        return [ordered]@{
            'schema-ok'=$consumed
            'schema-no-take'=$consumed
            'schema-ack'=$consumed
            'schema-loss'=($create+$cleanup+$end)
            'schema-short'=($create+$end)
            'schema-reused'=($create+$end)
            'schema-profile'=($state+$cleanup+$end)
            'schema-output'=($start+$cleanup+$end)
        }
    }
    if($script:trialPayload.target.group -ceq 'interruptions'){
        return [ordered]@{
            'lost-in-state'=($created+',copy-state,copy-rm,copy-gone'+$end)
            'lost-in-copy'=($readback+$end)
        }
    }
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
    $Model.ObservedLoss=0
    $Model.PersistentRefusal=$false
    $Model.CommandLease=$null
    $Model.UnexpectedCommands=0
    if($data.Contains('schema')){
        $Model.Expected['schema-create']=$data.commands['schema-create'].Clone()
    }
    $Model.Config=Join-Path $FixtureRoot ('private-'+$data.nonces[$Model.Fault])
    $docker=Join-Path $FixtureRoot $(if($IsWindows){'docker.exe'}else{'docker'})
    $Model.Native=New-PublicBuildDockerClient $docker $data.clientPin $Model.Config
}
function Get-SchemaReply($Model,$Step){
    $Model.Trace.Add($Step)
    $fixture=$script:trialPayload.schema
    $id=$fixture.Id
    switch -CaseSensitive ($Step){
        'schema-create' {
            if($Model.Fault -ceq 'schema-short'){return New-ImageReply $id}
            if($Model.Fault -ceq 'schema-reused-copy'){$id=$script:trialPayload.target.stopped.id}
            if($Model.Fault -ceq 'schema-diagnostic'){return [Tuple]::Create(0,[Text.Encoding]::ASCII.GetBytes($id+"`n"),[byte[]]@(42))}
            if($Model.Fault -ceq 'schema-reused'){$id=$Model.ContainerId}
            return New-ImageReply ($id+"`n")
        }
        'schema-state' {
            $state=ConvertTo-Json -InputObject @($fixture) -Depth 10 -Compress
            if($Model.Fault -ceq 'schema-profile'){$state=$state.Replace('"NetworkMode":"none"','"NetworkMode":"host"')}
            return New-ImageReply $state
        }
        'schema-start' {
            $raw='{"category":"restore-schema","databaseOpened":false,"httpHostStarted":false,"issuerActivated":false,"sql":"SELECT 1;"}'
            if($Model.Fault -ceq 'schema-output'){$raw='{"sql":"extra",'+$raw.Substring(1)}
            return New-ImageReply $raw
        }
        'schema-rm' {
            # Inspecting the removed container uses the same argv as the live inspection.
            $Model.Expected.Remove('schema-state')
            $Model.Expected['schema-gone']=@('inspect',$id)
            return New-ImageReply ($id+"`n")
        }
        'schema-gone' {
            if($Model.Fault -ceq 'schema-absence'){$id=$Model.ContainerId}
            return New-ImageReply '' ("Error: no such container: "+$id+"`n")
        }
    }
}
function Get-CommandReply($Model,$Step,[byte[]]$Bytes){
    $data=$script:trialPayload
    $fault=$Model.Fault
    if($Step.StartsWith('schema-')){return Get-SchemaReply $Model $Step}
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
    if($m.Fault -ceq 'postgres-sql-mismatch' -and $m.Trace.Contains('schema-gone')){
        # A failed pin may issue only the two target image cleanup commands.
        $allowed=if($m.Trace[-1] -ceq 'schema-gone'){$m.Expected['probe-rm']}
            elseif($m.Trace[-1] -ceq 'probe-rm'){$m.Expected['probe-gone']}
            elseif($m.Trace[-1] -ceq 'closed'){@('image','rm','--no-prune',$m.Image)}
            elseif($m.Trace[-1] -ceq 'image-rm'){@('image','inspect',$m.Image)}
        if($null -eq $allowed -or ($argv -join "`0") -cne ($allowed -join "`0")){
            $m.UnexpectedCommands++
            throw 'Unexpected command after schema removal.'
        }
    }
    if($TimeoutSeconds -eq 120){
        if($argv[0] -ceq 'create'){
            $m.Trace.Add('bind')
            $m.Session=[guid]::ParseExact($argv[2].Substring('fleetory-public-build-'.Length),'N').ToString('D')
            $m.Context=@{SourceContextSha256=$ContextSha256}
        }
        $reply=& $m.DispatchModel $argv $InputBytes
    }else{
        if($m.Expected.Contains('schema-create') -and $argv[-1] -ceq 'restore-schema'){
            Assert-Model ($argv[2] -cmatch '^fleetory-sdk-schema-[a-f0-9]{32}\z') 'schema container name'
            $m.Expected['schema-create'][2]=$argv[2]
        }
        $matched=@(foreach($key in $m.Expected.Keys){
            if([string]::Equals(($argv -join "`0"),($m.Expected[$key] -join "`0"),[StringComparison]::Ordinal)){$key}
        })
        if($matched.Count -ne 1){$m.UnexpectedCommands++}
        Assert-Model ($matched.Count -eq 1 -and $TimeoutSeconds -eq 15) 'unexpected target command or deadline'
        $step=$matched[0]
        $m.Expected.Remove($step)
        $cleanup=$step -cmatch '-(rm|gone)$'
        $limit=if($step -ceq 'copy-bytes'){16777216}elseif($step.StartsWith('schema-')){262144}else{8192}
        Assert-Model ($OutputLimit -eq $limit -and ($null -eq $ObserveProcess) -eq $cleanup -and
            ($null -ne $InputBytes) -eq ($step -ceq 'probe-build')) 'target call bounds'
        $reply=Get-CommandReply $m $step $InputBytes
        if(-not $cleanup){
            # The external controller can return before the in-flight call ends.
            if($step -ceq 'copy-create' -and $m.Fault -ceq 'commands-loss'){$m.Active=$false}
            if($step -ceq 'schema-create' -and $m.Fault -ceq 'schema-loss'){$m.Active=$false}
            if($step -ceq 'schema-start' -and $m.Fault -ceq 'schema-start-loss'){$m.Active=$false}
            $interrupt=($step -ceq 'copy-state' -and $m.Fault -ceq 'lost-in-state') -or
                ($step -ceq 'copy-bytes' -and $m.Fault -ceq 'lost-in-copy')
            if($interrupt){
                Assert-Model ($m.Active -and $m.ObservedLoss -eq 0) 'unexpected loss checkpoint'
                $m.Active=$false
                $m.ObservedLoss++
            }
            try{& $ObserveProcess}finally{$m.Active=$true}
            if($interrupt){
                Assert-Model ($m.Active -and -not $script:pipe.IsAlive()) 'original source became reusable'
                $m.PersistentRefusal=$true
            }
        }
    }
    return @{ExitCode=$reply.Item1;StdoutBytes=$reply.Item2;StderrBytes=$reply.Item3}
}
function Invoke-TargetCommands($Publication){
    $m=$script:probe
    $m.Pub=$Publication
    $profile=[Convert]::FromBase64String($script:trialPayload.target.profile)
    $schema=$script:trialPayload.Contains('schema')
    $worker=if($schema){$m.Native.UseSchema}else{$m.Native.UseTarget}
    $consume={param($Target,$Client,[byte[]]$Receipt,[Fleetory.Pilot.PublicOwnedSchemaLease]$Lease)
        $m=$script:probe
        $expectedStep=if($script:trialPayload.Contains('schema')){'schema-gone'}else{'copy-gone'}
        Assert-Model ($m.Trace[-1] -ceq $expectedStep -and (Get-DeliveryDigest $Receipt) -ceq $script:trialPayload.receiptPin) 'early or incorrect receipt'
        Assert-Model ([object]::ReferenceEquals($Client,$m.Native.Invoke) -and
            [Fleetory.Pilot.AuditImageCustody]::Id($Target,$Client) -ceq $script:trialPayload.target.image.id) 'live target client'
        $m.Target=$Target
        $m.Pub.RequireVerifiedTarget($Target,$Client)
        Assert-PinnedRefusal {$m.Pub.RequireVerifiedTarget($Target.Clone(),$Client)} 'SDK publication private pipe refused.'
        Assert-PinnedRefusal {$m.Pub.RequireVerifiedTarget($Target,{})} 'SDK publication private pipe refused.'
        Assert-PinnedRefusal {$m.Pub.RunTarget($m.Context,$Client,$m.ContainerId,$m.Session,[Func[bool]]{throw 'nested target reached'})} 'SDK publication private pipe refused.'
        $m.Trace.Add('consumer')
        if($expectedStep -ceq 'schema-gone'){
            Assert-Model ($null -ne $Lease) 'missing schema lease'
            if($m.Fault -ceq 'schema-skip'){return $true}
            if($m.Fault -ceq 'schema-no-take'){
                Assert-PinnedRefusal {$null=$Lease.TakeSql($Target.Clone(),$Client)} 'Original native SQL lease refused.'
                return $true
            }
            $m.Sql=$Lease.TakeSql($Target,$Client)
            Assert-Model ([Text.Encoding]::UTF8.GetString($m.Sql) -ceq 'SELECT 1;') 'schema SQL bytes'
            Assert-PinnedRefusal {$null=$Lease.TakeSql($Target,$Client)} 'Original native SQL lease refused.'
        }
        if($m.Fault -ceq 'schema-throw'){throw 'Generated schema consumer failure.'}
        if($m.Fault -ceq 'schema-two'){return $true,$true}
        if($m.Fault -ceq 'schema-disposed'){$Lease.Dispose()}
        if($m.Fault -cin @('commands-ack','schema-ack')){return 1}
        return $true
    }
    if($m.Fault -ceq 'postgres-sql-mismatch'){
        try{
            & $m.Native.UseGeneratedPostgres $Publication $profile
        }finally{
            Assert-PinnedRefusal {& $m.Native.UseGeneratedPostgres $Publication $profile} 'Target worker unavailable.'
            foreach($other in @($m.Native.UseTarget,$m.Native.UseSchema)){
                Assert-PinnedRefusal {& $other $Publication $profile $consume} 'Target worker unavailable.'
            }
        }
        throw 'Generated PostgreSQL accepted unpinned SQL.'
    }
    try{
        $result=& $worker $Publication $profile $consume
        Assert-Model ($result -is [bool] -and $result) 'target transaction result'
    }catch{
        # A consumer error must still block SDK delivery if an outer caller swallows it.
        $refusal=if($m.Fault -cin @('schema-no-take','schema-skip','schema-disposed')){'Original native SQL lease refused.'}
            elseif($m.Fault -ceq 'schema-throw'){'Generated schema consumer failure.'}
            elseif($m.Fault -cin @('commands-ack','schema-ack','schema-two')){'Target consumer acknowledgement refused.'}
        if($null -eq $refusal -or $_.Exception.GetBaseException().Message -cne $refusal){throw}
    }finally{
        foreach($other in @($m.Native.UseTarget,$m.Native.UseSchema)){
            Assert-PinnedRefusal {& $other $Publication $profile $consume} 'Target worker unavailable.'
        }
    }
}
function Assert-CommandOutcome($Model,$Reason){
    Assert-Model ($null -ne $Model.PeerExit -and $Model.PeerExit -eq 0) 'target peer exit'
    if($Model.Fault -cin @('lost-in-state','lost-in-copy')){
        Assert-Model ($Model.ObservedLoss -eq 1 -and $Model.PersistentRefusal -and
            $Model.Active -and -not $script:pipe.IsAlive()) 'source loss was not permanent'
        Assert-Model (-not $Model.Trace.Contains('consumer') -and $Model.UnexpectedCommands -eq 0) 'unexpected dispatch after interruption'
        $remaining=if($Model.Fault -ceq 'lost-in-state'){1}else{0}
        Assert-Model ($Model.Expected.Count -eq $remaining -and
            ($remaining -eq 0 -or $Model.Expected.Contains('copy-bytes'))) 'interrupted target cleanup incomplete'
    }
    if($Model.Trace.Contains('consumer')){
        Assert-Model ([Fleetory.Pilot.AuditImageCustody]::Closed($Model.Target,$Model.Native.Invoke)) 'live target after use'
    }
    if($Model.Fault -cin @('schema-ok','schema-ack','schema-two','schema-throw','schema-disposed')){
        Assert-Model ($Model.Sql.Length -eq 9 -and -not ($Model.Sql -ne 0)) 'schema SQL retained'
    }
    $expected=switch -CaseSensitive ($Model.Fault){
        'postgres-sql-mismatch' {
            Assert-Model ($Model.Expected.Count -eq 0 -and $Model.UnexpectedCommands -eq 0) 'unexpected PostgreSQL dispatch or incomplete cleanup'
            'Generated PostgreSQL SQL pin refused.'
        }
        'schema-ok' {
            Assert-Model ($Model.Expected.Count -eq 0) 'skipped schema command'
            ''
        }
        {$_ -cin @('schema-no-take','schema-ack','schema-skip','schema-throw','schema-two','schema-disposed')} {'Public SDK output handoff refused.'}
        'schema-reused-copy' {'Original schema container identity reused.'}
        'schema-diagnostic' {'Original schema creation diagnostic refused.'}
        'schema-start-loss' {'Original schema controller unavailable or expired.'}
        'schema-absence' {'Audit container live custody refused: reply.'}
        'schema-loss' {'Original schema controller unavailable or expired.'}
        'schema-short' {'Audit native ID reply refused.'}
        'schema-reused' {'Original schema container identity reused.'}
        'schema-profile' {'Original schema creation profile drift.'}
        'schema-output' {'Original native SQL lease refused.'}
        'commands-ok' {Assert-Model ($Model.Expected.Count -eq 0) 'skipped command';''}
        'base-error' {'Target base inspection failed.'}
        'base-duplicate' {'Duplicate target base field.'}
        'base-reused' {'Target image identity reused.'}
        'commands-reused-copy' {'Target copy identity reused.'}
        'commands-loss' {'Target owner lost.'}
        {$_ -cin @('lost-in-state','lost-in-copy')} {'Public SDK output handoff refused.'}
        'commands-absence' {'Audit container live custody refused: reply.'}
        'commands-ack' {'Public SDK output handoff refused.'}
    }
    Assert-Model ($Reason -ceq $expected) "wrong command refusal $Reason"
}
