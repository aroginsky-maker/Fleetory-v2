param([string]$FixtureRoot,[string]$PythonSha256,[string]$SelectionSha256,[string]$ContextSha256,
      [string]$PythonPath,[string]$BootstrapSha256,[string]$CodeSha256,
      [string]$DeliverySha256,[string]$PublicationSha256)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/PublicBuildSourceTransaction.ps1')
. (Join-Path $PSScriptRoot 'PinnedPublicBuildSource.Tests.ps1')
. (Join-Path $PSScriptRoot 'PublicBuildSdkFixture.ps1')

function Assert-Model($Condition,$Label){if(-not $Condition){throw "$Label ($($script:probe.Fault))"}}
function New-ImageReply([string]$Text,[string]$ErrorText=''){
    return [Tuple]::Create([int]($ErrorText.Length -gt 0),[Text.Encoding]::ASCII.GetBytes($Text),[Text.Encoding]::ASCII.GetBytes($ErrorText))
}
function Test-UnknownStartReceipt {
    $id='a'*64
    $store=@{Id=$null;Session=[guid]::NewGuid().ToString('D');Name='generated';Role='public-sdk';Started=$false}
    $stack=@{Fixture='generated';ImageName='generated';ImageId=('sha256:'+('b'*64));LifetimeSeconds=300;Stores=@($store)}
    $client=[object]::new()
    $full=[Func[Tuple[int,byte[],byte[]]]]{New-ImageReply ($id+"`n")}
    $null=[Fleetory.Pilot.AuditContainerCustody]::Create($stack,$store,$client,$full)
    $attempt=@{Count=0}
    $start=[Func[Tuple[int,byte[],byte[]]]]{$attempt.Count++;New-ImageReply $id}
    Assert-PinnedRefusal {[Fleetory.Pilot.AuditContainerCustody]::StartSdk($stack,$store,$client,$start)} 'Audit native ID reply refused.'
    Assert-PinnedRefusal {[Fleetory.Pilot.AuditContainerCustody]::StartSdk($stack,$store,$client,$start)} 'Audit container live custody refused: sdk-start.'
    if($attempt.Count -ne 1){throw 'Repeated an ambiguous SDK start'}
    [Fleetory.Pilot.AuditContainerCustody]::Remove($stack,$store,$client,$full)
    $gone=[Func[Tuple[int,byte[],byte[]]]]{New-ImageReply '' ("Error: no such container: "+$id+"`n")}
    [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($stack,$store,$client,$gone)
}
function New-ObservedSource($Options,$Lease,$Age){
    # Only the death test observes the process, through the launching lease.
    $start=[Action[Diagnostics.Process]]{param($p)$Lease.Start($p);$script:probe.Child=$p}
    $check=[Action[Diagnostics.Process]]{param($p)[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($p)}
    return [Fleetory.Pilot.PublicBuildSourceTransport]::StartPinned(
        $Lease.GetLaunchPath(),$Options.Bootstrap,$BootstrapSha256,$Options.CodeFrame,$CodeSha256,
        $SelectionSha256,$ContextSha256,$FixtureRoot,$Options.Descriptor,$Age,$Options.DeadlineMilliseconds,
        [Func[bool]]{return $script:probe.Active},$start,$check)
}

function New-PinnedSdkModel($Fault,$Age,$ImageHex,$ContainerId){
    return @{Fault=$Fault;Active=$true;Age=$Age;Image=('sha256:'+$ImageHex);ContainerId=$ContainerId
        Session=[guid]::NewGuid().ToString('D');Created=0;Removed=0;Inspected=0;Started=0;Copied=0;Gone=$false;Released=$false
        Trace=[Collections.Generic.List[string]]::new();Context=$null;Output=$null}
}
function Invoke-PinnedModelReply($m,[string[]]$Arguments,[byte[]]$InputBytes,$ExpectedPin){
    $op=$Arguments[0]
    if($op -ceq 'target-model'){return Invoke-TargetReply $Arguments[1] $InputBytes}
    if($op -ceq 'build'){
        Assert-Model ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($InputBytes)).ToLowerInvariant() -ceq $ExpectedPin) 'context bytes'
        $m.Trace.Add('build')
        return New-ImageReply ($m.Image+"`n")
    }
    if($op -ceq 'image'){
        if(($Arguments -join ' ') -ceq ('image rm --no-prune '+$m.Image)){
            $m.Trace.Add('image-rm')
            return New-ImageReply ('Deleted: '+$m.Image+"`n")
        }
        Assert-Model (($Arguments -join ' ') -ceq ('image inspect '+$m.Image)) 'foreign image'
        $m.Trace.Add('image-absent')
        return New-ImageReply '' ('Error: no such image: '+$m.Image+"`n")
    }
    if($op -ceq 'create'){
        $fixed=Get-PublicBuildSdkArguments $m.Image $m.Session $ExpectedPin
        Assert-Model (($fixed -join "`0") -ceq ($Arguments -join "`0")) 'SDK command'
    }else{
        Assert-Model ($Arguments[$(if($op -ceq 'rm'){2}else{1})] -ceq $m.ContainerId) 'foreign container'
    }
    $event=switch($op){
        'exec' {if($Arguments[2] -ceq '/usr/bin/tar'){'copy'}elseif($Arguments[4] -clike 'printf*'){'release'}else{'marker'}}
        'inspect' {if($m.Gone){'absent'}elseif($m.Released){'exit'}elseif($m.Started){'running'}else{'created'}}
        default {$op}
    }
    $m.Trace.Add($event)
    $reply=Invoke-GeneratedSdkReply $m $Arguments $InputBytes
    if($event -ceq 'copy' -and $DeliverySha256){
        return [Tuple]::Create(0,[Convert]::FromBase64String($script:trialPayload.archive),[byte[]]@())
    }
    if($m.Fault -ceq ('loss-'+$event)){$m.Active=$false}
    if($m.Fault -ceq 'source-lost' -and $event -ceq 'start'){
        $m.Child.Kill()
        Assert-Model ($m.Child.WaitForExit(5000)) 'unconfirmed owned child exit'
        $m.ChildExit=$m.Child.ExitCode
    }
    if($m.Fault -ceq 'late-start' -and $event -ceq 'created'){Start-Sleep -Milliseconds 2100}
    return $reply
}
$dispatch={param([string[]]$Arguments,[byte[]]$InputBytes)
    Invoke-PinnedModelReply $script:probe $Arguments $InputBytes $ContextSha256
}
$bind={param($Context,$Client)
    $m=$script:probe
    Assert-Model ([object]::ReferenceEquals($Client,$dispatch)) 'replaced image client'
    Assert-Model ([Fleetory.Pilot.PublicBuildImageCustody]::Id($Context,$Client) -ceq $m.Image) 'image ownership'
    $m.Context=$Context
    $m.Trace.Add('bind')
    if($m.Fault -ceq 'bind-swap'){$m.Native.Invoke={throw 'replacement reached'}}
    return $m.Session
}
$alive={return $script:probe.Active}
$use={param($Output,$Context,$Client,$Age,$StillAlive)
    $m=$script:probe
    if($m.ContainsKey('DispatchModel')){
        Assert-Model ([Fleetory.Pilot.PublicBuildImageCustody]::Id($Context,$m.Original) -ceq $m.Image) 'original source claim'
        $m.Context=$Context
    }
    Assert-Model ([object]::ReferenceEquals($Age,$m.Age) -and [object]::ReferenceEquals($m.Context,$Context) -and
        [object]::ReferenceEquals($Client,$m.Original) -and (& $StillAlive)) 'handoff identity'
    Assert-Model ($Output.IsClosed() -and $m.Gone -and $m.Trace[-1] -ceq 'absent') 'delivery before absence'
    $m.Output=$Output
    $m.Trace.Add('use')
    if($m.Fault -ceq 'other-output'){return Invoke-OtherSdkPublication $Output $Age $StillAlive}
    if($DeliverySha256){return Invoke-GeneratedPublication $Output $Context $Client $Age $StillAlive}
    if($m.Fault -ceq 'no-take'){return $true}
    if($m.Fault -ceq 'dispose-only'){$Output.Dispose();return $true}
    $m.OutputReplyBuffer[0]=88
    Assert-Model ([Text.Encoding]::UTF8.GetString($Output.Take()) -ceq 'generated output archive placeholder') 'live output'
    Assert-PinnedRefusal {$Output.RequireDelivered($Context.Clone(),$Client)} 'Public SDK output handoff refused.'
    Assert-PinnedRefusal {$Output.RequireDelivered($Context,[object]::new())} 'Public SDK output handoff refused.'
    if($m.Fault -ceq 'late-loss'){$m.Active=$false}
    if($m.Fault -ceq 'wrong-ack'){return 1}
    return $true
}
$throughStart='build,bind,create,created,start'
$throughCopy=$throughStart+',running,marker,copy'
$throughExit=$throughCopy+',release,exit'
$throughUse=$throughExit+',rm,absent,use'
$cases=[ordered]@{
    'normal'=$throughUse
    'other-clock'=''
    'bind-swap'='build,bind'
    'create-unknown'='build,bind,create'
    'loss-create'='build,bind,create,logs,rm,absent'
    'late-start'='build,bind,create,created,logs,rm,absent'
    'start-truncated'=($throughStart+',logs,rm,absent')
    'start-diagnostic'=($throughStart+',logs,rm,absent')
    'source-lost'=($throughStart+',logs,rm,absent')
    'loss-copy'=($throughCopy+',logs,rm,absent')
    'exit-code'=($throughStart+',running,logs,rm,absent')
    'remove-unknown'=($throughExit+',rm')
    'no-take'=$throughUse
    'dispose-only'=$throughUse
    'late-loss'=$throughUse
    'wrong-ack'=$throughUse
}
$commands=$false
if($DeliverySha256){
    . (Join-Path $PSScriptRoot 'PinnedSdkDelivery.ps1')
    $script:trialPayload=Read-GeneratedDelivery
    if($trialPayload.Contains('target')){
        . (Join-Path $PSScriptRoot 'PinnedTargetCopy.ps1')
        . (Join-Path $PSScriptRoot 'PinnedTargetModel.ps1')
        $commands=$trialPayload.Contains('commands')
        if($commands){
            . (Join-Path $PSScriptRoot '../../eng/pilot/PublicBuildDockerClient.ps1')
            . (Join-Path $PSScriptRoot 'PinnedTargetCommands.ps1')
            $cases=Get-CommandCases $throughUse
        }else{$cases=Get-TargetCases $throughUse}
        $names=@($trialPayload.nonces.Keys)
        if($trialPayload.target.group -ceq 'postgres'){
            if($trialPayload.target.Contains('part') -or $names.Count -ne 1 -or $cases.Count -ne 1 -or
                $names[0] -cne 'postgres-sql-mismatch' -or -not $cases.Contains($names[0])){
                throw 'Generated PostgreSQL scenario refused.'
            }
        }elseif($trialPayload.target.group -ceq 'interruptions'){
            $pair=@('lost-in-state','lost-in-copy')
            if(-not $commands -or $trialPayload.target.Contains('part') -or
                $names.Count -ne 2 -or $cases.Count -ne 2 -or
                -not [Linq.Enumerable]::SequenceEqual([string[]]$names,[string[]]$pair,[StringComparer]::Ordinal) -or
                -not [Linq.Enumerable]::SequenceEqual([string[]]$cases.Keys,[string[]]$pair,[StringComparer]::Ordinal)){
                throw 'Generated target interruptions refused.'
            }
        }else{
            # Each part uses the original eight names and nonces. Reject any
            # mismatch before launching a child or claiming a resource.
            $part=$trialPayload.target.part
            $parts=if($trialPayload.target.group -cin @('schema','schema-cleanup')){@('1/4','2/4','3/4','4/4')}
                else{@('1/2','2/2')}
            if($part -isnot [string] -or $part -cnotin $parts -or
               $names.Count -ne 8 -or $cases.Count -ne 8 -or
               ($names -join "`0") -cne ($cases.Keys -join "`0")){
                throw 'Generated target partition refused.'
            }
            [int]$partSize=8 / $parts.Count
            $offset=[array]::IndexOf($parts,$part) * $partSize
            $selected=[ordered]@{}
            foreach($name in $names[$offset..($offset+$partSize-1)]){$selected[$name]=$cases[$name]}
            if($selected.Count -ne $partSize){throw 'Generated target partition incomplete.'}
            $cases=$selected
        }
    }else{$cases=Get-DeliveryCases $throughUse}
}else{Test-UnknownStartReceipt}
foreach($fault in $cases.Keys){
    $success=$fault -cin @('normal','publish','target-ok','commands-ok','schema-ok')
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $script:probe=New-PinnedSdkModel $fault $clock ('b'*64) ('c'*64)
    $probe.Native=@{Invoke=$dispatch;BindSdk=$bind}
    $lease=[Fleetory.Pilot.NativeExecutableLease]::new($PythonPath,$PythonSha256)
    $pipe=$null
    try{
        if($commands){Initialize-CommandClient $probe $dispatch}
        # The bind-swap fault deliberately changes the public facade.
        $probe.Original=$probe.Native.Invoke
        $options=New-PinnedFixtureOptions $lease $clock
        if($DeliverySha256){$probe.Executable=$lease;$probe.Bootstrap=$options.Bootstrap;$probe.PeerExit=$null}
        $options.ControllerAlive=$alive
        if($fault -ceq 'late-start'){$options.DeadlineMilliseconds=307000}
        if($fault -ceq 'source-lost'){$pipe=New-ObservedSource $options $lease $clock}
        else{$pipe=Start-PinnedPublicBuildSource @options}
        $scope=if($fault -ceq 'other-clock'){[Diagnostics.Stopwatch]::StartNew()}else{$clock}
        $failed=$false;$reason=''
        try{$result=Invoke-PinnedPublicBuildSdkTransaction $pipe $scope $ContextSha256 $probe.Native $alive $use}
        catch{
            if($success){throw}
            $reason=$_.Exception.GetBaseException().Message
            $failed=$true
        }
        $trace=$cases[$fault]
        if($trace){$trace+=',image-rm,image-absent'}
        Assert-Model (($probe.Trace -join ',') -ceq $trace) "unexpected trace $($probe.Trace -join ',') after $reason"
        Assert-Model ($failed -ne $success) 'unexpected admission'
        if($DeliverySha256){Assert-DeliveryOutcome $probe $reason}
        $knownReasons=@{
            'other-clock'='Original pinned source scope required'
            'bind-swap'='Public SDK client changed during binding.'
            'late-start'='Insufficient original SDK start window'
            'start-truncated'='Audit native ID reply refused.'
            'start-diagnostic'='Audit container live custody refused: sdk-start.'
            'no-take'='Public SDK output handoff refused.'
            'dispose-only'='Public SDK output handoff refused.'
            'late-loss'='Public SDK output handoff refused.'
            'wrong-ack'='SDK output acknowledgement refused.'
        }
        if($knownReasons.ContainsKey($fault)){Assert-Model ($reason -ceq $knownReasons[$fault]) "wrong refusal $reason"}
        if($success){
            Assert-Model ($result.imageClosed -and $result.result -and -not $result.nativeSdkLifecycleVerified -and -not $result.phase7Complete) 'scope'
        }
        $code=if($fault -ceq 'source-lost'){$probe.ChildExit}elseif($fault -ceq 'other-clock'){37}else{0}
        Assert-Model ($null -ne $pipe.SourceExitCode -and $pipe.SourceExitCode -eq $code) 'source completion'
        if($null -ne $probe.Context){
            Assert-Model ([Fleetory.Pilot.PublicBuildImageCustody]::Closed($probe.Context,$probe.Original)) 'image not closed'
        }
        if($null -ne $probe.Output){
            Assert-PinnedRefusal {$null=$probe.Output.Take()} 'Public SDK output handoff refused.'
        }
        Assert-PinnedRefusal {Invoke-PinnedPublicBuildSdkTransaction $pipe $clock $ContextSha256 $probe.Native $alive $use} 'Source-only peer unavailable'
        Assert-Model (($probe.Trace -join ',') -ceq $trace) 'replay reached client'
    }finally{
        try{if($null -ne $pipe){$pipe.Dispose()}}finally{
            try{if($commands -and $probe.Native.ContainsKey('Dispose')){& $probe.Native.Dispose}}
            finally{$lease.Dispose()}
        }
    }
}
if($DeliverySha256){
    $label=if(-not $trialPayload.Contains('target')){'publication and readback'}
        elseif($trialPayload.target.group -ceq 'interruptions'){'target interruptions'}
        elseif($trialPayload.target.group -ceq 'postgres'){'target postgres'}
        else{'target '+$trialPayload.target.group+' part '+$trialPayload.target.part}
    Write-Output "PASS $($cases.Count) pinned SDK $label transactions"
}
else{Write-Output "PASS $($cases.Count) pinned source to SDK transactions with generated replies"}
