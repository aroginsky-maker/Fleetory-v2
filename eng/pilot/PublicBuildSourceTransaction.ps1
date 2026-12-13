#requires -Version 7.3
. (Join-Path $PSScriptRoot 'PublicBuildImageTransaction.ps1')
. (Join-Path $PSScriptRoot 'PublicBuildSdkTransaction.ps1')
. (Join-Path $PSScriptRoot 'PilotNativeExecutableLease.ps1')
if(-not ('Fleetory.Pilot.PublicBuildSourceTransport' -as [type])){
    Add-Type -Path (Join-Path $PSScriptRoot 'public_build/SourceTransport.cs')
}

# The surviving worker keeps the original executable lease live through disposal.
# All pins come from that worker, independently of the child and its descriptor.
function Start-PinnedPublicBuildSource(
    [Fleetory.Pilot.NativeExecutableLease]$Executable,[byte[]]$Bootstrap,[string]$BootstrapSha256,
    [byte[]]$CodeFrame,[string]$CodeSha256,[string]$SelectionSha256,[string]$ContextSha256,
    [string]$Directory,[byte[]]$Descriptor,[Diagnostics.Stopwatch]$OriginalAge,
    [int]$DeadlineMilliseconds,[scriptblock]$ControllerAlive){
    if($null -eq $ControllerAlive -or $null -eq $Executable){throw 'Missing pinned source owner.'}
    $launch=[Action[Diagnostics.Process]]{param($process)$Executable.Start($process)}.GetNewClosure()
    $validate=[Action[Diagnostics.Process]]{param($process)[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($process)}
    $controller=[Func[bool]]{
        $items=@(& $ControllerAlive)
        return ($items.Count -eq 1 -and $items[0] -is [bool] -and $items[0])
    }.GetNewClosure()
    return [Fleetory.Pilot.PublicBuildSourceTransport]::StartPinned(
        $Executable.GetLaunchPath(),$Bootstrap,$BootstrapSha256,$CodeFrame,$CodeSha256,
        $SelectionSha256,$ContextSha256,$Directory,$Descriptor,$OriginalAge,$DeadlineMilliseconds,
        $controller,$launch,$validate)
}

# Trusted surviving worker API only. A source process is not a recovery grant.
function Invoke-PublicBuildSourceTransaction(
    [Fleetory.Pilot.PublicBuildSourceTransport]$Source,[string]$ExpectedContextSha256,
    [scriptblock]$Native,[scriptblock]$ControllerAlive,[scriptblock]$UseImage){
    if($null -eq $Source){throw 'Public source transport required.'}
    try{
        if($ExpectedContextSha256 -cnotmatch '^[a-f0-9]{64}\z' -or $null -eq $Native -or
            $null -eq $ControllerAlive -or $null -eq $UseImage){throw 'Public source transaction input refused.'}
        $initial=@(& $ControllerAlive)
        if($initial.Count -ne 1 -or $initial[0] -isnot [bool] -or -not $initial[0]){throw 'Public build controller unavailable or expired.'}
        $bytes=$Source.Take([Convert]::FromHexString($ExpectedContextSha256))
        $alive={
            if(-not $Source.IsAlive()){return $false}
            $value=@(& $ControllerAlive)
            return ($value.Count -eq 1 -and $value[0] -is [bool] -and $value[0])
        }.GetNewClosure()
        $use={param($Context,$Client)
            $Source.RequestBeforeSdk()
            if(-not (& $alive)){throw 'Controller or source lost during SDK handoff.'}
            $Source.BeginSdkUse()
            return & $UseImage $Context $Client $alive
        }.GetNewClosure()
        return Invoke-PublicBuildImageTransaction $bytes $ExpectedContextSha256 $Native $alive $use
    }finally{
        # Image cleanup has already unwound through its original CWT context.
        # Only the source-only child is stopped here; never its resource owner.
        $Source.Dispose()
    }
}

# Generated worker composition only. The caller holds the executable lease
# and the original client. No command, resource ID or saved receipt is input.
function Invoke-PinnedPublicBuildSdkTransaction(
    [Fleetory.Pilot.PublicBuildSourceTransport]$Source,[Diagnostics.Stopwatch]$OriginalAge,
    [string]$ExpectedContextSha256,$NativeClient,[scriptblock]$ControllerAlive,[scriptblock]$UseOutput){
    if($null -eq $Source){throw 'Pinned public source required.'}
    try{
        $Source.RequirePinnedSdkWindow($OriginalAge)
        if($NativeClient -isnot [hashtable] -or $NativeClient.Invoke -isnot [scriptblock] -or
            $NativeClient.BindSdk -isnot [scriptblock] -or $null -eq $ControllerAlive -or $null -eq $UseOutput){
            throw 'Pinned SDK transaction inputs refused.'
        }
        $dispatch=$NativeClient.Invoke
        $binding=$NativeClient.BindSdk
        $ownerAlive={
            $values=@(& $ControllerAlive)
            return ($values.Count -eq 1 -and $values[0] -is [bool] -and $values[0] -and
                [object]::ReferenceEquals($dispatch,$NativeClient.Invoke) -and
                [object]::ReferenceEquals($binding,$NativeClient.BindSdk))
        }.GetNewClosure()
        $runSdk=${function:Invoke-PublicBuildSdkTransaction}
        $useImage={param($ImageContext,$ImageClient,$SourceAlive)
            if(-not [object]::ReferenceEquals($ImageClient,$dispatch)){throw 'Original SDK client required.'}
            # Keep both original references local to this nested closure.
            $phase=@{Started=$false;Source=$Source;Age=$OriginalAge}
            $sdkAlive={
                if(-not (& $SourceAlive)){return $false}
                if(-not $phase.Started){$phase.Source.RequirePinnedSdkWindow($phase.Age)}
                return $true
            }.GetNewClosure()
            $ready={$phase.Started=$true}.GetNewClosure()
            $output=& $runSdk $NativeClient $ImageContext $ImageClient $sdkAlive $ready
            if($output -isnot [Fleetory.Pilot.PublicSdkOutputLease]){throw 'Expected a live SDK output lease.'}
            try{
                if(-not $output.IsClosed()){throw 'SDK container closure required before output use.'}
                $output.BindPublicationScope($OriginalAge)
                $ack=@(& $UseOutput $output $ImageContext $ImageClient $OriginalAge $sdkAlive)
                $output.RequireDelivered($ImageContext,$ImageClient)
                if($ack.Count -ne 1 -or $ack[0] -isnot [bool] -or -not $ack[0]){throw 'SDK output acknowledgement refused.'}
                return $true
            }finally{$output.Dispose()}
        }.GetNewClosure()
        $result=Invoke-PublicBuildSourceTransaction $Source $ExpectedContextSha256 $dispatch $ownerAlive $useImage
        if($Source.SourceExitCode -ne 0 -or -not $result.imageClosed -or $result.result -isnot [bool] -or -not $result.result){
            throw 'Pinned SDK transaction closure refused.'
        }
        return $result
    }finally{$Source.Dispose()}
}
