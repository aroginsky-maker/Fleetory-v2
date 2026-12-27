function Assert-HistoricalWitnessEnd([IO.Stream]$Stream,[Threading.CancellationToken]$Token,[string]$Reason){
    $Token.ThrowIfCancellationRequested()
    $last=[byte[]]::new(1)
    $count=$Stream.ReadAsync($last,0,1,$Token).WaitAsync($Token).GetAwaiter().GetResult()
    $Token.ThrowIfCancellationRequested()
    Assert-ImmuData ($count -eq 0) $Reason
}

function Send-IndependentFrame([IO.Stream]$Stream,[byte[]]$Bytes,[Threading.CancellationToken]$Token){
    Assert-ImmuData ($Bytes.Length -gt 0 -and $Bytes.Length -le 184320) 'independent-input-bound'
    $header=[BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder([int]$Bytes.Length))
    foreach($part in @($header,$Bytes)){
        $null=$Stream.WriteAsync($part,0,$part.Length,$Token).WaitAsync($Token).GetAwaiter().GetResult()
    }
    $null=$Stream.FlushAsync($Token).WaitAsync($Token).GetAwaiter().GetResult()
}
function Read-IndependentFrame([IO.Stream]$Stream,[Threading.CancellationToken]$Token,[int]$Maximum=184320){
    $header=[byte[]]::new(4)
    $null=$Stream.ReadExactlyAsync([Memory[byte]]::new($header),$Token).AsTask().WaitAsync($Token).GetAwaiter().GetResult()
    $size=[Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($header,0))
    Assert-ImmuData ($size -gt 0 -and $size -le $Maximum) 'independent-output-bound'
    $bytes=[byte[]]::new($size)
    $null=$Stream.ReadExactlyAsync([Memory[byte]]::new($bytes),$Token).AsTask().WaitAsync($Token).GetAwaiter().GetResult()
    return [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
}
# An unconfirmed close must survive re-import and block another owner.
if($null -eq (Get-Variable -Name RecoveryOwnerHandles -Scope Script -ErrorAction SilentlyContinue)){
    $script:RecoveryOwnerHandles=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
    $script:ClosingRecoveryOwners=[Collections.Generic.HashSet[object]]::new([Collections.Generic.ReferenceEqualityComparer]::Instance)
}
function Get-HistoricalRecoveryHandles($Peer,[switch]$Closing){
    $owned=$null
    Assert-ImmuData ($null -ne $Peer -and $script:RecoveryOwnerHandles.TryGetValue($Peer,[ref]$owned)) 'coordinator-unregistered'
    if(-not $Closing){
        Assert-ImmuData (-not $script:ClosingRecoveryOwners.Contains($Peer)) 'coordinator-closing'
        foreach($key in 'holder','input','output','errorInput','ownerLease','cancel'){
            Assert-ImmuData ([object]::ReferenceEquals($Peer[$key],$owned[$key])) 'coordinator-handle-changed'
        }
    }
    return $owned
}
function Assert-HistoricalOwnerCommand($Start,[string]$Flow,[string]$Mode){
    $expected=@('-I','-S','-B',(Join-Path $PSScriptRoot 'historical/retained_source_bootstrap.py'),
        'historical-observation',$Mode,$Flow,$plan.nonce,$comparisonPythonHash,$codeSnapshot.comparisonSourcePins)
    Assert-ImmuData ($Start -is [Diagnostics.ProcessStartInfo] -and -not $Start.UseShellExecute -and
        $Start.RedirectStandardInput -and $Start.RedirectStandardOutput -and $Start.RedirectStandardError -and
        [string]::IsNullOrEmpty($Start.Arguments) -and $Start.ArgumentList.Count -eq $expected.Count -and
        [StringComparer]::Ordinal.Equals($Start.FileName,$comparisonPython) -and
        [StringComparer]::Ordinal.Equals($Start.WorkingDirectory,$PSScriptRoot)) 'coordinator-owner-command'
    for($i=0;$i -lt $expected.Count;$i++){
        Assert-ImmuData ([StringComparer]::Ordinal.Equals($Start.ArgumentList[$i],$expected[$i])) 'coordinator-owner-command'
    }
}
# The surviving historical owner keeps every Docker operation in its own process.
function Open-HistoricalRecoveryCoordinator([string]$Flow){
    return Open-HistoricalOwner $Flow '--recovery-owner'
}
function Open-HistoricalOwner([string]$Flow,[string]$Mode){
    # Both owners may be live. Each has a separate deadline, process and transport.
    if($Mode -ceq '--recovery-owner'){
        $seconds=108
        $allowed='complete','before-acquire','after-acquire','lease-expired','create-refused','during-create',
            'after-work','lease-after-work','inspection-exit','inflight-sql-exit','inflight-restore-exit'
    }else{
        Assert-ImmuData ($Mode -ceq '--independent-owner') 'historical-owner-mode'
        $seconds=55
        $allowed='complete','controller-exit','lease-expired','between-operations-exit','restart-unconfirmed'
    }
    Assert-ImmuData ($Flow -cin $allowed) 'historical-owner-flow'
    if($script:ClosingRecoveryOwners.Count){
        Close-HistoricalRecoveryCoordinator (@($script:ClosingRecoveryOwners)[0])
        Assert-ImmuData ($script:ClosingRecoveryOwners.Count -eq 0) 'coordinator-pending-close'
    }
    . (Join-Path $PSScriptRoot 'PilotNativeExecutableLease.ps1')
    $cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($seconds))
    $peer=@{flow=$Flow;holder=$null;cancel=$cancel;input=$null;output=$null;projection=$null;ownerLease=$null;errorInput=$null;
        lease=$null;allocationRequests=0;workRequests=0;workAdmitted=$false;expiredLiveCleanup=$false;allocationReplayRefused=$false;
        workStatusRequests=0;workStatusChecks=0}
    $owned=@{holder=$null;cancel=$cancel;input=$null;output=$null;ownerLease=$null;errorInput=$null;started=$false;exitConfirmed=$false}
    $script:RecoveryOwnerHandles.Add($peer,$owned)
    try{
        $start=New-IndependentControllerStart $Flow $Mode
        Assert-HistoricalOwnerCommand $start $Flow $Mode
        $peer.ownerLease=$owned.ownerLease=[Fleetory.Pilot.NativeExecutableLease]::new($comparisonPython,$comparisonPythonHash)
        $start.FileName=$owned.ownerLease.GetLaunchPath($start.FileName)
        $peer.holder=$owned.holder=[Diagnostics.Process]::new()
        $owned.holder.StartInfo=$start
        $cancel.Token.ThrowIfCancellationRequested()
        $owned.ownerLease.Start($owned.holder)
        $owned.started=$true
        $peer.input=$owned.input=$owned.holder.StandardInput.BaseStream
        $peer.output=$owned.output=$owned.holder.StandardOutput.BaseStream
        $peer.errorInput=$owned.errorInput=$owned.holder.StandardError.BaseStream
        $label=if($Mode -ceq '--recovery-owner'){'coordinator'}else{'independent'}
        Assert-ImmuData ($owned.holder.Id -ne $PID) ($label+'-supervisor')
        [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($owned.holder)
        Assert-ImmuData ((Read-IndependentFrame $owned.output $cancel.Token 96) -ceq ('ready:'+$plan.nonce)) ($label+'-ready')
        [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($owned.holder)
        $cancel.Token.ThrowIfCancellationRequested()
        return $peer
    }catch{
        $failure=$_.Exception
        try{Close-HistoricalRecoveryCoordinator $peer}
        catch{throw [AggregateException]::new('Coordinator startup and close failed.',[Exception[]]@($failure,$_.Exception))}
        throw
    }
}
function Send-HistoricalCoordinatorFrame($Peer,[string]$Value){
    $owned=Get-HistoricalRecoveryHandles $Peer
    Send-IndependentFrame $owned.input ([Text.Encoding]::ASCII.GetBytes($Value)) $owned.cancel.Token
}
function Receive-HistoricalCoordinatorFrame($Peer,[string]$Expected){
    $owned=Get-HistoricalRecoveryHandles $Peer
    Assert-ImmuData ((Read-IndependentFrame $owned.output $owned.cancel.Token 96) -ceq $Expected) 'coordinator-frame'
}
function Enter-HistoricalCoordinatorAllocation($Peer){
    Assert-ImmuData ($Peer.allocationRequests -eq 0) 'coordinator-allocation-replay'
    $owned=Get-HistoricalRecoveryHandles $Peer
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($owned.holder)
    $owned.cancel.Token.ThrowIfCancellationRequested()
    Send-HistoricalCoordinatorFrame $Peer 'allocate'
    Receive-HistoricalCoordinatorFrame $Peer ('acquire:'+$plan.nonce)
    $Peer.allocationRequests++
}
function Set-HistoricalCoordinatorProjection($Peer){
    Read-AuditDataStore $context $store
    $client=${function:Invoke-Docker}
    $image=[Fleetory.Pilot.AuditImageCustody]::Id($context,$client)
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($context,$store,$client)
    Assert-ImmuData ($Peer.allocationRequests -eq 1 -and $null -eq $Peer.projection -and $context.PayloadClaimed -and
        -not $context.PayloadRemoved -and (Test-Path -LiteralPath $context.Root -PathType Container)) 'coordinator-custody'
    $Peer.lease=[Diagnostics.Stopwatch]::StartNew()
    $bytes=[Text.Encoding]::ASCII.GetBytes(($plan.nonce,$context.Fixture,$image,$id -join '|'))
    $Peer.projection=Get-ImmuDataHash $bytes
    Send-HistoricalCoordinatorFrame $Peer ('owned:'+$Peer.projection)
    Receive-HistoricalCoordinatorFrame $Peer ('received:'+$Peer.projection)
}
function Read-HistoricalCoordinatorWork($Peer){
    Assert-ImmuData ($Peer.workRequests -eq 0 -and $null -ne $Peer.projection) 'coordinator-work-replay'
    Send-HistoricalCoordinatorFrame $Peer 'work'
    Receive-HistoricalCoordinatorFrame $Peer ('run:'+$Peer.projection)
    $Peer.workRequests++
}
function Finish-HistoricalRecoveryCoordinator($Peer,[ValidateSet('terminate','completed','refused','allocation-refused')][string]$Outcome){
    Send-HistoricalCoordinatorFrame $Peer $Outcome
    $Peer.input.Dispose()
    return Receive-HistoricalCoordinatorCompletion $Peer $Outcome
}
function Receive-HistoricalCoordinatorCompletion($Peer,[ValidateSet('terminate','completed','refused','allocation-refused')][string]$Outcome,[string]$ResultFrame='',[Threading.CancellationToken]$Token=$Peer.cancel.Token){
    $owned=Get-HistoricalRecoveryHandles $Peer
    if(-not $ResultFrame){$ResultFrame=Read-IndependentFrame $owned.output $token 2048}
    $result=$ResultFrame|ConvertFrom-Json -AsHashtable -Depth 4
    $holder=$owned.holder
    $null=$holder.WaitForExitAsync($token).GetAwaiter().GetResult()
    $fence=if($IsLinux){'linux-process-group'}else{'windows-job-object'}
    Assert-ImmuData ($holder.ExitCode -eq 0) 'coordinator-evidence'
    Assert-HistoricalWitnessEnd $owned.output $token 'coordinator-evidence'
    $owned.ownerLease.Check()
    Assert-HistoricalWitnessEnd $owned.errorInput $token 'coordinator-evidence'
    Assert-ImmuData ($result.Count -eq 13 -and $result.schema -ceq 'fleetory.historical-recovery-coordinator.v1' -and
        $result.nonce -ceq $plan.nonce -and $result.flow -ceq $Peer.flow -and $result.projection -ceq $Peer.projection -and
        $result.supervisorPid -eq $holder.Id -and $result.coordinatorPid -is [long] -and $result.coordinatorPid -gt 0 -and
        $result.coordinatorPid -notin @($PID,$holder.Id) -and $result.identityVerified -eq $true -and
        $result.membersAbsent -eq $true -and $result.exitObservedHeld -eq $true -and $result.fence -ceq $fence -and
        ($result.coordinatorExitCode -ne 0) -eq ($Outcome -ceq 'terminate') -and
        $result.lateRequestRefused -eq ($Outcome -ceq 'refused') -and
        $result.allocationReplayRefused -eq $Peer.allocationReplayRefused -and
        $result.allocationReplayRefused -eq ($Outcome -ceq 'allocation-refused')) 'coordinator-evidence'
    $result.ownerPid=$PID
    $result.allocationRequests=$Peer.allocationRequests
    $result.workRequests=$Peer.workRequests
    $result.workAdmitted=$Peer.workAdmitted
    $result.expiredLiveCleanup=$Peer.expiredLiveCleanup
    $result.workStatusRequests=$Peer.workStatusRequests
    $result.workStatusChecks=$Peer.workStatusChecks
    $token.ThrowIfCancellationRequested()
    return $result
}
function Complete-HistoricalCoordinatorCreateRefusal($Peer){
    Assert-ImmuData ($Peer.allocationRequests -eq 1 -and $null -eq $Peer.projection -and
        $Peer.workRequests -eq 0 -and -not $Peer.workAdmitted) 'coordinator-allocation-unavailable'
    Send-HistoricalCoordinatorFrame $Peer ('unavailable:'+$plan.nonce)
    Receive-HistoricalCoordinatorFrame $Peer ('retry:'+$plan.nonce)
    $blocked=$false
    try{Enter-HistoricalCoordinatorAllocation $Peer}catch{
        if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: coordinator-allocation-replay'){throw}
        $blocked=$true
    }
    Assert-ImmuData ($blocked -and $Peer.allocationRequests -eq 1) 'coordinator-did-not-repeat-allocation'
    $Peer.allocationReplayRefused=$true
    return Finish-HistoricalRecoveryCoordinator $Peer 'allocation-refused'
}

function Close-HistoricalRecoveryCoordinator($Peer){
    if($null -eq $Peer){return}
    # Always close the originally registered resources, even if a public field was replaced.
    $owned=Get-HistoricalRecoveryHandles $Peer -Closing
    $null=$script:ClosingRecoveryOwners.Add($Peer)
    if($null -ne $owned.input){$owned.input.Dispose();$owned.input=$null}
    # Start can associate the child before image validation fails.
    if($null -ne $owned.holder -and -not $owned.started){
        try{$null=$owned.holder.get_Id();$owned.started=$true}
        catch [InvalidOperationException]{$owned.started=$false}
    }
    if($owned.started -and -not $owned.exitConfirmed){
        Assert-ImmuData ($owned.holder.HasExited -or $owned.holder.WaitForExit(3500)) 'coordinator-exit-unconfirmed'
        $owned.exitConfirmed=$true
    }
    # A failed Dispose leaves only unfinished entries for the next close.
    $failure=$null
    foreach($key in 'output','errorInput','holder','ownerLease','cancel'){
        if($null -eq $owned[$key]){continue}
        try{$owned[$key].Dispose();$owned[$key]=$null}
        catch{if($null -eq $failure){$failure=$_.Exception}}
    }
    if($null -ne $failure){throw $failure}
    $null=$script:RecoveryOwnerHandles.Remove($Peer)
    $null=$script:ClosingRecoveryOwners.Remove($Peer)
}
# A failed observer close can outlive its function scope. Snapshot once so a
# failure cannot spin, skip the recovery owner or acquire a replacement.
function Close-HistoricalObservationOwners($Recovery){
    $peers=@($script:ClosingRecoveryOwners)
    if($null -ne $Recovery -and -not $script:ClosingRecoveryOwners.Contains($Recovery)){
        $peers+=$Recovery
    }
    $errors=[Collections.Generic.List[Exception]]::new()
    foreach($candidate in $peers){
        try{Close-HistoricalRecoveryCoordinator $candidate}
        catch{$errors.Add($_.Exception)}
    }
    if($errors.Count){throw [AggregateException]::new('Historical owner cleanup failed.',$errors.ToArray())}
    Assert-ImmuData ($script:ClosingRecoveryOwners.Count -eq 0) 'coordinator-pending-close'
}
function Remove-ExpiredHistoricalCoordinatorResources($Peer){
    while($Peer.lease.Elapsed.TotalSeconds -lt 5){
        $Peer.cancel.Token.ThrowIfCancellationRequested()
        Assert-ImmuData (-not $Peer.holder.HasExited) 'coordinator-lease-live'
        Start-Sleep -Milliseconds 50
    }
    Send-HistoricalCoordinatorFrame $Peer 'status'
    Receive-HistoricalCoordinatorFrame $Peer 'alive'
    Remove-OwnedHistoricalResources
    Assert-ImmuData $script:cleanup 'coordinator-expiry-cleanup'
    Read-HistoricalCoordinatorWork $Peer
    $Peer.expiredLiveCleanup=$true
    return Finish-HistoricalRecoveryCoordinator $Peer 'refused'
}
