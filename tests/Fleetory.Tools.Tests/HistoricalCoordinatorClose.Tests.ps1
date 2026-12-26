#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
foreach($name in 'ImmuDataRoundtripPolicy','PilotNativeProcess','HistoricalRecoveryCoordinator'){
    . (Join-Path $pilot ($name+'.ps1'))
}
function New-OwnerCase {
    $process=[pscustomobject]@{HasExited=$false;waits=0;closed=$false}
    $process|Add-Member ScriptMethod WaitForExit {
        param($Limit)
        if($Limit -ne 3500){throw 'Wait budget changed.'}
        $this.waits++
        return $this.HasExited
    }
    $process|Add-Member ScriptMethod Dispose {$this.closed=$true}
    $owned=@{holder=$process;input=[IO.MemoryStream]::new();output=[IO.MemoryStream]::new()
        ownerLease=[IO.MemoryStream]::new();cancel=[Threading.CancellationTokenSource]::new()
        errorInput=[IO.MemoryStream]::new();started=$true;exitConfirmed=$false}
    $case=$owned.Clone()
    $script:RecoveryOwnerHandles.Add($case,$owned)
    return $case
}
function Test-Refusal([scriptblock]$Action,[string]$Category){
    try{$null=& $Action}
    catch{
        if($_.Exception.GetBaseException().Message -ceq ('Audit data fixture refused: '+$Category)){return}
        throw
    }
    throw 'Coordinator close refusal absent.'
}
$case=New-OwnerCase
$owned=Get-HistoricalRecoveryHandles $case
Test-Refusal {Get-HistoricalRecoveryHandles ($case.Clone())} 'coordinator-unregistered'
$replacement=[IO.MemoryStream]::new()
try{
    foreach($key in 'holder','input','output','errorInput','ownerLease','cancel'){
        $case[$key]=$replacement
        Test-Refusal {Get-HistoricalRecoveryHandles $case} 'coordinator-handle-changed'
        $case[$key]=$owned[$key]
    }
    $original=$owned.Clone()
    $case.ownerLease=$replacement
    Test-Refusal {Close-HistoricalRecoveryCoordinator $case} 'coordinator-exit-unconfirmed'
    . (Join-Path $pilot 'HistoricalRecoveryCoordinator.ps1')
    Test-Refusal {Get-HistoricalRecoveryHandles $case} 'coordinator-closing'
    Test-Refusal {Open-HistoricalRecoveryCoordinator 'before-acquire'} 'coordinator-exit-unconfirmed'
    Assert-ImmuData ($owned.holder.waits -eq 2 -and -not $owned.holder.closed -and
        $owned.ownerLease.CanRead -and $owned.errorInput.CanRead -and $owned.output.CanRead -and
        -not $case.input.CanWrite -and $script:ClosingRecoveryOwners.Count -eq 1) 'pending-owner'
    $owned.holder.HasExited=$true
    Close-HistoricalRecoveryCoordinator $case
    Assert-ImmuData ($original.holder.closed -and $replacement.CanRead -and -not $original.ownerLease.CanRead -and
        -not $original.output.CanRead -and -not $original.errorInput.CanRead -and $script:ClosingRecoveryOwners.Count -eq 0) 'released-owner'
    Test-Refusal {Close-HistoricalRecoveryCoordinator $case} 'coordinator-unregistered'
}finally{$replacement.Dispose()}
# A native start that associated a child and then failed must still wait for that child.
$partial=New-OwnerCase
$record=Get-HistoricalRecoveryHandles $partial
$record.started=$false
$partial.holder|Add-Member ScriptMethod get_Id {return 73001}
Test-Refusal {Close-HistoricalRecoveryCoordinator $partial} 'coordinator-exit-unconfirmed'
Assert-ImmuData ($record.started -and $partial.holder.waits -eq 1 -and $partial.ownerLease.CanRead) 'partial-start-exit'
$partial.holder.HasExited=$true
Close-HistoricalRecoveryCoordinator $partial

# Dispose each resource once on success. Retry only the one that failed.
$broken=New-OwnerCase
$record=Get-HistoricalRecoveryHandles $broken
$broken.holder.HasExited=$true
$broken.holder|Add-Member ScriptMethod Dispose {
    if($this.closed){throw 'Repeated process release.'}
    $this.closed=$true
} -Force
$record.ownerLease.Dispose()
$flaky=[pscustomobject]@{attempts=0}
$flaky|Add-Member ScriptMethod Dispose {
    $this.attempts++
    if($this.attempts -eq 1){throw 'Generated disposal failure.'}
}
$record.ownerLease=$broken.ownerLease=$flaky
$failed=$false
try{Close-HistoricalRecoveryCoordinator $broken}
catch{
    if($_.Exception.GetBaseException().Message -cne 'Generated disposal failure.'){throw}
    $failed=$true
}
Assert-ImmuData ($failed -and $record.exitConfirmed -and $null -eq $record.holder -and $broken.holder.closed -and
    $null -eq $record.cancel -and $script:ClosingRecoveryOwners.Count -eq 1) 'retry-after-dispose'
Close-HistoricalRecoveryCoordinator $broken
Assert-ImmuData ($flaky.attempts -eq 2 -and $script:ClosingRecoveryOwners.Count -eq 0) 'retry-only-failed-entry'
# Teardown must still close the primary if a pending observer cannot exit.
$observer=New-OwnerCase
$primary=New-OwnerCase
$primary.holder.HasExited=$true
Test-Refusal {Close-HistoricalRecoveryCoordinator $observer} 'coordinator-exit-unconfirmed'
Test-Refusal {Close-HistoricalObservationOwners $primary} 'coordinator-exit-unconfirmed'
Assert-ImmuData ($observer.holder.waits -eq 2 -and $primary.holder.closed -and
    $observer.ownerLease.CanRead -and $script:ClosingRecoveryOwners.Count -eq 1) 'pending-observer-teardown'
$observer.holder.HasExited=$true
Close-HistoricalObservationOwners $null
Assert-ImmuData ($observer.holder.closed -and -not $observer.ownerLease.CanRead -and
    $script:ClosingRecoveryOwners.Count -eq 0) 'pending-observer-released'
Write-Output 'HISTORICAL TEARDOWN PASS: primary closed, pending observer retained, one bounded retry per teardown.'
Write-Output 'RECOVERY CLOSE PASS: 6 replaced handles, unconfirmed exit, re-import, retry, replay, partial start and partial disposal.'
