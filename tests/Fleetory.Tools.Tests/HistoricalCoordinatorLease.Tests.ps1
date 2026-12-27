#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Python)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathFullyQualified($Python) -or [IO.Path]::GetFullPath($Python) -cne $Python) {
    throw 'Expected an absolute canonical Python path.'
}
$Repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$pilot = Join-Path $Repository 'eng/pilot'
foreach ($helper in @('PilotNativeProcess.ps1', 'ImmuDataRoundtripPolicy.ps1', 'PilotNativeExecutableLease.ps1',
        'HistoricalAuditInputPins.ps1', 'HistoricalRecoveryInFlight.ps1', 'HistoricalRecoveryCoordinator.ps1')) {
    . (Join-Path $pilot $helper)
}

. (Join-Path $PSScriptRoot 'HistoricalOwnerFixture.ps1')
. (Get-ProbeFunction 'ProviderRecoveryPolicy.ps1' 'Assert-ProviderCondition')
. (Get-ProbeFunction 'ProviderRecoveryPolicy.ps1' 'Get-ProviderOrdinaryItem')
. (Get-ProbeFunction 'historical/RetainedPostgresTarget.ps1' 'New-IndependentControllerStart')
. (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')
$controllerStart = ${function:New-IndependentControllerStart}

$comparisonPython = $Python
$comparisonPythonHash = (Get-HistoricalInputFileHash $Python 67108864).sha256
$codeSnapshot = @{ comparisonSourcePins = Get-HistoricalComparisonPins $Repository }
Assert-ImmuData (@(Get-HistoricalComparisonSources).Count -eq 10 -and
    $codeSnapshot.comparisonSourcePins.Split(',').Count -eq 10) 'probe-comparison-pins'
$plan = @{ nonce = [Guid]::NewGuid().ToString('D') }
$peer = Open-HistoricalRecoveryCoordinator 'before-acquire'
try {
    $ownerId = $peer.holder.Id
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($peer.holder)
    $lease = $peer.ownerLease
    $identity = $lease.Describe()
    Assert-ImmuData ($identity.Item1 -ceq $Python -and $identity.Item2 -ceq $comparisonPythonHash) 'probe-owner-identity'
    $handles = @($peer.input, $peer.output, $peer.errorInput) | ForEach-Object { Get-ObservedPipeHandle $_ }
    Assert-ImmuData ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $true -and $handles.IsInvalid -notcontains $true) 'probe-owner-streams'
    $proof = Finish-HistoricalRecoveryCoordinator $peer 'terminate'
    Assert-ImmuData ($proof.flow -ceq 'before-acquire' -and $proof.nonce -ceq $plan.nonce -and
        $proof.supervisorPid -eq $ownerId -and $proof.ownerPid -eq $PID -and $proof.coordinatorExitCode -ne 0 -and
        $proof.identityVerified -and $proof.exitObservedHeld -and $proof.membersAbsent -and
        $null -eq $proof.projection -and $proof.allocationRequests -eq 0 -and $proof.workRequests -eq 0 -and
        -not $proof.workAdmitted -and $peer.holder.HasExited) 'probe-owner-proof'
} finally {
    Close-HistoricalRecoveryCoordinator $peer
}
Assert-ImmuData ($handles.IsClosed -notcontains $false) 'probe-owner-stream-closed'
Assert-HistoricalLeaseReleased $lease

function Assert-OwnerRefused([string]$Expected) {
    $plan.nonce = [Guid]::NewGuid().ToString('D')
    Assert-HistoricalOpenRefused { Open-HistoricalRecoveryCoordinator 'before-acquire' } $Expected
}
$plan.nonce = [Guid]::NewGuid().ToString('D')
Test-HistoricalRejectedReady { Open-HistoricalRecoveryCoordinator 'before-acquire' } 'coordinator-ready'
$mutation = 'hash'
$originalHash = $comparisonPythonHash
$comparisonPythonHash = '0' * 64
Assert-OwnerRefused 'Native executable lease refused.'
$comparisonPythonHash = $originalHash

# Mutate one field at a time after the production builder returns.
function New-IndependentControllerStart([string]$ModeFlow, [string]$Mode) {
    $start = & $controllerStart $ModeFlow $Mode
    if ($mutation -ceq 'path') {
        $start.FileName = Join-Path $pilot ([Guid]::NewGuid().ToString('D'))
    } else {
        $start.ArgumentList[[int]$mutation] = [Guid]::NewGuid().ToString('D')
    }
    return $start
}
foreach ($mutation in @(3, 5, 6, 9, 'path')) {
    Assert-OwnerRefused 'Audit data fixture refused: coordinator-owner-command'
}
Assert-HistoricalComparisonPins $Repository $codeSnapshot.comparisonSourcePins
Write-Output 'RECOVERY OWNER PASS: 6 handles closed, before allocation, rejected ready, 1 digest and 5 command refusals.'
