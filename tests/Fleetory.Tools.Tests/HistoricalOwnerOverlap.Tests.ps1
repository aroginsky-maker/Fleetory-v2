#requires -Version 7.3
param([Parameter(Mandatory)][string]$Python,
      [Parameter(Mandatory)][ValidateSet('controller-exit','lease-expired','handle-drift')][string]$Scenario)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$pilot=Join-Path $repo 'eng/pilot'
foreach($name in 'ProviderRecoveryPolicy','HistoricalAuditInputPins','ImmuDataRoundtripPolicy','HistoricalRecoveryCoordinator'){
    . (Join-Path $pilot ($name+'.ps1'))
}
. (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')
. (Join-Path $PSScriptRoot 'HistoricalOwnerFixture.ps1')
. (Join-Path $PSScriptRoot 'PilotNativeProcess.ps1')
. (Get-ProbeFunction 'Invoke-HistoricalAuditObservation.ps1' 'New-IndependentControllerStart')
. (Get-ProbeFunction 'Invoke-HistoricalAuditObservation.ps1' 'Invoke-IndependentHistoricalObservation')
$comparisonPython=Resolve-FixturePython $Python
$comparisonPythonHash=(Get-HistoricalInputFileHash $comparisonPython 67108864).sha256
$codeSnapshot=@{comparisonSourcePins=Get-HistoricalComparisonPins $repo}
$vector=@'
import json, sys
sys.path.insert(0, sys.argv[1])
from historical_audit_observation_tests import HistoricalObservationTests
case = HistoricalObservationTests()
case.setUp()
print(json.dumps(case.expected))
'@
$raw=& $comparisonPython -I -S -B -c $vector $PSScriptRoot
Assert-ImmuData ($LASTEXITCODE -eq 0) 'observer-generated-data'
$script:expected=$raw|ConvertFrom-Json -AsHashtable -Depth 8
$plan=@{nonce=$script:expected.nonce}
$context=@{ImageId='sha256:'+('d'*64);ProbeHash='e'*64}
$store=@{Id='c'*64}
$watch=[Diagnostics.Stopwatch]::StartNew()
$script:independentAttempted=$false
$script:independentNativeStages=[Collections.Generic.List[string]]::new()
$managedCalls=@{'observation-history-read'=0}
$counts=@{reads=0;releases=0;attempts=0;frames=0}
$drift=$Scenario -ceq 'handle-drift'
$operation=if($drift){'controller-exit'}else{$Scenario}
function Read-AuditDataStore {
    $counts.reads++
    $counts.view=[Diagnostics.Process]::GetProcessById($holder.Id)
    $null=$counts.view.Handle
    $counts.files=@($handles.input,$handles.output,$handles.errorInput)|ForEach-Object {Get-ObservedPipeHandle $_}
    $counts.lease=$handles.ownerLease
    Assert-ImmuData ($holder.Id -ne $primary.holder.Id -and -not [object]::ReferenceEquals($primary.cancel,$observer.cancel) -and
        -not [object]::ReferenceEquals($primary.ownerLease,$observer.ownerLease)) 'separate-observers'
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($primary.holder)
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($holder)
    if($drift){$observer.output=$primary.output}
}
function Invoke-IndependentNativeSequence {$counts.attempts++;throw 'No native work expected.'}
function Remove-OwnedHistoricalResources {$counts.releases++;$script:cleanup=$true}
function Test-ObserverRefusal([scriptblock]$Action,[string]$Reason){
    try{$null=& $Action}
    catch{
        if($_.Exception.GetBaseException().Message -ceq ('Audit data fixture refused: '+$Reason)){return}
        throw
    }
    throw 'Observer refusal missing.'
}
Test-ObserverRefusal {Open-HistoricalOwner 'controller-exit' '--recovery-owner'} 'historical-owner-flow'
Test-ObserverRefusal {Open-HistoricalOwner 'before-acquire' '--independent-owner'} 'historical-owner-flow'
Test-ObserverRefusal {Open-HistoricalOwner 'complete' '--INDEPENDENT-OWNER'} 'historical-owner-mode'
$primary=Open-HistoricalRecoveryCoordinator 'before-acquire'
try{
    $expiry=$Scenario -ceq 'lease-expired'
    if($drift){
        Test-HistoricalRejectedReady {Open-HistoricalOwner $operation '--independent-owner'} 'independent-ready'
        $builder=${function:New-IndependentControllerStart}
        try{
            function New-IndependentControllerStart([string]$Flow,[string]$Mode){
                $start=& $builder $Flow $Mode
                $start.ArgumentList[5]='--recovery-owner'
                return $start
            }
            Assert-HistoricalOpenRefused {Open-HistoricalOwner 'complete' '--independent-owner'} 'Audit data fixture refused: coordinator-owner-command'
        }finally{${function:New-IndependentControllerStart}=$builder}
        $send=${function:Send-IndependentFrame}
        function Send-IndependentFrame {$counts.frames++;throw 'Unexpected frame after handle drift.'}
        try{
            Test-ObserverRefusal {Invoke-IndependentHistoricalObservation $operation} 'coordinator-handle-changed'
        }finally{${function:Send-IndependentFrame}=$send}
        Assert-ImmuData ($counts.frames -eq 0) 'observer-drift-frames'
    }else{
        $proof=Invoke-IndependentHistoricalObservation $operation
        Assert-ImmuData ($proof.schema -ceq 'fleetory.historical-independent-controller.v2' -and $proof.flow -ceq $Scenario -and
            $proof.supervisorPid -eq $counts.view.Id -and $proof.creatorPid -eq $PID -and $proof.childIdentityVerified -and
            $proof.controllerMembersAbsent -and $proof.controllerExitObservedHeld -and ($proof.controllerExitCode -eq 0) -eq $expiry -and
            $proof.controllerAliveAfterCleanup -eq $expiry -and $proof.lateApplicationRequestRefused -eq $expiry -and
            $null -eq $proof.applicationResult -and $null -eq $proof.interruptedNativeOperation -and
            $proof.nativeStages.Count -eq 0 -and $proof.nativeObservationCalls -eq 0) 'independent-overlap'
    }
    Assert-ImmuData ($counts.reads -eq 1 -and $counts.releases -eq [int]$expiry -and $counts.attempts -eq 0 -and
        $counts.view.HasExited -and $counts.files.Count -eq 3 -and $counts.files.IsClosed -notcontains $false) 'observer-resources'
    Assert-HistoricalLeaseReleased $counts.lease
    Test-ObserverRefusal {Invoke-IndependentHistoricalObservation $operation} 'independent-window'
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($primary.holder)
    $result=Finish-HistoricalRecoveryCoordinator $primary 'terminate'
    Assert-ImmuData ($result.membersAbsent -and $result.exitObservedHeld -and $result.allocationRequests -eq 0) 'primary-after-observer'
}finally{
    try{Close-HistoricalRecoveryCoordinator $primary}
    finally{if($counts.ContainsKey('view')){$counts.view.Dispose()}}
}
Assert-ImmuData ($script:ClosingRecoveryOwners.Count -eq 0) 'observer-pending'
if($drift){Write-Output 'OBSERVER DRIFT PASS: wrong ready and mode refused, substituted output stopped before first frame.'}
Write-Output "OBSERVATION OVERLAP PASS $Scenario 2 concurrent owners, 3 mode refusals, blocked replay, 0 allocations."
