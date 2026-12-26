#requires -Version 7.3
# Generated streams and process doubles only. No target, real credentials or private inputs.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
$transport=Join-Path $pilot 'historical/RetainedServiceUseTransport.ps1'
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. $transport
$checks=0
function Confirm-Cleanup([bool]$Condition,[string]$Detail){
    if(-not $Condition){throw "Service cleanup assertion failed ($Detail)."}
    $script:checks++
}
function Test-CloseRefusal([scriptblock]$Action,[string]$Reason){
    $errorText=''
    try{$null=& $Action}catch{$errorText=$_.Exception.Message}
    Confirm-Cleanup ($errorText -ceq ('Audit data fixture refused: service-peer-'+$Reason)) $Reason
}
function New-TestServicePeer([switch]$NoHolder,[switch]$NoInput,[switch]$NoReaders,$Drain=$null){
    $child=$null;$stream=$null
    if(-not $NoHolder){
        $child=[pscustomobject]@{HasExited=$false;waits=0;disposed=0;StandardInput=@{BaseStream=[IO.MemoryStream]::new()}}
        Add-Member -InputObject $child -MemberType ScriptMethod -Name WaitForExit -Value {
            param([int]$Milliseconds)
            if($Milliseconds -ne 3500){throw 'Unexpected child wait bound.'}
            $this.waits++
            return $this.HasExited
        }
        Add-Member -InputObject $child -MemberType ScriptMethod -Name Dispose -Value {$this.disposed++}
        if(-not $NoInput){$stream=$child.StandardInput.BaseStream}
    }
    $value=@{owner=[IO.MemoryStream]::new();holder=$child;input=$stream;output=$null;errorInput=$null;
        cancel=[Threading.CancellationTokenSource]::new();errorStream=[IO.MemoryStream]::new();errorDrain=$Drain}
    if(-not ($NoHolder -or $NoReaders)){
        $value.output=[IO.MemoryStream]::new()
        $value.errorInput=[IO.MemoryStream]::new()
    }
    $sealed=$value.Clone();$sealed.inputClosed=$false
    $script:RetainedServicePeers.Add($value,$sealed)
    return $value
}
function Confirm-ReleasedPeer($Value){
    $entry=$null
    Confirm-Cleanup (-not $script:RetainedServicePeers.TryGetValue($Value,[ref]$entry)) 'registration retained'
    Confirm-Cleanup (-not $script:RetainedClosingPeers.Contains($Value)) 'pending reference retained'
    Confirm-Cleanup (-not $Value.owner.CanWrite -and -not $Value.errorStream.CanWrite) 'owner disposal'
    Confirm-Cleanup ($null -eq $Value.output -or (-not $Value.output.CanRead -and -not $Value.errorInput.CanRead)) 'reader disposal'
    if($null -ne $Value.holder){Confirm-Cleanup ($Value.holder.disposed -eq 1) 'single release'}
    Test-CloseRefusal {Close-RetainedServiceUsePeer $Value} 'unregistered'
}

$unstarted=New-TestServicePeer -NoHolder
Close-RetainedServiceUsePeer $unstarted
Confirm-ReleasedPeer $unstarted
$registered=New-TestServicePeer
Test-CloseRefusal {Close-RetainedServiceUsePeer ($registered.Clone())} 'unregistered'
foreach($slot in @('owner','holder','input','output','errorInput','cancel','errorStream','errorDrain')){
    $saved=$registered[$slot];$foreign=[IO.MemoryStream]::new()
    try{
        $registered[$slot]=$foreign
        Test-CloseRefusal {Close-RetainedServiceUsePeer $registered} 'replaced-handle'
        Confirm-Cleanup ($foreign.CanWrite -and $null -ne $registered.holder) 'foreign stream untouched'
    }finally{$registered[$slot]=$saved;$foreign.Dispose()}
}
Confirm-Cleanup ($registered.input.CanWrite -and $registered.holder.waits -eq 0) 'no premature close'
$registered.holder.HasExited=$true
Close-RetainedServiceInput $registered
Close-RetainedServiceUsePeer $registered
Confirm-ReleasedPeer $registered

foreach($noInput in @($true,$false)){
    $peer=New-TestServicePeer -NoReaders -NoInput:$noInput
    $child=$peer.holder
    Test-CloseRefusal {Close-RetainedServiceUsePeer $peer} 'exit-unverified'
    Confirm-Cleanup (-not $child.StandardInput.BaseStream.CanWrite -and $null -eq $peer.input) 'partial start EOF'
    Confirm-Cleanup ($child.waits -eq 1 -and $child.disposed -eq 0 -and $peer.owner.CanWrite) 'unverified child held'
    Confirm-Cleanup ($script:RetainedClosingPeers.Contains($peer)) 'strong pending reference'
    . $transport
    Test-CloseRefusal {Assert-RetainedServicePeer $peer} 'closing'
    Test-CloseRefusal {Send-RetainedServiceMessage $peer @{}} 'closing'
    Test-CloseRefusal {Read-RetainedServiceMessage $peer} 'closing'
    Test-CloseRefusal {Open-RetainedServiceUsePeerCore 'unused' 'unused' 'unused' @{} @{}} 'exit-unverified'
    Confirm-Cleanup ($child.waits -eq 2 -and $child.disposed -eq 0) 'one bounded retry'
    $child.HasExited=$true
    # Invalid repository can be reached only after confirmed release of the same pending peer.
    Test-CloseRefusal {Open-RetainedServiceUsePeerCore 'unused' 'unused' 'unused' @{} @{}} 'repository'
    Confirm-ReleasedPeer $peer
}
$drain=[pscustomobject]@{IsCompleted=$false}
Add-Member -InputObject $drain -MemberType ScriptMethod -Name WaitAsync -Value {
    param([TimeSpan]$Duration)
    if($Duration -ne [TimeSpan]::FromSeconds(3)){throw 'Unexpected error drain bound.'}
    if(-not $this.IsCompleted){throw [TimeoutException]::new('Generated pending drain.')}
    return [Threading.Tasks.Task]::CompletedTask
}
$peer=New-TestServicePeer -Drain $drain
$peer.holder.HasExited=$true
$failure=$null
try{Close-RetainedServiceUsePeer $peer}catch{$failure=$_.Exception.GetBaseException()}
Confirm-Cleanup ($failure -is [TimeoutException] -and $peer.errorStream.CanWrite -and
    $peer.output.CanRead -and $peer.errorInput.CanRead -and $peer.holder.disposed -eq 0) 'drain pending'
Test-CloseRefusal {Assert-RetainedServicePeer $peer} 'closing'
$drain.IsCompleted=$true
Close-RetainedServiceUsePeer $peer
Confirm-ReleasedPeer $peer
$failed=[Threading.Tasks.Task]::FromException([IO.IOException]::new('Generated drain failure.'))
$peer=New-TestServicePeer -Drain $failed
$peer.holder.HasExited=$true
$failure=$null
try{Close-RetainedServiceUsePeer $peer}catch{$failure=$_.Exception.GetBaseException()}
Confirm-Cleanup ($failure -is [IO.IOException] -and $failure.Message -ceq 'Generated drain failure.') 'drain error preserved'
Confirm-ReleasedPeer $peer
Confirm-Cleanup ($script:RetainedClosingPeers.Count -eq 0) 'empty pending set'
Write-Output "RETAINED PEER CLEANUP PASS: $checks assertions, 2 start windows, 8 substituted handles refused."
