#requires -Version 7.3
# Generated streams, doubles and disposable local children. No target, credentials or private inputs.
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

# Capture the exact two native handles during the normal observation callback.
# Output can reach EOF with both handles still open. Unix CanRead can stay true
# even after disposal. Test the handles themselves, including during unwind.
. (Join-Path $pilot 'PilotNativeProcess.ps1')
. (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')
function Test-NativeReaderRelease([string]$Flow){
    $seen=@{}
    $inputBuffer=$null
    $exe=Join-Path $PSHOME $(if($IsWindows){'pwsh.exe'}else{'pwsh'})
    $observe={
        param($child,$token)
        $token.ThrowIfCancellationRequested()
        if($seen.Count -or ($Flow -ne 'abort-live' -and -not $child.HasExited)){return}
        $seen.exited=$child.HasExited
        $seen.output=$child.StandardOutput.BaseStream
        $seen.error=$child.StandardError.BaseStream
        $seen.stdout=Get-ObservedPipeHandle $seen.output
        $seen.stderr=Get-ObservedPipeHandle $seen.error
        if($Flow -eq 'abort-live'){
            $seen.writer=$child.StandardInput.BaseStream
            $seen.stdin=Get-ObservedPipeHandle $seen.writer
            if($seen.stdin.IsClosed){throw 'Expected blocked writer.'}
            $seen.observer=[Diagnostics.Process]::GetProcessById($child.Id)
            $null=$seen.observer.Handle
        }
        if($seen.stdout.IsClosed -or $seen.stderr.IsClosed -or
            [object]::ReferenceEquals($seen.stdout,$seen.stderr)){throw 'Expected two open readers.'}
        if($Flow -ne 'complete'){throw 'Generated observation refusal.'}
    }
    $body='[Console]::Out.Write("X");[Console]::Error.Write("Y")'
    if($Flow -eq 'abort-live'){
        # Keep the write pending, even on a runner with a large pipe buffer.
        $inputBuffer=[byte[]]::new(2097152)
        $body+=';Start-Sleep -Seconds 20'
    }
    $arguments=@('-NoProfile','-NoLogo','-NonInteractive','-Command',$body)
    try{
        $cause=''
        try{$reply=Invoke-NativeBytes $exe $arguments $inputBuffer -TimeoutSeconds 8 -ObserveProcess $observe}
        catch{$cause=$_.Exception.Message}
        if($Flow -eq 'complete'){
            if($cause -or $reply.ExitCode -ne 0 -or $reply.Stdout -cne 'X' -or $reply.Stderr -cne 'Y'){throw 'Native reply mismatch.'}
        }elseif($cause -cne 'Generated observation refusal.'){throw 'Native refusal lost.'}
        if(($Flow -eq 'abort-live') -eq $seen.exited){throw 'Unexpected native observation stage.'}
        if(-not $seen.stdout.IsClosed -or -not $seen.stderr.IsClosed){throw 'Native readers retained.'}
        if($Flow -eq 'abort-live' -and (-not $seen.stdin.IsClosed -or -not $seen.observer.HasExited)){
            throw 'Blocked writer or original child retained.'
        }
    }finally{
        if($null -ne $inputBuffer){[Array]::Clear($inputBuffer)}
        if($seen.ContainsKey('observer')){$seen.observer.Dispose()}
        foreach($key in 'writer','output','error'){
            if($seen.ContainsKey($key)){$seen[$key].Dispose()}
        }
    }
}
foreach($flow in 'complete','abort-exited','abort-live'){Test-NativeReaderRelease $flow}
foreach($both in $true,$false){
    $broken=[pscustomobject]@{}
    Add-Member -InputObject $broken -MemberType ScriptMethod -Name Dispose -Value {throw 'Generated release fault.'}
    $later=[IO.MemoryStream]::new()
    $initial=if($both){[OperationCanceledException]::new('Generated cancellation.')}else{$null}
    $errorRecord=$null
    try{Close-PilotNativeResources @($broken,$later) $initial}catch{$errorRecord=$_}
    if($null -eq $errorRecord -or $later.CanRead){throw 'Release failed silently or stopped early.'}
    $failure=$errorRecord.Exception
    if($both){
        if($failure -isnot [AggregateException] -or $failure.InnerExceptions.Count -ne 2 -or
            -not [object]::ReferenceEquals($failure.InnerExceptions[0],$initial)){throw 'Original cancellation lost.'}
        $failure=$failure.InnerExceptions[1]
    }
    if($failure.GetBaseException().Message -cne 'Generated release fault.'){throw 'Release fault lost.'}
}
# A pre-input refusal must release the three exact pipe handles without waiting
# for a first periodic observation or passing a byte to the child.
function Test-NativeInputBoundary {
    $exe=Join-Path $PSHOME $(if($IsWindows){'pwsh.exe'}else{'pwsh'})
    $arguments=@('-NoProfile','-NoLogo','-NonInteractive','-Command','[Console]::Write([Console]::In.ReadToEnd())')
    $packet=[byte[]]@(65,66)
    foreach($refuse in $true,$false){
        $sample=@{calls=0}
        $observe={
            param($child,$token)
            $token.ThrowIfCancellationRequested()
            $sample.calls++
            if($sample.calls -eq 1){
                $sample.stdin=Get-ObservedPipeHandle $child.StandardInput.BaseStream
                $sample.stdout=Get-ObservedPipeHandle $child.StandardOutput.BaseStream
                $sample.stderr=Get-ObservedPipeHandle $child.StandardError.BaseStream
                if($sample.stdin.IsClosed -or $child.HasExited){throw 'Input already closed.'}
                if($refuse){throw 'Generated pre-input refusal.'}
            }
            if($child.HasExited){$sample.exited=$true}
            'discard observation output'
        }
        $failure=''
        try{$reply=Invoke-NativeBytes $exe $arguments $packet 8 -ObserveBeforeInput -ObserveProcess $observe}
        catch{$failure=$_.Exception.Message}
        if($refuse){
            if($failure -cne 'Generated pre-input refusal.' -or $sample.calls -ne 1){throw 'Lost pre-input refusal.'}
        }elseif($failure -or $reply.ExitCode -ne 0 -or $reply.Stdout -cne 'AB' -or
                $sample.calls -lt 2 -or -not $sample.exited){throw 'Pre-input delivery failed.'}
        if(-not ($sample.stdin.IsClosed -and $sample.stdout.IsClosed -and $sample.stderr.IsClosed)){throw 'Pre-input handles retained.'}
    }
    $failure=''
    try{$null=Invoke-NativeBytes 'unused' @() -ObserveBeforeInput}catch{$failure=$_.Exception.Message}
    if($failure -cne 'Pre-input check requires an observer.'){throw 'Missing observer accepted.'}
}
Test-NativeInputBoundary
foreach($failAt in 'child','transfer'){
    $child=[pscustomobject]@{HasExited=$failAt -cne 'child';waits=0}
    Add-Member -InputObject $child -MemberType ScriptMethod -Name Kill -Value {throw 'Generated child failure.'}
    Add-Member -InputObject $child -MemberType ScriptMethod -Name WaitForExit -Value {
        param($Milliseconds)
        if($Milliseconds -ne 2000){throw 'Unexpected child wait.'}
        $this.waits++
        return $false
    }
    $copy=[pscustomobject]@{IsCompleted=$failAt -cne 'transfer';waits=0}
    Add-Member -InputObject $copy -MemberType ScriptMethod -Name Wait -Value {
        param($Milliseconds)
        if($Milliseconds -ne 2000){throw 'Unexpected transfer wait.'}
        $this.waits++
        return $false
    }
    $cause=$null
    try{Stop-PilotNativeExchange $child @($copy)}catch{$cause=$_.Exception}
    if($null -eq $cause -or $cause.Message -cne 'Native child or transfer termination unconfirmed.' -or
       ($copy.waits+$child.waits) -ne 1){throw 'Unconfirmed exit accepted.'}
    $later=[IO.MemoryStream]::new()
    $initial=[OperationCanceledException]::new('Generated cancellation.')
    $aggregate=$null
    try{Close-PilotNativeResources @($later) $initial $cause}catch{$aggregate=$_.Exception}
    if($later.CanWrite -or $aggregate -isnot [AggregateException] -or $aggregate.InnerExceptions.Count -ne 2 -or
       -not [object]::ReferenceEquals($aggregate.InnerExceptions[1],$cause)){throw 'Lost termination failure.'}
}
Write-Output 'NATIVE INPUT PASS: 2 children, 6 closed handles, missing observer and 2 unconfirmed stops refused.'
Write-Output 'NATIVE PIPE CLOSE PASS: 3 child cases, 7 closed handles, 2 release faults.'
Write-Output "RETAINED PEER CLEANUP PASS: $checks assertions, 2 start windows, 8 substituted handles refused."


# Inject failures only on generated memory streams. A successful Dispose must never run twice.
function Set-TestReleaseFault($Stream,[string]$Label,[int]$Failures){
    Add-Member -InputObject $Stream -NotePropertyMembers @{attempts=0;limit=$Failures;label=$Label}
    Add-Member -InputObject $Stream -MemberType ScriptMethod -Name Dispose -Force -Value {
        $this.attempts++
        if($this.attempts -le $this.limit){throw [IO.IOException]::new("Generated $($this.label) failure.")}
        $this.psbase.Dispose()
    }
}
function Get-TestReleaseErrors([scriptblock]$Action){
    $reason=$null
    try{$null=& $Action}catch{$reason=$_.Exception}
    if($null -eq $reason){throw 'Expected service close failure.'}
    if($reason -is [AggregateException]){
        return (($reason.InnerExceptions | ForEach-Object {$_.GetBaseException().Message}) -join '|')
    }
    return $reason.GetBaseException().Message
}
function Test-PartialServiceRelease([bool]$Combined){
    $drain=if($Combined){[Threading.Tasks.Task]::FromException([IO.IOException]::new('Generated drain failure.'))}
    $peer=New-TestServicePeer -Drain $drain
    $peer.holder.HasExited=$true
    $slot=Get-RetainedServiceRegistration $peer
    $lease=[IO.MemoryStream]::new()
    $slot.pythonLease=$lease
    Set-TestReleaseFault $lease 'lease' (1+[int]$Combined)
    Set-TestReleaseFault $peer.output 'reader' ([int]$Combined)
    Set-TestReleaseFault $peer.owner 'owner' 0
    $reason=Get-TestReleaseErrors {Close-RetainedServiceUsePeer $peer}
    $expected=if($Combined){'Generated drain failure.|Generated reader failure.|Generated lease failure.'}else{'Generated lease failure.'}
    Confirm-Cleanup ($reason -ceq $expected) 'all failed releases reported in order'
    Confirm-Cleanup ($script:RetainedClosingPeers.Contains($peer) -and $lease.CanRead -and
        $peer.output.CanRead -eq $Combined -and $peer.holder.disposed -eq 1 -and $peer.owner.attempts -eq 1) 'release pending'
    . $transport
    Test-CloseRefusal {Assert-RetainedServicePeer $peer} 'closing'
    Test-CloseRefusal {Close-RetainedServiceUsePeer ($peer.Clone())} 'unregistered'
    $saved=$peer.output
    try{
        $peer.output=$lease
        Test-CloseRefusal {Close-RetainedServiceUsePeer $peer} 'replaced-handle'
    }finally{$peer.output=$saved}
    Confirm-Cleanup ($lease.attempts -eq 1 -and $saved.attempts -eq 1) 'refusals had no side effects'
    # Any later exit check on an already disposed child is a bug.
    Add-Member -InputObject $peer.holder -MemberType ScriptProperty -Name HasExited -Force -Value {throw 'Disposed process queried.'}
    if($Combined){
        $reason=Get-TestReleaseErrors {Open-RetainedServiceUsePeerCore 'unused' 'unused' 'unused' @{} @{}}
        Confirm-Cleanup ($reason -ceq 'Generated lease failure.' -and $lease.attempts -eq 2 -and
            -not $saved.CanRead -and $script:RetainedClosingPeers.Contains($peer)) 'one pending release per open'
        Test-CloseRefusal {Open-RetainedServiceUsePeerCore 'unused' 'unused' 'unused' @{} @{}} 'repository'
    }else{Close-RetainedServiceUsePeer $peer}
    Confirm-Cleanup ($lease.attempts -eq (2+[int]$Combined) -and -not $lease.CanRead -and
        $saved.attempts -eq (1+[int]$Combined) -and $peer.owner.attempts -eq 1) 'only unfinished releases repeated'
    Confirm-ReleasedPeer $peer
}
function Test-FailedServiceInput {
    $peer=New-TestServicePeer -NoInput
    $pipe=$peer.holder.StandardInput.BaseStream
    Set-TestReleaseFault $pipe 'input' 1
    $reason=Get-TestReleaseErrors {Close-RetainedServiceUsePeer $peer}
    Confirm-Cleanup ($reason -ceq 'Generated input failure.|Audit data fixture refused: service-peer-exit-unverified' -and
        $peer.holder.waits -eq 1 -and $peer.holder.disposed -eq 0 -and $peer.output.CanRead) 'input and exit errors preserved'
    Confirm-Cleanup ([object]::ReferenceEquals($pipe,$peer.input) -and $script:RetainedClosingPeers.Contains($peer)) 'input retained'
    $peer.holder.HasExited=$true
    Close-RetainedServiceUsePeer $peer
    Confirm-Cleanup (-not $pipe.CanWrite -and $pipe.attempts -eq 2) 'failed input released after exit'
    Confirm-ReleasedPeer $peer
}
$beforeReleaseCases=$checks
Test-PartialServiceRelease $false
Test-PartialServiceRelease $true
Test-FailedServiceInput
Confirm-Cleanup ($script:RetainedClosingPeers.Count -eq 0) 'all failed disposals resolved'
Write-Output "RETAINED RELEASE RETRY PASS $($checks-$beforeReleaseCases) assertions, 3 cases, failed disposals only."
