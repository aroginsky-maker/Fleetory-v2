#requires -Version 7.3
param([Parameter(Mandatory)][string]$Python)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'PilotNativeExecutableLease.ps1')
. (Join-Path $pilot 'PilotNativeProcess.ps1')
. (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')

function Assert-Refusal([hashtable]$Options,[string]$Expected){
    try{$null=Invoke-NativeBytes @Options}
    catch{
        if($_.Exception.GetBaseException().Message -ceq $Expected){return}
        throw
    }
    throw 'Direct Python negative accepted.'
}

function Test-Profile([hashtable]$Request){
    $profileError='Direct Python profile refused.'
    foreach($override in @(@{ClassicDockerEnvironment=$true},@{DockerClientEnvironment=$true},
            @{ExecutableLease=$null},@{ObserveBeforeInput=$false},@{TimeoutSeconds=11},
            @{Arguments=$Request.Arguments[0..6]})){
        $case=$Request.Clone()
        foreach($key in $override.Keys){$case[$key]=$override[$key]}
        Assert-Refusal $case $profileError
    }
    foreach($index in 0..3){
        $case=$Request.Clone()
        $case.Arguments=$Request.Arguments.Clone()
        $case.Arguments[$index]='-V'
        Assert-Refusal $case $profileError
    }
    $case=$Request.Clone()
    $case.ObserveProcess=$null
    Assert-Refusal $case 'Pre-input check requires an observer.'
    $case=$Request.Clone()
    $case.Executable=[Environment]::ProcessPath
    Assert-Refusal $case 'Native executable lease refused.'
}

function Test-GatedExchange([hashtable]$Request,[int]$Size){
    $case=$Request.Clone()
    $body=[byte[]]::new($Size)
    [Random]::new(19).NextBytes($body)
    if($Size){$body[0]=0}
    $expected=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($body))
    $case.InputBytes=$body
    $seen=@{first=$false;exit=$false}
    $case.ObserveProcess={
        param($Child)
        if(-not $seen.first){
            [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($Child)
            if($Child.StartInfo.Environment.Count -ne [int]$IsWindows){throw 'Inherited environment.'}
            if($Child.WaitForExit(150)){throw 'Child left before admission.'}
            $seen.first=$true
        }elseif($Child.HasExited){$seen.exit=$true}
    }
    $reply=Invoke-NativeBytes @case
    if(-not $seen.first -or -not $seen.exit -or $reply.ExitCode -ne 0 -or $reply.StderrBytes.Length -or
        $reply.StdoutBytes.Length -ne $Size -or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($reply.StdoutBytes)) -cne $expected){
        throw "Gated exchange failed at size $Size."
    }
}

function Test-InterruptedAdmission([hashtable]$Request,[switch]$EarlyExit){
    $case=$Request.Clone()
    $case.InputBytes=[byte[]](0,1,2)
    $view=@{child=$null}
    $case.ObserveProcess={
        param($Child)
        [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($Child)
        $view.child=[Diagnostics.Process]::GetProcessById($Child.Id)
        $null=$view.child.Handle
        if(-not $EarlyExit){throw [OperationCanceledException]::new('Generated observer cancellation.')}
        $Child.Kill($true)
        if(-not $Child.WaitForExit(2000)){throw 'Early exit unconfirmed.'}
    }
    try{
        $expected=if($EarlyExit){'Native executable lease refused.'}else{'Generated observer cancellation.'}
        Assert-Refusal $case $expected
        if($null -eq $view.child -or -not $view.child.HasExited){throw 'Interrupted child still live.'}
    }finally{if($null -ne $view.child){$view.child.Dispose()}}
}

function Test-StartCleanup($Lease,[switch]$ConflictingReader){
    # Exercise the partial-start cleanup on an owned child waiting on stdin.
    $child=[Diagnostics.Process]::new()
    $start=$child.StartInfo
    $start.FileName=$Lease.GetLaunchPath()
    $start.UseShellExecute=$false
    $start.Environment.Clear()
    if($IsWindows){$start.Environment['SystemRoot']=$env:SystemRoot}
    $start.RedirectStandardInput=$start.RedirectStandardOutput=$start.RedirectStandardError=$true
    foreach($arg in '-I','-S','-B','-c','import sys; sys.stdin.buffer.read()'){$start.ArgumentList.Add($arg)}
    $started=$false
    try{
        $Lease.Start($child)
        $started=$true
        $handles=@(
            Get-ObservedPipeHandle $child.StandardInput.BaseStream
            Get-ObservedPipeHandle $child.StandardError.BaseStream
            if(-not $ConflictingReader){Get-ObservedPipeHandle $child.StandardOutput.BaseStream}
        )
        if($handles.Count -ne (3-[int]$ConflictingReader.IsPresent) -or
           $handles.IsClosed -contains $true -or $handles.IsInvalid -contains $true){throw 'Expected open start pipes.'}
        if($ConflictingReader){$child.BeginOutputReadLine()}
        $cleanup=[Fleetory.Pilot.NativeExecutableLease].GetMethod('CleanupFailedStart',[Reflection.BindingFlags]'Static,NonPublic')
        $cause=[InvalidOperationException]::new('Generated start failure.')
        $cause.Data['NativeExecutableLeaseStage']='live-handle'
        $reported=$false
        try{$null=$cleanup.Invoke($null,[object[]]@($child,$cause))}
        catch{
            $errorDetail=$_.Exception
            while($null -ne $errorDetail.InnerException -and $errorDetail -isnot [AggregateException]){
                $errorDetail=$errorDetail.InnerException
            }
            if(-not $ConflictingReader -or $errorDetail -isnot [AggregateException] -or
               $errorDetail.InnerExceptions.Count -ne 2 -or $errorDetail.InnerExceptions[1] -isnot [InvalidOperationException] -or
               -not [object]::ReferenceEquals($cause,$errorDetail.InnerExceptions[0]) -or
               $errorDetail.Data['NativeExecutableLeaseStage'] -cne 'live-handle'){throw}
            $reported=$true
        }
        if($ConflictingReader.IsPresent -ne $reported -or -not $child.HasExited -or $handles.IsClosed -contains $false){throw 'Start cleanup not confirmed.'}
    }finally{
        try{if($started){Stop-PilotNativeExchange $child @()}}finally{$child.Dispose()}
    }
}

$probe=@'
import sys
if sys.stdin.buffer.read(1) != bytes([1]):
    sys.exit(1)
sys.stdout.buffer.write(sys.stdin.buffer.read(1048577))
'@
$digest=(Get-FileHash -LiteralPath $Python -Algorithm SHA256).Hash.ToLowerInvariant()
$lease=[Fleetory.Pilot.NativeExecutableLease]::new($Python,$digest)
try{
    $request=@{Executable=$Python;Arguments=@('-I','-S','-B','-c',$probe,'bootstrap','pins','observation')
        ExecutableLease=$lease;DirectPython=$true;ObserveBeforeInput=$true;TimeoutSeconds=10
        ObserveProcess={throw 'Invalid profile reached child.'}}
    Test-Profile $request
    foreach($size in 0,1,4096,1048576){Test-GatedExchange $request $size}
    Test-InterruptedAdmission $request
    Test-InterruptedAdmission $request -EarlyExit
    Test-StartCleanup $lease
    Test-StartCleanup $lease -ConflictingReader
}finally{$lease.Dispose()}
Write-Output 'RETAINED DIRECT PYTHON PASS: 4 binary exchanges, 12 profile refusals, 2 interruptions, 2 start cleanups.'
