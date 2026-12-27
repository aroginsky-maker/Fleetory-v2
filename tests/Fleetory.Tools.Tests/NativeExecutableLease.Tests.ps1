#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
trap {
    $failure=$_.Exception.GetBaseException()
    $stage=$failure.Data['NativeExecutableLeaseStage']
    if($stage -cin @('start','image-query','image-path-match','image-file-identity','live-handle')){
        [Console]::Error.WriteLine(('NATIVE EXECUTABLE LEASE FAILURE STAGE: '+$stage))
    }
    throw
}

. (Join-Path $PSScriptRoot '../../eng/pilot/PilotNativeExecutableLease.ps1')
. (Join-Path $PSScriptRoot '../../eng/pilot/PilotNativeProcess.ps1')
$executable=if($IsWindows){[Environment]::ProcessPath}else{'/usr/bin/cat'}
$hash=(Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
function Refuse([scriptblock]$Operation){
    $rejected=$false
    try{& $Operation}catch{
        if($_.Exception.GetBaseException().Message -cne 'Native executable lease refused.'){throw}
        $rejected=$true
    }
    if(-not $rejected){throw ('Unsafe executable binding accepted at test line '+$MyInvocation.ScriptLineNumber)}
}
Refuse { $null=[Fleetory.Pilot.NativeExecutableLease]::new('relative-program',$hash) }
Refuse { $null=[Fleetory.Pilot.NativeExecutableLease]::new($executable,('0'*64)) }
$lease=[Fleetory.Pilot.NativeExecutableLease]::new($executable,$hash)
$description=$lease.Describe()
if($description.Item1 -cne $executable -or $description.Item2 -cne $hash -or $description.Item3 -ne (Get-Item -LiteralPath $executable).Length){throw 'Held executable byte description changed.'}
$process=[Diagnostics.Process]::new()
$started=$false
try{
    $start=[Diagnostics.ProcessStartInfo]::new($lease.GetLaunchPath())
    $start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
    $start.Environment.Clear()
    if($IsWindows){
        $start.Environment['SystemRoot']=[Environment]::GetEnvironmentVariable('SystemRoot')
        foreach($word in @('-NoLogo','-NoProfile','-NonInteractive','-Command','[Console]::Out.Write([Console]::In.ReadToEnd())')){$start.ArgumentList.Add($word)}
    }
    $process.StartInfo=$start
    $lease.Start($process)
    $started=$true
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($process)
    if($IsLinux){
        $type=[Fleetory.Pilot.NativeExecutableLease]
        $flags=[Reflection.BindingFlags]'Static, NonPublic'
        $query=$type.GetMethod('LinuxImage',$flags).CreateDelegate([Func[Diagnostics.Process,string]])
        $identity=$type.GetMethod('LinuxIdentity',$flags).CreateDelegate([Func[int,string,int,string]])
        if($query.Invoke($process) -cne $executable){throw 'Linux image query returned the wrong executable.'}
        $actual=$identity.Invoke(-100,"/proc/$($process.Id)/exe",0)
        if($actual -cne $identity.Invoke(-100,$executable,0x100) -or $actual -ceq $identity.Invoke(-100,'/usr/bin/dash',0x100)){
            throw 'Linux image identity failed to distinguish cat from dash.'
        }
    }
    $copy=[Diagnostics.Process]::GetProcessById($process.Id)
    try{Refuse {[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($copy)}}finally{$copy.Dispose()}
    Refuse {[Fleetory.Pilot.NativeExecutableLease]::AssertStarted([Diagnostics.Process]::GetCurrentProcess())}
    $process.StandardInput.Write('generated-native-lease');$process.StandardInput.Close()
    if(-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0 -or $process.StandardOutput.ReadToEnd() -cne 'generated-native-lease' -or $process.StandardError.ReadToEnd() -cne ''){throw 'Actual leased child failed.'}
    Refuse {[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($process)}
    if($IsLinux){
        Refuse {$null=$query.Invoke($process)}
        Write-Output 'LINUX LIVE IMAGE PASS path, file identity, different executable and exited child'
    }
}finally{
    if($started -and -not $process.HasExited){$process.Kill($true);$null=$process.WaitForExit(2000)}
    $process.Dispose();$lease.Dispose()
}
Refuse {$lease.Check()}
Refuse {$null=$lease.GetLaunchPath()}
Refuse {$null=$lease.Describe()}
$lease=[Fleetory.Pilot.NativeExecutableLease]::new($executable,$hash)
try{
    $arguments=if($IsWindows){@('-NoLogo','-NoProfile','-NonInteractive','-Command','[Console]::Out.Write([Console]::In.ReadToEnd())')}else{@()}
    Refuse {$null=Invoke-NativeBytes 'relative-must-not-launch' $arguments -DockerClientEnvironment -ExecutableLease $lease}
    $reply=Invoke-NativeBytes $executable $arguments ([Text.Encoding]::ASCII.GetBytes('generated-pipeline')) 5 -DockerClientEnvironment -ExecutableLease $lease
    if($reply.ExitCode -ne 0 -or $reply.Stdout -cne 'generated-pipeline' -or $reply.Stderr -cne ''){throw 'Actual native pipeline did not use the lease before stdin.'}
    $refused=$false
    try{$null=Invoke-NativeBytes $executable $arguments -ExecutableLease $lease}catch{
        if($_.Exception.GetBaseException().Message -cne 'Native executable lease profile refused.'){throw}
        $refused=$true
    }
    if(-not $refused){throw 'Leased process inherited a default environment.'}
    $classicArguments=if($IsWindows){@('-NoLogo','-NoProfile','-NonInteractive','-Command','if([Environment]::GetEnvironmentVariable("DOCKER_BUILDKIT") -cne "0"){exit 7};[Console]::Out.Write([Console]::In.ReadToEnd())')}else{@('-c','test "$DOCKER_BUILDKIT" = 0 && /usr/bin/cat')}
    $classicExecutable=if($IsWindows){$executable}else{'/usr/bin/dash'}
    $classicHash=(Get-FileHash -LiteralPath $classicExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
    $classicLease=[Fleetory.Pilot.NativeExecutableLease]::new($classicExecutable,$classicHash)
    try{
        $reply=Invoke-NativeBytes $classicExecutable $classicArguments ([Text.Encoding]::ASCII.GetBytes('generated-classic-pipeline')) 5 -ClassicDockerEnvironment -ExecutableLease $classicLease
        if($reply.ExitCode -ne 0 -or $reply.Stdout -cne 'generated-classic-pipeline' -or $reply.Stderr -cne ''){throw 'Actual classic build pipeline did not use its lease.'}
    }finally{$classicLease.Dispose()}
}finally{$lease.Dispose()}
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('fleetory-native-lease-'+[Guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($temporary)
$selected=Join-Path $temporary ([IO.Path]::GetFileName($executable))
$lease=$null
try{
    if($IsLinux){
        # Only count descriptors for this generated file, not unrelated runtime handles.
        function Assert-GeneratedDescriptorCount([string]$Path,[int]$Expected){
            $count=0
            foreach($entry in [IO.Directory]::GetFileSystemEntries("/proc/$PID/fd")){
                if(([IO.FileInfo]::new($entry)).LinkTarget -ceq $Path){$count++}
            }
            if($count -ne $Expected){throw 'Generated lease descriptor count changed.'}
        }
        $generated=Join-Path $temporary 'large-generated.bin'
        $bytes=[byte[]]::new(1MB+17)
        [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        [IO.File]::WriteAllBytes($generated,$bytes)
        $pin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        $inode=$identity.Invoke(-100,$generated,0x100)
        $timestamp=[IO.File]::GetLastWriteTimeUtc($generated)
        Assert-GeneratedDescriptorCount $generated 0
        $largeLease=[Fleetory.Pilot.NativeExecutableLease]::new($generated,$pin)
        try{
            $largeLease.Check()
            $largeLease.Check()
            Assert-GeneratedDescriptorCount $generated 1
            # Write through the same inode, near EOF, without changing its length.
            $writer=[IO.FileStream]::new($generated,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
            try{
                $writer.Position=$bytes.Length-1
                $writer.WriteByte([byte]($bytes[-1] -bxor 1))
                $writer.Flush()
                [IO.File]::SetLastWriteTimeUtc($generated,$timestamp)
                if($identity.Invoke(-100,$generated,0x100) -cne $inode -or $writer.Length -ne $bytes.Length){
                    throw 'Generated mutation changed the inode or length.'
                }
                Refuse {$largeLease.Check()}
                Assert-GeneratedDescriptorCount $generated 2
                $writer.Position=$bytes.Length-1
                $writer.WriteByte($bytes[-1])
                $writer.Flush()
            }finally{$writer.Dispose()}
            $largeLease.Check()
            Assert-GeneratedDescriptorCount $generated 1
        }finally{$largeLease.Dispose()}
        Assert-GeneratedDescriptorCount $generated 0
    }
    [IO.File]::Copy($executable,$selected)
    $lease=[Fleetory.Pilot.NativeExecutableLease]::new($selected,$hash)
    if($IsLinux){
        [IO.File]::Move($selected,$selected+'.old')
        [IO.File]::Copy($selected+'.old',$selected)
        Refuse {$lease.Check()}
    }else{
        $denied=$false
        try{[IO.File]::Move($selected,$selected+'.old')}catch [IO.IOException]{$denied=$true}
        if(-not $denied){throw 'Held Windows executable was renamed.'}
        $lease.Check()
    }
}finally{
    if($null -ne $lease){$lease.Dispose()}
    # This test created and still holds the exact absolute namespace; never delete caller paths.
    $resolved=[IO.Path]::GetFullPath($temporary)
    if(-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::Ordinal) -or (Split-Path $resolved -Leaf) -cnotmatch '^fleetory-native-lease-[a-f0-9]{32}$'){throw 'Temporary lease namespace changed.'}
    [IO.Directory]::Delete($resolved,$true)
}
& (Join-Path $PSScriptRoot 'RetainedClientCommitment.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedCoordinatorTicket.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedCoordinatorDispatch.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedDeliveryInput.Tests.ps1')
$inventoryPython=Get-Variable Python -ValueOnly -ErrorAction SilentlyContinue
if(-not $inventoryPython){$inventoryPython=(Get-Command python -CommandType Application -ErrorAction Stop).Source}
& (Join-Path $PSScriptRoot 'RetainedSqlPackets.Tests.ps1') -Python $inventoryPython
& (Join-Path $PSScriptRoot 'RetainedWorkEnvelope.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedProbeArchive.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedProbeReadback.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedHostReceipt.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedReceiptFrames.Tests.ps1')
Write-Output 'NATIVE EXECUTABLE LEASE PASS: actual held-file launch, original-process identity, copied process/relative/hash/exited/closed refusals and pathname replacement checks; no release provenance or resource authority.'
$global:LASTEXITCODE=0
