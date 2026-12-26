#requires -Version 7.3
# Bounded binary stdin/stdout; callers must keep credentials out of Arguments.
. (Join-Path $PSScriptRoot 'PilotCaptureStream.ps1')
function Close-PilotNativeResources([object[]]$Resources, [Exception]$OperationFailure, [Exception]$TerminationFailure = $null) {
    $failure = $TerminationFailure
    foreach ($resource in $Resources) {
        if ($null -eq $resource) { continue }
        try { $resource.Dispose() }
        catch { if ($null -eq $failure) { $failure = $_.Exception } }
    }
    if ($null -eq $failure) { return }
    # A failed release must not look like the expected observer cancellation.
    if ($null -ne $OperationFailure) {
        throw [AggregateException]::new('Native operation and cleanup failed.', [Exception[]]@($OperationFailure, $failure))
    }
    throw $failure
}

function Stop-PilotNativeExchange($Child, [object[]]$Transfers) {
    $terminated = $false
    try {
        if (-not $Child.HasExited) { $Child.Kill($true) }
    }
    catch {
        # The child may have exited concurrently. Only the original handle can confirm exit.
    }
    try { $terminated = $Child.HasExited -or $Child.WaitForExit(2000) }
    catch { $terminated = $false }
    foreach ($transfer in $Transfers) {
        if ($null -eq $transfer -or $transfer.IsCompleted) { continue }
        try { $null = $transfer.Wait(2000) }
        catch {
            # Killing a writer can fault an in-flight copy. A fault is terminal, a timeout is not.
        }
        if (-not $transfer.IsCompleted) { $terminated = $false }
    }
    if (-not $terminated) { throw 'Native child or transfer termination unconfirmed.' }
}

function Get-PilotPreparationArguments([string]$Stage, [string]$BootstrapSha256) {
    $scriptFile=if ($Stage -ceq 'original-prepare') { Join-Path $PSScriptRoot 'historical/original_four_source_bootstrap.py' }
        else { Join-Path $PSScriptRoot 'historical/retained_source_bootstrap.py' }
    if ($Stage -cnotin @('catalog','prepare','original-prepare') -or $BootstrapSha256 -cnotmatch '^[a-f0-9]{64}\z' -or
        (Get-HistoricalInputFileHash $scriptFile 1048576).sha256 -cne $BootstrapSha256) {
        throw 'Retained preparation bootstrap refused.'
    }
    $fixed=@('-I','-S','-B',$scriptFile)
    if ($Stage -ceq 'catalog') { return $fixed+@('catalog') }
    if ($Stage -ceq 'original-prepare') { return $fixed+@('--prepare') }
    return $fixed+@('peer','--prepare')
}

function Assert-PilotPreparationStart($Child,$Lease,$Root,$Stage,$BootstrapSha256,$Pipe) {
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($Child)
    $info=$Child.StartInfo
    $expected=Get-PilotPreparationArguments $Stage $BootstrapSha256
    if ($info.UseShellExecute -or -not $info.RedirectStandardInput -or -not $info.RedirectStandardOutput -or
        -not $info.RedirectStandardError -or -not [string]::IsNullOrEmpty($info.Arguments) -or
        -not [StringComparer]::Ordinal.Equals($info.WorkingDirectory,$Root) -or
        -not [StringComparer]::Ordinal.Equals($info.FileName,$Lease.GetLaunchPath()) -or
        -not [object]::ReferenceEquals($Pipe,$Child.StandardInput.BaseStream) -or
        $info.ArgumentList.Count -ne $expected.Count) { throw 'Retained preparation start refused.' }
    for ($i=0;$i -lt $expected.Count;$i++) {
        if (-not [StringComparer]::Ordinal.Equals($info.ArgumentList[$i],$expected[$i])) {
            throw 'Retained preparation command refused.'
        }
    }
}

function Invoke-NativeBytes([string] $Executable, [string[]] $Arguments, [byte[]] $InputBytes = $null, [int] $TimeoutSeconds = 90, [scriptblock] $ObserveProcess = $null, [switch] $ClassicDockerEnvironment, [switch] $DockerClientEnvironment, [object] $ExecutableLease = $null, [int] $OutputLimit = 67108864, [switch] $ObserveBeforeInput, [switch] $DirectPython, [string] $RetainedPreparation, [string] $BootstrapSha256, [string] $RetainedRoot) {
    $preparing=$PSBoundParameters.ContainsKey('RetainedPreparation')
    if ($preparing -or $PSBoundParameters.ContainsKey('BootstrapSha256') -or $PSBoundParameters.ContainsKey('RetainedRoot')) {
        if (-not $preparing -or $null -ne $Arguments -or $null -ne $ObserveProcess -or $ObserveBeforeInput -or
            $ClassicDockerEnvironment -or $DockerClientEnvironment -or $DirectPython -or
            $TimeoutSeconds -ne 20 -or $OutputLimit -ne 262144 -or
            $null -eq $ExecutableLease -or $null -eq $InputBytes -or $InputBytes.Length -eq 0 -or
            $InputBytes.Length -gt 262144 -or ($RetainedPreparation -cne 'catalog' -and $InputBytes.Length -gt 184320)) {
            throw 'Retained preparation profile refused.'
        }
        $Arguments=Get-PilotPreparationArguments $RetainedPreparation $BootstrapSha256
        if (-not [IO.Path]::IsPathFullyQualified($RetainedRoot) -or
            -not [StringComparer]::Ordinal.Equals([IO.Path]::GetFullPath($RetainedRoot),$RetainedRoot) -or
            -not (Get-ProviderOrdinaryItem $RetainedRoot).PSIsContainer) { throw 'Retained preparation root refused.' }
        $InputBytes=$InputBytes.Clone()
    }
    if ($ObserveBeforeInput -and $null -eq $ObserveProcess) { throw 'Pre-input check requires an observer.' }
    if($OutputLimit -lt 1 -or $OutputLimit -gt 67108864){throw 'Native output limit outside original bound.'}
    if ($ClassicDockerEnvironment -and $DockerClientEnvironment) { throw 'Native Docker environment modes are mutually exclusive.' }
    if ($DirectPython -and ($ClassicDockerEnvironment -or $DockerClientEnvironment -or $null -eq $ExecutableLease -or
        -not $ObserveBeforeInput -or $TimeoutSeconds -gt 10 -or $null -eq $Arguments -or $Arguments.Length -lt 8 -or
        $Arguments[0] -cne '-I' -or $Arguments[1] -cne '-S' -or $Arguments[2] -cne '-B' -or $Arguments[3] -cne '-c')) {
        throw 'Direct Python profile refused.'
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    if ($null -ne $ExecutableLease) {
        if ((-not $DockerClientEnvironment -and -not $ClassicDockerEnvironment -and -not $DirectPython -and -not $preparing) -or $ExecutableLease -isnot [Fleetory.Pilot.NativeExecutableLease]) { throw 'Native executable lease profile refused.' }
        # Check the requested path and issue the held path in one lease operation.
        $start.FileName = $ExecutableLease.GetLaunchPath($Executable)
    } else { $start.FileName = $Executable }
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = $true
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 120) { throw 'Native process timeout is outside bounds.' }
    if ($null -ne $InputBytes -and $InputBytes.Length -gt 67108864) { throw 'Native process input is outside bounds.' }
    if ($preparing) { $start.WorkingDirectory=$RetainedRoot }
    if ($ClassicDockerEnvironment -or $DockerClientEnvironment -or $DirectPython -or $preparing) {
        $start.Environment.Clear()
        if ($IsWindows) { $start.Environment['SystemRoot'] = [Environment]::GetEnvironmentVariable('SystemRoot') }
        if ($ClassicDockerEnvironment) { $start.Environment['DOCKER_BUILDKIT'] = '0' }
    }
    foreach ($name in @('DOCKER_HOST','DOCKER_CONTEXT','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH')) {
        $null = $start.Environment.Remove($name)
    }
    foreach ($argument in $Arguments) { $null = $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $stdout = [Fleetory.Tests.PilotCaptureStream]::new($OutputLimit)
    $stderr = [Fleetory.Tests.PilotCaptureStream]::new(1048576)
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $observationCancel = if ($preparing -or $null -ne $ObserveProcess) { [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds)) } else { $null }
    $processStarted = $false
    $operationFailure = $null
    $stdinStream = $null
    $stdoutReader = $null
    $stderrReader = $null
    $stdoutTask = $null
    $stderrTask = $null
    $writeTask = $null
    try {
        if ($null -ne $ExecutableLease) { $ExecutableLease.Start($process) }
        elseif (-not $process.Start()) { throw 'Native process did not start.' }
        $processStarted = $true
        # Once exposed, both redirected readers belong to this caller.
        $stdoutReader = $process.StandardOutput.BaseStream
        $stderrReader = $process.StandardError.BaseStream
        $stdoutTask = $stdoutReader.CopyToAsync($stdout)
        $stderrTask = $stderrReader.CopyToAsync($stderr)
        if ($ObserveBeforeInput -or ($null -ne $InputBytes -and $InputBytes.Length -gt 0)) {
            $stdinStream = $process.StandardInput.BaseStream
        }
        if ($preparing) {
            $observationCancel.Token.ThrowIfCancellationRequested()
            Assert-PilotPreparationStart $process $ExecutableLease $RetainedRoot $RetainedPreparation $BootstrapSha256 $stdinStream
            [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($process)
            $observationCancel.Token.ThrowIfCancellationRequested()
        }
        if ($ObserveBeforeInput) {
            $null = & $ObserveProcess $process $observationCancel.Token
            $observationCancel.Token.ThrowIfCancellationRequested()
            if ($DirectPython) {
                [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($process)
                $observationCancel.Token.ThrowIfCancellationRequested()
                # Release the waiting interpreter only after the live process check.
                # FileStream can otherwise send a buffered WriteByte after WriteAsync.
                $stdinStream.WriteByte(1)
                $stdinStream.Flush()
                $observationCancel.Token.ThrowIfCancellationRequested()
            }
        }
        if ($null -ne $InputBytes -and $InputBytes.Length -gt 0) {
            $writeTask = $stdinStream.WriteAsync($InputBytes,0,$InputBytes.Length)
            $inputClosed = $false
        } else {
            $process.StandardInput.Close()
            $writeTask = [Threading.Tasks.Task]::CompletedTask
            $inputClosed = $true
        }
        [double]$nextObservation=1
        while ($true) {
            if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw 'Native process deadline exceeded.' }
            if ($stdoutTask.IsFaulted -or $stderrTask.IsFaulted -or $writeTask.IsFaulted) { throw 'Bounded native process I/O failed.' }
            if ($writeTask.IsCompleted -and -not $inputClosed) {
                $null = $writeTask.GetAwaiter().GetResult()
                $process.StandardInput.Close()
                $inputClosed = $true
            }
            if ($null -ne $ObserveProcess -and $stopwatch.Elapsed.TotalSeconds -ge $nextObservation) {
                # Only this exact launched Process is supplied; observer output cannot enter the binary reply.
                $null = & $ObserveProcess $process $observationCancel.Token
                $observationCancel.Token.ThrowIfCancellationRequested()
                $nextObservation = $stopwatch.Elapsed.TotalSeconds + 1
            }
            if ($process.HasExited -and $stdoutTask.IsCompleted -and $stderrTask.IsCompleted -and $writeTask.IsCompleted) {
                if ($null -ne $ObserveProcess) { $null = & $ObserveProcess $process $observationCancel.Token; $observationCancel.Token.ThrowIfCancellationRequested() }
                break
            }
            Start-Sleep -Milliseconds 20
        }
        $null = $stdoutTask.GetAwaiter().GetResult()
        $null = $stderrTask.GetAwaiter().GetResult()
        $null = $writeTask.GetAwaiter().GetResult()
        if ($null -ne $ExecutableLease) { $ExecutableLease.Check() }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdoutBytes = $stdout.ToArray()
            StderrBytes = $stderr.ToArray()
            Stdout = [Text.Encoding]::UTF8.GetString($stdout.ToArray())
            Stderr = [Text.Encoding]::UTF8.GetString($stderr.ToArray())
        }
    }
    catch {
        $operationFailure = $_.Exception
        throw
    }
    finally {
        $terminationFailure = $null
        try {
            if ($processStarted) { Stop-PilotNativeExchange $process @($stdoutTask,$stderrTask,$writeTask) }
        }
        catch { $terminationFailure = $_.Exception }
        finally {
            $stopwatch.Stop()
            Close-PilotNativeResources @($stdinStream, $stdoutReader, $stderrReader, $observationCancel, $stdout, $stderr, $process) $operationFailure $terminationFailure
        }
    }
}
