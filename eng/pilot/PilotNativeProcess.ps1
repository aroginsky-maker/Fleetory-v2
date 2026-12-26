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

function Invoke-NativeBytes([string] $Executable, [string[]] $Arguments, [byte[]] $InputBytes = $null, [int] $TimeoutSeconds = 90, [scriptblock] $ObserveProcess = $null, [switch] $ClassicDockerEnvironment, [switch] $DockerClientEnvironment, [object] $ExecutableLease = $null, [int] $OutputLimit = 67108864, [switch] $ObserveBeforeInput, [switch] $DirectPython) {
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
        if ((-not $DockerClientEnvironment -and -not $ClassicDockerEnvironment -and -not $DirectPython) -or $ExecutableLease -isnot [Fleetory.Pilot.NativeExecutableLease]) { throw 'Native executable lease profile refused.' }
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
    if ($ClassicDockerEnvironment -or $DockerClientEnvironment -or $DirectPython) {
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
    $observationCancel = if ($null -ne $ObserveProcess) { [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds)) } else { $null }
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
