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

function Assert-PilotPurposeCommand([Diagnostics.ProcessStartInfo]$Start) {
    # Bound UTF-16 units before Start, including quoted executable, separators,
    # worst-case doubling of quotes/backslashes in ArgumentList, and final NUL.
    [long]$units=3+$Start.FileName.Length
    foreach ($part in $Start.ArgumentList) { $units+=3+2L*$part.Length }
    if ($units -gt 32767) { throw 'Retained purpose command too long.' }
}

function Get-PilotPurposeArguments([string]$ScriptFile, $Pins, [switch]$Catalog, [switch]$Service) {
    if ($Catalog -and $Service) { throw 'Retained preparation bootstrap refused.' }
    $entry=if ($Catalog -or $Service) { 'retained_source_bootstrap.py' } else { 'original_four_source_bootstrap.py' }
    $expected=Join-Path $PSScriptRoot ('historical/'+$entry)
    if (-not [StringComparer]::Ordinal.Equals($ScriptFile,$expected)) {
        throw 'Retained preparation bootstrap refused.'
    }
    Assert-RetainedPurposeFiles $Pins -Catalog:$Catalog -Service:$Service
    $roots=if ($Catalog -or $Service) { $entry } else { Get-RetainedPurposeNames }
    $imports=if ($Catalog) { Get-RetainedCatalogNames } else { Get-RetainedDependencyNames }
    $digests=foreach ($name in $roots) { $Pins[$name] }
    $dependencies=foreach ($name in $imports) { $Pins[$name] }
    # Fixed source text. Paths, digests and the existing operation flags stay
    # separate arguments. The launcher never consumes a protocol byte.
    $launcher=@'
import sys
import _frozen_importlib_external as external

def load_source(loader, name):
    path = loader.get_filename(name)
    return loader.source_to_code(loader.get_data(path), path)

def refuse_cache(loader, name):
    raise ImportError('Missing source')

def peer_operation(args, original):
    flags = ['--header-sha256', '--binding-sha256'] if original else ['--header-sha256']
    return args == ['--prepare'] or (
        len(args) == 2 * len(flags) and args[::2] == flags
        and all(len(pin) == 64 and all(c in '0123456789abcdef' for c in pin)
                for pin in args[1::2]))

def read_source(path, digest):
    import hashlib
    import os
    import stat

    def state(info):
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, 'st_file_attributes', 0) & 0x400
                or not 0 < info.st_size <= 1048576):
            raise ImportError('Unexpected source type or size')
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

    def open_source(filename, flags):
        return os.open(filename, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))

    initial = state(os.lstat(path))
    with open(path, 'rb', opener=open_source) as stream:
        if state(os.fstat(stream.fileno())) != initial:
            raise ImportError('Source changed on open')
        raw = stream.read(initial[2] + 1)
        if (len(raw) != initial[2] or state(os.fstat(stream.fileno())) != initial
                or state(os.lstat(path)) != initial or hashlib.sha256(raw).hexdigest() != digest):
            raise ImportError('Source mismatch')
    return raw

def bind_dependencies(directory, packed, initial_bytes, catalog):
    from importlib.util import spec_from_loader
    from pathlib import Path

    files = [
        'audit_archive.py', 'audit_archive_input.py', 'audit_backend_binding.py',
        'audit_cleanup_attempt.py', 'audit_cleanup_protocol.py', 'audit_control_identity.py',
        'audit_expectation_source.py', 'audit_image_binding.py', 'audit_launch_bundle.py',
        'audit_linked_binding.py', 'audit_native_preparation.py', 'audit_native_publication.py',
        'audit_observation.py', 'audit_payload_binding.py', 'audit_probe_bundle.py',
        'audit_probe_image.py', 'audit_probe_runtime.py', 'audit_process_fence.py',
        'audit_process_posix.py', 'audit_process_windows.py', 'audit_publication_continuation.py',
        'audit_publication_namespace.py', 'audit_retained_runtime.py', 'audit_supervisor_identity.py',
        'audit_use_admission.py', 'audit_use_transaction.py', 'fresh_server_pair.py',
        'historical/postgres_pair_capture.py', 'historical/retained_code_catalog.py',
        'historical/retained_code_lease.py', 'historical/retained_private_session.py',
        'historical/retained_service_inputs.py', 'historical/retained_service_payload.py',
        'historical/retained_service_peer.py', 'historical/retained_service_use.py',
        'historical_audit_observation.py', 'historical_audit_restore.py', 'recovery_composition.py',
        'recovery_files.py', 'recovery_isolation.py', 'retained_input_selection.py',
        'retained_pair_review.py'
    ]
    catalog_files = [
        'audit_archive.py', 'audit_control_identity.py', 'audit_native_preparation.py',
        'audit_observation.py', 'audit_process_fence.py', 'fresh_server_pair.py',
        'historical/retained_code_catalog.py', 'historical/retained_code_lease.py',
        'historical_audit_observation.py', 'historical_audit_restore.py', 'recovery_files.py'
    ]
    selected = catalog_files if catalog else files
    if (len(selected) != (11 if catalog else 42) or len(packed) != 64 * len(selected)
            or any(c not in '0123456789abcdef' for c in packed)):
        raise ValueError('Invalid dependency pins')

    pilot = Path(directory).parent.resolve(strict=True)
    original_path = tuple(sys.path)
    if any(not p or Path(p).resolve().is_relative_to(pilot) for p in original_path):
        raise ImportError('Unexpected interpreter path')
    reserved = {'historical', 'original_four_source_bootstrap', 'original_four_peer',
                'original_four_use', 'retained_source_bootstrap'}
    reserved.update(Path(relative).stem for relative in files)
    reserved = {name.casefold() for name in reserved}
    for name, module in tuple(sys.modules.items()):
        origin = getattr(module, '__file__', None)
        if (name.split('.')[0].casefold() in reserved or
                (origin and Path(origin).resolve().is_relative_to(pilot))):
            raise ImportError('Unexpected existing project module')

    sources = {}
    size = initial_bytes
    for index, relative in enumerate(selected):
        name = relative[:-3].replace('/', '.')
        if name in sources:
            raise ImportError('Duplicate dependency')
        path = str(pilot / relative)
        data = read_source(path, packed[index*64:(index+1)*64])
        size += len(data)
        if size > 8388608:
            raise ImportError('Source set exceeds budget')
        sources[name] = (path, data)

    class MeasuredSource(external.SourceFileLoader):
        def get_code(self, fullname):
            path, raw = sources[fullname]
            return self.source_to_code(raw, path)

        def get_data(self, path):
            source, raw = sources[self.name]
            if path != source:
                raise ImportError('Unexpected source path')
            return raw

    class RuntimePath(list):
        # The retained bootstrap and peer each insert the pilot root.
        # Keep their imports on the measured finder instead.
        def insert(self, index, path):
            if Path(path).resolve() != pilot:
                raise ImportError('Unexpected interpreter path')

    class Finder:
        @staticmethod
        def find_spec(fullname, path=None, target=None):
            if fullname == 'historical':
                return spec_from_loader(fullname, None, is_package=True)
            if fullname in sources:
                loader = MeasuredSource(fullname, sources[fullname][0])
                return spec_from_loader(fullname, loader)
            if fullname.split('.')[0].casefold() in reserved:
                raise ImportError('Unlisted project module')
            paths = original_path if path is None else tuple(
                p for p in path if p and not Path(p).resolve().is_relative_to(pilot))
            spec = external.PathFinder.find_spec(fullname, paths, target)
            if spec and spec.origin and Path(spec.origin).resolve().is_relative_to(pilot):
                raise ImportError('Unexpected project alias')
            return spec

    sys.path = RuntimePath(original_path)
    sys.meta_path[sys.meta_path.index(external.PathFinder)] = Finder
    return sources


def launch():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ImportError('Isolation required')
    external.SourceFileLoader.get_code = load_source
    external.SourcelessFileLoader.get_code = refuse_cache
    import os
    target = sys.argv[1]
    directory, entry = os.path.split(target)
    if not os.path.isabs(target):
        raise ValueError('Unexpected entry')
    original = entry == 'original_four_source_bootstrap.py'
    catalog = False
    if entry == 'retained_source_bootstrap.py':
        args = sys.argv[4:]
        catalog = args == ['catalog']
        if not catalog and (args[:1] != ['peer'] or not peer_operation(args[1:], False)):
            raise ValueError('Unexpected retained operation')
        names = (entry,)
    elif original:
        args = sys.argv[7:]
        if not peer_operation(args, True):
            raise ValueError('Unknown operation')
        names = (entry, 'original_four_peer.py', 'original_four_use.py', 'retained_source_bootstrap.py')
    else:
        raise ValueError('Unexpected entry')

    boundary = 2 + len(names)
    buffers = [read_source(os.path.join(directory, name), digest)
               for name, digest in zip(names, sys.argv[2:boundary], strict=True)]
    sources = bind_dependencies(directory, sys.argv[boundary], sum(map(len, buffers)), catalog)
    sys.argv = [target, *args]
    module = type(sys)(entry[:-3])
    module.__file__ = target
    loader = external.SourceFileLoader(module.__name__, target)
    loader.get_code = lambda name: loader.source_to_code(buffers[0], target)
    loader.exec_module(module)
    if original:
        module.main(tuple(buffers[1:]))
    else:
        name = 'historical.retained_code_catalog' if catalog else 'historical.retained_service_peer'
        module._execute(name.replace('.', '/') + '.py', args[1:], measured=sources[name][1])

label = 'Retained service' if sys.argv[4:5] == ['peer'] else 'Retained catalog'
if len(sys.argv) > 1 and sys.argv[1].endswith('original_four_source_bootstrap.py'):
    label = 'Original four'
try:
    launch()
except Exception:
    sys.stderr.write(label + ' source bootstrap refused; no contents logged.\n')
    sys.exit(1)
'@
    return @('-I','-S','-B','-c',$launcher,$ScriptFile)+$digests+@($dependencies -join '')
}

function Get-PilotPreparationArguments([string]$Stage, [string]$BootstrapSha256, $PurposePins, $CatalogPins, $ServicePins) {
    $scriptFile=if ($Stage -ceq 'original-prepare') { Join-Path $PSScriptRoot 'historical/original_four_source_bootstrap.py' }
        else { Join-Path $PSScriptRoot 'historical/retained_source_bootstrap.py' }
    if ($Stage -cnotin @('catalog','prepare','original-prepare') -or $BootstrapSha256 -cnotmatch '^[a-f0-9]{64}\z' -or
        (Get-HistoricalInputFileHash $scriptFile 1048576).sha256 -cne $BootstrapSha256) {
        throw 'Retained preparation bootstrap refused.'
    }
    if ($Stage -ceq 'catalog') {
        if ($null -ne $PurposePins -or $null -ne $ServicePins -or $null -eq $CatalogPins -or
            -not [object]::Equals($BootstrapSha256,$CatalogPins['retained_source_bootstrap.py'])) {
            throw 'Retained preparation bootstrap refused.'
        }
        return @(Get-PilotPurposeArguments $scriptFile $CatalogPins -Catalog)+@('catalog')
    }
    if ($null -ne $CatalogPins) { throw 'Retained preparation bootstrap refused.' }
    if ($Stage -ceq 'original-prepare') {
        if ($null -ne $ServicePins -or $null -eq $PurposePins -or -not [object]::Equals($BootstrapSha256,$PurposePins['original_four_source_bootstrap.py'])) {
            throw 'Retained preparation bootstrap refused.'
        }
        return @(Get-PilotPurposeArguments $scriptFile $PurposePins)+@('--prepare')
    }
    if ($null -ne $PurposePins -or $null -eq $ServicePins -or
        -not [object]::Equals($BootstrapSha256,$ServicePins['retained_source_bootstrap.py'])) {
        throw 'Retained preparation bootstrap refused.'
    }
    return @(Get-PilotPurposeArguments $scriptFile $ServicePins -Service)+@('peer','--prepare')
}

function Assert-PilotPreparationStart($Child,$Lease,$Root,$Stage,$BootstrapSha256,$Pipe,$PurposePins,$CatalogPins,$ServicePins) {
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($Child)
    $info=$Child.StartInfo
    $expected=Get-PilotPreparationArguments $Stage $BootstrapSha256 $PurposePins $CatalogPins $ServicePins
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

function Invoke-NativeBytes([string] $Executable, [string[]] $Arguments, [byte[]] $InputBytes = $null, [int] $TimeoutSeconds = 90, [scriptblock] $ObserveProcess = $null, [switch] $ClassicDockerEnvironment, [switch] $DockerClientEnvironment, [object] $ExecutableLease = $null, [int] $OutputLimit = 67108864, [switch] $ObserveBeforeInput, [switch] $DirectPython, [string] $RetainedPreparation, [string] $BootstrapSha256, [string] $RetainedRoot, $PurposePins, $CatalogPins, $ServicePins) {
    $preparing=$PSBoundParameters.ContainsKey('RetainedPreparation')
    if ($preparing -or $PSBoundParameters.ContainsKey('BootstrapSha256') -or $PSBoundParameters.ContainsKey('RetainedRoot') -or
        $PSBoundParameters.ContainsKey('PurposePins') -or $PSBoundParameters.ContainsKey('CatalogPins') -or
        $PSBoundParameters.ContainsKey('ServicePins')) {
        if (-not $preparing -or $null -ne $Arguments -or $null -ne $ObserveProcess -or $ObserveBeforeInput -or
            $ClassicDockerEnvironment -or $DockerClientEnvironment -or $DirectPython -or
            $TimeoutSeconds -ne 20 -or $OutputLimit -ne 262144 -or
            $null -eq $ExecutableLease -or $null -eq $InputBytes -or $InputBytes.Length -eq 0 -or
            $InputBytes.Length -gt 262144 -or ($RetainedPreparation -cne 'catalog' -and $InputBytes.Length -gt 184320)) {
            throw 'Retained preparation profile refused.'
        }
        if (($PSBoundParameters.ContainsKey('PurposePins') -and $RetainedPreparation -cin @('catalog','prepare')) -or
            ($PSBoundParameters.ContainsKey('CatalogPins') -and $RetainedPreparation -cin @('prepare','original-prepare')) -or
            ($PSBoundParameters.ContainsKey('ServicePins') -and $RetainedPreparation -cin @('catalog','original-prepare'))) {
            throw 'Retained preparation profile refused.'
        }
        $Arguments=Get-PilotPreparationArguments $RetainedPreparation $BootstrapSha256 $PurposePins $CatalogPins $ServicePins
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
    if ($preparing) { Assert-PilotPurposeCommand $start }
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
            Assert-PilotPreparationStart $process $ExecutableLease $RetainedRoot $RetainedPreparation $BootstrapSha256 $stdinStream $PurposePins $CatalogPins $ServicePins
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
            $exited = $process.HasExited
            if ($exited -and $stdoutTask.IsCompleted -and $stderrTask.IsCompleted -and $writeTask.IsCompleted) {
                if ($null -ne $ObserveProcess) { $null = & $ObserveProcess $process $observationCancel.Token; $observationCancel.Token.ThrowIfCancellationRequested() }
                break
            }
            # Wake on exit, then recheck the deadline, transfers and observer.
            # An exited child can still have pending pipe I/O.
            if ($exited) { Start-Sleep -Milliseconds 20 }
            else { $null = $process.WaitForExit(20) }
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
