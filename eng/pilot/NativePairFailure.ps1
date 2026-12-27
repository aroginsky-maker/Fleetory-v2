function Get-NativePairFailureCode([System.Management.Automation.ErrorRecord]$Record) {
    $source = 'unknown'
    if ($null -ne $Record -and $null -ne $Record.InvocationInfo) {
        $file = [IO.Path]::GetFileName($Record.InvocationInfo.ScriptName)
        if ([string]::Equals($file, 'NativeServerPair.Tests.ps1', [StringComparison]::Ordinal)) { $source = 'pair' }
        if ([string]::Equals($file, 'ImmuDataRoundtripPolicy.ps1', [StringComparison]::Ordinal)) { $source = 'audit-policy' }
        if ([string]::Equals($file, 'NativePairFixture.ps1', [StringComparison]::Ordinal)) { $source = 'pair-fixture' }
        if ([string]::Equals($file, 'PilotNativeProcess.ps1', [StringComparison]::Ordinal)) { $source = 'pilot-process' }
        if ([string]::Equals($file, 'HistoricalRecoveryCoordinator.ps1', [StringComparison]::Ordinal)) { $source = 'coordinator' }
        if ([string]::Equals($file, 'RetainedInFlightRestore.ps1', [StringComparison]::Ordinal)) { $source = 'restore' }
        if ([string]::Equals($file, 'RetainedInFlightSql.ps1', [StringComparison]::Ordinal)) { $source = 'observation' }
    }

    $cause = 'unknown'
    $lease = 'unknown'
    if ($null -ne $Record -and $null -ne $Record.Exception) {
        $exception = $Record.Exception
        $known = [string[]]@('start', 'image-query', 'image-path-match', 'image-file-identity', 'live-handle')
        for ($depth = 0; $depth -lt 8 -and $null -ne $exception; $depth++) {
            $label = $exception.Data['NativeExecutableLeaseStage']
            if ($label -is [string] -and $lease -ceq 'unknown') {
                $index = [Array]::IndexOf($known, $label)
                if ($index -ge 0) { $lease = $known[$index] }
            }
            if ($null -eq $exception.InnerException) { break }
            $exception = $exception.InnerException
        }
        if ($depth -eq 8) { return "source=$source; cause=unknown; lease=unknown" }
        $type = $exception.GetType()
        if ($type -eq [InvalidOperationException]) { $cause = 'invalid-operation' }
        elseif ($type -eq [IO.IOException]) { $cause = 'io' }
        elseif ($type -eq [ComponentModel.Win32Exception]) { $cause = 'win32' }
        elseif ($type -eq [TimeoutException]) { $cause = 'timeout' }
        elseif ($type -eq [Management.Automation.RuntimeException]) { $cause = 'powershell' }
        elseif ($type -eq [OperationCanceledException]) { $cause = 'canceled' }
    }
    return "source=$source; cause=$cause; lease=$lease"
}

function Get-PairLabel($Value, [string[]]$Allowed) {
    if ($Value -is [string]) {
        $index = [Array]::IndexOf($Allowed, $Value)
        if ($index -ge 0) { return $Allowed[$index] }
    }
    return 'unknown'
}

function Get-RetainedServiceRefusal([Management.Automation.ErrorRecord]$Record) {
    if ($null -eq $Record -or $null -eq $Record.Exception) { return 'unknown' }
    $message = $Record.Exception.Message
    # Both assertion helpers throw on line 3. Only fixed, prefix-specific
    # messages identify a check. Never return any part of the input text.
    $prefix = 'Native pair refused: '
    if ($message.StartsWith($prefix, [StringComparison]::Ordinal)) {
        $allowed = @(
            'fixture-deadline', 'docker-operation',
            'credential-canary', 'observed-client-dispatch-count',
            'observed-client-terminal-scope', 'observed-client-terminal-controller',
            'observed-client-terminal-proof', 'observed-client-status-count',
            'observed-client-live-binding', 'observed-client-live-controller',
            'observed-client-no-poll', 'observed-client-no-ambient-override'
        )
    } else {
        $prefix = 'Audit data fixture refused: '
        $allowed = @(
            'retained-work-window', 'retained-work-window-after-status',
            'retained-work-deadline', 'retained-work-admission', 'retained-work-status-limit',
            'service-peer-actual-owner', 'service-peer-live-stage',
            'service-peer-live-reply', 'retained-pg-work-admission',
            'coordinator-lease-live', 'retained-after-work-lease',
            'service-peer-exit-before-original-expiry', 'service-peer-original-expiry-exit',
            'retained-pg-ready', 'retained-pg-inventory',
            'retained-host-native-result', 'retained-host-backend-retry-restart',
            'observed-client-ticket-liveness', 'observed-client-ticket-window',
            'observed-client-ticket-sequence', 'observed-client-ticket-response',
            'retained-client-dispatches', 'retained-client-controller-checks',
            'retained-after-work-controller-live', 'retained-after-work-cleanup',
            'retained-pg-readback-sql', 'retained-pg-readback-parser',
            'retained-pg-role-state', 'retained-pg-cleanup',
            'retained-coupled-audit-ready', 'retained-coupled-cli-login',
            'retained-coupled-probe-exit', 'retained-coupled-strict-refusal',
            'retained-coupled-audit-comparison', 'retained-coupled-comparison-report',
            'retained-historical-frame', 'retained-coupled-signed-point',
            'retained-server-typed-refusal', 'retained-server-probe',
            'retained-server-host-proof', 'retained-server-signed-state',
            'retained-server-refused-ports', 'retained-postgres-outage-before-host',
            'retained-audit-owned-daemon', 'retained-audit-outage-observed',
            'retained-audit-outage-before-host', 'retained-audit-restart-ready',
            'retained-runtime-role-proof', 'retained-host-own-image-removed',
            'original-host-binding-fields', 'original-host-binding-drift',
            'direct-work-window', 'direct-admission-peer',
            'direct-source-context', 'retained-namespace-native-ids',
            'retained-namespace-image', 'retained-namespace-store',
            'retained-namespace-ownership', 'retained-namespace-network',
            'retained-namespace-tmpfs', 'retained-namespace-inspect',
            'retained-namespace-single-object', 'retained-namespace-lifetime',
            'retained-namespace-closure', 'retained-audit-create-unconfirmed',
            'retained-pair-unexpected-absence', 'service-peer-binding-stage',
            'service-peer-capture-replay', 'retained-pg-removal-replay',
            'coordinator-evidence', 'coordinator-exit-unconfirmed',
            'service-peer-code-catalog', 'service-peer-generated-header',
            'service-peer-header-parent', 'service-peer-header-metadata',
            'service-peer-header-parent-runtime', 'service-peer-header-parent-identity',
            'service-peer-header-unclassified', 'service-peer-bound',
            'service-peer-payload', 'service-peer-payload-pin',
            'service-peer-exchange', 'service-peer-result-receipt',
            'service-peer-trailing-output', 'service-peer-drain-unverified',
            'service-peer-close-pending',
            'service-peer-closed', 'service-peer-exit',
            'service-peer-result-stage', 'service-peer-exit-unverified',
            'external-loss-before-native-client-exit', 'controller-original-work-window',
            'controller-target-loss-observed', 'controller-active-sql-client-cancelled',
            'controller-target-late-work-refused', 'controller-host-no-late-native-work',
            'controller-host-active-sql-cancellation', 'controller-final-snapshot-requires-loss',
            'controller-parent-birth', 'inflight-native-stat', 'inflight-native-live'
        )
    }
    foreach ($category in $allowed) {
        if ([StringComparer]::Ordinal.Equals($message, ($prefix + $category))) {
            return $category
        }
    }
    return 'unknown'
}

function Format-NativePairFailure([Management.Automation.ErrorRecord]$Record, $Stage, $LastExit, $LastClass) {
    $label = Get-PairLabel $Stage @(
        'publish', 'build', 'stores', 'seed', 'capture', 'restore', 'field-refusals',
        'audit-refusal', 'native-host', 'restart', 'v2-bootstrap', 'v2-seed', 'v2-capture',
        'v2-restore', 'v2-native-data-refusals', 'v2-coordinator-refusals', 'v2-coordinator-signer',
        'v2-coordinator-acl', 'v2-coordinator-role', 'v2-audit-refusal', 'v2-runtime', 'v2-host',
        'v2-restart', 'retained-pg-source-snapshot', 'retained-pg-owned-target', 'retained-service-open',
        'retained-pg-complete', 'retained-pg-after-acquire', 'retained-pg-lease-expired',
        'retained-pg-after-work', 'retained-pg-lease-after-work', 'retained-pg-inspection-exit',
        'retained-pg-inflight-sql-exit', 'retained-pg-inflight-restore-exit'
    )
    $class = Get-PairLabel $LastClass @(
        'none', 'unclassified', 'syntax-error', 'does-not-exist', 'permission-denied',
        'no-such-file', 'authentication-failed', 'connection-refused'
    )
    if ($LastClass -is [string] -and $LastClass -cmatch '^sqlstate-[A-Z0-9]{5}\z') { $class = 'sqlstate' }
    $line = if ($null -ne $Record -and $null -ne $Record.InvocationInfo) { $Record.InvocationInfo.ScriptLineNumber } else { 0 }
    $exitCode = if ($LastExit -is [int]) { $LastExit } else { 0 }
    $code = Get-NativePairFailureCode $Record
    if ($label -cin @('retained-service-open', 'retained-pg-complete')) {
        $code += '; refusal=' + (Get-RetainedServiceRefusal $Record)
    }
    return "Native pair failed at $label; line=$line; $code; exit=$exitCode; class=$class. No rows, packet, SQL or credential logged."
}
