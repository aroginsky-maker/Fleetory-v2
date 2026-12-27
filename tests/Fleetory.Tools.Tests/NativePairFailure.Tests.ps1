#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../eng/pilot/NativePairFailure.ps1')

$canary = 'synthetic-token-DO-NOT-ECHO'
$stageKey = 'NativeExecutableLeaseStage'
$script:checks = 0

function Assert-Record([Management.Automation.ErrorRecord]$Record, [string]$Expected) {
    $actual = Get-NativePairFailureCode $Record
    if ($actual -isnot [string] -or $actual.Contains($canary) -or
        -not [StringComparer]::Ordinal.Equals($actual, $Expected)) {
        throw "Diagnostic check $($script:checks + 1) failed."
    }
    $script:checks++
}

function Assert-Code([Exception]$Failure, [string]$Cause = 'unknown', [string]$Lease = 'unknown') {
    $record = [Management.Automation.ErrorRecord]::new(
        $Failure, $canary, [Management.Automation.ErrorCategory]::NotSpecified, $canary)
    Assert-Record $record "source=unknown; cause=$Cause; lease=$Lease"
}

Assert-Code ([Exception]::new($canary))
Assert-Code ([InvalidOperationException]::new($canary)) 'invalid-operation'
Assert-Code ([IO.IOException]::new($canary)) 'io'
Assert-Code ([ComponentModel.Win32Exception]::new($canary)) 'win32'
Assert-Code ([TimeoutException]::new($canary)) 'timeout'
Assert-Code ([OperationCanceledException]::new($canary)) 'canceled'

$failure = [IO.IOException]::new($canary)
foreach ($stage in 'start', 'image-query', 'image-path-match', 'image-file-identity', 'live-handle') {
    $failure.Data[$stageKey] = $stage
    Assert-Code $failure 'io' $stage
}
foreach ($stage in 'Restart', 'START', "start`r", "start`n", "s`0tart", "start`u{AD}", $canary) {
    $failure.Data[$stageKey] = $stage
    Assert-Code $failure 'io'
}
$failure.Data[$stageKey] = [string[]]@('start')
Assert-Code $failure 'io'
$failure.Data[$stageKey] = 1
Assert-Code $failure 'io'

$failure = [IO.FileNotFoundException]::new($canary)
Assert-Code $failure
$failure = [TimeoutException]::new($canary)
$failure.Data[$stageKey] = 'live-handle'
for ($depth = 1; $depth -lt 8; $depth++) {
    $failure = [InvalidOperationException]::new($canary, $failure)
}
Assert-Code $failure 'timeout' 'live-handle'
Assert-Code ([Exception]::new($canary, $failure))

$failure = [IO.IOException]::new($canary)
$failure.Data[$stageKey] = 'image-query'
$outer = [Exception]::new($canary, $failure)
$outer.Data[$stageKey] = 'start'
Assert-Code $outer 'io' 'start'
$outer.Data[$stageKey] = $canary
Assert-Code $outer 'io' 'image-query'

Add-Type -TypeDefinition @'
public static class LocalLeaseFault {
    public static void Start() {
        var e = new System.InvalidOperationException("synthetic-token-DO-NOT-ECHO");
        e.Data["NativeExecutableLeaseStage"]="image-file-identity";
        throw e;
    }
}
'@
$sources = [ordered]@{
    'NativeServerPair.Tests.ps1'='pair'
    'ImmuDataRoundtripPolicy.ps1'='audit-policy'
    'NativePairFixture.ps1'='pair-fixture'
    'PilotNativeProcess.ps1'='pilot-process'
    'HistoricalRecoveryCoordinator.ps1'='coordinator'
    'RetainedInFlightRestore.ps1'='restore'
    'RetainedInFlightSql.ps1'='observation'
    'PilotNativeProcess.ps1.test'='unknown'
    'synthetic-token-DO-NOT-ECHO.ps1'='unknown'
}

# The parser supplies distinct synthetic source labels without creating any files.
foreach ($name in $sources.Keys) {
    $tokens = $errors = $null
    $label = Join-Path (Join-Path $PSScriptRoot $canary) $name
    $body = ("`n" * 39) + '[LocalLeaseFault]::Start()'
    $ast = [Management.Automation.Language.Parser]::ParseInput($body, $label, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'Invalid test model.' }
    try {
        & ($ast.GetScriptBlock())
        throw 'Expected method failure.'
    } catch {
        if ($_.Exception -isnot [Management.Automation.MethodInvocationException] -or
            $_.InvocationInfo.ScriptLineNumber -ne 40) {
            throw 'Unexpected method failure shape.'
        }
        $code = "source=$($sources[$name]); cause=invalid-operation; lease=image-file-identity"
        Assert-Record $_ $code
        $message = Format-NativePairFailure $_ 'retained-pg-inflight-restore-exit' 2 'sqlstate-23505'
        $expected = "Native pair failed at retained-pg-inflight-restore-exit; line=40; $code; exit=2; class=sqlstate. No rows, packet, SQL or credential logged."
        if (-not [StringComparer]::Ordinal.Equals($message, $expected)) { throw 'Unexpected formatted method failure.' }
        $script:checks++
    }
}

$label = Join-Path (Join-Path $PSScriptRoot $canary) 'NativeServerPair.Tests.ps1'
$ast = [Management.Automation.Language.Parser]::ParseInput('throw $canary', $label, [ref]$tokens, [ref]$errors)
try {
    & ($ast.GetScriptBlock())
    throw 'Expected pair failure.'
} catch {
    $record = $_
    $code = 'source=pair; cause=powershell; lease=unknown'
    Assert-Record $record $code
    $actual = Format-NativePairFailure $record 'stores' 1 'connection-refused'
    $expected = "Native pair failed at stores; line=1; $code; exit=1; class=connection-refused. No rows, packet, SQL or credential logged."
    if (-not [StringComparer]::Ordinal.Equals($actual, $expected)) { throw 'Unexpected pair diagnostic.' }
    $script:checks++
}
foreach ($value in $canary, 'synthetic-data', "stores`n", 'STORES', "none`0", "sqlstate-23505`n", @('stores'), $null) {
    $actual = Format-NativePairFailure $record $value $canary $value
    $expected = "Native pair failed at unknown; line=1; $code; exit=0; class=unknown. No rows, packet, SQL or credential logged."
    if (-not [StringComparer]::Ordinal.Equals($actual, $expected)) { throw 'Unrecognized diagnostic input accepted.' }
    $script:checks++
}
function Assert-RetainedDiagnostic([string]$Message, [string]$Category, [string]$Stage = 'retained-service-open') {
    $failure = [Management.Automation.RuntimeException]::new($Message)
    $record = [Management.Automation.ErrorRecord]::new(
        $failure, $canary, [Management.Automation.ErrorCategory]::NotSpecified, $canary)
    $actual = Format-NativePairFailure $record $Stage 1 'unclassified'
    $expected = "Native pair failed at $Stage; line=0; source=unknown; cause=powershell; lease=unknown"
    if ($Stage -cin @('retained-service-open', 'retained-pg-complete')) { $expected += "; refusal=$Category" }
    $expected += '; exit=1; class=unclassified. No rows, packet, SQL or credential logged.'
    if ($actual.Contains($canary) -or -not [StringComparer]::Ordinal.Equals($actual, $expected)) {
        throw "Retained diagnostic check $($script:checks + 1) failed."
    }
    $script:checks++
}

$prefix = 'Audit data fixture refused: '
$pairPrefix = 'Native pair refused: '
foreach ($category in @(
    'retained-work-window', 'retained-work-window-after-status',
    'retained-work-deadline', 'retained-work-admission', 'retained-work-status-limit',
    'service-peer-actual-owner',
    'service-peer-live-stage', 'service-peer-live-reply', 'retained-pg-work-admission',
    'coordinator-lease-live', 'retained-after-work-lease', 'service-peer-exit-before-original-expiry',
    'service-peer-original-expiry-exit', 'retained-pg-ready', 'retained-pg-inventory',
    'retained-host-native-result', 'retained-host-backend-retry-restart', 'observed-client-ticket-liveness',
    'observed-client-ticket-window', 'observed-client-ticket-sequence', 'observed-client-ticket-response',
    'retained-client-dispatches', 'retained-client-controller-checks', 'retained-after-work-controller-live',
    'retained-after-work-cleanup', 'retained-pg-readback-sql', 'retained-pg-readback-parser',
    'retained-pg-role-state', 'retained-pg-cleanup', 'retained-coupled-audit-ready',
    'retained-coupled-cli-login', 'retained-coupled-probe-exit', 'retained-coupled-strict-refusal',
    'retained-coupled-audit-comparison', 'retained-coupled-comparison-report', 'retained-historical-frame',
    'retained-coupled-signed-point', 'retained-server-typed-refusal', 'retained-server-probe',
    'retained-server-host-proof', 'retained-server-signed-state', 'retained-server-refused-ports',
    'retained-postgres-outage-before-host', 'retained-audit-owned-daemon', 'retained-audit-outage-observed',
    'retained-audit-outage-before-host', 'retained-audit-restart-ready', 'retained-runtime-role-proof',
    'retained-host-own-image-removed', 'original-host-binding-fields', 'original-host-binding-drift',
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
    'service-peer-closed', 'service-peer-exit', 'service-peer-result-stage',
    'service-peer-exit-unverified',
    'external-loss-before-native-client-exit', 'controller-original-work-window',
    'controller-target-loss-observed', 'controller-active-sql-client-cancelled',
    'controller-target-late-work-refused', 'controller-host-no-late-native-work',
    'controller-host-active-sql-cancellation', 'controller-final-snapshot-requires-loss',
    'controller-parent-birth', 'inflight-native-stat', 'inflight-native-live'
)) {
    Assert-RetainedDiagnostic ($prefix + $category) $category
    Assert-RetainedDiagnostic ($pairPrefix + $category) 'unknown'
}
foreach ($category in @(
    'fixture-deadline', 'docker-operation', 'credential-canary',
    'observed-client-dispatch-count', 'observed-client-terminal-scope', 'observed-client-terminal-controller',
    'observed-client-terminal-proof', 'observed-client-status-count', 'observed-client-live-binding',
    'observed-client-live-controller', 'observed-client-no-poll', 'observed-client-no-ambient-override'
)) {
    Assert-RetainedDiagnostic ($pairPrefix + $category) $category
    Assert-RetainedDiagnostic ($prefix + $category) 'unknown'
}
Assert-RetainedDiagnostic ($prefix + 'service-peer-result-receipt' + $canary) 'unknown'
Assert-RetainedDiagnostic ($prefix + 'retained-pair-unexpected-absence' + "`n") 'unknown'
foreach ($exact in (($prefix + 'retained-work-window'), ($pairPrefix + 'docker-operation'))) {
    foreach ($message in @(
        $canary, ($canary + $exact), ($exact + $canary), $exact.ToUpperInvariant(),
        ($exact + ' '), ($exact + "`n"), ($exact + "`0"), ($exact + "`u{AD}")
    )) {
        Assert-RetainedDiagnostic $message 'unknown'
    }
    Assert-RetainedDiagnostic $exact 'unknown' 'stores'
}

$complete = 'retained-pg-complete'
Assert-RetainedDiagnostic ($prefix + 'direct-work-window') 'direct-work-window' $complete
Assert-RetainedDiagnostic ($pairPrefix + 'docker-operation') 'docker-operation' $complete
Assert-RetainedDiagnostic ($pairPrefix + 'direct-work-window') 'unknown' $complete
Assert-RetainedDiagnostic ($prefix + 'docker-operation') 'unknown' $complete
Assert-RetainedDiagnostic ($prefix + 'direct-work-window' + $canary) 'unknown' $complete
Assert-RetainedDiagnostic ($prefix + 'direct-work-window' + "`n") 'unknown' $complete
Assert-RetainedDiagnostic ($prefix + $canary) 'unknown' $complete
Assert-RetainedDiagnostic ($prefix + 'direct-work-window') 'unknown' 'retained-pg-owned-target'

# Exercise the two real throw sites without allocating a client or a store.
. (Join-Path $PSScriptRoot '../../eng/pilot/ImmuDataRoundtripPolicy.ps1')
. (Join-Path $PSScriptRoot 'NativePairFixture.ps1')
foreach ($case in @(
    @{check='Assert-ImmuData'; source='audit-policy'; label='retained-work-window'},
    @{check='Assert-ImmuData'; source='audit-policy'; label='retained-pair-unexpected-absence'},
    @{check='Assert-Pair'; source='pair-fixture'; label='docker-operation'}
)) {
    $failureRecord = $null
    try { & $case.check $false $case.label } catch { $failureRecord = $_ }
    Assert-Record $failureRecord "source=$($case.source); cause=powershell; lease=unknown"
    if (-not [StringComparer]::Ordinal.Equals((Get-RetainedServiceRefusal $failureRecord), $case.label)) {
        throw 'Thrown refusal lost its category.'
    }
    $script:checks++
}
. (Join-Path $PSScriptRoot '../../eng/pilot/historical/RetainedPostgresTarget.ps1')
$live=@{holder=@{HasExited=$false};workAdmitted=$true;workRequests=1;expiredLiveCleanup=$false;workStatusRequests=255}
Assert-RetainedWorkWindow $live 74.999
$script:checks++
foreach ($case in @(
    @{label='retained-work-window'; change=@{holder=@{HasExited=$true}}},
    @{label='retained-work-window'; change=$null},
    @{label='retained-work-deadline'; change=@{}; elapsed=75},
    @{label='retained-work-admission'; change=@{workAdmitted=$false}},
    @{label='retained-work-admission'; change=@{workRequests=0}},
    @{label='retained-work-admission'; change=@{workRequests=2}},
    @{label='retained-work-admission'; change=@{expiredLiveCleanup=$true}},
    @{label='retained-work-status-limit'; change=@{workStatusRequests=256}}
)) {
    $work=$live.Clone()
    if ($null -eq $case.change) { $work=$null }
    else { foreach ($name in $case.change.Keys) { $work[$name]=$case.change[$name] } }
    $elapsed=if ($case.ContainsKey('elapsed')) { $case.elapsed } else { 0 }
    $record=$null
    try { Assert-RetainedWorkWindow $work $elapsed } catch { $record=$_ }
    if ($null -eq $record -or (Get-RetainedServiceRefusal $record) -cne $case.label) {
        throw 'Work window refusal misclassified.'
    }
    $script:checks++
}
if ($script:checks -ne 322) { throw 'Unexpected diagnostic check count.' }
Write-Output 'PASS NativePairFailure.Tests 322'
& (Join-Path $PSScriptRoot 'NativePairReceipts.Tests.ps1')
