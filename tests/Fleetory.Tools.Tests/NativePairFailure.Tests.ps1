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
    if ($Stage -ceq 'retained-service-open') { $expected += "; refusal=$Category" }
    $expected += '; exit=1; class=unclassified. No rows, packet, SQL or credential logged.'
    if ($actual.Contains($canary) -or -not [StringComparer]::Ordinal.Equals($actual, $expected)) {
        throw "Retained diagnostic check $($script:checks + 1) failed."
    }
    $script:checks++
}

$prefix = 'Audit data fixture refused: '
foreach ($category in @(
        'retained-work-window',
        'retained-work-window-after-status',
        'service-peer-actual-owner',
        'service-peer-live-stage',
        'service-peer-live-reply',
        'retained-pg-work-admission',
        'coordinator-lease-live',
        'retained-after-work-lease',
        'service-peer-exit-before-original-expiry',
        'service-peer-original-expiry-exit',
        'retained-pg-ready',
        'retained-pg-inventory',
        'retained-host-native-result',
        'retained-host-backend-retry-restart'
)) {
    Assert-RetainedDiagnostic ($prefix + $category) $category
}
$exact = $prefix + 'retained-work-window'
foreach ($message in @(
    $canary, ($canary + $exact), ($exact + $canary), $exact.ToUpperInvariant(),
    ($exact + ' '), ($exact + "`n"), ($exact + "`0"), ($exact + "`u{AD}")
)) {
    Assert-RetainedDiagnostic $message 'unknown'
}
Assert-RetainedDiagnostic $exact 'unknown' 'stores'

try {
    throw $exact
} catch {
    if ((Get-RetainedServiceRefusal $_) -cne 'retained-work-window') { throw 'Thrown refusal lost its category.' }
    $script:checks++
}
if ($script:checks -ne 73) { throw 'Unexpected diagnostic check count.' }
Write-Output 'PASS NativePairFailure.Tests 73'
