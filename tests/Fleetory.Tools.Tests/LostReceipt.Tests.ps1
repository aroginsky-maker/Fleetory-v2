#requires -Version 7.3
using namespace System.Diagnostics
using namespace System.Threading
using namespace Fleetory.Pilot

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Python
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Read-Refusal($mode) {
    $start = [ProcessStartInfo]::new()
    $start.FileName = $Python
    $start.WorkingDirectory = $PSScriptRoot
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = $true
    $start.Environment.Clear()
    foreach ($key in 'WINDIR','SystemRoot','TEMP','TMP','TMPDIR') {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($null -ne $value) { $start.Environment[$key] = $value }
    }
    $start.CreateNoWindow = $true
    foreach ($arg in @('-I','-B','-S',(Join-Path $PSScriptRoot 'lost_receipt_tests.py'),'--case',$mode)) {
        $start.ArgumentList.Add($arg)
    }
    $expected = [Text.Encoding]::ASCII.GetBytes("UNRESOLVED $mode`n")
    $output = [byte[]]::new($expected.Length + 1)
    $errorByte = [byte[]]::new(1)
    $limit = [CancellationTokenSource]::new(15000)
    $child = [Process]::new()
    $child.StartInfo = $start
    $active = $false
    try {
        $active = $child.Start()
        if (-not $active) { throw 'no child' }
        $child.StandardInput.Close()
        $stdout = $child.StandardOutput.BaseStream.ReadAtLeastAsync([Memory[byte]]::new($output),$output.Length,$false,$limit.Token)
        $stderr = $child.StandardError.BaseStream.ReadAtLeastAsync([Memory[byte]]::new($errorByte),1,$false,$limit.Token)
        $null = $child.WaitForExitAsync($limit.Token).GetAwaiter().GetResult()
        if ($child.ExitCode -ne 41 -or $stderr.AsTask().WaitAsync($limit.Token).GetAwaiter().GetResult() -ne 0 -or
            $stdout.AsTask().WaitAsync($limit.Token).GetAwaiter().GetResult() -ne $expected.Length -or
            [Convert]::ToHexString($output,0,$expected.Length) -cne [Convert]::ToHexString($expected)) {
            throw 'invalid refusal'
        }
    } finally {
        try {
            if ($active -and -not $child.HasExited) {
                $child.Kill($true)
                if (-not $child.WaitForExit(3000)) { throw 'child not reaped' }
            }
        } finally {
            $child.Dispose()
            $limit.Dispose()
        }
    }
}

function Assert-Refused([scriptblock]$action, $reason) {
    try { $null = & $action }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($reason -eq 'duplicate') {
            if ($failure -is [ArgumentException]) { return }
        } elseif ($failure -is [InvalidOperationException] -and
            $failure.Message -ceq "Audit container live custody refused: $reason.") { return }
        throw 'wrong refusal'
    }
    throw 'unexpected success'
}

& (Join-Path $PSScriptRoot 'HistoricalCreateFrames.Tests.ps1')

$phase = 'load'
try {
    if (-not [IO.Path]::IsPathFullyQualified($Python) -or -not [IO.File]::Exists($Python)) {
        throw 'Expected an absolute path to a Python executable.'
    }
    . "$PSScriptRoot/../../eng/pilot/AuditDataResourceOwnership.ps1"
    $counts = @{Calls=0; Reports=0}
    $passed = 0
    foreach ($mode in 'empty','partial','chunk','exit','stderr','trailing','warning','bad-id') {
        $session = [guid]::NewGuid()
        $store = @{Id=$null; Session=$session.ToString(); Name='fleetory-immu-store-'+$session.ToString('N')
                   Started=[DateTimeOffset]::UtcNow; Role='target'}
        $ctx = @{Stores=@($store); Fixture='synthetic'; ImageName='synthetic'; ImageId='sha256:'+('d'*64); LifetimeSeconds=660}
        $client = [object]::new()
        $phase = 'attempt'
        $operation = [Func[Tuple[int,byte[],byte[]]]]{
            $counts.Calls++
            Read-Refusal $mode
            $counts.Reports++
            throw [InvalidOperationException]::new('unresolved create')
        }
        try {
            $null = [AuditContainerCustody]::Create($ctx,$store,$client,$operation)
            throw 'unexpected success'
        } catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -isnot [InvalidOperationException] -or $failure.Message -cne 'unresolved create') {
                throw 'create failed'
            }
        }
        $phase = 'unknown'
        if ($null -ne $store.Id -or [AuditContainerCustody]::Closed($ctx,$store,$client)) { throw 'state' }
        $phase = 'replay'
        Assert-Refused { [AuditContainerCustody]::Create($ctx,$store,$client,$operation) } duplicate
        $phase = 'refusals'
        Assert-Refused { [AuditContainerCustody]::Id($ctx,$store,$client) } outcome
        Assert-Refused { [AuditContainerCustody]::ConfirmRemoval($ctx,$store,$client,$operation) } outcome
        Assert-Refused { [AuditContainerCustody]::Absent($ctx,$store,$client) } outcome
        Assert-Refused { [AuditContainerCustody]::Inspect($ctx,$store,$client,$operation) } outcome
        Assert-Refused { [AuditContainerCustody]::Remove($ctx,$store,$client,$operation) } outcome
        Assert-Refused { [AuditContainerCustody]::Closed($ctx,$store,[object]::new()) } client-identity
        $store.Id = 'c' * 64
        Assert-Refused { [AuditContainerCustody]::Id($ctx,$store,$client) } store-id
        $store.Id = $null
        if ([AuditContainerCustody]::Closed($ctx,$store,$client)) { throw 'false closure' }
        $passed++
        if ($counts.Calls -ne $passed -or $counts.Reports -ne $passed) { throw 'counts' }
    }
    if ($passed -ne 8) { throw 'count' }
    Write-Output 'GENERATED LOST RECEIPT PASS 8 unresolved attempts, 8 replay refusals, 0 adopted IDs, 0 removals'
} catch {
    "UNRESOLVED checks failed $phase"
    exit 1
}
