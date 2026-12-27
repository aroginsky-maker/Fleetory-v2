#requires -Version 7.3
param([switch]$PassThru)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/ProviderRecoveryCredential.ps1')
foreach ($fixture in 'NativeSignerFixture','NativeAuditFixture','NativeJournalFixture',
    'NativeWorkerRuntime','NativeAuditDataFixture','NativePairExpiryCreator') {
    . (Join-Path $PSScriptRoot "$fixture.ps1")
}

function Assert-Case([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function Assert-Refusal([scriptblock]$Action, [string]$Expected, [string]$Case) {
    try {
        $null = & $Action
    } catch {
        $actual = $_.Exception.GetBaseException().Message
        if ($actual -cne $Expected) { throw "$Case expected '$Expected' but received '$actual'" }
        return
    }
    throw "Unexpected admission for $Case"
}

. (Join-Path $PSScriptRoot 'NativeStoreInspectionFixture.ps1')

function New-Reply([string]$Text, [int]$ExitCode = 0, [string]$Stderr = '') {
    return @{
        ExitCode = $ExitCode
        Stdout = $Text
        Stderr = $Stderr
        StdoutBytes = [Text.Encoding]::UTF8.GetBytes($Text)
        StderrBytes = [Text.Encoding]::UTF8.GetBytes($Stderr)
    }
}

function Invoke-Docker([string[]]$Arguments, [byte[]]$InputBytes, [int]$TimeoutSeconds, [switch]$AllowFailure) {
    $calls.Add($Arguments[0])
    Assert-Case ($null -eq $InputBytes) 'Unexpected input'
    if ($Arguments[0] -ceq 'inspect') {
        Assert-Case ($Arguments.Count -eq 2) 'Invalid inspection'
        $lookup = $Arguments[1]
        if ($live.ContainsKey($lookup)) { return New-Reply $live[$lookup] }
        Assert-Case ($AllowFailure -and $lookup -cin $names) 'Unexpected inspection target'
        if ($fault -ceq 'occupied' -and $lookup -ceq $names[1]) { return New-Reply '[{}]' }
        return New-Reply "[]`n" 1 "Error: No such object: $lookup`n"
    }
    $index = $runs.Count
    Assert-Case ($index -lt 2 -and $Arguments[0] -ceq 'run') 'Unexpected dispatch'
    $runs.Add(($Arguments -join "`0"))
    Assert-Case ($runs[$index] -ceq $profiles[$index]) "Wrong run arguments at index $index"
    $now = [DateTimeOffset]::UtcNow
    if ($index -eq 0) {
        $id = $parentId
        $record = New-NativeStoreInspection $session $id $pg $now
        if ($fault -ceq 'parent-id') { $record.Id = $childId }
        if ($fault -ceq 'missing') { return New-Reply "lost`n" }
    } else {
        $id = $childId
        $record = New-NativeStoreInspection $session $id $img $now $parentId -Untagged -ProcessId 352
        if ($useServices -and $fault -cne 'missing-tmpfs') {
            $record.HostConfig.Tmpfs['/run/fleetory-native']=$script:nativeAuditPairSecretsTmpfs
        }
        switch ($fault) {
            'mode' { $record.HostConfig.Tmpfs['/run/fleetory-native']=$script:nativeAuditPairSecretsTmpfs.Replace('0700','0755') }
            'unexpected-tmpfs' { $record.HostConfig.Tmpfs['/run/fleetory-native']=$script:nativeAuditPairSecretsTmpfs }
            'child-id' { $record.Id = $parentId }
            'same-pid' { $record.State.Pid = 351 }
            'late-start' { $record.State.StartedAt = $now.AddMinutes(1).ToString('O') }
            'early-start' { $record.State.StartedAt = $before.AddMinutes(-1).ToString('O') }
            'unlinked' { $record.HostConfig.NetworkMode = 'none' }
            'wrong-parent' { $record.HostConfig.NetworkMode = 'container:' + ('c' * 64) }
            'alias' { return New-Reply "$parentId`n" }
            'short' {
                $record.Config.Cmd[-1] = 'exec /bin/sleep 660'
                $record.Args[-1] = 'exec /bin/sleep 660'
            }
            'extra' { return New-Reply "$id`n$id`n" }
            'warning' { return New-Reply "$id`n" 0 'warning' }
        }
    }
    $live[$id] = ConvertTo-Json -InputObject @($record) -Depth 12 -Compress
    return New-Reply "$id`n"
}

$expected = [ordered]@{
    none = $null
    services = $null
    'missing-tmpfs' = 'Native signer fixture refused: audit-tmpfs'
    'unexpected-tmpfs' = 'Native signer fixture refused: audit-tmpfs'
    mode = 'Native signer fixture refused: audit-tmpfs'
    missing = 'Audit native ID reply refused.'
    extra = 'Audit native ID reply refused.'
    warning = 'Ambiguous native create response.'
    alias = 'Native signer fixture refused: expiry-ids'
    'same-pid' = 'Native signer fixture refused: expiry-pids'
    'early-start' = 'Native signer fixture refused: expiry-starts'
    'late-start' = 'Native signer fixture refused: expiry-starts'
    unlinked = 'Native signer fixture refused: audit-runtime'
    occupied = 'Native signer fixture refused: name-absence'
    short = 'Native signer fixture refused: audit-runtime'
    'parent-id' = 'Native signer fixture refused: inspection'
    'child-id' = 'Native signer fixture refused: inspection'
    'wrong-parent' = 'Native signer fixture refused: audit-runtime'
}
$pg = 'sha256:' + ('1' * 64)
$img = 'sha256:' + ('2' * 64)
$parentId = 'a' * 64
$childId = 'b' * 64
foreach ($fault in $expected.Keys) {
    $useServices = $fault -cin 'services','mode','missing-tmpfs'
    $live = @{}
    $calls = [Collections.Generic.List[string]]::new()
    $runs = [Collections.Generic.List[string]]::new()
    $session = [Guid]::NewGuid().ToString('D')
    $journal = Get-NativeJournalArguments $session
    $audit = Get-NativeAuditArguments $session $parentId -Untagged -PairImageId $img -PairSecrets:$useServices
    $names = @($journal[4], $audit[4])
    $profiles = [Array]::AsReadOnly([string[]]@(($journal -join "`0"), ($audit -join "`0")))
    $ctx = New-ExpiryCreatorContext $session $img $pg
    $before = [DateTimeOffset]::UtcNow
    if ($null -eq $expected[$fault]) {
        $result = Start-ExpiryCreator $ctx -Services:$useServices
        Assert-Case ($result.creatorPid -eq $PID -and $result.parent -ceq $parentId -and
            $result.child -ceq $childId -and $result.nonce -ceq $session -and $result.image -ceq $img -and
            $result.dbPid -eq 351 -and $result.auditPid -eq 352) 'Invalid creator reply'
        $proof = Read-ExpiryMembers $session $pg $img $parentId $childId $before -Services:$useServices
        Assert-Case ([object]::ReferenceEquals($ctx.Stores[1].Side,$ctx.Stores[0]) -and $null -eq $ctx.Stores[0].Audit) 'Store association'
        Assert-Refusal { Read-ExpiryMembers $session $pg $img $parentId $childId $before -Services:(!$useServices) } (
            'Native signer fixture refused: audit-tmpfs') 'changed profile'
        Assert-Case ($proof.dbPid -eq 351 -and $proof.auditPid -eq 352 -and
            $proof.parent -ceq $parentId -and $proof.child -ceq $childId) 'Invalid member proof'
        Assert-Refusal { Read-ExpiryMembers $session $pg $img $childId $parentId $before } (
            'Native signer fixture refused: journal-ownership') 'swapped members'
    } else {
        Assert-Refusal { Start-ExpiryCreator $ctx -Services:$useServices } $expected[$fault] $fault
    }
    $count = if ($fault -cin 'missing','occupied','parent-id') { 1 } else { 2 }
    Assert-Case ($runs.Count -eq $count) "Wrong dispatch count for $fault"
    $callCount = $calls.Count
    Assert-Refusal { Start-ExpiryCreator $ctx -Services:$useServices } 'Native signer fixture refused: expiry-create' "replay $fault"
    Assert-Case ($calls.Count -eq $callCount) "Replay reached operator for $fault"
}
$lastCount=$calls.Count
foreach ($bad in @(
    {New-ExpiryCreatorContext ([guid]::Empty.ToString('D')) $img $pg},
    {New-ExpiryCreatorContext $session $pg $pg},
    {New-ExpiryCreatorContext $session ($img + '0') $pg},
    {New-ExpiryCreatorContext $session $img 'latest'}
)){
    Assert-Refusal $bad 'Native signer fixture refused: expiry-input' 'invalid intent'
}
Assert-Case ($calls.Count -eq $lastCount) 'Malformed input reached Docker'
Write-Host "NATIVE PAIR CREATOR PASS $($expected.Count) scenarios including $($expected.Count-2) refusals and $($expected.Count) blocked replays"
if ($PassThru) { $expected }
