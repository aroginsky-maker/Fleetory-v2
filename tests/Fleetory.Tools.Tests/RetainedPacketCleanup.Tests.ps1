#requires -Version 7.3
& {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot '../../eng/pilot/AuditDataResourceOwnership.ps1')
    $script:nativeJournalImage = 'synthetic:inert'
    $cleared = 0
    . (Join-Path $PSScriptRoot '../../eng/pilot/historical/RetainedPostgresTarget.ps1')
    $fixture = [IO.Directory]::CreateTempSubdirectory('fleetory-packet-cleanup-')
    try {
        $pilot = [IO.Directory]::CreateDirectory((Join-Path $fixture.FullName 'eng/pilot'))
        $historical = [IO.Directory]::CreateDirectory((Join-Path $pilot.FullName 'historical'))
        $tests = [IO.Directory]::CreateDirectory((Join-Path $fixture.FullName 'tests/Fleetory.Tools.Tests'))
        foreach ($name in 'HistoricalAuditInputPins','HistoricalRecoveryCoordinator','HistoricalRecoveryInFlight') {
            [IO.File]::WriteAllText((Join-Path $pilot.FullName "$name.ps1"), '')
        }
        foreach ($name in 'AuditNamespace','CoupledAudit','ServerStage','Configuration','InFlightSql','InFlightRestore') {
            [IO.File]::WriteAllText((Join-Path $historical.FullName "Retained$name.ps1"), '')
        }
        $empty = Join-Path $tests.FullName 'NativeAuditDataFixture.ps1'
        [IO.File]::WriteAllText($empty, '')

        function Get-ImmuDataHash([byte[]]$Packet) {
            # Keep the original reference, including the packet whose digest will fail.
            if ($Packet.Length -eq 64 -and $Packet[0] -eq 0xA7) { $observed.Add($Packet) }
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Packet)).ToLowerInvariant()
        }
        function Assert-ImmuData([bool]$Condition, [string]$Category) {
            if (-not $Condition) { throw "Audit data fixture refused: $Category" }
        }
        function Get-HistoricalInputFileHash($Path,$Limit){
            if($Path -cne $empty -or $Limit -ne 67108864){throw 'Unexpected comparison runtime.'}
            return @{sha256=Get-ImmuDataHash ([byte[]]::new(0))}
        }
        function Get-HistoricalComparisonPins { 'fixture' }
        function Get-StandaloneDirectPins($Root, $Comparison) {
            if ($Root -cne $fixture.FullName -or $Comparison -cne 'fixture') { throw 'Unexpected standalone context.' }
            'fixture-direct'
        }
        function Assert-PgDataPacket {}
        function New-RetainedDeliveryPolicy { @{} }
        function Invoke-Docker {
            if ($fault -eq 'image') { throw 'fixture-image-refusal' }
            @{ Stdout = (@{ Id = 'sha256:' + ('a' * 64) } | ConvertTo-Json -Compress) }
        }
        function Open-HistoricalRecoveryCoordinator { throw 'fixture-coordinator-refusal' }
        function Close-HistoricalRecoveryCoordinator {
            $meter.inflightObserver = $observer
            if ($fault -eq 'cleanup') {
                # A nonempty, unclaimed ID must fail the real in-process custody check.
                $store.Id = '1' * 64
            }
        }

        $kinds = 'application-postgres','signer-postgres','audit-immudb','audit-export'
        foreach ($fault in 'base64','digest2','digest4','image','coordinator','cleanup') {
            $observed = [Collections.Generic.List[byte[]]]::new()
            $packets = @{}
            $pins = @{}
            foreach ($kind in $kinds) {
                $marker = [byte[]]::new(64)
                [Array]::Fill[byte]($marker, 0xA7)
                $marker[1] = $packets.Count + 1
                $packets[$kind] = [Convert]::ToBase64String($marker)
                $pins[$kind] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($marker)).ToLowerInvariant()
            }
            $payload = @{
                schema = 'fleetory.retained-service-private-payload.v1'
                executionAuthorized = $false
                packets = $packets
                packetSha256 = $pins.Clone()
                capture = @{
                    verifiedArtifacts = 4
                    frozenBytes = $true
                    executionAuthorized = $false
                    fullSystemRecoveryVerified = $false
                    artifactPins = $pins
                }
            }
            $expected = @{ fleetory = @{ inventory = @{ audit = @{ snapshotSha256 = $pins[$kinds[3]] } } } }
            $count = 4
            $message = 'Audit data fixture refused: retained-pg-private-packet-pin'
            switch ($fault) {
                base64 { $packets[$kinds[3]] = '!'; $count = 3 }
                digest2 { $payload.packetSha256[$kinds[1]] = '0' * 64; $count = 2 }
                digest4 { $payload.packetSha256[$kinds[3]] = '0' * 64 }
                image { $message = 'fixture-image-refusal' }
                coordinator { $message = 'fixture-coordinator-refusal' }
                cleanup { $message = 'Audit container live custody refused: unclaimed-store.' }
            }
            $observer = [IO.MemoryStream]::new()
            $failure = $null
            try { $null = Invoke-RetainedPostgresTarget $fixture.FullName $empty $payload $expected }
            catch { $failure = $_.Exception }
            try {
                if ($null -eq $failure) { throw "Unexpected acceptance for $fault" }
                if ($fault -in @('coordinator','cleanup') -and $observer.CanWrite) { throw "Observer still open for $fault" }
            } finally { $observer.Dispose() }
            if ($fault -eq 'base64') {
                if ($failure.GetBaseException() -isnot [FormatException]) { throw "Unexpected error for $fault" }
            } elseif ($failure.GetBaseException().Message -cne $message) { throw "Unexpected error for $fault ($($failure.GetBaseException().Message))" }
            if ($observed.Count -ne $count) { throw "Unexpected decoded packet count for $fault" }
            foreach ($buffer in $observed) {
                if ($buffer.Length -ne 64 -or ($buffer -ne 0)) { throw "Packet still contains data after $fault" }
                $cleared++
            }
        }
        if ($cleared -ne 21) { throw 'Incomplete cleanup matrix.' }
        'RETAINED PACKET CLEANUP PASS: 6 failures, 21 decoded buffers cleared, 2 observers disposed.'
    } finally {
        $parent = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
        if ($fixture.Parent.FullName -cne $parent -or -not $fixture.Name.StartsWith('fleetory-packet-cleanup-', [StringComparison]::Ordinal)) {
            throw 'Packet cleanup fixture path mismatch.'
        }
        $fixture.Delete($true)
    }
}
