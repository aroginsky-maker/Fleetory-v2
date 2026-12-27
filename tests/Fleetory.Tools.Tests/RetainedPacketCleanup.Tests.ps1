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
        . (Join-Path $PSScriptRoot 'NativeAuditDataFixture.ps1')
        # Load the real cleanup path before replacing only the test creation steps.
        . (Join-Path $PSScriptRoot '../../eng/pilot/historical/RetainedAuditNamespace.ps1')
        function New-RetainedConfiguration {}
        function Enter-HistoricalCoordinatorAllocation {}
        $state = @{}
        function Register-RetainedCoordinator {}
        function Get-NativeJournalArguments { 'create-postgres' }
        function Assert-NativeJournal {}
        function New-RetainedAuditNamespace {
            if ($fault -in 'namespace','vanished') { throw 'fixture-namespace-refusal' }
            @{ Fixture = [guid]::NewGuid().ToString('D'); Stores = [Collections.Generic.List[object]]::new() }
        }
        function Get-RetainedAuditArguments {
            if ($fault -eq 'arguments') { throw 'fixture-arguments-refusal' }
            'create-audit'
        }
        function Invoke-Docker([string[]]$Arguments) {
            if ($Arguments[0] -ne 'image') {
                $calls.Add($Arguments -join ' ')
                $stdout = ''
                $stderr = ''
                $exit = 0
                switch ($Arguments[0]) {
                    'create-postgres' { $stdout = "$pgId`n" }
                    'create-audit' { throw 'fixture-reply-lost' }
                    'rm' { $callsRemoved.Value = $true; $stdout = "$pgId`n" }
                    'inspect' {
                        if ($callsRemoved.Value) {
                            $exit = 1
                            $stderr = "no such container: $pgId"
                        } else { $stdout = '{"Id":"inert"}' }
                    }
                    default { throw 'Unexpected cleanup call.' }
                }
                return @{ ExitCode = $exit; StdoutBytes = [Text.Encoding]::ASCII.GetBytes($stdout)
                    StderrBytes = [Text.Encoding]::ASCII.GetBytes($stderr) }
            }
            if ($fault -eq 'image') { throw 'fixture-image-refusal' }
            @{ Stdout = (@{ Id = 'sha256:' + ('a' * 64) } | ConvertTo-Json -Compress) }
        }
        function Open-HistoricalRecoveryCoordinator {
            if ($null -eq $auditStage) { throw 'fixture-coordinator-refusal' }
        }
        function Close-HistoricalRecoveryCoordinator {
            $meter.inflightObserver = $observer
            if ($fault -eq 'vanished') {
                # The live PG claim survives an automatic exit before cleanup starts.
                $callsRemoved.Value = $true
                $callsRemoved.Context = $context
                $callsRemoved.Store = $store
            }
            if ($fault -eq 'cleanup') {
                # A nonempty, unclaimed ID must fail the real in-process custody check.
                $store.Id = '1' * 64
            }
        }

        $kinds = 'application-postgres','signer-postgres','audit-immudb','audit-export'
        $pgId = '1' * 64
        foreach ($fault in 'base64','digest2','digest4','image','coordinator','cleanup','namespace','arguments','lost-reply','vanished') {
            $auditStage = $null
            # A prior successful attempt must not mask an unconfirmed creation.
            $script:cleanup = $true
            $calls = [Collections.Generic.List[string]]::new()
            $callsRemoved = @{ Value = $false }
            if ($fault -in 'namespace','arguments','lost-reply','vanished') {
                $auditStage = @{ Material = $null; Historical = $null; ImageContext = $null }
            }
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
                vanished { $message = 'Audit data fixture refused: retained-pair-unexpected-absence' }
                namespace { $message = 'fixture-namespace-refusal' }
                arguments { $message = 'fixture-arguments-refusal' }
                'lost-reply' { $message = 'Audit data fixture refused: retained-audit-create-unconfirmed' }
            }
            $observer = [IO.MemoryStream]::new()
            $failure = $null
            try { $null = Invoke-RetainedPostgresTarget $fixture.FullName $empty $payload $expected -AuditStage $auditStage }
            catch { $failure = $_.Exception }
            try {
                if ($null -eq $failure) { throw "Unexpected acceptance for $fault" }
                if (($fault -in @('coordinator','cleanup') -or $null -ne $auditStage) -and $observer.CanWrite) { throw "Observer still open for $fault" }
            } finally { $observer.Dispose() }
            if ($fault -eq 'base64') {
                if ($failure.GetBaseException() -isnot [FormatException]) { throw "Unexpected error for $fault" }
            } elseif ($failure.GetBaseException().Message -cne $message) { throw "Unexpected error for $fault ($($failure.GetBaseException().Message))" }
            if ($null -ne $auditStage) {
                $expectedCalls = @('create-postgres', "inspect $pgId")
                if ($fault -eq 'lost-reply') { $expectedCalls += 'create-audit' }
                $expectedCalls += "inspect $pgId"
                if ($fault -eq 'vanished') {
                    if (-not (Test-AuditDataStoreClosed $callsRemoved.Context $callsRemoved.Store)) {
                        throw 'The original vanished PG claim remained open.'
                    }
                } else {
                    $expectedCalls += "rm --force $pgId", "inspect $pgId"
                }
                if (($calls -join '|') -cne ($expectedCalls -join '|') -or
                    $script:cleanup -ne ($fault -notin 'lost-reply','vanished')) { throw "Unexpected resource cleanup for $fault" }
            }
            if ($observed.Count -ne $count) { throw "Unexpected decoded packet count for $fault" }
            foreach ($buffer in $observed) {
                if ($buffer.Length -ne 64 -or ($buffer -ne 0)) { throw "Packet still contains data after $fault" }
                $cleared++
            }
        }
        if ($cleared -ne 37) { throw 'Incomplete cleanup matrix.' }
        'RETAINED PACKET CLEANUP PASS: 10 failures, 37 decoded buffers cleared, 6 observers disposed.'
    } finally {
        $parent = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
        if ($fixture.Parent.FullName -cne $parent -or -not $fixture.Name.StartsWith('fleetory-packet-cleanup-', [StringComparison]::Ordinal)) {
            throw 'Packet cleanup fixture path mismatch.'
        }
        $fixture.Delete($true)
    }
}
