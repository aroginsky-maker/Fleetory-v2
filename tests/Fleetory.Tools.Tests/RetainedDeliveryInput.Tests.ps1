#requires -Version 7.3
# Synthetic input only. Exercise the real dispatch path up to the inert process boundary.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$pilot = Join-Path $PSScriptRoot '../../eng/pilot'
foreach ($name in 'ImmuDataRoundtripPolicy', 'PgDataRoundtripPolicy', 'historical/RetainedConfiguration',
    'historical/RetainedInFlightSql', 'AuditDataResourceOwnership', 'historical/RetainedNativeClient') {
    . (Join-Path $pilot "$name.ps1")
}
. (Join-Path $PSScriptRoot 'RetainedDispatchFixture.ps1')

function Assert-Pair([bool]$Condition, [string]$Category) {
    if (-not $Condition) { throw $Category }
}

function Resolve-RetainedDockerPath { return $inert }

function Invoke-NativeBytes($Executable, $Arguments, [byte[]]$InputBytes, $TimeoutSeconds, [scriptblock]$ObserveProcess,
    [switch]$DockerClientEnvironment, $ExecutableLease) {
    $trace.calls++
    $trace.sent = $InputBytes
    Assert-Pair (-not [object]::ReferenceEquals($InputBytes, $Wire)) 'shared packet'
    Assert-Pair ($Executable -ceq $inert -and $TimeoutSeconds -eq 15 -and $DockerClientEnvironment) 'inert sink only'
    $ExecutableLease.ValidateRequest($inert)
    Assert-Pair ($InputBytes.Length -eq $Packet.Length -and
        (Get-ImmuDataHash $InputBytes) -ceq (Get-ImmuDataHash $Packet)) 'wrong body'
    $null = & $ObserveProcess
    return @{ ExitCode = 0; Stdout = 'ok'; Stderr = '' }
}

function Assert-DeliveryRefusal([byte[]]$Body, [string]$Expected, [string[]]$Command = $Vector) {
    $reason = ''
    try {
        $null = Invoke-Docker $Command $Body @options
    } catch {
        $reason = $_.Exception.GetBaseException().Message
    }
    Assert-Pair ($reason -cmatch $Expected -and $trace.calls -eq 0 -and
        -not $state.ContainsKey('DockerExecutableLease')) 'unexpected delivery outcome'
}

function Test-IsolatedDelivery([string]$Role, [string[]]$Vector, [byte[]]$Packet, [byte[]]$Wire, [string]$Trial,
    [string[]]$Replacement = $null, [string]$Destination = $Role) {
    $state = @{ Fixture = [guid]::NewGuid().ToString('D'); Canaries = @() }
    $trace = @{ calls = 0 }
    $observer = { Confirm-DispatchFixture $state $pair -Observation }
    try {
        Initialize-RetainedDockerClient $state $executable
        $admitted = $raw.Clone()
        if ($Trial -ceq 'unbound') { $admitted = $null }
        $pair = New-DispatchFixture $state $pg $audit @{} -Callback $observer -Packets $admitted -Configuration $configuration
        Assert-Pair (-not $pair.work.ContainsKey('bodies') -and -not $pair.work.ContainsKey('intent')) 'published input policy'
        if ($Vector -ccontains '--data-only') {
            $Vector = $Vector.Clone()
            $Vector[3] = 'PGAPPNAME=fleetory-restore-' + $pair.scope.Coordinator
        }
        $options = @{
            WorkBinding = $pair.scope
            WorkRole = $Role
            WorkContext = $pair.work
            ObserveProcess = $observer
            TimeoutSeconds = 15
        }
        Confirm-DispatchFixture $state $pair
        # Validate the original body before substituting the late input.
        Assert-RetainedObservedWorkArguments $Vector -ExpectedIdentifier $pair.scope[$Role] -ExpectedRole $Role `
            -Dispatch $pair.scope -TimeoutSeconds 15 -InputBytes $Packet
        Assert-RetainedRestoreInput $Vector $Packet $pins
        Assert-RetainedConfigurationInput $Role $Vector $Packet $configuration
        $original = $Vector.Clone()
        if ($Trial -cne 'direct') { Set-RetainedDeliveryIntent $state $pair.scope $Role $Vector }

        if ($Trial -ceq 'good') {
            $digest = Get-ImmuDataHash $Wire
            $null = Invoke-Docker $Vector $Wire @options
            Assert-Pair ((Get-ImmuDataHash $Wire) -ceq $digest -and
                [Linq.Enumerable]::SequenceEqual[byte]($trace.sent, [byte[]]::new($Wire.Length))) 'delivery cleanup'
            Assert-Pair ($trace.calls -eq 1 -and $state.ContainsKey('DockerExecutableLease')) 'inert delivery'
            $proof = $null
            $null = Close-RetainedDispatch $state $pair.scope ([ref]$proof)
            Assert-Pair ($proof.projectionBound -and $proof.dispatches -eq 1 -and $proof.workConfirmations -eq 2 -and
                $proof.observerConfirmations -eq 1 -and $proof.resourceChecks -eq 2) 'delivery proof'
        } else {
            $expected = if ($null -ne $Wire -and $Wire.Length -eq $Packet.Length) { 'observed-client-input-bytes\z' } else { 'observed-client-input-length\z' }
            $command = $Vector
            if ($Trial -ceq 'direct') { $expected = 'observed-client-input-intent\z' }
            if ($Trial -ceq 'unbound') { $expected = 'observed-client-input-key\z' }
            if ($Trial -ceq 'swap') {
                $expected = 'observed-client-input-intent\z'
                $options.WorkRole = $Destination
                if ($Vector.Length -eq $Replacement.Length) {
                    # Also try replacing the descriptor in place after registration.
                    $Replacement.CopyTo($Vector, 0)
                } else { $command = $Replacement }
            }
            if ($Trial -ceq 'clone') {
                $options.WorkContext = $pair.work.Clone()
                $expected = 'observed-client-live-controller\z'
            }
            if ($Trial -ceq 'twice') {
                $reason = ''
                try { Set-RetainedDeliveryIntent $state $pair.scope $Role $Vector }
                catch { $reason = $_.Exception.GetBaseException().Message }
                Assert-Pair ($reason -ceq 'observed-client-input-scope') 'replacement registration accepted'
            } else {
                Assert-DeliveryRefusal $Wire $expected $command
            }
            $options.WorkRole = $Role
            $options.WorkContext = $pair.work
            Assert-DeliveryRefusal $Packet 'observed-client-closed\z' $original
            $stats.replay++
        }
        $stats[$Trial]++
    } catch {
        throw "delivery case failed ($Role, $Trial, line $($_.InvocationInfo.ScriptLineNumber))"
    } finally {
        Close-RetainedDockerClient $state
    }
}

function Test-LateBody([string]$Role, [string[]]$Vector, [byte[]]$Packet, [byte[]]$Foreign, [string]$Group) {
    Test-IsolatedDelivery $Role $Vector $Packet $Packet good
    Test-IsolatedDelivery $Role $Vector $Packet $Packet clone
    Test-IsolatedDelivery $Role $Vector $Packet $Packet direct
    $changed = $Packet.Clone()
    $changed[-1] = $changed[-1] -bxor 1
    foreach ($bad in @($changed, $Foreign, ([byte[]]($Packet + [byte]10)))) {
        Test-IsolatedDelivery $Role $Vector $Packet $bad reject
    }
    $stats[$Group]++
}

$stats = @{ pgRestore = 0; auditArchive = 0; configPostgres = 0; configAudit = 0; login = 0
    good = 0; reject = 0; clone = 0; direct = 0; swap = 0; unbound = 0; twice = 0; replay = 0 }
$cleaning = $false
$watch = [Diagnostics.Stopwatch]::StartNew()
$pg = 'a'*64
$audit = 'b'*64
$nonce = [Guid]::NewGuid().ToString('D')
$scope = @{postgres = $pg; audit = $audit}
$raw = @{}
$pinMap = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($name in 'application-postgres', 'signer-postgres', 'audit-immudb') {
    $header = if ($name -ceq 'audit-immudb') {'IMMUBACKUP'} else {'PGDMP'}
    $raw[$name] = [Text.Encoding]::ASCII.GetBytes(($header + 'fixture-only-' + $name).PadRight(96, '!'))
    $pinMap.Add($name, (Get-ImmuDataHash $raw[$name]))
}
$pins = [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($pinMap)
$values = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($leaf in 'ca.pem', 'server.crt', 'server.key', 'hba.conf') {
    $values.Add(('postgres:/tmp/' + $leaf), ('test-pg-' + $leaf))
}
foreach ($leaf in 'ca.pem', 'server.crt', 'server.key', 'client.crt', 'client.key', 'state.key', 'immudb.toml', 'cli.toml') {
    $values.Add(('audit:/tmp/' + $leaf), ('test-au-' + $leaf))
}
foreach ($leaf in 'infrastructure-ca', 'audit-immudb-password', 'fleetory-postgresql', 'fleetory-signer-postgresql', 'agent-gateway-root-ca', 'agent-gateway-server-cert', 'agent-gateway-server-key',
    'admin-gateway-root-ca', 'admin-gateway-server-cert', 'admin-gateway-server-key') {
    $values.Add(('audit:/run/fleetory-native/server/' + $leaf), ('generated-only-' + $leaf))
}
$values.Add('credential:audit/admin', 'sample-text-only')
$configuration = @{Values = [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($values)}
$root = [IO.Directory]::CreateTempSubdirectory('fleetory-input-test-').FullName
$inert = Join-Path $root 'inert.bin'
try {
    [IO.File]::WriteAllBytes($inert, [byte[]](0, 7, 42))
    $executable = @{path = $inert; bytes = [long]3;sha256 = (Get-FileHash -LiteralPath $inert).Hash.ToLowerInvariant()}
    $common = @('--exit-on-error', '--single-transaction', '--no-password')
    $pgApp = $common + @('--role=fleetory_migrator', '--username=postgres', '--dbname=fleetory')
    $pgSigner = $common + @('--role=fleetory_signer_owner', '--username=postgres', '--dbname=fleetory_signer')
    $prefix = @('exec', '-i', $pg, 'pg_restore')
    $data = @('exec', '-i', '-e', ('PGAPPNAME=fleetory-restore-' + $nonce), $pg, 'pg_restore', '--data-only')
    Test-LateBody postgres ($prefix + $pgApp) $raw['application-postgres'] $raw['signer-postgres'] pgRestore
    Test-LateBody postgres ($prefix + $pgSigner) $raw['signer-postgres'] $raw['application-postgres'] pgRestore
    Test-LateBody postgres ($prefix + @('--section=pre-data') + $pgApp) $raw['application-postgres'] $raw['signer-postgres'] pgRestore
    Test-LateBody postgres ($data + $pgApp) $raw['application-postgres'] $raw['signer-postgres'] pgRestore
    foreach ($verb in 'verify', 'restore') {
        $v = Get-ImmuDataCliArguments $audit $verb
        Assert-ImmuData ($v -ccontains 'hot-restore') 'audit archive arguments'
        Test-LateBody audit $v $raw['audit-immudb'] ([Text.Encoding]::ASCII.GetBytes('IMMUBACKUP'.PadRight(96, 'x'))) auditArchive
    }
    $login = [Text.Encoding]::UTF8.GetBytes($values['credential:audit/admin'])
    Test-LateBody audit (Get-ImmuDataCliArguments $audit login) $login ([byte[]](17, 19)) login
    foreach ($key in $values.Keys) {
        if ($key -ceq 'credential:audit/admin') {continue}
        $role, $path = $key.Split(':', 2)
        $v = @('exec', '-i', $scope[$role], '/bin/sh', '-c', 'set -eu; umask 077; test ! -L "$1"; cat > "$1"; stat -c %a:%u:%h "$1"; sha256sum "$1"', 'fixture', $path)
        $otherRole = if ($role -ceq 'audit') {'postgres'} else {'audit'}
        $payload = [Text.Encoding]::UTF8.GetBytes($values[$key])
        Test-LateBody $role $v $payload ([Text.Encoding]::UTF8.GetBytes($values[$otherRole + ':/tmp/ca.pem'])) ('config' + $role)
    }
    $app = $raw['application-postgres']
    $archive = $raw['audit-immudb']
    $restore = $prefix + $pgApp
    Test-IsolatedDelivery postgres $restore $app $app unbound
    Test-IsolatedDelivery postgres $restore $app $app twice
    Test-IsolatedDelivery postgres $restore $app $app swap ($prefix + @('--section=pre-data') + $pgApp)
    Test-IsolatedDelivery postgres $restore $app $null swap @('exec', $pg, 'pg_isready', '-q', '-U', 'postgres')
    Test-IsolatedDelivery audit (Get-ImmuDataCliArguments $audit verify) $archive $archive swap (Get-ImmuDataCliArguments $audit restore)
    Test-IsolatedDelivery audit (Get-ImmuDataCliArguments $audit restore) $archive $archive swap (Get-ImmuDataCliArguments $audit verify)
    Test-IsolatedDelivery postgres $restore.Clone() $app $raw['signer-postgres'] swap ($prefix + $pgSigner)
    Test-IsolatedDelivery postgres $restore $app $login swap (Get-ImmuDataCliArguments $audit login) audit
    Assert-Pair ($stats.pgRestore -eq 4 -and $stats.auditArchive -eq 2 -and $stats.login -eq 1 -and
        $stats.configPostgres -eq 4 -and $stats.configAudit -eq 18) 'delivery profiles'
    Assert-Pair ($stats.good -eq 29 -and $stats.reject -eq 87 -and $stats.clone -eq 29 -and $stats.direct -eq 29 -and
        $stats.swap -eq 6 -and $stats.unbound -eq 1 -and $stats.twice -eq 1 -and $stats.replay -eq 153) 'delivery counts'
} finally {
    $owned = [IO.DirectoryInfo]::new($root)
    Assert-Pair ($owned.Parent.FullName -ceq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -and
        $owned.Name.StartsWith('fleetory-input-test-', [StringComparison]::Ordinal) -and
        -not ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ownership'
    [IO.File]::Delete($inert)
    $owned.Delete($false)
}
Write-Output 'RETAINED DELIVERY INPUT PASS: 29 controls, 87 body refusals, 29 clones, 29 missing intents, 6 command swaps, 2 policy refusals, 153 replay refusals.'
