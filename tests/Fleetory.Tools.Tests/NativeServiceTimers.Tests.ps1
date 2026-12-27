#requires -Version 7.3
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($helper in 'NativeSignerFixture','NativeJournalFixture','NativeAuditFixture','NativePairFixture') {
    . (Join-Path $PSScriptRoot "$helper.ps1")
}

$session = [guid]::NewGuid().ToString('D')
$side = @{ Id = 'a' * 64; Role = 'postgres'; Session = $session }
$side.Audit = @{ Id = 'b' * 64; Role = 'audit'; Session = $session; Side = $side }
$state = @{ Fixture = $session; Stores = @($side, $side.Audit) }
$calls = [Collections.Generic.List[object]]::new()

function Read-PairStore($Context, $Store, $Kind) {
    Assert-Pair ([object]::ReferenceEquals($Context, $script:state) -and
        [object]::ReferenceEquals($Store, $expectedStore) -and $Kind -ceq $expectedStore.Role) 'timer-store'
    $script:checked = $true
    if ($refuse) { throw 'custody-lost' }
}

function Invoke-Docker([string[]]$Arguments, [switch]$AllowFailure) {
    Assert-Pair $checked 'timer-custody'
    $calls.Add($Arguments)
    return @{ ExitCode = 0 }
}

function Invoke-PairProbe($Context, $Database, $Mode) {
    Assert-Pair ([object]::ReferenceEquals($Context, $script:state) -and
        [object]::ReferenceEquals($Database, $script:side) -and $Mode -ceq 'audit-health') 'timer-health'
    $script:healthy = $true
}

function Assert-Arguments([string[]]$Actual, [string[]]$Expected) {
    Assert-Pair (($Actual | ConvertTo-Json -Compress -AsArray) -ceq
        ($Expected | ConvertTo-Json -Compress -AsArray)) 'timer-arguments'
}

$postgres = @('postgres','-D','/var/lib/postgresql/18/recovery','-c','listen_addresses=127.0.0.1',
    '-c','unix_socket_directories=/var/run/postgresql','-c','hba_file=/tmp/hba.conf','-c','password_encryption=scram-sha-256',
    '-c','ssl=on','-c','ssl_cert_file=/tmp/server.crt','-c','ssl_key_file=/tmp/server.key','-c','ssl_min_protocol_version=TLSv1.2',
    '-c','shared_buffers=32MB','-c','max_connections=20','-c','log_statement=none','-c','log_min_error_statement=panic')
$audit = @('/usr/sbin/immudb','--config=/tmp/immudb.toml','--dir=/data','--address=127.0.0.1','--port=3322',
    '--auth=true','--devmode=false','--web-server=true','--web-server-port=8090','--pgsql-server=false','--metrics-server=false',
    '--certificate=/tmp/server.crt','--pkey=/tmp/server.key','--clientcas=/tmp/ca.pem','--signingKey=/tmp/state.key',
    '--pidfile=/tmp/immudb.pid','--logdir=/tmp','--logfile=fixture.log','--max-active-databases=3')
$timer = @('/usr/bin/timeout','--foreground','--preserve-status')
$profiles = @(
    @{ Start = 'Start-PairPostgres'; Store = $side; Prefix = @('exec','-d',$side.Id)
       Timer = $timer + @('--signal=INT','--kill-after=15s','3200s'); Daemon = $postgres
       Run = Get-NativeJournalArguments $session }
    @{ Start = 'Start-PairAudit'; Store = $side.Audit
       Prefix = @('exec','-d','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',$side.Audit.Id)
       Timer = $timer + @('--signal=TERM','--kill-after=15s','3100s'); Daemon = $audit
       Run = Get-NativeAuditArguments $session $side.Id -PairSecrets -PairImageId ('sha256:' + 'c' * 64) }
)
foreach ($profile in $profiles) {
    $expectedStore = $profile.Store
    Assert-Arguments $profile.Run[0..2] @('run','-d','--rm')
    Assert-Arguments $profile.Run[-4,-2,-1] @('/bin/sh','-c','exec /bin/sleep 3300')
    foreach ($expiry in @($false, $true)) {
        $calls.Clear()
        $checked = $healthy = $refuse = $false
        & $profile.Start $state $side -Expiry:$expiry
        $expected = $profile.Prefix
        if ($expiry) { $expected += $profile.Timer }
        Assert-Arguments $calls[0] ($expected + $profile.Daemon)
        if ($expectedStore.Role -ceq 'postgres') {
            Assert-Pair ($calls.Count -eq 2 -and -not $healthy) 'timer-ready'
            Assert-Arguments $calls[1] @('exec',$side.Id,'pg_isready','-q','-U','postgres')
        } else {
            Assert-Pair ($calls.Count -eq 1 -and $healthy) 'timer-ready'
        }
        $calls.Clear()
        $checked = $healthy = $false
        $refuse = $true
        try {
            & $profile.Start $state $side -Expiry:$expiry
            throw 'custody-accepted'
        } catch {
            if ($_.Exception.Message -cne 'custody-lost') { throw }
        }
        Assert-Pair ($checked -and $calls.Count -eq 0 -and -not $healthy) 'timer-refusal'
    }
}
Write-Host 'Store timers passed (2 expired profiles, 2 unchanged launches, 4 custody refusals)'
