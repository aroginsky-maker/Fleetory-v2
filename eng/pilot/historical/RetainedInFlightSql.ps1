#requires -Version 7.3
# Private functions run in the live retained owner's scope. No serialized process/resource claim is accepted.
function New-RetainedDispatchBinding([string]$Postgres,[string]$Audit,[string]$CoordinatorNonce,[string]$CaptureNonce){
    Assert-ImmuData ($Postgres -cmatch '^[a-f0-9]{64}\z' -and ($Audit.Length -eq 0 -or
        ($Audit -cmatch '^[a-f0-9]{64}\z' -and $Postgres -cne $Audit))) 'observed-client-ids'
    foreach($value in $CoordinatorNonce,$CaptureNonce){
        Assert-ImmuData ($value -cmatch '^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}\z' -and
            $value -cne [Guid]::Empty.ToString('D')) 'observed-client-nonce'
    }
    Assert-ImmuData ($CoordinatorNonce -cne $CaptureNonce) 'observed-client-distinct-nonces'
    $record=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $record.Add('postgres',$Postgres)
    $record.Add('audit',$Audit)
    $record.Add('Coordinator',$CoordinatorNonce)
    $record.Add('Capture',$CaptureNonce)
    return [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($record)
}
function Test-RetainedVector([string[]]$Vector,$Catalog){
    foreach($candidate in $Catalog){
        if([Linq.Enumerable]::SequenceEqual[string]($Vector,[string[]]$candidate,[StringComparer]::Ordinal)){return $true}
    }
    return $false
}
function Assert-RetainedProbeFixture([byte[]]$Packet,[string]$Capture){
    $document=$null
    $valid=$false
    try{
        $document=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($Packet))
        $seen=0
        foreach($item in $document.RootElement.EnumerateObject()){
            if([StringComparer]::OrdinalIgnoreCase.Equals($item.Name,'fixture')){
                $seen++
                $valid=[StringComparer]::Ordinal.Equals($item.Name,'fixture') -and [StringComparer]::Ordinal.Equals($item.Value.GetString(),$Capture)
            }
        }
        $valid=$valid -and $seen -eq 1
    }catch{$valid=$false}finally{if($null -ne $document){$document.Dispose()}}
    Assert-ImmuData $valid 'observed-client-probe-fixture'
}
function Get-RetainedDelaySql([string]$Marker){
    return 'SELECT pg_sleep(10) /* '+$Marker+' */;'
}
# The catalog has already checked the tails and the full immudb, CLI and probe prefixes.
# The catalog lives only for this coordinator allocation. Do not serialize password packet commitments.
function Get-RetainedSqlPin([string]$Database,[byte[]]$Packet){
    return $Database+'|'+$Packet.Length+'|'+(Get-ImmuDataHash $Packet)
}
function New-RetainedSqlPolicy([string]$Coordinator,[string]$Flow,$RuntimeValues){
    $policy=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $policy.Add('roles','postgres|396|6d2aa488b9345c4319eb84edc3e9eeeb4f0519de7bb4472bcec012bebd529e7a')
    $policy.Add('create-fleetory','postgres|147|4020bb26d5e0b8433e6f81a86a252c932efc0c7735f920efa693ac62338ca25a')
    $policy.Add('create-fleetory_signer','postgres|172|8b110bd92df68e543cbff803ce01d28f510f62c71f553e5b2246ff651c09fae0')
    # stdout from the pinned Python worker includes the print terminator. Match only the host representation.
    if($IsWindows){
        $policy.Add('inventory-fleetory','fleetory|50247|d9d38dbe3dd20c585fd37537c8e1bee7d2343ac6b6a8771e973b7c7423033509')
        $policy.Add('inventory-fleetory_signer','fleetory_signer|17277|5da4b62d2d7d8a98f9fc82337295c11994d01457a816b6f05b5044583b568df0')
    }else{
        Assert-ImmuData $IsLinux 'observed-client-sql-platform'
        $policy.Add('inventory-fleetory','fleetory|50180|d26e558edfb6b650ea541c9999783cba1c635482b6735e5b1fbad2a3a31a97ff')
        $policy.Add('inventory-fleetory_signer','fleetory_signer|17250|16ae5a1a8c3ef1e21eed1761bd53ce0e24c33306f742dc83ccb48aff24d49154')
    }
    if($null -ne $RuntimeValues){
        Assert-ImmuData ($RuntimeValues -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]]) 'observed-client-sql-config'
        foreach($runtime in 'fleetory_server','fleetory_signer'){
            $value=$RuntimeValues['credential:postgres/'+$runtime]
            Assert-ImmuData ($value -cmatch '^[a-f0-9]{64}\z') 'observed-client-sql-slot'
            $bytes=[Text.Encoding]::ASCII.GetBytes("ALTER ROLE "+$runtime+" PASSWORD '"+$value+"';")
            try{$policy.Add(('password-'+$runtime),(Get-RetainedSqlPin postgres $bytes))}
            finally{[Array]::Clear($bytes,0,$bytes.Length)}
        }
        $policy.Add('scram','postgres|137|8a0d5774bb21b4067dfd8cf340d42963ead6b2e9f4aca126c4ca045d08af503f')
    }
    if($Flow -ceq 'inflight-restore-exit'){
        $query=Get-RetainedLockCheck $Coordinator
        $policy.Add('restore-check',(Get-RetainedSqlPin fleetory ([Text.Encoding]::ASCII.GetBytes($query))))
    }
    return [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($policy)
}
function Assert-RetainedSqlPacket([string[]]$Vector,[byte[]]$Packet,[string]$Purpose,$Policy){
    # The exact argv check has already separated detached lock, active SQL and non-psql programs.
    if($Vector -cnotcontains 'PGCLIENTENCODING=UTF8'){
        Assert-ImmuData ($Purpose.Length -eq 0) 'observed-client-sql-extra-purpose'
        return
    }
    Assert-ImmuData ($Vector.Length -eq 13 -and $Vector[5] -ceq 'psql' -and $Vector[10] -ceq 'postgres' -and
        $Policy -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]] -and
        $Policy.ContainsKey($Purpose) -and $null -ne $Packet -and $Packet.Length -gt 0 -and $Packet.Length -le 50247) 'observed-client-sql-purpose'
    $pin=Get-RetainedSqlPin $Vector[-1] $Packet
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($Policy[$Purpose],$pin)) 'observed-client-sql-packet'
}
function Assert-RetainedWorkInput([string[]]$Vector,[int]$Position,$Dispatch,[byte[]]$Packet){
    $coordinatorNonce=$Dispatch.Coordinator
    $program=$Vector[$Position]
    $flags=@()
    $hasInput=$false
    switch -CaseSensitive ($program) {
        'postgres' {$flags=@('-d')}
        'psql' {
            if($Vector[-2] -ceq '-c'){
                $flags=@('-d','-e',('PGAPPNAME=fleetory-restore-lock-'+$coordinatorNonce))
            }else{
                $hasInput=$true
                $var='PGCLIENTENCODING=UTF8'
                Assert-ImmuData ($Vector[$Position+2] -ceq '-v') 'observed-client-sql-strict'
                if($Position -eq 5 -and $Vector[3].StartsWith('PGAPPNAME=',[StringComparison]::Ordinal)){
                    $marker='fleetory-inflight-'+$coordinatorNonce
                    $var='PGAPPNAME='+$marker
                    $bytes=[Text.Encoding]::UTF8.GetBytes((Get-RetainedDelaySql $marker))
                    Assert-ImmuData ($Vector[-1] -ceq 'postgres' -and $null -ne $Packet -and
                        [Linq.Enumerable]::SequenceEqual[byte]($Packet,$bytes)) 'observed-client-sql-marker'
                }
                $flags=@('-i','-e',$var)
            }
        }
        'pg_restore' {
            $hasInput=$true
            $flags=@('-i')
            if($Vector[$Position+1] -ceq '--data-only'){$flags+=@('-e',('PGAPPNAME=fleetory-restore-'+$coordinatorNonce))}
        }
        '/bin/sh' {$flags=@('-i');$hasInput=$true}
        '/usr/local/bin/immuadmin' {
            $flags=$null
            $hasInput=$true
            Assert-ImmuData (-not ($Vector -ccontains 'hot-backup')) 'observed-client-no-backup'
        }
        '/usr/sbin/immudb' {$flags=$null}
        'dotnet' {
            $flags=$null
            $mode=$Vector[9]
            $hasInput=$mode -cnotin @('audit-health','retained-runtime')
            if($mode -cin @('audit-expectations','audit-history-expectations')){
                Assert-ImmuData ($null -ne $Packet -and $Packet.Length -gt 0 -and $Vector[10] -ceq (Get-ImmuDataHash $Packet) -and
                    $Vector[11] -ceq $Dispatch.Capture) 'observed-client-snapshot'
            }elseif($hasInput){Assert-RetainedProbeFixture $Packet $Dispatch.Capture}
        }
        default {
            Assert-ImmuData ($program -cin @('sha256sum','initdb','pg_isready','pg_ctl','/bin/cat','/bin/kill','/bin/mkdir')) 'observed-client-input-purpose'
        }
    }
    Assert-ImmuData (($hasInput -and $null -ne $Packet -and $Packet.Length -gt 0) -or (-not $hasInput -and $null -eq $Packet)) 'observed-client-input'
    if($null -ne $flags){
        Assert-ImmuData ($Position -eq 2+$flags.Length) 'observed-client-prefix'
        for($i=0;$i -lt $flags.Length;$i++){
            Assert-ImmuData ([StringComparer]::Ordinal.Equals($flags[$i],$Vector[1+$i])) 'observed-client-flags'
        }
    }
}
function Assert-RetainedObservedWorkArguments([string[]]$Arguments,[string]$ExpectedIdentifier='',[ValidateSet('','postgres','audit')][string]$ExpectedRole='',
    $ProbePlan=$null,[byte[]]$InputBytes=$null,[int]$ProbeChecks=0,$Dispatch=$null,[int]$TimeoutSeconds=0){
    Assert-ImmuData ($null -ne $Arguments -and $Arguments.Count -ge 3 -and $Arguments[0] -ceq 'exec') 'observed-client-exec-only'
    if($null -ne $Dispatch){
        Assert-ImmuData ($Dispatch -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]] -and $TimeoutSeconds -eq 15 -and
            $ExpectedRole -cin @('postgres','audit') -and $ExpectedIdentifier.Length -eq 64 -and
            [StringComparer]::Ordinal.Equals($Dispatch[$ExpectedRole],$ExpectedIdentifier)) 'observed-client-dispatch'
        foreach($item in $Arguments){Assert-ImmuData ($item -cmatch '^[ -~]+\z') 'observed-client-text'}
    }
    $index=1;$environments=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while($index -lt $Arguments.Count -and $Arguments[$index].StartsWith('-',[StringComparison]::Ordinal)){
        $option=$Arguments[$index];$index++
        if($option -ceq '-e'){
            Assert-ImmuData ($index -lt $Arguments.Count -and $Arguments[$index] -cmatch '^[A-Z][A-Z0-9_]*=[^\x00\r\n]{0,4096}\z') 'observed-client-environment-shape'
            $pair=$Arguments[$index].Split('=',2);$key=$pair[0];$value=$pair[1]
            Assert-ImmuData ($environments.Add($key)) 'observed-client-environment-duplicate'
            $fixed=@{HOME='/tmp';PGCLIENTENCODING='UTF8';SSL_CERT_FILE='/tmp/ca.pem';SSL_CERT_DIR='/tmp/empty-ca-dir'}
            $allowed=if($key -ceq 'PGAPPNAME'){$value -cmatch '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\z'}
                else{$fixed.ContainsKey($key) -and $value -ceq $fixed[$key]}
            Assert-ImmuData $allowed 'observed-client-environment-purpose'
            $index++
        }else{Assert-ImmuData ($option -cin @('-i','-d')) 'observed-client-option'}
    }
    Assert-ImmuData ($index+1 -lt $Arguments.Count -and $Arguments[$index] -cmatch '^[a-f0-9]{64}\z') 'observed-client-target-shape'
    if($ExpectedIdentifier){
        Assert-ImmuData ($ExpectedIdentifier -cmatch '^[a-f0-9]{64}\z' -and $Arguments[$index] -ceq $ExpectedIdentifier) 'observed-client-owned-target'
    }
    $index++;$program=$Arguments[$index]
    if($null -ne $ProbePlan -and $program -cin @('find','sha256sum','dotnet')){
        Assert-ImmuData ($ProbePlan -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]] -and
            $ExpectedRole -cne 'postgres' -and [StringComparer]::Ordinal.Equals($ProbePlan.Id,$Arguments[$index-1])) 'observed-client-probe-target'
        if($program -cne 'dotnet'){
            $vector=if($ProbeChecks -eq 0){$ProbePlan.ListCommand}else{$ProbePlan.HashCommand}
            Assert-ImmuData ($index -eq 2 -and $ProbeChecks -in @(0,1) -and $null -eq $InputBytes -and
                -not ($Arguments -cmatch '\x00') -and [StringComparer]::Ordinal.Equals([string]::Join([char]0,$Arguments),$vector)) 'observed-client-probe-command'
            return
        }
        Assert-ImmuData ($ProbeChecks -eq 2) 'observed-client-probe-unverified'
    }
    Assert-ImmuData ($program -cin @('postgres','pg_isready','psql','pg_restore','initdb','pg_ctl','dotnet','sha256sum',
        '/bin/mkdir','/bin/cat','/bin/kill','/usr/sbin/immudb','/usr/local/bin/immuadmin','/bin/sh')) 'observed-client-program'
    if($ExpectedRole){
        Assert-ImmuData (-not [string]::IsNullOrEmpty($ExpectedIdentifier)) 'observed-client-role-owner-required'
        $allowed=if($ExpectedRole -ceq 'postgres'){$program -cin @('postgres','pg_isready','psql','pg_restore','initdb','pg_ctl','/bin/sh')}
            else{$program -cin @('dotnet','sha256sum','/bin/mkdir','/bin/cat','/bin/kill','/usr/sbin/immudb','/usr/local/bin/immuadmin','/bin/sh')}
        Assert-ImmuData $allowed 'observed-client-role-program'
    }
    if($program -ceq 'dotnet'){
        Assert-ImmuData ($index+1 -lt $Arguments.Count -and $Arguments[$index+1] -ceq '/tool/ServerBackendProbe.dll') 'observed-client-probe-entry'
    }
    if($program -ceq '/bin/sh'){
        Assert-ImmuData ($Arguments.Count -eq $index+5 -and $Arguments[$index+1] -ceq '-c' -and
            $Arguments[$index+2] -ceq 'set -eu; umask 077; test ! -L "$1"; cat > "$1"; stat -c %a:%u:%h "$1"; sha256sum "$1"' -and
            $Arguments[$index+3] -ceq 'fixture') 'observed-client-fixed-shell'
    }
    if($program -ceq 'sha256sum'){
        Assert-ImmuData ($Arguments.Count -eq $index+2 -and $Arguments[$index+1] -ceq '/tool/ServerBackendProbe.dll') 'observed-client-hash-path'
    }
    if($program -ceq '/bin/cat'){
        Assert-ImmuData ($Arguments.Count -eq $index+2 -and $Arguments[$index+1] -ceq '/tmp/immudb.pid') 'observed-client-pid-path'
    }
    if($program -ceq '/bin/mkdir'){
        Assert-ImmuData ($Arguments.Count -eq $index+4 -and $Arguments[$index+1] -ceq '-m' -and $Arguments[$index+2] -ceq '700' -and
            $Arguments[$index+3] -cin @('/tmp/empty-ca-dir','/run/fleetory-native/server')) 'observed-client-directory-path'
    }
    if($program -ceq '/bin/kill'){
        Assert-ImmuData ($Arguments.Count -eq $index+3 -and $Arguments[$index+1] -cin @('-TERM','-0') -and
            $Arguments[$index+2] -cmatch '^[1-9][0-9]{0,7}\z') 'observed-client-signal-purpose'
    }
    if($program -ceq '/bin/sh'){
        $path=$Arguments[$index+4]
        $temporary=$path -cin @('/tmp/ca.pem','/tmp/server.crt','/tmp/server.key','/tmp/client.crt','/tmp/client.key',
            '/tmp/state.key','/tmp/immudb.toml','/tmp/cli.toml','/tmp/hba.conf')
        $server=$path -cmatch '^/run/fleetory-native/server/(infrastructure-ca|audit-immudb-password|fleetory-postgresql|fleetory-signer-postgresql|(agent|admin)-gateway-(root-ca|server-cert|server-key))\z'
        Assert-ImmuData ($temporary -or $server) 'observed-client-configuration-path'
        if($ExpectedRole){
            $rolePath=if($ExpectedRole -ceq 'postgres'){$path -cin @('/tmp/ca.pem','/tmp/server.crt','/tmp/server.key','/tmp/hba.conf')}
                else{$path -cne '/tmp/hba.conf'}
            Assert-ImmuData $rolePath 'observed-client-role-configuration-path'
        }
    }
    if($program -cin @('postgres','initdb','pg_isready','pg_ctl','pg_restore')){
        $tail=@($Arguments | Select-Object -Skip ($index+1));$catalog=@()
        switch -CaseSensitive ($program){
            'postgres' {
                $base=@('-D','/var/lib/postgresql/18/recovery','-c','listen_addresses=','-c','unix_socket_directories=/var/run/postgresql',
                    '-c','shared_buffers=32MB','-c','max_connections=20','-c','password_encryption=scram-sha-256',
                    '-c','log_statement=none','-c','log_min_error_statement=panic')
                $catalog+=,$base
                $tls=[string[]]$base.Clone();$tls[3]='listen_addresses=127.0.0.1'
                $catalog+=,@($tls+@('-c','hba_file=/tmp/hba.conf','-c','ssl=on','-c','ssl_cert_file=/tmp/server.crt',
                    '-c','ssl_key_file=/tmp/server.key','-c','ssl_min_protocol_version=TLSv1.2'))
            }
            'initdb' {$catalog+=,@('-D','/var/lib/postgresql/18/recovery','--auth-local=peer','--auth-host=reject','--no-instructions')}
            'pg_isready' {$catalog+=,@('-q','-U','postgres')}
            'pg_ctl' {$catalog+=,@('-D','/var/lib/postgresql/18/recovery','stop','-m','fast','-w','-t','5')}
            'pg_restore' {
                foreach($pair in @(@('fleetory','fleetory_migrator'),@('fleetory_signer','fleetory_signer_owner'))){
                    $catalog+=,@('--exit-on-error','--single-transaction','--no-password',('--role='+$pair[1]),'--username=postgres',('--dbname='+$pair[0]))
                }
                foreach($mode in @('--section=pre-data','--data-only')){
                    $catalog+=,@($mode,'--exit-on-error','--single-transaction','--no-password','--role=fleetory_migrator','--username=postgres','--dbname=fleetory')
                }
            }
        }
        Assert-ImmuData (Test-RetainedVector $tail $catalog) 'observed-client-postgres-purpose'
    }
    if($program -cin @('/usr/sbin/immudb','/usr/local/bin/immuadmin')){
        $identifier=$Arguments[$index-1];$catalog=@()
        if($program -ceq '/usr/sbin/immudb'){$catalog+=,@(Get-RetainedAuditStartArguments $identifier)}else{
            foreach($mode in @('login','backup','verify','restore')){$catalog+=,@(Get-ImmuDataCliArguments $identifier $mode)}
        }
        Assert-ImmuData (Test-RetainedVector $Arguments $catalog) 'observed-client-immudb-purpose'
    }
    if($program -ceq 'dotnet'){
        $prefix=@('exec','-i','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',
            $Arguments[$index-1],'dotnet','/tool/ServerBackendProbe.dll')
        Assert-ImmuData ($index -eq 7 -and $Arguments.Count -ge 10 -and
            [Linq.Enumerable]::SequenceEqual[string]([string[]]$Arguments[0..8],[string[]]$prefix,[StringComparer]::Ordinal)) 'observed-client-probe-prefix'
        $mode=$Arguments[9]
        $plain=$mode -cin @('audit-health','history-users','observation-read','observation-history-read','retained-runtime','retained-readonly-host','pair-closed')
        $expectation=$mode -cin @('audit-expectations','audit-history-expectations')
        $allowed=($plain -and $Arguments.Count -eq 10)
        if($expectation -and $Arguments.Count -eq 12){
            $allowed=$Arguments[10] -cmatch '^[a-f0-9]{64}\z' -and
                $Arguments[11] -cmatch '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\z'
        }
        Assert-ImmuData $allowed 'observed-client-probe-mode'
    }
    if($program -ceq 'psql'){
        $tail=@($Arguments | Select-Object -Skip ($index+1));$catalog=@()
        foreach($database in @('postgres','fleetory','fleetory_signer')){$catalog+=,@('-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d',$database)}
        $catalog+=,@('-XqAt','-U','postgres','-d','postgres')
        $catalog+=,@('-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','fleetory','-c',
            'BEGIN; LOCK TABLE platform.audit_events IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(30); ROLLBACK;')
        Assert-ImmuData (Test-RetainedVector $tail $catalog) 'observed-client-psql-purpose'
    }
    if($null -ne $Dispatch){Assert-RetainedWorkInput $Arguments $index $Dispatch $InputBytes}
}
function Observe-RetainedNativeProcess([Diagnostics.Process]$Process,[Threading.CancellationToken]$Token){
    $meter.processObservationChecks++
    Confirm-RetainedLiveWork $Token -Observation
    if($meter.inflightPending){Interrupt-RetainedActiveNative $Process $Token}
}
function Assert-RetainedObserverScope($Dispatch,[string]$Identifier,[string]$SelectedFlow,$Meter){
    Assert-ImmuData ($null -ne $Dispatch -and [StringComparer]::Ordinal.Equals($Dispatch.postgres,$Identifier)) 'observed-client-observer-target'
    if($SelectedFlow -ceq 'inflight-restore-exit'){
        Assert-ImmuData ([StringComparer]::Ordinal.Equals($Meter.inflightApplication,('fleetory-restore-'+$Dispatch.Coordinator)) -and
            [StringComparer]::Ordinal.Equals($Meter.restoreLockApplication,('fleetory-restore-lock-'+$Dispatch.Coordinator))) 'observed-client-observer-restore'
    }else{
        $marker='fleetory-inflight-'+$Dispatch.Coordinator
        Assert-ImmuData ($SelectedFlow -ceq 'inflight-sql-exit' -and [StringComparer]::Ordinal.Equals($Meter.inflightApplication,$marker) -and
            [StringComparer]::Ordinal.Equals($Meter.inflightSql,(Get-RetainedDelaySql $marker))) 'observed-client-observer-sql'
    }
}
function Interrupt-RetainedActiveNative([Diagnostics.Process]$Process,[Threading.CancellationToken]$Token){
    Assert-ImmuData ($Flow -cin @('inflight-sql-exit','inflight-restore-exit') -and $meter.inflightPending -and -not $meter.inflightObserved -and
        $Token.CanBeCanceled -and -not $Process.HasExited -and $meter.inflightWatch.Elapsed.TotalSeconds -lt 8) 'retained-inflight-fault-scope'
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($Process)
    $Token.ThrowIfCancellationRequested()
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($context,$store,$client)
    $meter.inflightObserver=[Diagnostics.Process]::GetProcessById($Process.Id)
    $null=$meter.inflightObserver.Handle
    $birth=Get-HistoricalNativeBirth $Process
    $other=Get-HistoricalNativeBirth $meter.inflightObserver
    Assert-ImmuData ($birth.kind -ceq $other.kind -and $birth.token -ceq $other.token) 'retained-inflight-client-birth'
    $meter.inflightBirth=$birth;$meter.inflightNativePid=$Process.Id
    # The two-second observer cannot recursively start an observed process.
    Assert-RetainedObserverScope $meter.dispatch $id $Flow $meter
    $observation=if($Flow -ceq 'inflight-restore-exit'){Get-RetainedRestoreObservation}else{
        @{Database='postgres';Sql=("SELECT count(*) FROM pg_stat_activity WHERE datname='postgres' AND usename='postgres' AND application_name='"+
            $meter.inflightApplication+"' AND state='active' AND wait_event_type='Timeout' AND wait_event='PgSleep' AND query='"+$meter.inflightSql+"';")}
    }
    $meter.inflightObservationCalls++
    $reply=Invoke-Docker @('exec','-i',$id,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d',$observation.Database) ([Text.Encoding]::UTF8.GetBytes($observation.Sql)) 2
    Assert-ImmuData ($reply.ExitCode -eq 0 -and $reply.Stdout.Trim() -ceq '1' -and [string]::IsNullOrWhiteSpace($reply.Stderr) -and
        -not $Process.HasExited) 'retained-inflight-query-actually-active'
    $Token.ThrowIfCancellationRequested()
    $meter.inflightObserved=$true
    $meter.dispatchesAtInterruption=$meter.nativeDispatches
    if($null -ne (Get-Variable -Name externalController -ValueOnly -ErrorAction SilentlyContinue) -and $externalSql){
        Assert-ImmuData ($Flow -ceq 'inflight-sql-exit') 'external-controller-fixed-readonly-sql'
        Arm-RetainedControllerPipe $externalController $plan.nonce $Process
        try{Wait-RetainedControllerLoss $externalController $Token $clock}catch{
            if($_.Exception.GetBaseException() -isnot [OperationCanceledException]){throw}
            Assert-ImmuData (-not $Process.HasExited) 'external-loss-before-native-client-exit'
            $meter.inflightAliveAtExternalLoss=$true
            throw
        }
        throw 'External SQL fault unexpectedly returned.'
    }
    $prefix=if($Flow -ceq 'inflight-restore-exit'){'interrupt-restore:'}else{'interrupt-inflight:'}
    Send-IndependentFrame $peer.input ([Text.Encoding]::ASCII.GetBytes($prefix+$peer.projection)) $Token
    $frame=Read-IndependentFrame $peer.output $Token 2048
    $peer.input.Dispose()
    $meter.workLossProof=Receive-HistoricalCoordinatorCompletion $peer 'terminate' $frame -Token $Token
    $meter.controllerLossObserved=$true
    throw [OperationCanceledException]::new('Retained coordinator exited during native work.', $Token)
}
function Invoke-RetainedInFlightSql{
    Assert-ImmuData ($Flow -ceq 'inflight-sql-exit' -and $null -ne $auditProof -and $meter.restores -eq 2) 'retained-inflight-restored-scope'
    $meter.inflightApplication='fleetory-inflight-'+$plan.nonce
    Assert-ImmuData ($meter.inflightApplication -cmatch '^fleetory-inflight-[a-f0-9-]{36}\z') 'retained-inflight-application'
    $meter.inflightSql=Get-RetainedDelaySql $meter.inflightApplication
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($context,$store,$client)
    $meter.inflightPending=$true;$meter.inflightWatch=[Diagnostics.Stopwatch]::StartNew()
    try{
        $null=Invoke-RetainedPgNative @('exec','-i','-e',('PGAPPNAME='+$meter.inflightApplication),$id,'psql','-XqAt',
            '-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres') ([Text.Encoding]::UTF8.GetBytes($meter.inflightSql))
        throw 'Retained in-flight fault did not interrupt the native operation.'
    }finally{$meter.inflightPending=$false}
}
function Confirm-RetainedInterruptedNative{
    Assert-ImmuData ($meter.inflightObserved -and $meter.controllerLossObserved -and $meter.inflightObservationCalls -eq 1 -and
        $null -ne $meter.inflightObserver -and $meter.inflightObserver.HasExited -and $peer.holder.HasExited -and
        $meter.workLossProof.coordinatorExitCode -ne 0 -and $meter.workLossProof.membersAbsent -and
        $meter.nativeDispatches -eq $meter.dispatchesAtInterruption) 'retained-inflight-native-client-cancelled'
    $meter.inflightClientExited=$true
    $before=$meter.nativeDispatches
    try{
        $id=[Fleetory.Pilot.AuditContainerCustody]::Id($context,$store,$client)
        $null=Invoke-RetainedPgNative @('exec','-i',$id,'psql','-XqAt','-U','postgres','-d','postgres') ([Text.Encoding]::UTF8.GetBytes('SELECT 1;'))
    }catch{
        if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: retained-work-window'){throw}
        $meter.lateWorkRefusals++
    }
    Assert-ImmuData ($meter.lateWorkRefusals -eq 1 -and $meter.nativeDispatches -eq $before) 'retained-inflight-no-late-work'
}
