#requires -Version 7.3
# Shared closed pair resources. Caller supplies bounded Invoke-Docker and owns the ledger.
. (Join-Path $PSScriptRoot 'NativeAuditDataFixture.ps1')
function Assert-Pair([bool]$Condition,[string]$Category){if(-not $Condition){throw ('Native pair refused: '+$Category)}}
function Pair-Ledger($State){
    $rows=@($State.Sides|ForEach-Object {@{Session=$_.Session;Role=$_.Role;Id=$_.Id;Name=$_.Name;Started=$_.Started}})
    $audits=@($State.Audits|ForEach-Object {@{Session=$_.Session;Id=$_.Id;Name=$_.Name;Image=$_.Image;Started=$_.Started;DatabaseId=$_.Side.Id}})
    [IO.File]::WriteAllText((Join-Path $State.Root 'owned-resources.json'),(@{fixture=$State.Fixture;image=$State.ImageName;imageId=$State.ImageId;postgresImageId=$State.PgImageId;sides=$rows;audits=$audits}|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}
# This private order survives drift in the report lists. Only the live Docker
# claims authorize operations, never these references or the ledger.
if(-not (Get-Variable -Scope Script -Name pairRegistrations -ErrorAction SilentlyContinue)){
    $script:pairRegistrations=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
}
function Invoke-PairContainerCreate($State,$Store){
    # Register the original object before dispatch. The ledger can never revive a lost reply.
    Assert-Pair (-not $State.Stores.Contains($Store)) 'create-replay'
    if($Store.Role -ceq 'audit'){
        Assert-Pair ($State.Audits.Contains($Store) -and [object]::ReferenceEquals($Store.Side.Audit,$Store)) 'audit-parent'
        $parent=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$Store.Side,${function:Invoke-Docker})
        $image=[Fleetory.Pilot.AuditImageCustody]::Id($State,${function:Invoke-Docker})
        $arguments=Get-NativeAuditArguments $Store.Session $parent -PairSecrets -PairImageId $image
    }else{
        Assert-Pair ($Store.Role -cin @('source','target') -and $State.Sides.Contains($Store)) 'side-role'
        $arguments=Get-NativeJournalArguments $Store.Session
    }
    $registrations=$null
    if(-not $script:pairRegistrations.TryGetValue($State,[ref]$registrations)){
        Assert-Pair ($State.Stores.Count -eq 0) 'foreign-registrations'
        $registrations=[Collections.Generic.List[object]]::new()
        $script:pairRegistrations.Add($State,$registrations)
        $State.Stores=$registrations.AsReadOnly()
    }
    $registrations.Add($Store)
    Pair-Ledger $State
    $native=New-AuditDataNativeCall $arguments -QuietCreate
    $null=[Fleetory.Pilot.AuditContainerCustody]::Create($State,$Store,$native.Client,$native.Invoke)
    Pair-Ledger $State
}
function Read-PairStore($State,$Store,[string]$Kind,[switch]$Cleanup){
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$Store,${function:Invoke-Docker})
    $audit=$Store.Role -ceq 'audit'
    Assert-Pair (($audit -and $Kind -ceq 'audit') -or (-not $audit -and $Kind -ceq 'postgres')) 'store-kind'
    $reply=Invoke-AuditDataContainerOperation $State $Store 'Inspect' @('inspect',$id)
    if($Cleanup -and $reply.ExitCode -ne 0){
        [Fleetory.Pilot.AuditContainerCustody]::Absent($State,$Store,${function:Invoke-Docker})
        return
    }
    Assert-Pair ($reply.ExitCode -eq 0 -and $reply.Stderr.Length -eq 0) 'store-inspect-exit'
    $r=@($reply.Stdout|ConvertFrom-Json -AsHashtable -Depth 32)
    Assert-Pair ($r.Count -eq 1) 'store-inspect'
    if($audit){
        Assert-NativeAudit $r[0] $id $Store.Session $State.ImageId $Store.Side.Id $Store.Started -CleanupOnly:$Cleanup -PairSecrets
    }else{
        Assert-NativeJournal $r[0] $id $Store.Session $State.PgImageId $Store.Started -CleanupOnly:$Cleanup
    }
}
function Write-PairFile($State,$Store,[string]$Kind,[string]$Path,[string]$Value){
    $allowed=@('/tmp/ca.pem','/tmp/server.crt','/tmp/server.key','/tmp/hba.conf')
    if($Kind -ceq 'audit'){
        $allowed=@('/tmp/ca.pem','/tmp/server.crt','/tmp/server.key','/tmp/client.crt','/tmp/client.key','/tmp/state.key','/tmp/immudb.toml','/tmp/cli.toml','/run/fleetory-native/infrastructure-ca')+
            @('fleetory-postgresql','infrastructure-ca','audit-immudb-password','agent-gateway-root-ca','agent-gateway-server-cert','agent-gateway-server-key','admin-gateway-root-ca','admin-gateway-server-cert','admin-gateway-server-key'|ForEach-Object {'/run/fleetory-native/server/'+$_})
    }
    Assert-Pair ($Path -cin $allowed -and $Value.Length -gt 0 -and $Value.Length -le 16384) 'file-slot'
    Read-PairStore $State $Store $Kind
    $null=Invoke-Docker @('exec','-i',$Store.Id,'/bin/sh','-c','umask 077; cat > "$1"','fixture',$Path) ([Text.Encoding]::UTF8.GetBytes($Value))
    $uid=if($Kind -ceq 'postgres'){'999'}else{'3322'}
    Assert-Pair ((Invoke-Docker @('exec',$Store.Id,'stat','-c','%a:%u:%h',$Path)).Stdout.Trim() -ceq ('600:'+$uid+':1')) 'file-permissions'
}
function Pair-Sql($State,$Side,[string]$Database,[string]$Text,[switch]$AllowFailure){
    Assert-Pair ($Database -cin @('postgres','fleetory')) 'sql-database'
    Read-PairStore $State $Side 'postgres'
    return Invoke-Docker @('exec','-i',$Side.Id,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d',$Database) ([Text.Encoding]::UTF8.GetBytes($Text)) -AllowFailure:$AllowFailure
}
function Start-PairPostgres($State,$Side,[switch]$Expiry){
    Read-PairStore $State $Side 'postgres'
    $launch=@('exec','-d',$Side.Id)
    if($Expiry){$launch+=@('/usr/bin/timeout','--foreground','--preserve-status','--signal=INT','--kill-after=15s','3200s')}
    $null=Invoke-Docker ($launch+@('postgres','-D','/var/lib/postgresql/18/recovery','-c','listen_addresses=127.0.0.1',
        '-c','unix_socket_directories=/var/run/postgresql','-c','hba_file=/tmp/hba.conf','-c','password_encryption=scram-sha-256',
        '-c','ssl=on','-c','ssl_cert_file=/tmp/server.crt','-c','ssl_key_file=/tmp/server.key','-c','ssl_min_protocol_version=TLSv1.2',
        '-c','shared_buffers=32MB','-c','max_connections=20','-c','log_statement=none','-c','log_min_error_statement=panic'))
    $ready=$false
    for($n=0;$n -lt 40;$n++){$r=Invoke-Docker @('exec',$Side.Id,'pg_isready','-q','-U','postgres') -AllowFailure;if($r.ExitCode -eq 0){$ready=$true;break};Start-Sleep -Milliseconds 200}
    Assert-Pair $ready 'postgres-ready'
}
function New-PairDatabase($State,$Side){
    $null=Pair-Sql $State $Side 'postgres' 'CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;GRANT CONNECT ON DATABASE fleetory TO fleetory_server;'
}
function New-PairSide($State,[string]$Role){
    Assert-Pair ($Role -cin @('source','target')) 'side-role'
    $session=[Guid]::NewGuid().ToString('D');$name='fleetory-native-journal-'+$session.Replace('-','')
    $absent=Invoke-Docker @('inspect',$name) -AllowFailure
    Assert-Pair ($absent.ExitCode -ne 0 -and ($absent.Stderr+$absent.Stdout) -match '(?i)no such (object|container)') 'fresh-postgres'
    $side=@{Id=$null;Session=$session;Name=$name;Role=$Role;Started=[DateTimeOffset]::UtcNow;Audit=$null;Secrets=@{}}
    foreach($slot in @('admin','writer','reader','database')){$side.Secrets[$slot]=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant();$State.Canaries.Add($side.Secrets[$slot])}
    $State.Sides.Add($side)
    Invoke-PairContainerCreate $State $side
    Initialize-PairPostgres $State $side
    return $side
}
function Initialize-PairPostgres($State,$Side,[switch]$Expiry){
    Read-PairStore $State $side 'postgres'
    $null=Invoke-Docker @('exec',$side.Id,'initdb','-D','/var/lib/postgresql/18/recovery','--auth-local=peer','--auth-host=reject','--no-instructions')
    foreach($entry in @(@('/tmp/ca.pem',$State.Tls.RootCertificatePem),@('/tmp/server.crt',$State.Tls.ServerCertificatePem),@('/tmp/server.key',$State.Tls.ServerPrivateKeyPem),
        @('/tmp/hba.conf',"local all postgres peer`nlocal all all reject`nhostssl fleetory fleetory_server 127.0.0.1/32 scram-sha-256`nhost all all 0.0.0.0/0 reject`nhost all all ::/0 reject`n"))){Write-PairFile $State $side 'postgres' $entry[0] $entry[1]}
    Start-PairPostgres $State $side -Expiry:$Expiry
    $null=Pair-Sql $State $side 'postgres' ("SET password_encryption='scram-sha-256';CREATE ROLE fleetory_migrator NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;CREATE ROLE fleetory_server LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD '"+$side.Secrets.database+"';")
    New-PairDatabase $State $side
}
function Invoke-PairProbe($State,$Side,[string]$Mode,[switch]$Refusal){
    Read-PairStore $State $Side 'postgres';Read-PairStore $State $Side.Audit 'audit'
    $body=@{fixture=$State.Fixture};foreach($key in $Side.Secrets.Keys){$body[$key]=$Side.Secrets[$key]}
    $r=Invoke-Docker @('exec','-i','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',$Side.Audit.Id,'dotnet','/tool/ServerBackendProbe.dll',$Mode) ([Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))) -AllowFailure
    $value=$r.Stdout|ConvertFrom-Json -AsHashtable -Depth 16
    if($Refusal){
        Assert-Pair ($r.ExitCode -eq 1 -and [string]::IsNullOrWhiteSpace($r.Stderr) -and $value.category -ceq 'unexpected' -and $value.errorType -ceq 'FreshPairPreflightException') 'preflight-refusal'
    }else{
        if($r.ExitCode -ne 0 -and $Mode -cne 'audit-health'){
            foreach($field in @('errorType','causeType','location')){if($value.ContainsKey($field) -and $value[$field] -cmatch '^[A-Za-z0-9_]{1,80}\z'){[Console]::Error.WriteLine('Pair probe '+$Mode+': '+$field+'='+$value[$field])}}
        }
        Assert-Pair ($r.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($r.Stderr) -and $value.category -ceq $Mode) 'native-probe'
    }
    return $value
}
function Start-PairAudit($State,$Side,[switch]$Expiry){
    $a=$Side.Audit;Read-PairStore $State $a 'audit'
    $launch=@('exec','-d','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',$a.Id)
    if($Expiry){$launch+=@('/usr/bin/timeout','--foreground','--preserve-status','--signal=TERM','--kill-after=15s','3100s')}
    $null=Invoke-Docker ($launch+@('/usr/sbin/immudb','--config=/tmp/immudb.toml','--dir=/data','--address=127.0.0.1','--port=3322',
        '--auth=true','--devmode=false','--web-server=true','--web-server-port=8090','--pgsql-server=false','--metrics-server=false','--certificate=/tmp/server.crt','--pkey=/tmp/server.key',
        '--clientcas=/tmp/ca.pem','--signingKey=/tmp/state.key','--pidfile=/tmp/immudb.pid','--logdir=/tmp','--logfile=fixture.log','--max-active-databases=3'))
    $ready=$false
    for($n=0;$n -lt 20;$n++){try{$null=Invoke-PairProbe $State $Side 'audit-health';$ready=$true;break}catch{Start-Sleep -Milliseconds 200}}
    Assert-Pair $ready 'audit-ready'
}
function New-PairAudit($State,$Side){
    $session=[Guid]::NewGuid().ToString('D');$alias=Get-NativeAuditImageName $session;$name='fleetory-native-audit-'+$session.Replace('-','')
    if($null -ne $Side.Audit){Assert-Pair (Test-AuditDataStoreClosed $State $Side.Audit) 'prior-audit-unresolved'}
    Assert-PairImageAbsent $alias
    $r=Invoke-Docker @('inspect',$name) -AllowFailure
    Assert-Pair ($r.ExitCode -ne 0 -and ($r.Stderr+$r.Stdout) -match '(?i)no such (object|container)') 'fresh-audit'
    $a=@{Id=$null;Role='audit';Name=$name;Image=$alias;Session=$session;Side=$Side;Started=[DateTimeOffset]::UtcNow}
    $State.Audits.Add($a);$Side.Audit=$a
    Invoke-PairContainerCreate $State $a
    Initialize-PairAudit $State $Side
    $null=Invoke-Docker (Get-ImmuDataCliArguments $a.Id 'login') ([Text.Encoding]::UTF8.GetBytes($Side.Secrets.admin))
}
function Initialize-PairAudit($State,$Side,[switch]$Expiry,[switch]$HealthOnly){
    $a=$Side.Audit
    Read-PairStore $State $a 'audit'
    $null=Invoke-Docker @('exec',$a.Id,'/bin/mkdir','-m','700','/tmp/empty-ca-dir','/run/fleetory-native/server')
    Assert-Pair ((Invoke-Docker @('exec',$a.Id,'sha256sum','/tool/ServerBackendProbe.dll')).Stdout.Split(' ')[0] -ceq $State.ProbeHash) 'probe-build-identity'
    foreach($entry in @(@('/tmp/ca.pem',$State.Tls.RootCertificatePem),@('/tmp/server.crt',$State.Tls.ServerCertificatePem),@('/tmp/server.key',$State.Tls.ServerPrivateKeyPem),
        @('/tmp/client.crt',$State.Tls.ClientCertificatePem),@('/tmp/client.key',$State.Tls.ClientPrivateKeyPem),@('/tmp/state.key',$(if($State.ContainsKey('SigningPems')){$State.SigningPems[$Side.Role]}else{$State.SigningPem})),
        @('/tmp/immudb.toml',('admin-password = "'+$Side.Secrets.admin+'"'+"`n")),@('/tmp/cli.toml',"# Fixed fresh-only CLI profile`n"),
        @('/run/fleetory-native/infrastructure-ca',$State.Tls.RootCertificatePem))){Write-PairFile $State $a 'audit' $entry[0] $entry[1]}
    if($HealthOnly){$Side.Secrets.Clear()}
    Start-PairAudit $State $Side -Expiry:$Expiry
}
function Write-PairHostFiles($State,$Side){
    $a=$Side.Audit
    $slots=@{'infrastructure-ca'=$State.Tls.RootCertificatePem;'audit-immudb-password'=$Side.Secrets.writer;
        'fleetory-postgresql'=('Host=127.0.0.1;Port=5432;Database=fleetory;Username=fleetory_server;Password='+$Side.Secrets.database+';SSL Mode=VerifyFull;Root Certificate=/run/fleetory-native/server/infrastructure-ca;GSS Encryption Mode=Disable;Timeout=5;Command Timeout=5;Pooling=false')}
    foreach($role in @('agent','admin')){
        $material=$State.GatewayTls[$role]
        $slots[$role+'-gateway-root-ca']=$material.RootCertificatePem;$slots[$role+'-gateway-server-cert']=$material.ServerCertificatePem;$slots[$role+'-gateway-server-key']=$material.ServerPrivateKeyPem
    }
    foreach($slot in $slots.Keys){Write-PairFile $State $a 'audit' ('/run/fleetory-native/server/'+$slot) $slots[$slot]}
}
function Remove-PairContainer($State,$Store,[string]$Kind){
    if($Kind -ceq 'postgres'){
        foreach($other in $State.Stores){
            if($other.Role -ceq 'audit' -and [object]::ReferenceEquals($other.Side,$Store)){
                Assert-Pair (Test-AuditDataStoreClosed $State $other) 'dependent-audit-unresolved'
            }
        }
    }
    Read-PairStore $State $Store $Kind -Cleanup
    if(Test-AuditDataStoreClosed $State $Store){return}
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$Store,${function:Invoke-Docker})
    Invoke-AuditDataContainerOperation $State $Store 'Remove' @('rm','-f','-v',$id)
    Invoke-AuditDataContainerOperation $State $Store 'ConfirmRemoval' @('inspect',$id)
}
function Remove-PairAudit($State,$Store){
    Remove-PairContainer $State $Store 'audit'
}
function Remove-PairStores($State){
    $registrations=$null
    if(-not $script:pairRegistrations.TryGetValue($State,[ref]$registrations)){
        if($State.Audits.Count -or $State.Sides.Count -or $State.Stores.Count){return 'unregistered'}
        return
    }
    $reported=$State.Sides.ToArray()+$State.Audits.ToArray()
    $failures=@()
    if($reported.Count -ne $registrations.Count){$failures+='inventory'}
    for($i=$registrations.Count-1;$i -ge 0;$i--){
        $store=$registrations[$i]
        if($i -ge $reported.Count -or -not [object]::ReferenceEquals($store,$reported[$i])){$failures+='membership'}
        try{
            # A replaced audit may already have a verified terminal receipt.
            if(Test-AuditDataStoreClosed $State $store){continue}
            $kind=if($store.Role -ceq 'audit'){'audit'}else{'postgres'}
            Remove-PairContainer $State $store $kind
            Assert-Pair (Test-AuditDataStoreClosed $State $store) 'unresolved-removal'
        }catch{$failures+='store'}
    }
    return $failures
}
function Assert-PairImageAbsent([string]$Reference){
    Assert-Pair ($Reference -cmatch '\A(?:sha256:[0-9a-f]{64}|fleetory-native-(?:pair|audit)-[0-9a-f]{32}:fixture)\z') 'image-reference'
    $r=Invoke-Docker @('image','inspect',$Reference) -AllowFailure
    $pattern='\A(?:Error response from daemon: |Error: )?no such (object|image): '+[regex]::Escape($Reference)+'\r?\n?\z'
    Assert-Pair ($r.ExitCode -eq 1 -and $r.Stdout -cmatch '\A(?:\[\]\r?\n)?\z' -and $r.Stderr -match $pattern) 'fault-image-absence'
}
