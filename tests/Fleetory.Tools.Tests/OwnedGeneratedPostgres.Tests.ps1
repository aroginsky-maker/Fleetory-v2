#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/PublicGeneratedPostgres.ps1')

# Every case gets new live custody objects. No process or Docker invocation.
$script:image='sha256:'+('b'*64)
$script:pgImage='sha256:'+('d'*64)
$script:pgId='e'*64
$script:reserved=@(('a'*64),('f'*64),('c'*64))
$script:reference='postgres:18.6@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336'
$script:tables=@(
    'core.__EFMigrationsHistory','core.agent_certificate_recoveries','core.agent_certificates',
    'core.agent_enrollment_grants','core.agent_rotation_intents','core.devices',
    'platform.__EFMigrationsHistory','platform.admin_certificate_registrations',
    'platform.admin_certificate_revocations','platform.audit_events','platform.audit_export_queue',
    'platform.authorization_assignments','platform.authorization_role_permissions',
    'platform.authorization_role_versions','platform.authorization_roles',
    'platform.authorization_scope_versions','platform.authorization_scopes','platform.person_projections'
)
$script:inventory=($script:tables -join "`n")+"`n"
$sqlLines=@('CREATE SCHEMA core;','CREATE SCHEMA platform;')+@(
    foreach($table in $script:tables){
        $schema,$name=$table.Split('.')
        'CREATE TABLE '+$schema+'."'+$name+'" (id integer);'
    }
)
# Independent fixture digests. Never derive the admission pin from the captured bytes.
$lfSql=($sqlLines -join "`n")+"`n"
$lfDigest='22831b0c0b9a05d669891f42e72895151bebbea97ec9389fe8d591cf03a47a41'
$mixedDigest='061637b29913d5efbef2d9b75518dfd754d76cd855e78ca76361caaedaad13a3'
$lineEndings=@{
    'mixed-ok'=@{Text=($sqlLines -join "`r`n")+"`n";Hash=$mixedDigest}
    'mixed-to-lf'=@{Text=$lfSql;Hash=$lfDigest}
    'mixed-to-crlf'=@{Text=($sqlLines -join "`r`n")+"`r`n"
        Hash='4aefc5e31cf48007ef0b79aa356e3c87490266836fe0fe5648d493b25941d30d'}
    # Move a single CR from the first separator to the last, keeping size and counts.
    'mixed-moved'=@{Text=$sqlLines[0]+"`n"+($sqlLines[1..($sqlLines.Count-1)] -join "`r`n")+"`r`n"
        Hash='247d8191b27747305105bdf500ece226bfd2d4a4d4d0fdf58443a8ae67a5a2e8'}
}
$script:bootstrap='CREATE ROLE fleetory_migrator NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;'
$script:query="SELECT n.nspname||'.'||c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('core','platform') AND c.relkind='r' ORDER BY 1;"
$script:tmpfs=@{
    '/tmp'='rw,noexec,nosuid,nodev,size=32m,uid=999,gid=999,mode=0700'
    '/var/lib/postgresql'='rw,noexec,nosuid,nodev,size=256m,uid=999,gid=999,mode=0700'
    '/var/run/postgresql'='rw,noexec,nosuid,nodev,size=16m,uid=999,gid=999,mode=0700'
}
function Check($Condition,$Message){
    if(-not $Condition){throw "$($script:fault): $Message"}
}
function Reply([int]$Code=0,[string]$OutText='',[string]$ErrText=''){
    return [Tuple]::Create($Code,[Text.Encoding]::UTF8.GetBytes($OutText),[Text.Encoding]::UTF8.GetBytes($ErrText))
}
function New-Model {
    $context=@{Fixture=[guid]::NewGuid().ToString('D');Root='generated';ImageName='generated';ProbeHash=('a'*64)
        ImageId=$null;ImageClaimed=$false;Stores=[Collections.Generic.List[object]]::new()}
    $client={}
    $build=[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($script:image+"`n")}
    $null=[Fleetory.Pilot.AuditImageCustody]::Build($context,$client,[byte[]]@(1),$build)
    $store=@{Session=[guid]::NewGuid().ToString('D');Name='model-schema';Role='public-restore-schema'
        Started=[DateTimeOffset]::UtcNow;Id=$null}
    $context.Stores.Add($store)
    $create=[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($script:reserved[2]+"`n")}
    $null=[Fleetory.Pilot.AuditContainerCustody]::Create($context,$store,$client,$create)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $read=[Func[Tuple[int,byte[],byte[]]]]{
        $body=@{category='restore-schema';databaseOpened=$false;httpHostStarted=$false;issuerActivated=$false;sql=$script:sql}
        Reply 0 (ConvertTo-Json -InputObject $body -Compress)
    }
    $lease=[Fleetory.Pilot.PublicOwnedSchemaLease]::Capture($context,$store,$client,[Func[bool]]$script:alive,$clock,$read)
    $remove=[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($script:reserved[2]+"`n")}
    $absent=[Func[Tuple[int,byte[],byte[]]]]{Reply 1 '' ('Error: no such container: '+$script:reserved[2]+"`n")}
    [Fleetory.Pilot.AuditContainerCustody]::Remove($context,$store,$client,$remove)
    [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($context,$store,$client,$absent)
    $lease.Complete()
    return @{Context=$context;Client=$client;Lease=$lease;Clock=$clock}
}
function Get-PgProfile([bool]$Running){
    $value=@{
        Id=$script:pgId;Image=$script:pgImage;Mounts=@()
        Config=@{Image=$script:pgImage;User='999:999';Entrypoint=@('/bin/sh');Cmd=@('-c','exec /bin/sleep 3300')}
        State=@{Running=$Running;Status='created';Pid=0}
        HostConfig=@{
            NetworkMode='none';ReadonlyRootfs=$true;Privileged=$false;AutoRemove=$false
            Memory=402653184;NanoCpus=1000000000;PidsLimit=128;CapDrop=@('ALL');CapAdd=$null
            SecurityOpt=@('no-new-privileges:true');RestartPolicy=@{Name='no'}
            PidMode='';IpcMode='private';UTSMode='';Binds=@();Devices=@();DeviceRequests=@()
            PortBindings=@{};PublishAllPorts=$false;Tmpfs=$script:tmpfs.Clone();Links=$null;VolumesFrom=$null
        }
        NetworkSettings=@{Ports=$null;Networks=@{none=@{}}}
    }
    if($Running){$value.State.Status='running';$value.State.Pid=12}
    switch -CaseSensitive ($script:fault){
        'user-drift' {$value.Config.User='0:0'}
        'network-drift' {$value.NetworkSettings.Networks.bridge=@{}}
        'port-drift' {$value.NetworkSettings.Ports=@{'5432/tcp'=$null}}
        'tmpfs-drift' {$value.HostConfig.Tmpfs['/tmp']='rw,exec'}
        'running-drift' {if($Running){$value.State.Pid=0}}
    }
    return ConvertTo-Json -InputObject @($value) -Depth 10 -Compress
}
function Get-Commands {
    $id=$script:pgId
    $create=@('create','--name','','--pull=never','--network=none','--read-only','--user=999:999','--cap-drop=ALL',
        '--security-opt=no-new-privileges:true','--memory=384m','--cpus=1','--pids-limit=128','--restart=no','--ulimit','core=0')
    foreach($path in @('/tmp','/var/lib/postgresql','/var/run/postgresql')){
        $create+=@('--tmpfs',($path+':'+$script:tmpfs[$path]))
    }
    $create+=@('--entrypoint=/bin/sh',$script:pgImage,'-c','exec /bin/sleep 3300')
    $options='-c listen_addresses= -c unix_socket_directories=/var/run/postgresql -c shared_buffers=32MB -c max_connections=20 -c log_statement=none -c log_min_error_statement=panic'
    $psql=@('exec','-i',$id,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d')
    return [ordered]@{
        image=@('image','inspect','--format','{{.Id}}',$script:reference)
        create=$create
        created=@('inspect',$id)
        start=@('start',$id)
        running=@('inspect',$id)
        initdb=@('exec',$id,'initdb','-D','/var/lib/postgresql/18/recovery','--auth-local=peer','--auth-host=reject','--no-instructions')
        pgctl=@('exec',$id,'pg_ctl','-D','/var/lib/postgresql/18/recovery','-o',$options,'-w','-t','10','start')
        ready=@('inspect',$id)
        bootstrap=($psql+@('postgres'))
        beforeSql=@('inspect',$id)
        apply=($psql+@('fleetory','-c','SET ROLE fleetory_migrator','-f','-'))
        beforeQuery=@('inspect',$id)
        inventory=($psql+@('fleetory'))
        remove=@('rm','--force',$id)
        absent=@('inspect',$id)
    }
}
function Get-NativeReply($Step,[byte[]]$InputBytes){
    $id=$script:pgId
    switch -CaseSensitive ($Step){
        'image' {
            if($script:fault -ceq 'hidden-loss'){$script:active=$false}
            if($script:fault -ceq 'image-missing'){return Reply 1 '' 'not cached'}
            return Reply 0 ($script:pgImage+"`n")
        }
        'create' {
            switch -CaseSensitive ($script:fault){
                'create-loss' {$script:active=$false}
                'create-diagnostic' {return Reply 0 ($id+"`n") 'diagnostic'}
                'create-short' {return Reply 0 $id}
                'reuse-sdk' {$id=$script:reserved[0]}
                'reuse-copy' {$id=$script:reserved[1]}
                'reuse-schema' {$id=$script:reserved[2]}
            }
            return Reply 0 ($id+"`n")
        }
        'created' {return Reply 0 (Get-PgProfile $false)}
        'start' {
            if($script:fault -ceq 'start-mismatch'){return Reply 0 ($script:reserved[0]+"`n")}
            return Reply 0 ($id+"`n")
        }
        'apply' {
            $script:borrowed=$InputBytes
            if($script:fault -ceq 'psql-error'){return Reply 1 '' 'rejected'}
            if($script:fault -ceq 'psql-diagnostic'){return Reply 0 '' 'diagnostic'}
            if($script:fault -ceq 'psql-mutation'){$InputBytes[0]=0}
        }
        'inventory' {
            switch -CaseSensitive ($script:fault){
                'inventory-partial' {return Reply 0 (($script:tables[0..16] -join "`n")+"`n")}
                'inventory-duplicate' {return Reply 0 ($script:inventory+$script:tables[0]+"`n")}
                'inventory-case' {return Reply 0 ($script:inventory.Replace('core.devices','core.Devices'))}
                'inventory-short' {return Reply 0 ($script:inventory.TrimEnd())}
                'inventory-reversed' {return Reply 0 (($script:tables[17..0] -join "`n")+"`n")}
            }
            return Reply 0 $script:inventory
        }
        'remove' {
            if($script:fault -ceq 'remove-mismatch'){return Reply 0 ($script:reserved[1]+"`n")}
            return Reply 0 ($id+"`n")
        }
        'absent' {
            if($script:fault -ceq 'absence-mismatch'){$id=$script:reserved[2]}
            return Reply 1 '' ('Error: no such container: '+$id+"`n")
        }
        default {
            if($Step -cin @('running','ready','beforeSql','beforeQuery')){return Reply 0 (Get-PgProfile $true)}
        }
    }
    return Reply
}
$runNative={param([string[]]$Arguments,[byte[]]$InputBytes,[bool]$Cleanup)
    try{
        $step=$script:route[$script:trace.Count]
        $script:trace.Add($step)
        Check ($Cleanup -eq ($step -cin @('remove','absent'))) "cleanup flag at $step"
        $expected=$script:commands[$step]
        if($step -ceq 'create'){
            Check ($Arguments[2] -cmatch '^fleetory-sql-postgres-[a-f0-9]{32}\z') 'container name'
            $expected[2]=$Arguments[2]
        }
        Check (($Arguments -join "`0") -ceq ($expected -join "`0")) "native argv at $step"
        $inputExpected=switch -CaseSensitive ($step){
            'bootstrap' {$script:bootstrap}
            'apply' {$script:sql}
            'inventory' {$script:query}
        }
        if($null -eq $inputExpected){
            Check ($null -eq $InputBytes) "unexpected stdin at $step"
        }else{
            Check ([Convert]::ToBase64String($InputBytes) -ceq [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($inputExpected))) "stdin at $step"
        }
        return Get-NativeReply $step $InputBytes
    }catch{
        # A model assertion must never count as an expected production refusal.
        $script:problem=$_.Exception.GetBaseException().Message
        throw
    }
}
$cases=[ordered]@{
    normal='inventory'
    'inventory-reversed'='inventory'
    'image-missing'='image'
    'hash-mismatch'='preflight'
    'mixed-ok'='inventory'
    'mixed-to-lf'='preflight'
    'mixed-to-crlf'='preflight'
    'mixed-moved'='preflight'
    'hidden-loss'='image'
    'wrong-clock'='preflight'
    'wrong-client'='preflight'
    'wrong-source'='preflight'
    'paused-clock'='preflight'
    'create-loss'='create'
    'create-diagnostic'='create'
    'create-short'='create'
    'reuse-sdk'='create'
    'reuse-copy'='create'
    'reuse-schema'='create'
    'user-drift'='created'
    'network-drift'='created'
    'port-drift'='created'
    'tmpfs-drift'='created'
    'start-mismatch'='start'
    'running-drift'='running'
    'psql-error'='apply'
    'psql-diagnostic'='apply'
    'psql-mutation'='apply'
    'inventory-partial'='inventory'
    'inventory-duplicate'='inventory'
    'inventory-case'='inventory'
    'inventory-short'='inventory'
    'remove-mismatch'='inventory'
    'absence-mismatch'='inventory'
}
function Test-GeneratedCase([bool]$BorrowFirst){
    $script:active=$true
    $script:alive={return $script:active}
    $script:trace=[Collections.Generic.List[string]]::new()
    $script:borrowed=$null
    $script:problem=$null
    $script:commands=Get-Commands
    $script:route=@()
    foreach($name in $script:commands.Keys){
        if($cases[$fault] -ceq 'preflight'){break}
        $script:route+=$name
        if($name -ceq $cases[$fault]){break}
    }
    if($cases[$fault] -cnotin @('preflight','image') -and $fault -cnotin @('create-short','reuse-sdk','reuse-copy','reuse-schema')){
        $script:route+='remove'
        if($fault -cne 'remove-mismatch'){$script:route+='absent'}
    }
    $script:sql=$lfSql
    $pin=$lfDigest
    $validSqlPin=$lfDigest
    if($lineEndings.ContainsKey($fault)){
        $variant=$lineEndings[$fault]
        $script:sql=$variant.Text
        $validSqlPin=$variant.Hash
        $pin=$mixedDigest
    }
    $model=New-Model
    $callback=$script:alive
    $client=$model.Client
    $clock=$model.Clock
    $reservedIds=[string[]]$script:reserved.Clone()
    if($fault -ceq 'hidden-loss'){$callback={return $true}}
    if($fault -ceq 'wrong-clock'){$clock=[Diagnostics.Stopwatch]::StartNew()}
    if($fault -ceq 'paused-clock'){$clock.Stop()}
    if($fault -ceq 'wrong-source'){$reservedIds[2]='8'*64}
    if($fault -ceq 'wrong-client'){$client={throw 'Unexpected client call'}}
    if($fault -ceq 'hash-mismatch'){$pin='0'*64}
    try{
        if($lineEndings.ContainsKey($fault) -or $fault -ceq 'normal'){
            Check ($model.Lease.SqlSha256() -ceq $validSqlPin) 'capture changed fixture bytes'
        }
        $result=$null
        $reason=$null
        try{
            $result=Invoke-GeneratedPostgresCore $model.Context $client $callback $clock $runNative $model.Lease $reservedIds $pin
        }catch{$reason=$_.Exception.GetBaseException().Message}
        Check ($null -eq $script:problem) $script:problem
        Check (($script:trace -join ',') -ceq ($script:route -join ',')) "trace $($script:trace -join ',') after $reason"
        if($fault -cin @('normal','inventory-reversed','mixed-ok')){
            Check ($result -is [bool] -and $result -and $null -eq $reason) "expected success: $reason"
            $model.Lease.RequireTransferred($model.Context,$model.Client)
        }else{
            Check ($null -ne $reason) 'unexpected admission'
            if($fault -ceq 'hash-mismatch' -or $lineEndings.ContainsKey($fault)){
                Check ($reason -ceq 'Generated PostgreSQL SQL pin refused.') 'unexpected digest refusal'
                Check ($script:trace.Count -eq 0 -and $model.Context.Stores.Count -eq 1) 'database reached on mismatch'
                Check ([Fleetory.Pilot.AuditContainerCustody]::Closed($model.Context,$model.Context.Stores[0],$model.Client)) 'schema claim reopened'
                $digestBlocked=$false
                try{$null=$model.Lease.SqlSha256()}catch{
                    $digestBlocked=$_.Exception.GetBaseException().Message -ceq 'Original native SQL lease refused.'
                }
                Check $digestBlocked 'digest remained readable after refusal'
            }
        }
        if($script:route -ccontains 'absent' -and $fault -cne 'absence-mismatch'){
            $store=$model.Context.Stores[1]
            Check ([Fleetory.Pilot.AuditContainerCustody]::Closed($model.Context,$store,$model.Client)) 'unconfirmed cleanup'
        }
        if($script:route -ccontains 'apply'){
            Check ($null -ne $script:borrowed -and -not ($script:borrowed -ne 0)) 'borrowed SQL retained'
        }
        # Each refusal can dispose the lease. Exercise each path first on its own
        # fresh instance, with liveness, identity and the correct fixture digest restored.
        $script:active=$true
        if(-not $model.Clock.IsRunning){$model.Clock.Start()}
        $count=$script:trace.Count
        $replayReason=$null
        try{
            if($BorrowFirst){
                $null=$model.Lease.TakeSql($model.Context,$model.Client)
            }else{
                $null=Invoke-GeneratedPostgresCore $model.Context $model.Client $script:alive $model.Clock $runNative $model.Lease $script:reserved $validSqlPin
            }
        }catch{$replayReason=$_.Exception.GetBaseException().Message}
        Check ($replayReason -ceq 'Original native SQL lease refused.') "unexpected replay result, borrow=$BorrowFirst"
        Check ($script:trace.Count -eq $count -and $null -eq $script:problem) 'replay reached native boundary'
    }finally{$model.Lease.Dispose()}
}
foreach($fault in $cases.Keys){
    Test-GeneratedCase $true
    Test-GeneratedCase $false
}
Write-Output "OWNED GENERATED POSTGRES PASS: $($cases.Count) cases;independent borrow and retry;native replies modeled;no Docker or original inputs."
