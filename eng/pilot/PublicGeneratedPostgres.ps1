#requires -Version 7.3
. (Join-Path $PSScriptRoot 'AuditDataResourceOwnership.ps1')

# Private implementation of the generated target path. The held client supplies
# every dispatch, the original running clock and the fixed Linux SQL digest.
function Invoke-GeneratedPostgresCore([hashtable]$Context,[scriptblock]$Client,[scriptblock]$Alive,
    [Diagnostics.Stopwatch]$Clock,[scriptblock]$RunNative,[Fleetory.Pilot.PublicOwnedSchemaLease]$Lease,
    [string[]]$ReservedIds,[string]$ExpectedSqlDigest){
    $ErrorActionPreference='Stop'
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    function Assert-GeneratedOwner {
        $Lease.RequireGeneratedPostgres()
        $active=@(& $Alive)
        if($active.Count -ne 1 -or $active[0] -isnot [bool] -or -not $active[0] -or
            -not $Clock.IsRunning -or $Clock.Elapsed.TotalSeconds -ge 75 -or
            [Fleetory.Pilot.AuditImageCustody]::Id($Context,$Client) -cne $image){
            throw 'Generated PostgreSQL controller lost or expired.'
        }
        if($null -ne $id -and [Fleetory.Pilot.AuditContainerCustody]::Id($Context,$store,$Client) -cne $id){
            throw 'Generated PostgreSQL claim changed.'
        }
    }
    function Send-Generated([string[]]$Argv,[byte[]]$Bytes=$null){
        Assert-GeneratedOwner
        $reply=& $RunNative $Argv $Bytes $false
        if($reply -isnot [Tuple[int,byte[],byte[]]] -or $null -eq $reply.Item2 -or $null -eq $reply.Item3 -or
            $reply.Item2.Length -gt 262144){throw 'Generated PostgreSQL native reply refused.'}
        if($Argv[0] -ceq 'create'){
            # Retain a complete new claim even if the controller disappeared.
            if($reply.Item2.Length -in 65,66 -and $ReservedIds -ccontains [Text.Encoding]::ASCII.GetString($reply.Item2,0,64)){
                throw 'Generated PostgreSQL container identity reused.'
            }
            $creation.Diagnostic=$reply.Item3.Length -ne 0
        }else{
            Assert-GeneratedOwner
            if($reply.Item1 -ne 0 -or $reply.Item3.Length -ne 0){throw 'Generated PostgreSQL command refused.'}
        }
        return $reply
    }
    function Assert-GeneratedProfile([bool]$Running){
        $reply=Send-Generated @('inspect',$id)
        [Fleetory.Pilot.OwnedSchemaInspection]::ValidatePostgres($reply.Item2,$id,$pgImage,$Running)
    }
    function Assert-GeneratedSql([byte[]]$Bytes){
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() -cne $ExpectedSqlDigest){
            throw 'Generated PostgreSQL SQL pin refused.'
        }
    }
    try{
        if($ReservedIds.Count -ne 3 -or @($ReservedIds|Where-Object {$_ -cnotmatch '^[0-9a-f]{64}\z'}).Count -ne 0 -or
            [Collections.Generic.HashSet[string]]::new($ReservedIds,[StringComparer]::Ordinal).Count -ne 3){
            throw 'Generated PostgreSQL owner identities refused.'
        }
        $Lease.BeginGeneratedPostgres($Context,$Client,$Clock,$ReservedIds[2])
        $image=[Fleetory.Pilot.AuditImageCustody]::Id($Context,$Client)
        if($Lease.SqlSha256() -cne $ExpectedSqlDigest){throw 'Generated PostgreSQL SQL pin refused.'}
        $store=@{Session=[guid]::NewGuid().ToString('D');Name=('fleetory-sql-postgres-'+[guid]::NewGuid().ToString('N'))
            Role='generated-schema-postgres';Started=[DateTimeOffset]::UtcNow;Id=$null}
        $null=$Context.Stores.Add($store)
        $id=$null
        $creation=@{Diagnostic=$false}
        $reference='postgres:18.6@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336'
        $inspect=Send-Generated @('image','inspect','--format','{{.Id}}',$reference)
        if($utf8.GetString($inspect.Item2) -cnotmatch '^(sha256:[a-f0-9]{64})\r?\n\z' -or $Matches[1] -ceq $image){
            throw 'Generated PostgreSQL base unavailable.'
        }
        $pgImage=$Matches[1]
        $argv=@('create','--name',$store.Name,'--pull=never','--network=none','--read-only','--user=999:999','--cap-drop=ALL',
            '--security-opt=no-new-privileges:true','--memory=384m','--cpus=1','--pids-limit=128','--restart=no','--ulimit','core=0',
            '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=32m,uid=999,gid=999,mode=0700',
            '--tmpfs','/var/lib/postgresql:rw,noexec,nosuid,nodev,size=256m,uid=999,gid=999,mode=0700',
            '--tmpfs','/var/run/postgresql:rw,noexec,nosuid,nodev,size=16m,uid=999,gid=999,mode=0700',
            '--entrypoint=/bin/sh',$pgImage,'-c','exec /bin/sleep 3300')
        try{
            $create=[Func[Tuple[int,byte[],byte[]]]]{Send-Generated $argv}
            $id=[Fleetory.Pilot.AuditContainerCustody]::Create($Context,$store,$Client,$create)
            Assert-GeneratedOwner
            if($creation.Diagnostic){throw 'Generated PostgreSQL creation diagnostic refused.'}
            Assert-GeneratedProfile $false
            $started=Send-Generated @('start',$id)
            if($utf8.GetString($started.Item2) -cnotmatch ('^'+$id+'\r?\n\z')){throw 'Generated PostgreSQL start refused.'}
            Assert-GeneratedProfile $true
            $data='/var/lib/postgresql/18/recovery'
            $null=Send-Generated @('exec',$id,'initdb','-D',$data,'--auth-local=peer','--auth-host=reject','--no-instructions')
            $options='-c listen_addresses= -c unix_socket_directories=/var/run/postgresql -c shared_buffers=32MB -c max_connections=20 -c log_statement=none -c log_min_error_statement=panic'
            $null=Send-Generated @('exec',$id,'pg_ctl','-D',$data,'-o',$options,'-w','-t','10','start')
            Assert-GeneratedProfile $true
            $psql=@('exec','-i',$id,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres')
            $bootstrap=$utf8.GetBytes('CREATE ROLE fleetory_migrator NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;')
            $null=Send-Generated $psql $bootstrap
            $psql[-1]='fleetory'
            Assert-GeneratedProfile $true
            $sql=$Lease.TakeSql($Context,$Client)
            try{
                Assert-GeneratedSql $sql
                # Set the role on this same connection. Never reconstruct or wrap
                # the leased bytes as a SQL string, file or command argument.
                $null=Send-Generated ($psql+@('-c','SET ROLE fleetory_migrator','-f','-')) $sql
                Assert-GeneratedSql $sql
            }finally{[Array]::Clear($sql,0,$sql.Length)}
            Assert-GeneratedProfile $true
            $query=$utf8.GetBytes("SELECT n.nspname||'.'||c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('core','platform') AND c.relkind='r' ORDER BY 1;")
            $result=Send-Generated $psql $query
            $expected=[Collections.Generic.HashSet[string]]::new([string[]]@(
                'core.__EFMigrationsHistory','core.agent_certificate_recoveries','core.agent_certificates',
                'core.agent_enrollment_grants','core.agent_rotation_intents','core.devices',
                'platform.__EFMigrationsHistory','platform.admin_certificate_registrations',
                'platform.admin_certificate_revocations','platform.audit_events','platform.audit_export_queue',
                'platform.authorization_assignments','platform.authorization_role_permissions',
                'platform.authorization_role_versions','platform.authorization_roles',
                'platform.authorization_scope_versions','platform.authorization_scopes','platform.person_projections'
            ),[StringComparer]::Ordinal)
            $rows=$utf8.GetString($result.Item2) -csplit '\r?\n'
            if($rows.Length -ne $expected.Count+1 -or $rows[-1] -cne '' -or
                -not $expected.SetEquals([string[]]$rows[0..($rows.Length-2)])){
                throw 'Generated PostgreSQL inventory mismatch.'
            }
        }finally{
            if($null -ne $id){
                $original=[Fleetory.Pilot.AuditContainerCustody]::Id($Context,$store,$Client)
                $remove=[Func[Tuple[int,byte[],byte[]]]]{& $RunNative @('rm','--force',$original) $null $true}
                [Fleetory.Pilot.AuditContainerCustody]::Remove($Context,$store,$Client,$remove)
                $absent=[Func[Tuple[int,byte[],byte[]]]]{& $RunNative @('inspect',$original) $null $true}
                [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($Context,$store,$Client,$absent)
            }
        }
        if(-not [Fleetory.Pilot.AuditContainerCustody]::Closed($Context,$store,$Client)){throw 'Generated PostgreSQL closure refused.'}
        $Lease.RequireTransferred($Context,$Client)
        return $true
    }catch{
        # Failed reservations cannot be repaired through a later direct borrow.
        if($null -ne $Lease){$Lease.Dispose()}
        throw
    }
}
