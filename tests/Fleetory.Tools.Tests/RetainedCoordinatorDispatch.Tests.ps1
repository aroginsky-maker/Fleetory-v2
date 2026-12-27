#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
foreach($dependency in 'ImmuDataRoundtripPolicy','AuditDataResourceOwnership','historical/RetainedNativeClient','historical/RetainedInFlightSql'){
    . (Join-Path $pilot ($dependency+'.ps1'))
}
. (Join-Path $PSScriptRoot 'RetainedDispatchFixture.ps1')

# Load unchanged nested wrappers. The transport and the process below are inert.
$errors=$null
$source=Join-Path $pilot 'historical/RetainedPostgresTarget.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
foreach($name in 'Pg-Sql','Assert-RetainedWorkWindow','Confirm-RetainedLiveWork','Invoke-RetainedPgNative','Invoke-RetainedAuditNative'){
    $definitions=@($ast.FindAll({param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name
    },$true))
    if($errors.Count -or $definitions.Count -ne 1){throw "Missing wrapper $name"}
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
function Assert-Pair([bool]$Condition,[string]$Category){
    if(-not $Condition){throw $Category}
}
function Resolve-RetainedDockerPath {return $inert}
function Send-IndependentFrame($Pipe,[byte[]]$Packet){
    Assert-Pair ([Text.Encoding]::ASCII.GetString($Packet) -ceq 'work-status') 'unexpected frame'
    $counts.frames++
}
function Read-IndependentFrame {
    if($fault -ceq 'projection'){$peer.projection='f'*64}
    $line='alive:'+$peer.projection
    if($fault -ceq 'nul'){$line+=[char]0}
    return $line
}
function Read-RetainedPg {
    if($fault -ceq 'inspection'){$peer.input=[object]::new()}
    return $pgId
}
function Read-RetainedAuditNamespace {return $auditId}
function Assert-RetainedRestoreInput {}
function Assert-RetainedConfigurationInput {
    switch($fault){
        'holder' {$peer.holder=$peer.holder.Clone()}
        'output' {$peer.output=[object]::new()}
        'cancel' {$peer.cancel=$peer.cancel.Clone()}
        'clock' {$meter.workContext.clock=[Diagnostics.Stopwatch]::StartNew()}
        'lease' {$peer.lease=[Diagnostics.Stopwatch]::StartNew()}
        'peer' {$meter.workContext.peer=$peer.Clone()}
        'copy' {$meter.workContext=$meter.workContext.Clone()}
        'pg-id' {$pair.pg.store.Id='c'*64}
        'audit-id' {$pair.audit.store.Id='c'*64}
        'sql-byte' {$InputBytes[0]=0}
        'sql-policy' {$meter.workContext.policy=New-RetainedSqlPolicy $pair.scope.Coordinator complete $null}
    }
}
function Invoke-NativeBytes($Executable,$Arguments,$InputBytes,$TimeoutSeconds,[scriptblock]$ObserveProcess,
    [switch]$DockerClientEnvironment,$ExecutableLease){
    $counts.sinks++
    $ExecutableLease.ValidateRequest($Executable)
    Assert-Pair ($DockerClientEnvironment -and $TimeoutSeconds -eq 15 -and ($Arguments[6] -cin 'pg_isready','sha256sum' -or ($Arguments[9] -ceq 'psql' -and
        [Text.Encoding]::ASCII.GetString($InputBytes) -ceq $createSql))) 'transport'
    if($fault -cne 'silent'){
        $null=& $ObserveProcess $null ([Threading.CancellationToken]::None)
        $null=& $ObserveProcess $null ([Threading.CancellationToken]::None)
    }
    return @{ExitCode=0;Stdout='ok';Stderr=''}
}
# A wrapper can reject a misplaced target before there is any active slot to revoke.
function Test-UnallocatedRefusal([string]$Role){
    $meter=@{workInspections=0;nativeDispatches=0}
    if($Role -ceq 'audit'){$state=@{}}
    $fault='unallocated'
    $auditContext=$auditStore=$null
    function Confirm-RetainedLiveWork {}
    $reason=''
    try{
        if($Role -ceq 'postgres'){$null=Invoke-RetainedPgNative @('exec',$auditId,'pg_isready','-q','-U','postgres')}
        else{$null=Invoke-RetainedAuditNative @('exec',$pgId,'sha256sum','/tool/ServerBackendProbe.dll')}
    }catch{$reason=$_.Exception.GetBaseException().Message}
    Assert-Pair ($reason -ceq 'Audit data fixture refused: observed-client-owned-target' -and
        $meter.workInspections -eq 1 -and $meter.nativeDispatches -eq 0) "$Role refusal lost: $reason"
}
# Drive the actual wrapper with an inert peer. A closed window must fail
# before ticket inspection, status transport or a native operation.
function Test-ClosedWorkWindow([string]$Reason){
    $externalController=$AuditStage=$null
    $clock=@{Elapsed=@{TotalSeconds=0}}
    $peer=New-DispatchPeer
    $peer.workRequests=1
    $peer.workAdmitted=$true
    $counts=@{sinks=0;frames=0}
    $meter=@{workInspections=0;nativeDispatches=0}
    switch($Reason){
        'window' {$peer.holder.HasExited=$true}
        'deadline' {$clock.Elapsed.TotalSeconds=75}
        'admission' {$peer.expiredLiveCleanup=$true}
        'status-limit' {$peer.workStatusRequests=256}
    }
    $before=$peer.workStatusRequests
    $errorText=''
    try{$null=Invoke-RetainedPgNative $pgCommand}
    catch{$errorText=$_.Exception.GetBaseException().Message}
    Assert-Pair ($errorText -ceq ('Audit data fixture refused: retained-work-'+$Reason) -and
        $peer.workStatusRequests -eq $before -and $counts.frames -eq 0 -and $counts.sinks -eq 0 -and
        $meter.workInspections -eq 0 -and $meter.nativeDispatches -eq 0) 'work-window-dispatch'
}
function Test-Dispatch([string]$Fault,[string]$Expected){
    $state=@{Fixture=[guid]::NewGuid().ToString('D');Canaries=@()}
    $counts=@{sinks=0;frames=0}
    $Flow='complete'
    $AuditStage=$externalController=$configuration=$restorePins=$null
    $callback=${function:Observe-RetainedNativeProcess}
    try{
        Initialize-RetainedDockerClient $state $pin
        $pair=New-DispatchFixture $state $pgId $auditId @{} -Callback $callback
        $auditContext=$pair.audit.context
        $auditStore=$pair.audit.store
        $context=$pair.pg.context
        $store=$pair.pg.store
        $client=${function:Invoke-Docker}
        $peer=$pair.work.peer
        $clock=$pair.work.clock
        $meter=@{workContext=$pair.work;dispatch=$pair.scope;inflightPending=$false;nativeDispatches=0;sql=0;workInspections=0;
            processObservationChecks=0;probePlan=$null;probeChecks=0}
        if($fault -ceq 'control'){
            $null=Invoke-RetainedPgNative $pgCommand
            $null=Invoke-RetainedAuditNative $auditCommand
            $null=Pg-Sql postgres create-fleetory $createSql
            $proof=$null
            $roles=Close-RetainedDispatch $state $pair.scope ([ref]$proof)
            Assert-Pair ($roles.postgres -eq 2 -and $roles.audit -eq 1 -and $counts.frames -eq 12 -and $meter.sql -eq 1 -and
                $meter.workInspections -eq 3 -and $counts.sinks -eq 3 -and $meter.processObservationChecks -eq 6 -and
                $proof.projectionBound -and $proof.dispatches -eq 3 -and $proof.workConfirmations -eq 6 -and
                $proof.resourceChecks -eq 6 -and $proof.observerConfirmations -eq 6) 'bad control'
            return
        }
        $sqlCommand=@('exec','-i','-e','PGCLIENTENCODING=UTF8',$pgId,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres')
        $payload=[Text.Encoding]::UTF8.GetBytes($createSql)
        $direct=@{WorkBinding=$pair.scope;WorkRole='postgres';WorkContext=$pair.work;ObserveProcess=$callback;TimeoutSeconds=15}
        if($fault -ceq 'replay'){$null=Invoke-RetainedPgNative $pgCommand}
        if($fault -ceq 'wrong-observer'){
            Confirm-DispatchFixture $state $pair
            $direct.ObserveProcess={throw 'unexpected callback'}
        }
        if($fault -ceq 'clone'){$peer=$peer.Clone()}
        $reason=''
        try{
            switch($fault){
                'pg-id' {$null=Invoke-RetainedAuditNative $auditCommand}
                'audit-swap' {$null=Invoke-RetainedAuditNative @('exec',$pgId,'sha256sum','/tool/ServerBackendProbe.dll')}
                'pg-swap' {$null=Invoke-RetainedPgNative @('exec',$auditId,'pg_isready','-q','-U','postgres')}
                'sql-byte' {$null=Pg-Sql postgres create-fleetory $createSql}
                'sql-policy' {$null=Pg-Sql postgres create-fleetory $createSql}
                'sql-swap' {$null=Pg-Sql postgres create-fleetory_signer $createSql}
                'sql-origin-empty' {$null=Pg-Sql postgres create-fleetory}
                'sql-origin-inventory' {$null=Pg-Sql fleetory inventory-fleetory $createSql}
                'sql-origin-context' {
                    $meter.workContext=$null
                    $null=Pg-Sql postgres create-fleetory $createSql
                }
                'sql-direct-purpose' {$null=Invoke-RetainedPgNative $sqlCommand $payload}
                'sql-direct-context' {
                    Confirm-DispatchFixture $state $pair
                    $direct.WorkContext=$null
                    $null=Invoke-Docker $sqlCommand $payload @direct -SqlPurpose create-fleetory
                }
                'sql-direct-swap' {
                    Confirm-DispatchFixture $state $pair
                    $null=Invoke-Docker $sqlCommand $payload @direct -SqlPurpose create-fleetory_signer
                }
                'early-poll' {Confirm-RetainedLiveWork -Observation}
                'wrong-observer' {$null=Invoke-Docker $pgCommand @direct}
                'replay' {$null=Invoke-Docker $pgCommand @direct}
                default {$null=Invoke-RetainedPgNative $pgCommand}
            }
        }catch{$reason=$_.Exception.GetBaseException().Message}
        Assert-Pair ($reason -cmatch $Expected) "$fault expected $Expected, got $reason"
        $origin=$fault -ceq 'sql-swap' -or $fault.StartsWith('sql-origin-',[StringComparison]::Ordinal)
        if($origin){
            Assert-Pair ($counts.frames -eq 0 -and $meter.workInspections -eq 0 -and
                $meter.nativeDispatches -eq 0 -and $meter.sql -eq 0) "$fault confirmed work"
        }
        $direct.WorkContext=$pair.work
        $rejected=$false
        try{$null=Invoke-Docker $pgCommand @direct}catch{
            $rejected=$true
            if($origin){Assert-Pair ($_.Exception.GetBaseException().Message -ceq 'observed-client-closed') "$fault left the owner live"}
        }
        $calls=[int]($fault -cin 'replay','silent')
        Assert-Pair ($rejected -and $counts.sinks -eq $calls -and
            $state.ContainsKey('DockerExecutableLease') -eq ($calls -gt 0)) "$fault unexpected delivery"
    }finally{Close-RetainedDockerClient $state}
}
$watch=[Diagnostics.Stopwatch]::StartNew()
$cleaning=$false
$createSql='CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;GRANT CONNECT ON DATABASE fleetory TO fleetory_server;'
$pgId='a'*64
$auditId='b'*64
$pgCommand=@('exec',$pgId,'pg_isready','-q','-U','postgres')
$auditCommand=@('exec',$auditId,'sha256sum','/tool/ServerBackendProbe.dll')
$root=[IO.Directory]::CreateTempSubdirectory('fleetory-peer-').FullName
$inert=Join-Path $root 'inert.bin'
try{
    [IO.File]::WriteAllBytes($inert,[byte[]](0,7,42))
    $pin=@{path=$inert;bytes=[long]3;sha256=(Get-FileHash -LiteralPath $inert).Hash.ToLowerInvariant()}
    Test-UnallocatedRefusal audit
    Test-UnallocatedRefusal postgres
    foreach($reason in 'window','deadline','admission','status-limit'){Test-ClosedWorkWindow $reason}
    Test-Dispatch control ''
    $faults=@{
        clone='ticket-peer$';peer='ticket-peer$';clock='ticket-peer$';lease='ticket-admission$'
        inspection='ticket-handle$';holder='ticket-handle$';cancel='ticket-handle$';output='ticket-handle$'
        copy='live-controller$';'wrong-observer'='live-controller$';'early-poll'='status-scope$'
        'pg-id'='live-id$';'audit-id'='live-id$';projection='ticket-admission$';nul='^Unexpected retained work-status reply'
        'audit-swap'='owned-target$';'pg-swap'='owned-target$'
        'sql-byte'='sql-packet$';'sql-policy'='live-controller$';'sql-swap'='sql-packet$'
        'sql-origin-empty'='retained-control-sql$';'sql-origin-inventory'='retained-inventory-raw$';'sql-origin-context'='retained-sql-allocation$'
        'sql-direct-purpose'='sql-purpose$';'sql-direct-context'='live-controller$';'sql-direct-swap'='sql-packet$'
        replay='ticket-pair$';silent='no-poll$'
    }
    foreach($item in $faults.GetEnumerator()){Test-Dispatch $item.Key $item.Value}
    Assert-Pair ($faults.Count -eq 28) 'case count'
}finally{
    $owned=[IO.DirectoryInfo]::new($root)
    Assert-Pair ($owned.Parent.FullName -ceq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -and
        $owned.Name.StartsWith('fleetory-peer-',[StringComparison]::Ordinal) -and
        -not ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'peer fixture ownership'
    [IO.File]::Delete($inert)
    $owned.Delete($false)
}
Write-Output 'RETAINED WORK WINDOW PASS: 4 refusals, no status frames, inspections or native calls.'
Write-Output 'RETAINED COORDINATOR DISPATCH PASS: 2 roles, 6 polls, 28 refusals, 28 replay refusals, 2 preserved pre-allocation refusals, 4 SQL origin refusals before work.'
