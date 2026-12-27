#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'historical/RetainedInFlightSql.ps1')
. (Join-Path $pilot 'historical/RetainedCoupledAudit.ps1')
. (Join-Path $pilot 'HistoricalAuditInputPins.ps1')
$pg='a'*64
$audit='b'*64
$live='34a0a00d-0001-4011-8ead-ffeeddccbbaa'
$capture='badccafe-1111-4aaa-89ee-abcdaaaaaaaa'
$dispatch=New-RetainedDispatchBinding $pg $audit $live $capture
if($dispatch -isnot [Collections.ObjectModel.ReadOnlyDictionary[string,string]]){
    throw 'Expected a read-only dispatch binding'
}
$data=[byte[]](0,1,2,3,4)
$client=@('exec','-i','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',$audit,'dotnet','/tool/ServerBackendProbe.dll')
$state=@{positive=0;refused=0;invalidBindings=0}
function Test-Envelope([string[]]$Vector,[byte[]]$Bytes=$null,[int]$Timeout=15,[switch]$Refuse,$ProbePlan=$null,[int]$ProbeChecks=0){
    $isPg=$Vector -ccontains $pg
    $owner=if($isPg){$pg}else{$audit}
    $role=if($isPg){'postgres'}else{'audit'}
    try{
        $probe=@{}
        if($null -ne $ProbePlan){
            $probe.ProbePlan=$ProbePlan
            $probe.ProbeChecks=$ProbeChecks
        }
        Assert-RetainedObservedWorkArguments $Vector -ExpectedIdentifier $owner -ExpectedRole $role -InputBytes $Bytes `
            -Dispatch $dispatch -TimeoutSeconds $Timeout @probe
    }catch{
        if(-not $Refuse -or $_.Exception.Message -cnotmatch '^Audit data fixture refused: observed-client-'){throw}
        $state.refused++
        return
    }
    if($Refuse){throw ('Unexpected acceptance in case '+$state.refused)}
    $state.positive++
}
function Test-LiveCalls([string[]]$ArgsList,[byte[]]$Bytes=$null){
    Test-Envelope $ArgsList $Bytes
    Test-Envelope $ArgsList $Bytes 16 -Refuse
    Test-Envelope $ArgsList $Bytes 14 -Refuse
    Test-Envelope $ArgsList ([byte[]]::new(0)) -Refuse
    if($null -eq $Bytes){Test-Envelope $ArgsList $data -Refuse}else{Test-Envelope $ArgsList -Refuse}
    foreach($flags in @(@('-d','-d'),@('-i','-i'),@('-i','-d'),@('-e','HOME=/tmp'))){
        Test-Envelope (@('exec')+$flags+$ArgsList[1..($ArgsList.Length-1)]) $Bytes -Refuse
    }
    foreach($extra in ([string][char]0),([string][char]173),([string][char]13)){
        $bad=$ArgsList.Clone()
        $bad[-1]+=$extra
        Test-Envelope $bad $Bytes -Refuse
    }
}
Test-LiveCalls @('exec',$pg,'pg_isready','-q','-U','postgres')
Test-LiveCalls @('exec',$pg,'initdb','-D','/var/lib/postgresql/18/recovery','--auth-local=peer','--auth-host=reject','--no-instructions')
Test-LiveCalls @('exec',$pg,'pg_ctl','-D','/var/lib/postgresql/18/recovery','stop','-m','fast','-w','-t','5')
Test-LiveCalls @('exec','-d',$pg,'postgres','-D','/var/lib/postgresql/18/recovery','-c','listen_addresses=','-c','unix_socket_directories=/var/run/postgresql','-c','shared_buffers=32MB','-c','max_connections=20','-c','password_encryption=scram-sha-256','-c','log_statement=none','-c','log_min_error_statement=panic')
$sql=@($pg,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d')
foreach($db in 'postgres','fleetory','fleetory_signer'){
    Test-LiveCalls (@('exec','-i','-e','PGCLIENTENCODING=UTF8')+$sql+@($db)) $data
}
$delay=@('exec','-i','-e',('PGAPPNAME=fleetory-inflight-'+$live))+$sql+@('postgres')
$q=[Text.Encoding]::UTF8.GetBytes(('SELECT pg_sleep(10) /* fleetory-inflight-'+$live+' */;'))
Test-LiveCalls $delay $q
Test-Envelope $delay $data -Refuse
$delay[3]='PGAPPNAME=fleetory-inflight-'+$capture
Test-Envelope $delay $q -Refuse
Test-LiveCalls (@('exec','-d','-e',('PGAPPNAME=fleetory-restore-lock-'+$live))+$sql+@('fleetory','-c','BEGIN; LOCK TABLE platform.audit_events IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(30); ROLLBACK;'))
$restore=@('--exit-on-error','--single-transaction','--no-password','--role=fleetory_migrator','--username=postgres','--dbname=fleetory')
Test-LiveCalls (@('exec','-i',$pg,'pg_restore')+$restore) $data
Test-LiveCalls (@('exec','-i',$pg,'pg_restore','--section=pre-data')+$restore) $data
Test-LiveCalls (@('exec','-i','-e',('PGAPPNAME=fleetory-restore-'+$live),$pg,'pg_restore','--data-only')+$restore) $data
Test-Envelope (@('exec','-i','-e',('PGAPPNAME=fleetory-restore-'+$capture),$pg,'pg_restore','--data-only')+$restore) $data -Refuse
Test-LiveCalls @('exec',$audit,'/bin/mkdir','-m','700','/tmp/empty-ca-dir')
Test-LiveCalls @('exec',$audit,'/bin/cat','/tmp/immudb.pid')
Test-LiveCalls @('exec',$audit,'/bin/kill','-0','13')
Test-LiveCalls @('exec',$audit,'sha256sum','/tool/ServerBackendProbe.dll')
foreach($op in 'login','verify','restore'){Test-LiveCalls (Get-ImmuDataCliArguments $audit $op) $data}
Test-Envelope (Get-ImmuDataCliArguments $audit 'backup') $data -Refuse
foreach($op in 'audit-health','retained-runtime'){Test-LiveCalls ($client+@($op))}
$frame=[Text.Encoding]::UTF8.GetBytes((@{fixture=$capture;field='generated'}|ConvertTo-Json -Compress))
foreach($op in 'history-users','observation-read','observation-history-read','retained-readonly-host','pair-closed'){
    Test-LiveCalls ($client+@($op)) $frame
    foreach($invalid in '{}','[]','not JSON','{"fixture":1}',('{"fixture":"'+$live+'"}'),
        ('{"fixture":"'+$capture+'","Fixture":"'+$capture+'"}'),('{"fixture":"'+$capture+'","fixture":"'+$capture+'"}')){
        Test-Envelope ($client+@($op)) ([Text.Encoding]::UTF8.GetBytes($invalid)) -Refuse
    }
}
foreach($op in 'audit-expectations','audit-history-expectations'){
    Test-LiveCalls ($client+@($op,(Get-ImmuDataHash $data),$capture)) $data
    Test-Envelope ($client+@($op,('f'*64),$capture)) $data -Refuse
    Test-Envelope ($client+@($op,(Get-ImmuDataHash $data),$live)) $data -Refuse
}
Test-LiveCalls (Get-RetainedAuditStartArguments $audit)
foreach($ref in $pg,$audit){
    Test-LiveCalls @('exec','-i',$ref,'/bin/sh','-c','set -eu; umask 077; test ! -L "$1"; cat > "$1"; stat -c %a:%u:%h "$1"; sha256sum "$1"','fixture','/tmp/ca.pem') $data
}
Test-LiveCalls @('exec','-i',$pg,'pg_restore','--exit-on-error','--single-transaction','--no-password','--role=fleetory_signer_owner','--username=postgres','--dbname=fleetory_signer') $data
Test-LiveCalls @('exec','-d',$pg,'postgres','-D','/var/lib/postgresql/18/recovery','-c','listen_addresses=127.0.0.1','-c','unix_socket_directories=/var/run/postgresql','-c','shared_buffers=32MB','-c','max_connections=20','-c','password_encryption=scram-sha-256','-c','log_statement=none','-c','log_min_error_statement=panic','-c','hba_file=/tmp/hba.conf','-c','ssl=on','-c','ssl_cert_file=/tmp/server.crt','-c','ssl_key_file=/tmp/server.key','-c','ssl_min_protocol_version=TLSv1.2')
Test-Envelope @('exec','-i',$pg,'psql','-XqAt','-U','postgres','-d','postgres') $data -Refuse
Test-Envelope (@('exec','-i')+$sql+@('postgres')) $data 2 -Refuse

# Require the owner and role to agree with each other, the binding and the target.
$ready=@('exec',$pg,'pg_isready','-q','-U','postgres')
foreach($pair in @(@('',''),@('','postgres'),@($pg,''),@($pg,'audit'),@($audit,'postgres'),@($audit,'audit'),@(('f'*64),'postgres'))){
    try{
        Assert-RetainedObservedWorkArguments $ready -ExpectedIdentifier $pair[0] -ExpectedRole $pair[1] `
            -InputBytes $null -Dispatch $dispatch -TimeoutSeconds 15
    }catch{
        if($_.Exception.Message -cnotmatch '^Audit data fixture refused: observed-client-'){throw}
        $state.refused++
        continue
    }
    throw 'Accepted an inconsistent owner or role'
}

foreach($invalid in @('','not-a-uuid',[guid]::Empty.ToString('D'),$live.ToUpperInvariant(),($live+[char]0))){
    foreach($nonces in @(@($invalid,$capture),@($live,$invalid))){
        try{
            $null=New-RetainedDispatchBinding $pg $audit $nonces[0] $nonces[1]
        }catch{
            if($_.Exception.Message -cnotmatch '^Audit data fixture refused: '){throw}
            $state.invalidBindings++
            continue
        }
        throw 'Accepted an invalid dispatch nonce'
    }
}

try{
    $null=New-RetainedDispatchBinding $pg $audit $live $live
    throw 'Accepted identical dispatch nonces'
}catch{
    if($_.Exception.Message -cnotmatch '^Audit data fixture refused: '){throw}
    $state.invalidBindings++
}

# Bind inventory, digest and probe execution to the exact readback stage.
$entries=@(foreach($n in 'deps.json','dll','runtimeconfig.json','symbols.json'){
    @{kind='f';path=('ServerBackendProbe.'+$n);bytes=[long]1;sha256=('2'*64)}
})
$plan=New-RetainedProbeReadback @{schema='fleetory.historical-probe-bundle.v1';files=4;entries=$entries;sha256=('4'*64)} $audit ('5'*64)
$list=$plan.ListCommand.Split([char]0)
$hash=$plan.HashCommand.Split([char]0)
$run=$client+@('audit-health')
Test-Envelope $list -ProbePlan $plan -ProbeChecks 0
Test-Envelope $hash -ProbePlan $plan -ProbeChecks 1
Test-Envelope $run -ProbePlan $plan -ProbeChecks 2
foreach($step in 0,1){
    $vector=if($step -eq 0){$list}else{$hash}
    for($n=0;$n -lt $vector.Length;$n++){
        $change=$vector.Clone()
        $change[$n]+='x'
        Test-Envelope $change -ProbePlan $plan -ProbeChecks $step -Refuse
    }
    Test-Envelope $vector $data -ProbePlan $plan -ProbeChecks $step -Refuse
    Test-Envelope $vector -ProbePlan $plan -ProbeChecks (1-$step) -Refuse
    Test-Envelope $vector -ProbePlan $plan -ProbeChecks 2 -Refuse
    Test-Envelope $run -ProbePlan $plan -ProbeChecks $step -Refuse
    Test-Envelope ($vector+@('')) -ProbePlan $plan -ProbeChecks $step -Refuse
    Test-Envelope (@('exec','-i')+$vector[1..($vector.Length-1)]) -ProbePlan $plan -ProbeChecks $step -Refuse
    Test-Envelope $vector -Refuse
    Test-Envelope $vector $null 16 -ProbePlan $plan -ProbeChecks $step -Refuse
}
Test-Envelope @('exec',$audit,'sha256sum','/tool/ServerBackendProbe.dll') -ProbePlan $plan -ProbeChecks 1 -Refuse
Test-Envelope ($hash[0..6]+@($hash[7]+[char]0+$hash[8])) -ProbePlan $plan -ProbeChecks 1 -Refuse
Test-Envelope ($hash[0..6]+@($hash[8],$hash[7])) -ProbePlan $plan -ProbeChecks 1 -Refuse
Test-Envelope $run $null 14 -ProbePlan $plan -ProbeChecks 2 -Refuse
foreach($ids in @(@('',$audit),@($pg,$pg),@($pg,$audit.ToUpperInvariant()),@($pg,($audit+[char]0)))){
    try{$null=New-RetainedDispatchBinding $ids[0] $ids[1] $live $capture}
    catch{
        if($_.Exception.Message -cnotmatch '^Audit data fixture refused: observed-client-ids$'){throw}
        $state.invalidBindings++
        continue
    }
    throw 'Accepted invalid binding IDs'
}
foreach($flow in 'inflight-sql-exit','inflight-restore-exit'){
    $observation=if($flow -ceq 'inflight-sql-exit'){
        @{inflightApplication='fleetory-inflight-'+$live;inflightSql=[Text.Encoding]::UTF8.GetString($q)}
    }else{@{inflightApplication='fleetory-restore-'+$live;restoreLockApplication='fleetory-restore-lock-'+$live}}
    Assert-RetainedObserverScope $dispatch $pg $flow $observation
    $state.positive++
    foreach($change in @($observation.Keys)+@('target','flow')){
        $copy=$observation.Clone()
        $copy[$change]+='x'
        $target=if($change -ceq 'target'){$audit}else{$pg}
        $fault=if($change -ceq 'flow'){'complete'}else{$flow}
        try{Assert-RetainedObserverScope $dispatch $target $fault $copy}
        catch{
            if($_.Exception.Message -cnotmatch '^Audit data fixture refused: observed-client-observer-'){throw}
            $state.refused++
            continue
        }
        throw 'Accepted wrong active operation'
    }
}
if($state.positive -ne 38 -or $state.refused -ne 463 -or $state.invalidBindings -ne 15){
    throw ($state|ConvertTo-Json -Compress)
}
'RetainedWorkEnvelope passed: 38 accepted, 463 rejected, 15 invalid bindings'
