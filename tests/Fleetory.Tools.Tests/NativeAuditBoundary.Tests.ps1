#requires -Version 7.3
param([switch]$PassThru)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/ProviderRecoveryCredential.ps1')
. (Join-Path $PSScriptRoot 'NativeSignerFixture.ps1')
. (Join-Path $PSScriptRoot 'NativeAuditFixture.ps1')
$session=[Guid]::NewGuid().ToString('D');$id='a'*64;$database='b'*64;$imageId='sha256:'+('c'*64);$now=[DateTimeOffset]::UtcNow
$null=Get-NativeAuditArguments $session $database
$base=@{Id=$id;Name=('/fleetory-native-audit-'+$session.Replace('-',''));Image=$imageId;Created=$now.ToString('O');
    Config=@{Image=(Get-NativeAuditImageName $session);Labels=@{'fleetory.native-audit.session'=$session};User='3322:3322';Entrypoint=@('/bin/sh');Cmd=@('-c','exec /bin/sleep 3300')};
    Path='/bin/sh';Args=@('-c','exec /bin/sleep 3300');RestartCount=0;
    State=@{Status='running';Running=$true;Paused=$false;Restarting=$false;Dead=$false;Pid=351};NetworkSettings=@{Networks=@{}};Mounts=@();HostConfig=@{RestartPolicy=@{Name='no';MaximumRetryCount=0};AutoRemove=$true;NetworkMode=('container:'+$database);ReadonlyRootfs=$true;Privileged=$false;PublishAllPorts=$false;PortBindings=@{};
        PidMode='';IpcMode='private';CapAdd=@();CapDrop=@('ALL');SecurityOpt=@('no-new-privileges');Memory=402653184;NanoCpus=1000000000;PidsLimit=128;
        Binds=@();Devices=@();DeviceRequests=@();VolumesFrom=@();Tmpfs=$script:nativeAuditTmpfs.Clone();Ulimits=@(@{Name='core';Soft=0;Hard=0})}}
Assert-NativeAudit $base $id $session $imageId $database $now.AddSeconds(-1)
$refused=0
foreach($mutation in @(
    {param($x)$x.State.Paused=$true},{param($x)$x.RestartCount='0'},
    {param($x)$x.Args=@('exec /bin/sleep 3300')},{param($x)$x.HostConfig.RestartPolicy.Name='unless-stopped'},
    {param($x)$x.Name='/source'},{param($x)$x.Id='b'*64},{param($x)$x.Config.Labels['fleetory.native-audit.session']=[Guid]::NewGuid().ToString('D')},
    {param($x)$x.Config.User='0'},{param($x)$x.HostConfig.NetworkMode='host'},{param($x)$x.HostConfig.NetworkMode='container:source'},
    {param($x)$x.HostConfig.Privileged=$true},{param($x)$x.HostConfig.ReadonlyRootfs=$false},{param($x)$x.HostConfig.AutoRemove=$false},
    {param($x)$x.HostConfig.Memory=0},{param($x)$x.Mounts=@(@{Type='bind';Source='/live';Destination='/data'})},
    {param($x)$x.HostConfig.PortBindings=@{'8090/tcp'=@{HostPort='8090'}}},{param($x)$x.HostConfig.CapAdd=@('SYS_ADMIN')},
    {param($x)$x.HostConfig.PidMode='host'},{param($x)$x.Config.Cmd=@('-c','sleep 99999')},
    {param($x)$x.HostConfig.Tmpfs['/data']='rw,mode=0777'},{param($x)$x.HostConfig.Ulimits[0].Soft=-1}
)){
    $copy=$base|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable;& $mutation $copy
    try{Assert-NativeAudit $copy $id $session $imageId $database $now.AddSeconds(-1)}
    catch{if($_.Exception.Message -cnotmatch '^Native signer fixture refused: audit-'){throw};$refused++;continue}
    throw 'Unsafe native audit runtime accepted.'
}
if($refused -ne 21){throw 'Audit boundary checks incomplete.'}
Write-Host 'NATIVE AUDIT BOUNDARY PASS: 21 unsafe runtime mutations refused; no Docker or original inputs.'
$standalone=$base|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable
$standalone.Config.Image=$imageId
Assert-NativeAudit $standalone $id $session $imageId $database $now.AddSeconds(-1) -Untagged
$arguments=Get-NativeAuditArguments $session $database -Untagged -PairImageId $imageId
if($arguments[-3] -cne $imageId -or ($arguments -join ' ').Contains('/run/fleetory-native:')){throw 'Wrong standalone audit arguments.'}
foreach($invalid in @('',(Get-NativeAuditImageName $session))){
    try{$null=Get-NativeAuditArguments $session $database -Untagged -PairImageId $invalid}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: audit-pair-image'){throw};continue}
    throw 'Standalone image ID required.'
}
$pair=$base|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable
$pair.Config.Image=$imageId
$pair.HostConfig.Tmpfs['/run/fleetory-native']=$script:nativeAuditPairSecretsTmpfs
Assert-NativeAudit $pair $id $session $imageId $database $now.AddSeconds(-1) -PairSecrets
$pairArguments=Get-NativeAuditArguments $session $database -PairSecrets -PairImageId $imageId
if($pairArguments[-3] -cne $imageId){throw 'Expected a full pair image ID.'}
foreach($invalid in @('',(Get-NativeAuditImageName $session),$imageId.Substring(0,70),($imageId+"`n"))){
    try{$null=Get-NativeAuditArguments $session $database -PairSecrets -PairImageId $invalid}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: audit-pair-image'){throw};continue}
    throw 'Unbound pair image accepted.'
}
foreach($invalid in @((Get-NativeAuditImageName $session),('sha256:'+('d'*64)))){
    $pair.Config.Image=$invalid
    try{Assert-NativeAudit $pair $id $session $imageId $database $now.AddSeconds(-1) -PairSecrets -CleanupOnly}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: audit-ownership'){throw};continue}
    throw 'Drifted pair image accepted.'
}
$pair.Config.Image=$imageId
Write-Host 'NATIVE AUDIT IMAGE PASS 6 refusals'
if(@($pairArguments|Where-Object {$_ -ceq ('/run/fleetory-native:'+$script:nativeAuditPairSecretsTmpfs)}).Count -ne 1){throw 'Pair secret mount arguments drifted.'}
$pairRefused=0
$pair.Config.Image=Get-NativeAuditImageName $session
try{Assert-NativeAudit $pair $id $session $imageId $database $now.AddSeconds(-1)}catch{$pairRefused++}
$pair.Config.Image=$imageId
foreach($mutation in @(
    {param($x)$x.HostConfig.Tmpfs.Remove('/run/fleetory-native')},
    {param($x)$x.HostConfig.Tmpfs['/run/fleetory-native']='rw,noexec,nosuid,nodev,size=16m,uid=3322,gid=3322,mode=0777'},
    {param($x)$x.HostConfig.Tmpfs['/run/fleetory-native']='rw,noexec,nosuid,nodev,size=16m,uid=1654,gid=1654,mode=0700'},
    {param($x)$x.HostConfig.Tmpfs['/run/fleetory-native']='rw,noexec,nosuid,nodev,size=0,uid=3322,gid=3322,mode=0700'},
    {param($x)$x.HostConfig.Tmpfs['/run/fleetory-native']='rw,exec,nosuid,nodev,size=16m,uid=3322,gid=3322,mode=0700'},
    {param($x)$x.HostConfig.Tmpfs['/run/other']=$x.HostConfig.Tmpfs['/run/fleetory-native'];$x.HostConfig.Tmpfs.Remove('/run/fleetory-native')},
    {param($x)$x.HostConfig.Tmpfs['/extra']='rw,size=1m,mode=0700'}
)){
    $copy=$pair|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable;$null=& $mutation $copy
    try{Assert-NativeAudit $copy $id $session $imageId $database $now.AddSeconds(-1) -PairSecrets}
    catch{if($_.Exception.Message -cnotmatch '^Native signer fixture refused: audit-'){throw};$pairRefused++;continue}
    throw 'Unsafe pair secret mount accepted.'
}
if($pairRefused -ne 8){throw 'Pair secret mount checks incomplete.'}
Write-Host 'NATIVE AUDIT PAIR MOUNT PASS: 8 unsafe profile/mount mutations refused; no Docker or original inputs.'
& (Join-Path $PSScriptRoot 'NativeStandaloneStores.Tests.ps1')
if($PassThru){return $refused}
