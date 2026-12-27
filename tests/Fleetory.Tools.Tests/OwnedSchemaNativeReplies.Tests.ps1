param([Parameter(Mandatory)][string]$Python)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/PublicOwnedRestoreSchema.ps1')
# A copied public interpreter is only an ordinary, held identity fixture. It is
# never executed: every schema native call is intercepted by the model below.
$fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('schema-executable-model-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($fixtureRoot)
$Docker=Join-Path $fixtureRoot $(if($IsWindows){'docker.exe'}else{'docker'})
[IO.File]::Copy((Get-Command $Python -CommandType Application).Source,$Docker,$false)
try {
$pin=(Get-FileHash -LiteralPath $Docker -Algorithm SHA256).Hash.ToLowerInvariant()
$script:fakeImage='sha256:'+('d'*64);$script:fakeContainer='c'*64;$script:checks=0
function Check($Value,$Message){if(-not $Value){throw $Message};$script:checks++}
function Reply([int]$Code,[string]$Out='', [string]$Err=''){
 return @{ExitCode=$Code;StdoutBytes=[Text.Encoding]::UTF8.GetBytes($Out);StderrBytes=[Text.Encoding]::UTF8.GetBytes($Err)}
}
function ModelImage {
 $ctx=@{Fixture=[guid]::NewGuid().ToString('D');Root='generated-public';ImageName='generated';ProbeHash=('b'*64);ImageId=$null;ImageClaimed=$false}
 $client={};$reply=[Func[Tuple[int,byte[],byte[]]]]{[Tuple]::Create(0,[Text.Encoding]::ASCII.GetBytes($script:fakeImage+"`n"),[byte[]]@())}
 $null=[Fleetory.Pilot.AuditImageCustody]::Build($ctx,$client,[byte[]]@(1,2,3),$reply)
 return @{Context=$ctx;Client=$client}
}
function Profile {
 return @{
  Id=$script:fakeContainer;Image=$script:fakeImage;Mounts=@()
  Config=@{Image=$script:fakeImage;User='3322:3322';Entrypoint=@('dotnet');Cmd=@('/tool/ServerBackendProbe.dll','restore-schema')}
  State=@{Status='created';Running=$false;Pid=0}
  HostConfig=@{
   NetworkMode='none';ReadonlyRootfs=$true;Privileged=$false;AutoRemove=$false
   Memory=268435456;NanoCpus=1000000000;PidsLimit=64;CapDrop=@('ALL');CapAdd=@()
   PidMode='';IpcMode='private';UTSMode='';Binds=@();Devices=@();DeviceRequests=@()
   SecurityOpt=@('no-new-privileges:true');RestartPolicy=@{Name='no'}
   Tmpfs=@{'/tmp'='rw,noexec,nosuid,nodev,size=67108864,uid=3322,gid=3322,mode=0700'}
   PublishAllPorts=$false;PortBindings=$null;Links=$null;VolumesFrom=$null
  }
  NetworkSettings=@{Ports=$null;Networks=@{}}
 }
}
function Get-InspectReply {
 $json=ConvertTo-Json -InputObject @($script:profile) -Depth 10 -Compress
 switch -CaseSensitive ($case){
  'inspect-object' {$json=$json.Substring(1,$json.Length-2)}
  'inspect-null' {$json='null'}
  'inspect-scalar' {$json='42'}
  'inspect-truncated' {$json=$json.Substring(0,$json.Length-1)}
  'inspect-trailing' {$json+='{}'}
  'inspect-empty' {$json='[]'}
  'inspect-pair' {$json=ConvertTo-Json -InputObject @($script:profile,$script:profile) -Depth 10 -Compress}
  'inspect-duplicate' {$json='[{"Id":"other",'+$json.Substring(2)}
  'inspect-escaped' {$json='[{"I\u0064":"other",'+$json.Substring(2)}
  'inspect-case' {$json='[{"id":"other",'+$json.Substring(2)}
  'inspect-nested' {$json=$json.Replace('"Name":"no"','"Name":"always","Name":"no"')}
  'inspect-extra-nested' {$json='[{"Extra":[{"key":1,"key":2}],'+$json.Substring(2)}
  'inspect-utf8' {
   # Invalid bytes inside an otherwise ignored field must not survive replacement decoding.
   $reply=Reply 0 ('[{"Extra":"X",'+$json.Substring(2))
   $reply.StdoutBytes[11]=0xff
   return $reply
  }
 }
 return Reply 0 $json
}
function Invoke-NativeBytes($File,[string[]]$Arguments,[int]$TimeoutSeconds,$ObserveProcess,[switch]$DockerClientEnvironment,$ExecutableLease,[int]$OutputLimit){
 Check ($File -ceq $Docker -and $TimeoutSeconds -eq 15 -and $OutputLimit -eq 262144 -and $DockerClientEnvironment -and $null -ne $ExecutableLease) 'fixed native boundary changed'
 Check ($Arguments[0] -ceq '--config' -and $Arguments[1] -ceq $script:config -and $Arguments[2] -ceq '--host') 'private endpoint/config changed'
 $expected=if($IsWindows){'npipe:////./pipe/dockerDesktopLinuxEngine'}else{'unix:///var/run/docker.sock'}
 Check ($Arguments[3] -ceq $expected) 'native endpoint changed'
 $a=$Arguments[4..($Arguments.Count-1)];$script:commands.Add(($a -join '|'))
 if($a[0] -ceq 'create'){
  Check (($a[-3..-1] -join '|') -ceq ($script:fakeImage+'|/tool/ServerBackendProbe.dll|restore-schema')) 'image/schema argv changed'
  Check (($a -contains '--network=none') -and ($a -contains '--read-only') -and ($a -contains '--restart=no') -and ($a -contains '--user=3322:3322')) 'fixed create boundary changed'
  Check ($null -ne $ObserveProcess) 'create observer missing'
  if($case -ceq 'loss-observed'){
   $script:alive=$false
   try{& $ObserveProcess $null ([Threading.CancellationToken]::None)}finally{$script:alive=$true}
  }
  if($case -cin @('loss-at-return','short-with-loss')){$script:alive=$false}
  if($case -ceq 'create-stderr'){return Reply 0 $script:createReply 'unexpected diagnostic'}
  return Reply 0 $script:createReply
 }
 if($a[0] -ceq 'inspect'){
  if($script:removed){return Reply 1 '' ('Error: no such container: '+$script:fakeContainer+"`n")}
  Check ($null -ne $ObserveProcess) 'inspect observer missing'
  return Get-InspectReply
 }
 if($a[0] -ceq 'start'){
  Check (($a -join '|') -ceq ('start|--attach|'+$script:fakeContainer)) 'start target changed'
  Check ($null -ne $ObserveProcess) 'start observer missing'
  return Reply $script:runCode $script:runReply $script:runError
 }
 if($a[0] -ceq 'rm'){
  Check (($a -join '|') -ceq ('rm|--force|'+$script:fakeContainer)) 'cleanup target changed'
  Check ($null -eq $ObserveProcess) 'cleanup inherited dead controller observer'
  $script:removed=$true;return Reply 0 ($script:fakeContainer+"`n")
 }
 throw 'Unexpected modeled native operation'
}
$mutations=@{
 'image'={ $script:profile.Image='sha256:'+('e'*64) }
 'config-image'={ $script:profile.Config.Image='alias' }
 'running'={ $script:profile.State.Running=$true }
 'pid'={ $script:profile.State.Pid=1 }
 'status'={ $script:profile.State.Status='exited' }
 'user'={ $script:profile.Config.User='0:0' }
 'entrypoint'={ $script:profile.Config.Entrypoint=@('sh') }
 'command'={ $script:profile.Config.Cmd=@('/tool/ServerBackendProbe.dll','serve') }
 'network'={ $script:profile.HostConfig.NetworkMode='host' }
 'readonly'={ $script:profile.HostConfig.ReadonlyRootfs=$false }
 'privileged'={ $script:profile.HostConfig.Privileged=$true }
 'autoremove'={ $script:profile.HostConfig.AutoRemove=$true }
 'mount'={ $script:profile.Mounts=@(@{Source='/';Destination='/host'}) }
 'memory'={ $script:profile.HostConfig.Memory=268435457 }
 'cpu'={ $script:profile.HostConfig.NanoCpus=1000000001 }
 'pids'={ $script:profile.HostConfig.PidsLimit=65 }
 'cap-drop'={ $script:profile.HostConfig.CapDrop=@() }
 'cap-add'={ $script:profile.HostConfig.CapAdd=@('SYS_ADMIN') }
 'pid-mode'={ $script:profile.HostConfig.PidMode='host' }
 'ipc-mode'={ $script:profile.HostConfig.IpcMode='host' }
 'uts-mode'={ $script:profile.HostConfig.UTSMode='host' }
 'bind'={ $script:profile.HostConfig.Binds=@('/:/host') }
 'device'={ $script:profile.HostConfig.Devices=@('device') }
 'gpu'={ $script:profile.HostConfig.DeviceRequests=@('device') }
 'nnp'={ $script:profile.HostConfig.SecurityOpt=@() }
 'restart'={ $script:profile.HostConfig.RestartPolicy.Name='always' }
 'tmpfs'={ $script:profile.HostConfig.Tmpfs['/tmp']='rw,exec' }
 'extra-tmpfs'={ $script:profile.HostConfig.Tmpfs['/other']='rw' }
 'wrong-id'={ $script:profile.Id='e'*64 }
 'opened-database'={ $script:runReply=$script:runReply.Replace('"databaseOpened":false','"databaseOpened":true') }
 'started-http'={ $script:runReply=$script:runReply.Replace('"httpHostStarted":false','"httpHostStarted":true') }
 'issuer'={ $script:runReply=$script:runReply.Replace('"issuerActivated":false','"issuerActivated":true') }
 'empty-sql'={ $script:runReply=$script:runReply.Replace('SELECT 1;','') }
 'duplicate-key'={ $script:runReply=$script:runReply.Replace('"sql":','"sql":"extra","sql":') }
 'extra-key'={ $script:runReply=$script:runReply.Replace('"sql":','"extra":false,"sql":') }
 'wrong-category'={ $script:runReply=$script:runReply.Replace('restore-schema','serve') }
 'stderr'={ $script:runError='failed' }
 'exit-code'={ $script:runCode=1 }
}
$valid=@{
 'normal'={}
 'inspect-empty-maps'={
  $script:profile.HostConfig.PortBindings=@{}
  $script:profile.HostConfig.Links=@()
  $script:profile.HostConfig.VolumesFrom=@()
  $script:profile.NetworkSettings.Ports=@{}
  $script:profile.NetworkSettings.Networks=@{none=@{}}
 }
 'inspect-null-lists'={
  $script:profile.HostConfig.CapAdd=$null
  $script:profile.HostConfig.Binds=$null
  $script:profile.HostConfig.Devices=$null
  $script:profile.HostConfig.DeviceRequests=$null
 }
}
$invalidJson=@('inspect-object','inspect-null','inspect-scalar','inspect-truncated','inspect-trailing',
 'inspect-duplicate','inspect-escaped','inspect-case','inspect-nested','inspect-extra-nested','inspect-utf8')
$invalidCount=@('inspect-empty','inspect-pair')
$invalidProfile=@{
 'inspect-id-type'={ $script:profile.Id=@($script:fakeContainer) }
 'inspect-case-field'={ $script:profile.Remove('Id');$script:profile['id']=$script:fakeContainer }
 'inspect-config-list'={ $script:profile.Config=@($script:profile.Config) }
 'inspect-running-number'={ $script:profile.State.Running=0 }
 'inspect-pid-string'={ $script:profile.State.Pid='0' }
 'inspect-privileged-null'={ $script:profile.HostConfig.Privileged=$null }
 'inspect-readonly-number'={ $script:profile.HostConfig.ReadonlyRootfs=1 }
 'inspect-autoremove-string'={ $script:profile.HostConfig.AutoRemove='false' }
 'inspect-memory-string'={ $script:profile.HostConfig.Memory='268435456' }
 'inspect-cpu-string'={ $script:profile.HostConfig.NanoCpus='1000000000' }
 'inspect-pids-string'={ $script:profile.HostConfig.PidsLimit='64' }
 'inspect-entrypoint-string'={ $script:profile.Config.Entrypoint='dotnet' }
 'inspect-command-joined'={ $script:profile.Config.Cmd='/tool/ServerBackendProbe.dll|restore-schema' }
 'inspect-command-list'={ $script:profile.Config.Cmd=@('/tool/ServerBackendProbe.dll|restore-schema') }
 'inspect-capdrop-string'={ $script:profile.HostConfig.CapDrop='ALL' }
 'inspect-security-string'={ $script:profile.HostConfig.SecurityOpt='no-new-privileges:true' }
 'inspect-device-map'={ $script:profile.HostConfig.Devices=@{} }
 'inspect-mount-null'={ $script:profile.Mounts=$null }
 'inspect-mount-map'={ $script:profile.Mounts=@{} }
 'inspect-tmpfs-list'={ $script:profile.HostConfig.Tmpfs=@($script:profile.HostConfig.Tmpfs) }
 'inspect-publish'={ $script:profile.HostConfig.PublishAllPorts=$true }
 'inspect-publish-number'={ $script:profile.HostConfig.PublishAllPorts=0 }
 'inspect-bindings'={ $script:profile.HostConfig.PortBindings=@{'80/tcp'=@(@{HostPort='8080'})} }
 'inspect-bindings-list'={ $script:profile.HostConfig.PortBindings=@() }
 'inspect-links'={ $script:profile.HostConfig.Links=@('other:alias') }
 'inspect-links-map'={ $script:profile.HostConfig.Links=@{} }
 'inspect-volumes'={ $script:profile.HostConfig.VolumesFrom=@('other') }
 'inspect-volumes-string'={ $script:profile.HostConfig.VolumesFrom='' }
 'inspect-ports'={ $script:profile.NetworkSettings.Ports=@{'80/tcp'=$null} }
 'inspect-ports-list'={ $script:profile.NetworkSettings.Ports=@() }
 'inspect-network-null'={ $script:profile.NetworkSettings.Networks=$null }
 'inspect-network-list'={ $script:profile.NetworkSettings.Networks=@() }
 'inspect-network-bridge'={ $script:profile.NetworkSettings.Networks=@{bridge=@{}} }
 'inspect-network-extra'={ $script:profile.NetworkSettings.Networks=@{none=@{};bridge=@{}} }
 'inspect-network-case'={ $script:profile.NetworkSettings.Networks=@{None=@{}} }
 'inspect-network-value'={ $script:profile.NetworkSettings.Networks=@{none=$null} }
}
# Exercise absence separately from null, including fields with otherwise valid null values.
$missing=@{}
$baseline=Profile
foreach($section in @('','Config','State','HostConfig','NetworkSettings','HostConfig.RestartPolicy','HostConfig.Tmpfs')){
 $fields=$baseline
 if($section){foreach($part in $section.Split('.')){$fields=$fields[$part]}}
 foreach($field in $fields.Keys){$missing["missing-$section-$field"]=@{Section=$section;Field=$field}}
}
$duringCreate=@('loss-observed','loss-at-return','short-with-loss','create-stderr')
$afterInspect=@('opened-database','started-http','issuer','empty-sql','duplicate-key','extra-key','wrong-category','stderr','exit-code')
$profileFaults=@($mutations.Keys|Where-Object {$_ -cnotin $afterInspect})+@($invalidProfile.Keys)+@($missing.Keys)
$cases=@('controller-loss','invalid-create')+$duringCreate+@($valid.Keys)+$invalidJson+$invalidCount+$profileFaults+$afterInspect
foreach($case in $cases){
 $model=ModelImage;$script:config=Join-Path ([IO.Path]::GetTempPath()) ('owned-schema-model-'+[guid]::NewGuid().ToString('N'))
 $script:profile=Profile;$script:removed=$false;$script:alive=$true;$script:commands=[Collections.Generic.List[string]]::new()
 $script:createReply=$script:fakeContainer+"`n";$script:runCode=0;$script:runError=''
 $script:runReply='{"category":"restore-schema","databaseOpened":false,"httpHostStarted":false,"issuerActivated":false,"sql":"SELECT 1;"}'
 if($valid.ContainsKey($case)){$null=& $valid[$case]}
 if($invalidProfile.ContainsKey($case)){$null=& $invalidProfile[$case]}
 if($missing.ContainsKey($case)){
  $entry=$missing[$case];$fields=$script:profile
  if($entry.Section){foreach($part in $entry.Section.Split('.')){$fields=$fields[$part]}}
  $fields.Remove($entry.Field)
 }
 if($mutations.ContainsKey($case)){$null=& $mutations[$case]}
 if($case -ceq 'invalid-create'){$script:createReply+='extra'}
 if($case -ceq 'short-with-loss'){$script:createReply=$script:fakeContainer}
 $script:readyCalled=$false
 $ready={param($Id)$script:readyCalled=$true;if($case -ceq 'controller-loss'){$script:alive=$false}}
 $failed=$false;$result=$null;$reason=''
 try{$result=Invoke-PublicOwnedRestoreSchema $Docker $pin $script:config $model.Context $model.Client {return $script:alive} $ready}
 catch{$failed=$true;$reason=$_.Exception.GetBaseException().Message}
 Check ($failed -eq (-not $valid.ContainsKey($case))) ('unexpected result '+$case)
 Check (-not (Test-Path -LiteralPath $script:config)) ('config cleanup '+$case)
 if($case -cin $duringCreate){
  $expected=switch($case){
   'short-with-loss' {'Audit native ID reply refused.'}
   'create-stderr' {'Original schema creation diagnostic refused.'}
   default {'Original schema controller unavailable or expired.'}
  }
  Check (-not $script:readyCalled -and $reason -ceq $expected) ('creation refusal '+$case+' '+$reason)
  if($case -cne 'short-with-loss'){
   Check ($script:commands.Count -eq 3 -and $script:commands[1] -ceq ('rm|--force|'+$script:fakeContainer) -and
          $script:commands[2] -ceq ('inspect|'+$script:fakeContainer)) ('known creation cleanup '+$case)
  }
 }
 if($case -cin @('invalid-create','short-with-loss')){
  Check (-not $script:removed -and $script:commands.Count -eq 1) 'malformed create acquired cleanup or later native authority'
 }else{
  Check $script:removed ('original known container cleanup '+$case)
  $store=$model.Context.Stores[0]
  Check ([Fleetory.Pilot.AuditContainerCustody]::Closed($model.Context,$store,$model.Client)) ('original removal not confirmed '+$case)
 }
 if($valid.ContainsKey($case)){try{Check ([Text.Encoding]::UTF8.GetString($result.TakeSql($model.Context,$model.Client)) -ceq 'SELECT 1;') 'original one-use schema response'}finally{$result.Dispose()}}
 $inspectionError=if($case -cin $invalidJson){'Original schema container inspection refused.'}
  elseif($case -cin $invalidCount){'Original schema container count refused.'}
  elseif($case -cin $profileFaults){'Original schema creation profile drift.'}
 if($inspectionError){
  Check ($reason -ceq $inspectionError) ('inspection refusal '+$case+' '+$reason)
  $inspect='inspect|'+$script:fakeContainer
  Check ($script:commands.Count -eq 4 -and $script:commands[1] -ceq $inspect -and
         $script:commands[2] -ceq ('rm|--force|'+$script:fakeContainer) -and
         $script:commands[3] -ceq $inspect) ('inspection refusal command sequence '+$case)
 }
 if($case -ceq 'controller-loss' -or $inspectionError){
  Check (-not @($script:commands|Where-Object { $_.StartsWith('start|') }).Count) ('late start after refusal '+$case)
 }
 $count=$script:commands.Count;$replayed=$false
 try{$null=Invoke-PublicOwnedRestoreSchema $Docker $pin $script:config $model.Context $model.Client {return $true}}catch{$replayed=$true}
 Check ($replayed -and $script:commands.Count -eq $count) ('attempt repaired or replayed '+$case)
}
Write-Output "OWNED SCHEMA NATIVE REPLIES PASS: $($cases.Count) cases;$script:checks assertions;native replies modeled;no actual Docker calls/original inputs."

}finally{
 if([IO.Path]::GetDirectoryName($Docker) -cne $fixtureRoot){throw 'Own model executable root mismatch'}
 [IO.File]::Delete($Docker)
 [IO.Directory]::Delete($fixtureRoot,$false)
}
