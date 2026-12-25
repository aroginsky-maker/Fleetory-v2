#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/AuditDataResourceOwnership.ps1')

$id='c'*64
$image='sha256:'+('d'*64)
$utf8=[Text.UTF8Encoding]::new($false,$true)
$inspection='Generated PostgreSQL inspection refused.'
$count='Generated PostgreSQL inspection count refused.'
$isolation='Generated PostgreSQL isolation drift.'
$tmpfs='Generated PostgreSQL tmpfs drift.'
$script:checks=0

function Assert-Inspection([string]$Case,[byte[]]$Raw,[bool]$Running,[string]$Expected=''){
    $actual=''
    try{
        [Fleetory.Pilot.OwnedSchemaInspection]::ValidatePostgres($Raw,$id,$image,$Running)
    }catch{
        $actual=$_.Exception.GetBaseException().Message
    }
    if($actual -cne $Expected){throw "$Case expected [$Expected] but got [$actual]"}
    $script:checks++
}

$created=@"
[{
    "Id":"$id","Image":"$image","Mounts":[],
    "State":{"Status":"created","Running":false,"Pid":0},
    "Config":{"Image":"$image","User":"999:999","Entrypoint":["/bin/sh"],"Cmd":["-c","exec /bin/sleep 3300"]},
    "NetworkSettings":{"Ports":null,"Networks":{}},
    "HostConfig":{
        "NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"AutoRemove":false,
        "PublishAllPorts":false,"PortBindings":{},"Memory":402653184,"NanoCpus":1000000000,"PidsLimit":128,
        "CapDrop":["ALL"],"CapAdd":null,"PidMode":"","IpcMode":"private","UTSMode":"",
        "Binds":null,"Devices":[],"DeviceRequests":null,"Links":null,"VolumesFrom":[],
        "SecurityOpt":["no-new-privileges:true"],"RestartPolicy":{"Name":"no"},
        "Tmpfs":{
            "/var/lib/postgresql":"rw,noexec,nosuid,nodev,size=256m,uid=999,gid=999,mode=0700",
            "/var/run/postgresql":"rw,noexec,nosuid,nodev,size=16m,uid=999,gid=999,mode=0700",
            "/tmp":"rw,noexec,nosuid,nodev,size=32m,uid=999,gid=999,mode=0700"
        }
    }
}]
"@
$running=$created.Replace('"Status":"created","Running":false,"Pid":0','"Status":"running","Running":true,"Pid":314')
$running=$running.Replace('"Networks":{}','"Networks":{"none":{"Aliases":null}}').Replace('"Ports":null','"Ports":{}')
$running=$running.Replace('"PortBindings":{}','"PortBindings":null').Replace('"Links":null','"Links":[]').Replace('"VolumesFrom":[]','"VolumesFrom":null')
Assert-Inspection 'created' ($utf8.GetBytes($created)) $false
Assert-Inspection 'running' ($utf8.GetBytes($running)) $true
Assert-Inspection 'created while running expected' ($utf8.GetBytes($created)) $true $isolation
Assert-Inspection 'running while created expected' ($utf8.GetBytes($running)) $false $isolation

$mutations=[ordered]@{
    'created positive pid'=@('"Pid":0','"Pid":1',$isolation)
    'running zero pid'=@('"Pid":314','"Pid":0',$isolation)
    'running negative pid'=@('"Pid":314','"Pid":-1',$isolation)
    'running fractional pid'=@('"Pid":314','"Pid":314.0',$isolation)
    'running string pid'=@('"Pid":314','"Pid":"314"',$isolation)
    'running flag string'=@('"Running":true','"Running":"true"',$isolation)
    'running status mismatch'=@('"Status":"running"','"Status":"created"',$isolation)
    'wrong container'=@(('"Id":"'+$id+'"'),('"Id":"'+('a'*64)+'"'),$isolation)
    'wrong image'=@(('"Image":"'+$image+'"'),('"Image":"sha256:'+('a'*64)+'"'),$isolation)
    'wrong user'=@('"999:999"','"3322:3322"',$isolation)
    'scalar entrypoint'=@('["/bin/sh"]','"/bin/sh"',$isolation)
    'extra entrypoint'=@('["/bin/sh"]','["/bin/sh","-c"]',$isolation)
    'scalar command'=@('["-c","exec /bin/sleep 3300"]','"-c|exec /bin/sleep 3300"',$isolation)
    'wrong command'=@('sleep 3300','sleep 3301',$isolation)
    'memory string'=@('402653184','"402653184"',$isolation)
    'wrong pids'=@('"PidsLimit":128','"PidsLimit":64',$isolation)
    'numeric boolean'=@('"PublishAllPorts":false','"PublishAllPorts":0',$isolation)
    'published ports'=@('"PublishAllPorts":false','"PublishAllPorts":true',$isolation)
    'bound port'=@('"PortBindings":{}','"PortBindings":{"5432/tcp":[]}', $isolation)
    'exposed port'=@('"Ports":null','"Ports":{"5432/tcp":null}',$isolation)
    'network null'=@('"Networks":{}','"Networks":null',$isolation)
    'network scalar'=@('"Networks":{}','"Networks":{"none":true}',$isolation)
    'additional network'=@('"Networks":{}','"Networks":{"none":{},"bridge":{}}',$isolation)
    'links'=@('"Links":null','"Links":["other"]',$isolation)
    'volumes from'=@('"VolumesFrom":[]','"VolumesFrom":["other"]',$isolation)
    'wrong empty array type'=@('"Devices":[]','"Devices":{}',$isolation)
    'missing flag'=@('"Privileged":false,','',$isolation)
    'mounts null'=@('"Mounts":[]','"Mounts":null',$isolation)
    'data tmpfs'=@('size=256m','size=257m',$tmpfs)
    'socket tmpfs'=@('size=16m','size=17m',$tmpfs)
    'temp tmpfs'=@('size=32m','size=33m',$tmpfs)
    'missing socket path'=@('"/var/run/postgresql"','"/var/run/other"',$tmpfs)
    'extra tmpfs'=@('"Tmpfs":{','"Tmpfs":{"/extra":"rw",',$tmpfs)
    'tmpfs value type'=@('"/tmp":"rw,noexec,nosuid,nodev,size=32m,uid=999,gid=999,mode=0700"','"/tmp":null',$tmpfs)
    'duplicate top level'=@('"Mounts":[]','"Mounts":null,"Mounts":[]',$inspection)
    'duplicate mixed case'=@('"Pid":0','"pid":1,"Pid":0',$inspection)
    'duplicate escaped path'=@('"/tmp":','"/\u0074mp":"rw","/tmp":',$inspection)
    'duplicate unknown nested key'=@('"Networks":{}','"Networks":{"none":{"Extra":[{"key":1,"KEY":2}]}}',$inspection)
}
foreach($entry in $mutations.GetEnumerator()){
    $from,$to,$expected=$entry.Value
    $isRunning=$entry.Key.StartsWith('running ',[StringComparison]::Ordinal)
    $model=if($isRunning){$running}else{$created}
    $bad=$model.Replace($from,$to)
    if($bad -ceq $model){throw "Ineffective mutation $($entry.Key)"}
    Assert-Inspection $entry.Key ($utf8.GetBytes($bad)) $isRunning $expected
}
Assert-Inspection 'object root' ($utf8.GetBytes($created.Trim('[',']'))) $false $inspection
Assert-Inspection 'empty root' ($utf8.GetBytes('[]')) $false $count
Assert-Inspection 'two containers' ($utf8.GetBytes('['+$created.Trim('[',']')+','+$running.Trim('[',']')+']')) $false $count
Assert-Inspection 'non-object member' ($utf8.GetBytes('[null]')) $false $inspection
Assert-Inspection 'truncated JSON' ($utf8.GetBytes($created.Substring(0,$created.Length-1))) $false $inspection
$invalidBytes=$utf8.GetBytes($created.Replace('"Mounts":[]','"Unknown":"?","Mounts":[]'))
$invalidBytes[[Array]::IndexOf($invalidBytes,[byte]63)]=255
Assert-Inspection 'invalid UTF-8 in unknown property' $invalidBytes $false $inspection
$limit=$created.PadRight(262144)
Assert-Inspection 'maximum bytes' ($utf8.GetBytes($limit)) $false
Assert-Inspection 'excess bytes' ($utf8.GetBytes($limit+' ')) $false $inspection
Write-Output "GENERATED POSTGRES INSPECTION PASS: $script:checks modeled JSON profiles."
