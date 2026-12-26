#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'AuditDataResourceOwnership.ps1')
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'historical/RetainedInFlightSql.ps1')
. (Join-Path $pilot 'historical/RetainedNativeClient.ps1')
. (Join-Path $PSScriptRoot 'RetainedDispatchFixture.ps1')

function Assert-Pair([bool]$Condition,[string]$Category){
    if(-not $Condition){throw $Category}
}
function Resolve-RetainedDockerPath { $script:selected }
function Invoke-NativeBytes([string]$Executable,[string[]]$Arguments,[byte[]]$InputBytes,
    [int]$TimeoutSeconds,[scriptblock]$ObserveProcess,[switch]$DockerClientEnvironment,$ExecutableLease){
    $script:attempts++
    Assert-Pair ($ExecutableLease -is [Fleetory.Pilot.NativeExecutableLease]) 'sink-lease'
    $ExecutableLease.ValidateRequest($Executable)
    $description=$ExecutableLease.Describe()
    Assert-Pair ($Executable -ceq $pin.path -and $description.Item1 -ceq $pin.path -and
        $description.Item2 -ceq $pin.sha256 -and $description.Item3 -eq $pin.bytes) 'sink-identity'
    Assert-Pair ([object]::ReferenceEquals($ExecutableLease,$state.DockerExecutableLease)) 'sink-publication'
    $endpoint=if($IsLinux){'unix:///var/run/docker.sock'}else{'npipe:////./pipe/dockerDesktopLinuxEngine'}
    $config=$Arguments[1]
    Assert-Pair ([IO.Directory]::Exists($config) -and [IO.Path]::GetDirectoryName($config) -ceq $root -and
        [IO.Directory]::GetFileSystemEntries($config).Length -eq 0) 'sink-config'
    $cli=@('--config',$config,'--host',$endpoint)+$workArgs
    Assert-Pair ([string]::Join([char]0,$Arguments) -ceq [string]::Join([char]0,$cli)) 'sink-cli'
    Assert-Pair ($DockerClientEnvironment -and $TimeoutSeconds -eq 15 -and
        [object]::ReferenceEquals($ObserveProcess,$observer) -and
        [Linq.Enumerable]::SequenceEqual[byte]($InputBytes,$statement)) 'sink-delivery'
    $null=& $ObserveProcess
    $script:delivered++
    @{ExitCode=0;Stdout='accepted';Stderr=''}
}
function New-Owner { @{Fixture=[guid]::NewGuid().ToString('D');Canaries=@()} }
function Invoke-Work($state,$Scope=$dispatch,[string]$Role='postgres',[int]$Limit=15,[string[]]$Vector=$workArgs){
    Invoke-Docker $Vector -InputBytes $statement -SqlPurpose create-fleetory -TimeoutSeconds $Limit -ObserveProcess $observer -WorkBinding $Scope -WorkRole $Role -WorkContext $(if($null -ne $pair){$pair.work})
}
function Check-Cleanup {
    Assert-Pair ([IO.Directory]::GetFileSystemEntries($root,'observed-client-*').Length -eq 0) 'config-leak'
}
function Refuse([string]$Case,[scriptblock]$Action){
    $script:refusals++
    $before=$script:attempts
    $reason=''
    try { $null=& $Action } catch { $reason=$_.Exception.GetBaseException().Message }
    Check-Cleanup
    Assert-Pair ($script:attempts -eq $before) "$Case reached sink"
    Assert-Pair ($reason -cmatch '^(?:Audit data fixture refused: )?observed-client-[a-z-]+$') "$Case unexpected refusal: $reason"
}

$root=[IO.Directory]::CreateTempSubdirectory('client-pin-').FullName
$watch=[Diagnostics.Stopwatch]::StartNew()
$cleaning=$false
$pair=$null
$observer={Confirm-DispatchFixture $state $pair -Observation}
$dispatch=$null
$statement=[Text.Encoding]::ASCII.GetBytes('CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;GRANT CONNECT ON DATABASE fleetory TO fleetory_server;')
$workArgs=@('exec','-i','-e','PGCLIENTENCODING=UTF8',('a'*64),'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres')
$script:attempts=0
$script:refusals=0
$script:delivered=0
$owners=[Collections.Generic.List[hashtable]]::new()
$substitute=$null
try {
    $path=Join-Path $root 'first.exe'
    $other=Join-Path $root 'second.exe'
    $data=[byte[]](0,42,255)
    [IO.File]::WriteAllBytes($path,$data)
    [IO.File]::WriteAllBytes($other,$data)
    $script:selected=$path
    $pin=@{path=$path;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant();bytes=[long]$data.Length}
    Assert-RetainedObservedWorkArguments $workArgs

    $owner=New-Owner
    Refuse 'unregistered' { Invoke-Work $owner }
    foreach($key in 'path','sha256','bytes'){
        $bad=$pin.Clone()
        $bad.Remove($key)
        Refuse "missing $key" { Initialize-RetainedDockerClient (New-Owner) $bad }
    }
    foreach($change in @(@{path=1},@{sha256=1},@{bytes=3},@{bytes='3'},@{bytes=[long]4},
                          @{sha256=('0'*64)},@{path=$other},@{extra=1})){
        $bad=$pin.Clone()
        foreach($key in $change.Keys){$bad[$key]=$change[$key]}
        Refuse "invalid $($change.Keys)" { Initialize-RetainedDockerClient (New-Owner) $bad }
    }

    $wrongCase=$pin.Clone()
    $wrongCase.Remove('path')
    $wrongCase['Path']=$path
    Refuse 'wrong field case' { Initialize-RetainedDockerClient (New-Owner) $wrongCase }
    $changed=New-Owner
    [IO.File]::WriteAllBytes($path,[byte[]](0,43,255))
    Refuse 'same path different bytes' { Initialize-RetainedDockerClient $changed $pin }
    [IO.File]::WriteAllBytes($path,$data)
    Refuse 'no retry on repaired file' { Initialize-RetainedDockerClient $changed $pin }
    Refuse 'no launch on repaired file' { Invoke-Work $changed }
    $substitute=[Fleetory.Pilot.NativeExecutableLease]::new($path,$pin.sha256)
    $owner.DockerExecutableLease=$substitute
    Refuse 'injected before registration' { Initialize-RetainedDockerClient $owner $pin }
    foreach($case in 'attempt','disposed','injection','drift','repeat','success','substitution','closed'){
        $owner=New-Owner
        $owners.Add($owner)
        $expected=$pin.Clone()
        $null=Initialize-RetainedDockerClient $owner $expected
        Assert-Pair (-not $owner.ContainsKey('DockerExecutableLease')) 'early publication'
        $expected.path=$other
        $snapshot=Get-RetainedDockerCommitment $owner
        Assert-Pair ($snapshot -is [Collections.Specialized.OrderedDictionary] -and
            ($snapshot.Keys -join ',') -ceq 'path,sha256,bytes' -and $snapshot.path -ceq $path -and
            $snapshot.sha256 -ceq $pin.sha256 -and $snapshot.bytes -is [long] -and
            $snapshot.bytes -eq $pin.bytes) 'snapshot'
        $snapshot.bytes=[long]1
        if($case -eq 'attempt'){
            $owner.Fixture=[guid]::NewGuid().ToString('D')
            Refuse $case { Invoke-Work $owner }
            continue
        }
        if($case -eq 'disposed'){
            Close-RetainedDockerClient $owner
            Refuse $case { Invoke-Work $owner }
            Refuse 'rearm after close' { Initialize-RetainedDockerClient $owner $pin }
            continue
        }
        if($case -eq 'injection'){
            $substitute.Dispose()
            $substitute=[Fleetory.Pilot.NativeExecutableLease]::new($path,$pin.sha256)
            $owner.DockerExecutableLease=$substitute
            Refuse $case { Invoke-Work $owner }
            continue
        }
        if($case -eq 'drift'){
            $script:selected=$other
            Refuse $case { Invoke-Work $owner }
            $script:selected=$path
            Refuse 'drift replay' { Invoke-Work $owner }
            continue
        }
        if($case -eq 'repeat'){
            Refuse $case { Initialize-RetainedDockerClient $owner $pin }
            Refuse 'repeat replay' { Invoke-Work $owner }
            continue
        }
        $pair=New-DispatchFixture $owner
        $dispatch=$pair.scope
        Confirm-DispatchFixture $owner $pair
        $before=$script:delivered
        $reply=Invoke-Work $owner
        Assert-Pair ($reply.Stdout -ceq 'accepted' -and $script:delivered -eq $before+1) 'first use'
        Check-Cleanup
        $lease=$owner.DockerExecutableLease
        if($case -eq 'success'){
            $copy=$owner.Clone()
            Refuse 'copied owner' { Invoke-Work $copy }
            $first=Close-RetainedDispatch $owner $dispatch
            Assert-Pair ($first.postgres -eq 1 -and $first.audit -eq 0) 'first target count'
            $workArgs[4]='b'*64
            $pair=New-DispatchFixture $owner $workArgs[4]
            $dispatch=$pair.scope
            Confirm-DispatchFixture $owner $pair
            $reply=Invoke-Work $owner
            $second=Close-RetainedDispatch $owner $dispatch
            Assert-Pair ($second.postgres -eq 1 -and $second.audit -eq 0) 'second target count'
            $workArgs[4]='a'*64
            Assert-Pair ($reply.Stdout -ceq 'accepted' -and $script:delivered -eq $before+2 -and
                [object]::ReferenceEquals($lease,$owner.DockerExecutableLease)) 'cached use'
            Check-Cleanup
        }elseif($case -eq 'substitution'){
            $substitute.Dispose()
            $substitute=[Fleetory.Pilot.NativeExecutableLease]::new($path,$pin.sha256)
            $owner.DockerExecutableLease=$substitute
            Refuse $case { Invoke-Work $owner }
            $owner.DockerExecutableLease=$lease
            Refuse 'no retry on repaired cache' { Invoke-Work $owner }
        }else{
            $lease.Dispose()
            Refuse $case { Invoke-Work $owner }
        }
    }
    foreach($case in 'absent','unregistered-target','cloned','stale','timeout','role','moved','flags','changed-id','changed-session',
        'double-open','double-close','close-copy','reused-id','reused-nonce','swapped-parent','cross-capture','no-observer'){
        $owner=New-Owner
        $owners.Add($owner)
        Initialize-RetainedDockerClient $owner $pin
        if($case -ceq 'unregistered-target'){
            Refuse $case {Invoke-Work $owner}
            Refuse 'register after unbound call' {New-DispatchFixture $owner}
            continue
        }
        $pair=New-DispatchFixture $owner
        $dispatch=$pair.scope
        if($case -cin 'absent','cloned','timeout','role','moved','flags','changed-id','changed-session','no-observer'){
            Confirm-DispatchFixture $owner $pair
        }
        $copy=New-RetainedDispatchBinding $dispatch.postgres '' $dispatch.Coordinator $dispatch.Capture
        $wrong=$workArgs.Clone()
        $wrong[4]='c'*64
        if($case -cin 'stale','double-close','reused-id','reused-nonce','swapped-parent','cross-capture'){
            $null=Close-RetainedDispatch $owner $dispatch
        }
        Refuse $case {
            switch($case){
                'absent' {Invoke-Work $owner $null}
                'cloned' {Invoke-Work $owner $copy}
                'stale' {
                    $null=New-DispatchFixture $owner $wrong[4]
                    Invoke-Work $owner $dispatch -Vector $wrong
                }
                'timeout' {Invoke-Work $owner -Limit 16}
                'role' {Invoke-Work $owner -Role audit}
                'moved' {Invoke-Work $owner -Vector $wrong}
                'flags' {Invoke-Work $owner -Vector (@('exec','-i')+$workArgs[1..($workArgs.Count-1)])}
                'changed-id' {$pair.pg.store.Id='b'*64;Invoke-Work $owner}
                'changed-session' {$pair.pg.context.Fixture=$owner.Fixture;Invoke-Work $owner}
                'double-open' {New-DispatchFixture $owner $wrong[4]}
                'double-close' {Close-RetainedDispatch $owner $dispatch}
                'close-copy' {Close-RetainedDispatch $owner $copy}
                'reused-id' {New-DispatchFixture $owner}
                'reused-nonce' {
                    $pg=$pair.pg
                    Open-RetainedDispatch $owner $pg.context $pg.store $null $null $dispatch.Coordinator $owner.Fixture
                }
                'swapped-parent' {
                    $pg=New-DispatchResource $wrong[4] 'retained-postgres-target'
                    $child=New-DispatchResource ('b'*64) 'retained-coupled-audit'
                    [Fleetory.Pilot.RetainedAuditNamespace]::Bind($child.context,${function:Invoke-Docker},$pair.pg.context,$pair.pg.store,@{})
                    Open-RetainedDispatch $owner $pg.context $pg.store $child.context $child.store $pg.context.Fixture $owner.Fixture
                }
                'cross-capture' {
                    $pg=New-DispatchResource $wrong[4] 'retained-postgres-target'
                    Open-RetainedDispatch $owner $pg.context $pg.store $null $null $pg.context.Fixture $dispatch.Coordinator
                }
                'no-observer' {$state=$owner;Invoke-Docker $workArgs -WorkBinding $dispatch -WorkRole postgres}
            }
        }
        Assert-Pair (-not $owner.ContainsKey('DockerExecutableLease')) 'refused work published lease'
        Refuse 'refused scope replay' {Invoke-Work $owner}
    }
    Assert-Pair ($script:refusals -eq 65 -and $script:attempts -eq 4 -and $script:delivered -eq 4) "delivery count $script:refusals $script:attempts $script:delivered"
}finally{
    foreach($registered in $owners){Close-RetainedDockerClient $registered}
    if($null -ne $substitute){$substitute.Dispose()}
    $directory=[IO.DirectoryInfo]::new($root)
    Assert-Pair ($directory.Parent.FullName -ceq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -and
        $directory.Name.StartsWith('client-pin-',[StringComparison]::Ordinal) -and
        -not ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'test-owned-namespace'
    foreach($leaf in 'first.exe','second.exe'){[IO.File]::Delete((Join-Path $root $leaf))}
    $directory.Delete($false)
}
Write-Output "RETAINED CLIENT COMMITMENT PASS: $script:refusals refusals before sink, $script:delivered simulated deliveries, no executable launch."
