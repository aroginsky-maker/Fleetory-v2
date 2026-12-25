#requires -Version 7.3
# Trusted live owner supplies root/state/watch/cleaning. No CLI or authority is created here.
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'PilotNativeExecutableLease.ps1')
# A failed registration or dispatch permanently consumes this owner. Never re-pin on first use.
if(-not (Get-Variable -Name retainedDockerClients -Scope Script -ErrorAction SilentlyContinue)){
    $script:retainedDockerClients=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
}
function Resolve-RetainedDockerPath {
    if($IsLinux){$selected='/usr/bin/docker'}else{
        $commands=@(Get-Command docker.exe -CommandType Application -ErrorAction Stop)
        Assert-Pair ($commands.Count -eq 1) 'observed-client-unambiguous-executable'
        $selected=$commands[0].Source
    }
    $file=[IO.FileInfo]::new($selected)
    $resolved=$file.ResolveLinkTarget($true)
    if($null -ne $resolved){return $resolved.FullName}
    return $file.FullName
}
function Close-RetainedDockerClient([hashtable]$Owner){
    $slot=$null
    if($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)){
        $slot.live=$false
        if($null -ne $slot.lease){$slot.lease.Dispose()}
    }
}
function Initialize-RetainedDockerClient([hashtable]$Owner,$Expected){
    $slot=$null
    if($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)){
        Close-RetainedDockerClient $Owner
        throw 'observed-client-registration-replay'
    }
    $slot=@{live=$false;used=$false;lease=$null;path=$null;fixture=$Owner.Fixture}
    $script:retainedDockerClients.Add($Owner,$slot)
    Assert-Pair ($slot.fixture -is [string] -and $slot.fixture -cmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -and
        -not $Owner.ContainsKey('DockerExecutableLease')) 'observed-client-owner'
    Assert-Pair ($Expected -is [Collections.IDictionary] -and $Expected.Count -eq 3 -and
        $Expected.Keys -ccontains 'path' -and $Expected.Keys -ccontains 'sha256' -and $Expected.Keys -ccontains 'bytes' -and
        $Expected.path -is [string] -and [IO.Path]::IsPathFullyQualified($Expected.path) -and
        $Expected.sha256 -is [string] -and $Expected.sha256 -cmatch '^[a-f0-9]{64}\z' -and
        $Expected.bytes -is [long] -and $Expected.bytes -gt 0 -and $Expected.bytes -le 67108864) 'observed-client-commitment'
    $slot.path=Resolve-RetainedDockerPath
    Assert-Pair ([string]::Equals($slot.path,$Expected.path,[StringComparison]::Ordinal)) 'observed-client-path'
    try{
        $slot.lease=[Fleetory.Pilot.NativeExecutableLease]::new($slot.path,$Expected.sha256)
        $held=$slot.lease.Describe()
        Assert-Pair ($held.Item3 -eq $Expected.bytes) 'observed-client-length'
        $slot.live=$true
    }catch{
        Close-RetainedDockerClient $Owner
        throw 'observed-client-lease'
    }
}
function Get-RetainedDockerSlot([hashtable]$Owner){
    $slot=$null
    Assert-Pair ($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot) -and $slot.live) 'observed-client-registration'
    $slot.live=$false
    Assert-Pair ([string]::Equals($slot.fixture,$Owner.Fixture,[StringComparison]::Ordinal) -and
        $Owner.ContainsKey('DockerExecutableLease') -eq $slot.used -and
        (-not $slot.used -or [object]::ReferenceEquals($slot.lease,$Owner.DockerExecutableLease))) 'observed-client-state'
    Assert-Pair ([string]::Equals($slot.path,(Resolve-RetainedDockerPath),[StringComparison]::Ordinal)) 'observed-client-drift'
    try{$slot.lease.RequireOpen()}catch{throw 'observed-client-closed'}
    return $slot
}
function Get-RetainedDockerCommitment([hashtable]$Owner){
    $slot=Get-RetainedDockerSlot $Owner
    $held=$slot.lease.Describe()
    $slot.live=$true
    return [ordered]@{path=$held.Item1;sha256=$held.Item2;bytes=$held.Item3}
}
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes=$null,[int]$TimeoutSeconds=60,[switch]$AllowFailure,[scriptblock]$ObserveProcess=$null){
    Assert-Pair ($cleaning -or $watch.Elapsed.TotalSeconds -lt 600) 'fixture-deadline'
    $external=Get-Variable -Name retainedExternalController -ValueOnly -ErrorAction SilentlyContinue
    $cleanupCommand=$Arguments.Count -gt 0 -and ($Arguments[0] -cin @('inspect','rm') -or
        ($Arguments[0] -ceq 'image' -and $Arguments.Count -gt 1 -and $Arguments[1] -cin @('inspect','rm')))
    if($null -ne $external -and -not $cleaning -and -not $cleanupCommand){Assert-RetainedControllerPipe $external}
    $privateConfig=$null
    try{
        if($null -ne $ObserveProcess){
            $binding=Get-RetainedDockerSlot $state
            Assert-RetainedObservedWorkArguments $Arguments
            foreach($name in @('DOCKER_API_VERSION','DOCKER_CUSTOM_HEADERS')){
                Assert-Pair ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) 'observed-client-no-ambient-override'
            }
            # Both observed clients use a private empty config and a fixed local Engine endpoint.
            $privateConfig=Join-Path $root ('observed-client-'+[Guid]::NewGuid().ToString('N'))
            [Fleetory.Pilot.ExclusiveAuditDirectory]::Create($privateConfig)
            if(-not $binding.used){
                $binding.used=$true
                $state.DockerExecutableLease=$binding.lease
            }
            $executable=$binding.path
            $endpoint=if($IsLinux){'unix:///var/run/docker.sock'}else{'npipe:////./pipe/dockerDesktopLinuxEngine'}
            $result=Invoke-NativeBytes $executable (@('--config',$privateConfig,'--host',$endpoint)+$Arguments) $InputBytes $TimeoutSeconds -ObserveProcess $ObserveProcess -DockerClientEnvironment -ExecutableLease $binding.lease
        }else{
            $result=if($IsLinux){Invoke-NativeBytes '/bin/sh' @('-c',(Get-ProviderDockerShellCommand $Arguments -ClassicBuilder:($Arguments[0] -ceq 'build'))) $InputBytes $TimeoutSeconds}
                else{Invoke-NativeBytes 'docker' (@('--context','desktop-linux')+$Arguments) $InputBytes $TimeoutSeconds}
        }
    }finally{if($null -ne $privateConfig){[IO.Directory]::Delete($privateConfig,$false)}}
    $script:lastExit=$result.ExitCode;$script:lastClass='unclassified'
    foreach($kind in @('syntax error','does not exist','permission denied','no such file','authentication failed','connection refused')){if(($result.Stdout+$result.Stderr).Contains($kind,[StringComparison]::OrdinalIgnoreCase)){$script:lastClass=$kind.Replace(' ','-');break}}
    if($result.Stderr -cmatch 'ERROR:\s+([A-Z0-9]{5})\b'){$script:lastClass='sqlstate-'+$Matches[1]}
    foreach($secret in $state.Canaries){Assert-Pair (-not ($result.Stdout+$result.Stderr).Contains($secret,[StringComparison]::Ordinal)) 'credential-canary'}
    if(-not $AllowFailure){Assert-Pair ($result.ExitCode -eq 0) 'docker-operation'}
    if($null -ne $ObserveProcess){$binding.live=$true}
    return $result
}
