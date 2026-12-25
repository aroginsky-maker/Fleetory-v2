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
        $slot.phase='spent'
        if($null -ne $slot.lease){$slot.lease.Dispose()}
    }
}
function Assert-RetainedDockerCommitment($Expected){
    Assert-Pair ($Expected -is [Collections.IDictionary] -and $Expected.Count -eq 3 -and
        $Expected.Keys -ccontains 'path' -and $Expected.Keys -ccontains 'sha256' -and $Expected.Keys -ccontains 'bytes' -and
        $Expected.path -is [string] -and [IO.Path]::IsPathFullyQualified($Expected.path) -and
        $Expected.sha256 -is [string] -and $Expected.sha256 -cmatch '^[a-f0-9]{64}\z' -and
        $Expected.bytes -is [long] -and $Expected.bytes -gt 0 -and $Expected.bytes -le 67108864) 'observed-client-commitment'
}
function Initialize-RetainedDockerClient([hashtable]$Owner,$Expected){
    $slot=$null
    if($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)){
        Close-RetainedDockerClient $Owner
        throw 'observed-client-registration-replay'
    }
    $slot=@{phase='spent';claimed=$false;attempts=0;completed=0;lease=$null;path=$null;fixture=$Owner.Fixture}
    $script:retainedDockerClients.Add($Owner,$slot)
    Assert-Pair ($slot.fixture -is [string] -and $slot.fixture -cmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -and
        -not $Owner.ContainsKey('DockerExecutableLease')) 'observed-client-owner'
    Assert-RetainedDockerCommitment $Expected
    $slot.path=Resolve-RetainedDockerPath
    Assert-Pair ([string]::Equals($slot.path,$Expected.path,[StringComparison]::Ordinal)) 'observed-client-path'
    try{
        $slot.lease=[Fleetory.Pilot.NativeExecutableLease]::new($slot.path,$Expected.sha256)
        $held=$slot.lease.Describe()
        Assert-Pair ($held.Item3 -eq $Expected.bytes) 'observed-client-length'
        $slot.phase='ready'
    }catch{
        Close-RetainedDockerClient $Owner
        throw 'observed-client-lease'
    }
}
function Get-RetainedDockerSlot([hashtable]$Owner,[switch]$Interrupted){
    $required=if($Interrupted){'interrupted'}else{'ready'}
    $slot=$null
    Assert-Pair ($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)) 'observed-client-registration'
    $previous=$slot.phase
    $slot.phase='spent'
    Assert-Pair ($previous -ceq $required) 'observed-client-closed'
    $used=$slot.attempts -gt 0
    Assert-Pair ($Owner.Fixture -is [string] -and [string]::Equals($slot.fixture,$Owner.Fixture,[StringComparison]::Ordinal) -and
        $Owner.ContainsKey('DockerExecutableLease') -eq $used -and
        (-not $used -or [object]::ReferenceEquals($slot.lease,$Owner.DockerExecutableLease))) 'observed-client-state'
    Assert-Pair ([string]::Equals($slot.path,(Resolve-RetainedDockerPath),[StringComparison]::Ordinal)) 'observed-client-drift'
    try{$slot.lease.RequireOpen()}catch{throw 'observed-client-closed'}
    return $slot
}
function Get-RetainedDockerCommitment([hashtable]$Owner){
    $slot=Get-RetainedDockerSlot $Owner
    $held=$slot.lease.Describe()
    $slot.phase='ready'
    return [ordered]@{path=$held.Item1;sha256=$held.Item2;bytes=$held.Item3}
}
function Read-RetainedDockerIdentity($Slot,$Expected){
    Assert-RetainedDockerCommitment $Expected
    $held=$Slot.lease.Describe()
    Assert-Pair ([string]::Equals($Expected.path,$held.Item1,[StringComparison]::Ordinal) -and
        [string]::Equals($Expected.sha256,$held.Item2,[StringComparison]::Ordinal) -and
        $Expected.bytes -eq $held.Item3) 'observed-client-identity'
    return $held
}
function Enter-RetainedDockerUse([hashtable]$Owner,$Expected){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair (-not $slot.claimed -and $slot.attempts -eq 0) 'observed-client-registration-replay'
    $null=Read-RetainedDockerIdentity $slot $Expected
    $slot.claimed=$true
    $slot.phase='ready'
}
# Consume this owner before any terminal frame. Only a cancelled SQL observer may report one unfinished call.
function Complete-RetainedDockerUse([hashtable]$Owner,$Expected,$Target,[switch]$BeforeWork,[switch]$Interrupted){
    $slot=Get-RetainedDockerSlot $Owner -Interrupted:$Interrupted
    $count=$Target.nativeWorkDispatches
    Assert-Pair ($slot.claimed -and $count -is [int] -and $count -eq $slot.attempts -and
        ($count -eq 0) -eq $BeforeWork.IsPresent -and $slot.completed -eq ($count-[int]$Interrupted.IsPresent) -and
        $Target.runtimeWorkInspections -is [int] -and $Target.runtimeWorkInspections -eq $count -and
        $Target.processObservationChecks -is [int] -and $Target.processObservationChecks -ge $count) 'observed-client-dispatch-count'
    $held=Read-RetainedDockerIdentity $slot $Expected
    if($BeforeWork){return $null}
    return @{schema='fleetory.native-docker-executable-binding.v1';path=$held.Item1;
        sha256=$held.Item2;bytes=$held.Item3;originAuthenticated=$false;cleanupAuthorized=$false;
        fullRuntimeInventoryVerified=$false}
}
function Invoke-ObservedDockerClient($Binding,[string[]]$Arguments,[byte[]]$InputBytes,[int]$TimeoutSeconds,[scriptblock]$ObserveProcess){
    Assert-RetainedObservedWorkArguments $Arguments
    foreach($name in @('DOCKER_API_VERSION','DOCKER_CUSTOM_HEADERS')){
        Assert-Pair ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) 'observed-client-no-ambient-override'
    }
    $endpoint=if($IsLinux){'unix:///var/run/docker.sock'}else{'npipe:////./pipe/dockerDesktopLinuxEngine'}
    $privateConfig=Join-Path $root ('observed-client-'+[Guid]::NewGuid().ToString('N'))
    [Fleetory.Pilot.ExclusiveAuditDirectory]::Create($privateConfig)
    try{
        if($Binding.attempts -eq 0){$state.DockerExecutableLease=$Binding.lease}
        $Binding.attempts++
        $command=@('--config',$privateConfig,'--host',$endpoint)+$Arguments
        return Invoke-NativeBytes $Binding.path $command $InputBytes $TimeoutSeconds -ObserveProcess $ObserveProcess -DockerClientEnvironment -ExecutableLease $Binding.lease
    }catch{
        if($_.Exception.GetBaseException() -is [OperationCanceledException]){$Binding.phase='interrupted'}
        throw
    }finally{[IO.Directory]::Delete($privateConfig,$false)}
}
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes=$null,[int]$TimeoutSeconds=60,[switch]$AllowFailure,[scriptblock]$ObserveProcess=$null){
    Assert-Pair ($cleaning -or $watch.Elapsed.TotalSeconds -lt 600) 'fixture-deadline'
    $external=Get-Variable -Name retainedExternalController -ValueOnly -ErrorAction SilentlyContinue
    $cleanupCommand=$Arguments.Count -gt 0 -and ($Arguments[0] -cin @('inspect','rm') -or
        ($Arguments[0] -ceq 'image' -and $Arguments.Count -gt 1 -and $Arguments[1] -cin @('inspect','rm')))
    if($null -ne $external -and -not $cleaning -and -not $cleanupCommand){Assert-RetainedControllerPipe $external}
    if($null -ne $ObserveProcess){
        $binding=Get-RetainedDockerSlot $state
        $result=Invoke-ObservedDockerClient $binding $Arguments $InputBytes $TimeoutSeconds $ObserveProcess
    }else{
        $result=if($IsLinux){Invoke-NativeBytes '/bin/sh' @('-c',(Get-ProviderDockerShellCommand $Arguments -ClassicBuilder:($Arguments[0] -ceq 'build'))) $InputBytes $TimeoutSeconds}
            else{Invoke-NativeBytes 'docker' (@('--context','desktop-linux')+$Arguments) $InputBytes $TimeoutSeconds}
    }
    $script:lastExit=$result.ExitCode;$script:lastClass='unclassified'
    foreach($kind in @('syntax error','does not exist','permission denied','no such file','authentication failed','connection refused')){if(($result.Stdout+$result.Stderr).Contains($kind,[StringComparison]::OrdinalIgnoreCase)){$script:lastClass=$kind.Replace(' ','-');break}}
    if($result.Stderr -cmatch 'ERROR:\s+([A-Z0-9]{5})\b'){$script:lastClass='sqlstate-'+$Matches[1]}
    foreach($secret in $state.Canaries){Assert-Pair (-not ($result.Stdout+$result.Stderr).Contains($secret,[StringComparison]::Ordinal)) 'credential-canary'}
    if(-not $AllowFailure){Assert-Pair ($result.ExitCode -eq 0) 'docker-operation'}
    if($null -ne $ObserveProcess){
        $binding.completed++
        $binding.phase='ready'
    }
    return $result
}
