#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
foreach($name in @('PilotNativeProcess.ps1','ProviderRecoveryPolicy.ps1','ImmuDataRoundtripPolicy.ps1','HistoricalAuditInputPins.ps1')){
    . (Join-Path $PSScriptRoot ('../../eng/pilot/'+$name))
}
$parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
$root=Join-Path $parent ('fleetory-input-pins-'+[Guid]::NewGuid().ToString('N'))
$repo=Join-Path $root 'repo';$bundle=Join-Path $root 'publish';$checks=0
function Check([bool]$Value){if(-not $Value){throw 'Historical input pin assertion failed.'};$script:checks++}
function Refused([scriptblock]$Action){
    $denied=$false;try{$null=& $Action}catch{$denied=$true}
    Check $denied
}
function Write-Fixture([string]$Relative,[string]$Value,[string]$Base=$repo){
    $path=Join-Path $Base $Relative;$null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    [IO.File]::WriteAllText($path,$Value,[Text.UTF8Encoding]::new($false))
}
function Git-Fixture([string[]]$Arguments){
    $r=Invoke-NativeBytes 'git' (@('-C',$repo,'-c','user.name=fixture','-c','user.email=fixture@example.invalid')+$Arguments) -TimeoutSeconds 10
    if($r.ExitCode -ne 0){throw 'Generated Git fixture failed.'}
}
try{
    $null=[IO.Directory]::CreateDirectory($repo);$null=[IO.Directory]::CreateDirectory($bundle)
    $roots=@('.config/dotnet-tools.json','.editorconfig','Directory.Build.props','Directory.Packages.props',
        'Directory.Solution.targets','Fleetory.sln','NuGet.Config','global.json')
    $tracked=@('eng/Probe.cs','src/Core.cs','tests/Fleetory.Tools.Tests/case.ps1')+$roots[0..6]
    foreach($name in $tracked){Write-Fixture $name ('fixture '+$name)}
    Git-Fixture @('init','--quiet');Git-Fixture (@('add','--')+$tracked);Git-Fixture @('commit','--quiet','-m','Generated fixture')
    Write-Fixture 'global.json' 'active untracked SDK overlay'
    $pin=Get-HistoricalAuditCodeSnapshot $repo
    Check ($pin.schema -ceq 'fleetory.historical-code-snapshot.v2' -and $pin.files -eq 11 -and
        $pin.rootBuildInputs -eq 8 -and $pin.activeSdkInputMeasured -and -not $pin.repositoryCleanClaimed -and
        -not $pin.softwareOriginAuthenticated -and -not $pin.executionContinuityVerified)
    Check ((Get-HistoricalAuditCodeSnapshot $repo).sha256 -ceq $pin.sha256)
    foreach($name in ($roots+$tracked[0..2])){
        $path=Join-Path $repo $name;$bytes=[IO.File]::ReadAllBytes($path)
        try{
            [IO.File]::WriteAllText($path,'changed')
            $changed=Get-HistoricalAuditCodeSnapshot $repo
            Check ($changed.sha256 -cne $pin.sha256 -and $changed.revision -ceq $pin.revision)
        }finally{[IO.File]::WriteAllBytes($path,$bytes)}
    }
    foreach($name in $roots){
        $path=Join-Path $repo $name;$bytes=[IO.File]::ReadAllBytes($path)
        try{[IO.File]::Delete($path);Refused {Get-HistoricalAuditCodeSnapshot $repo}}finally{[IO.File]::WriteAllBytes($path,$bytes)}
    }
    Git-Fixture @('commit','--allow-empty','--quiet','-m','Same files new revision')
    $withSources=Get-HistoricalAuditCodeSnapshot $repo -IncludeSourcePins
    $withoutSources=Get-HistoricalAuditCodeSnapshot $repo
    Check (-not $withoutSources.ContainsKey('sourcePins'))
    Check ($withSources.sha256 -ceq $withoutSources.sha256 -and $withSources.files -eq $withSources.sourcePins.Count)
    [long]$sourceBytes=0
    foreach($entry in $withSources.sourcePins.GetEnumerator()){
        $actual=Get-HistoricalInputFileHash (Join-Path $repo $entry.Key) 1048576
        Check ($entry.Value.bytes -eq $actual.bytes -and $entry.Value.sha256 -ceq $actual.sha256)
        $sourceBytes+=$entry.Value.bytes
    }
    Check ($sourceBytes -eq $withSources.bytes -and -not $withSources.executionContinuityVerified -and -not $withSources.softwareOriginAuthenticated)
    $second=Get-HistoricalAuditCodeSnapshot $repo
    Check ($second.sha256 -cne $pin.sha256 -and $second.revision -cne $pin.revision)
    $workers=@('eng/pilot/historical_audit_observation.py','eng/pilot/audit_observation.py',
        'eng/pilot/audit_process_fence.py','eng/pilot/audit_process_posix.py',
        'eng/pilot/audit_process_windows.py','eng/pilot/audit_control_identity.py',
        'eng/pilot/recovery_files.py','eng/pilot/fresh_server_pair.py','eng/pilot/audit_archive.py',
        'eng/pilot/historical/retained_source_bootstrap.py')
    Check (((Get-HistoricalComparisonSources) -join ',') -ceq ($workers -join ','))
    foreach($name in $workers){Write-Fixture $name ('fixture '+$name)}
    Git-Fixture (@('add','--')+$workers[0..8])
    Refused {Get-HistoricalAuditCodeSnapshot $repo -IncludeComparisonWorkerPins}
    Git-Fixture @('add','--',$workers[9])
    $workerSnapshot=Get-HistoricalAuditCodeSnapshot $repo -IncludeComparisonWorkerPins -IncludeSourcePins
    $workerHashes=@(foreach($name in $workers){
        $digest=(Get-FileHash -LiteralPath (Join-Path $repo $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        Check ($workerSnapshot.sourcePins[$name].sha256 -ceq $digest)
        $digest
    })
    Check ($workerSnapshot.comparisonSourcePins -ceq ($workerHashes -join ','))
    Check ((Get-HistoricalComparisonPins $repo) -ceq $workerSnapshot.comparisonSourcePins)
    Assert-HistoricalComparisonPins $repo $workerSnapshot.comparisonSourcePins
    Write-Fixture $workers[9] 'changed bootstrap'
    Refused {Assert-HistoricalComparisonPins $repo $workerSnapshot.comparisonSourcePins}
    $updatedWorkers=Get-HistoricalAuditCodeSnapshot $repo -IncludeComparisonWorkerPins -IncludeSourcePins
    $newDigest=(Get-FileHash -LiteralPath (Join-Path $repo $workers[9]) -Algorithm SHA256).Hash.ToLowerInvariant()
    Check ($newDigest -cne $workerHashes[9] -and $updatedWorkers.sourcePins[$workers[9]].sha256 -ceq $newDigest)
    $workerHashes[9]=$newDigest
    Check ($updatedWorkers.comparisonSourcePins -ceq ($workerHashes -join ','))
    Check ($updatedWorkers.sha256 -cne $workerSnapshot.sha256 -and $updatedWorkers.revision -ceq $workerSnapshot.revision)
    # The capture peer and the target must agree on the original ten digests.
    . (Join-Path $PSScriptRoot '../../eng/pilot/HistoricalRecoveryInFlight.ps1')
    . (Join-Path $PSScriptRoot '../../eng/pilot/historical/RetainedServiceUseTransport.ps1')
    function New-TestCatalog($Plan){
        $body=[Text.Encoding]::UTF8.GetBytes(($Plan|ConvertTo-Json -Depth 6 -Compress))
        return @{files=$Plan.sourcePins.Count;plan=[Convert]::ToBase64String($body);sha256=(Get-ImmuDataHash $body)}
    }
    function Denied([scriptblock]$Action,[string]$Reason){
        $message=''
        try{$null=& $Action}catch{$message=$_.Exception.Message}
        Check ($message -ceq ('Audit data fixture refused: service-peer-'+$Reason))
    }
    $nonce=[Guid]::NewGuid().ToString('D')
    $catalog=@{schema='fleetory.retained-code-lease-plan.v1';nonce=$nonce;revision=$workerSnapshot.revision;sourcePins=[ordered]@{}}
    foreach($name in ($workers[9..0]+@('eng/Probe.cs'))){$catalog.sourcePins[$name]=$workerSnapshot.sourcePins[$name].Clone()}
    $code=New-TestCatalog $catalog
    $binding=New-RetainedComparisonBinding $workerSnapshot $code $nonce $repo 'python'
    Check ($binding.pins -ceq $workerSnapshot.comparisonSourcePins)
    Check ($binding.pins -cne $updatedWorkers.comparisonSourcePins)
    Denied {New-RetainedComparisonBinding $workerSnapshot $code 'wrong' $repo 'python'} 'catalog-context'
    $bad=$code.Clone();$bad.sha256='0'*64
    Denied {New-RetainedComparisonBinding $workerSnapshot $bad $nonce $repo 'python'} 'catalog-hash'
    $bad=$code.Clone();$bad.files++
    Denied {New-RetainedComparisonBinding $workerSnapshot $bad $nonce $repo 'python'} 'catalog-context'
    $bad=$workerSnapshot.Clone();$bad.revision='a'*40
    Denied {New-RetainedComparisonBinding $bad $code $nonce $repo 'python'} 'catalog-context'
    $bad=$workerSnapshot.Clone();$bad.comparisonSourcePins=$updatedWorkers.comparisonSourcePins
    Denied {New-RetainedComparisonBinding $bad $code $nonce $repo 'python'} 'catalog-order'
    foreach($name in $workers){
        $value=$catalog.sourcePins[$name]
        $catalog.sourcePins.Remove($name)
        Denied {New-RetainedComparisonBinding $workerSnapshot (New-TestCatalog $catalog) $nonce $repo 'python'} 'catalog-worker'
        $catalog.sourcePins[$name.ToUpperInvariant()]=$value
        Denied {New-RetainedComparisonBinding $workerSnapshot (New-TestCatalog $catalog) $nonce $repo 'python'} 'catalog-source'
        $catalog.sourcePins.Remove($name.ToUpperInvariant())
        foreach($field in @('bytes','sha256')){
            $wrong=$value.Clone()
            if($field -ceq 'bytes'){$wrong.bytes++}else{$wrong.sha256='f'*64}
            $catalog.sourcePins[$name]=$wrong
            Denied {New-RetainedComparisonBinding $workerSnapshot (New-TestCatalog $catalog) $nonce $repo 'python'} 'catalog-source'
        }
        $catalog.sourcePins[$name]=$value
    }
    # Inert live handles exercise the private object table without a service or a payload.
    $self=[Diagnostics.Process]::GetCurrentProcess();$token=[Threading.CancellationTokenSource]::new()
    $birth=Get-HistoricalNativeBirth $self
    $peer=@{owner=$self;holder=$self;ownerBirth=$birth;childBirth=$birth;cancel=$token;errorStream=$null;
        nonce=$nonce;codePlanSha256=$code.sha256;payloadSha256=$null;result=$false;closed=$false}
    $sealed=@{owner=$self;holder=$self;input=$null;output=$null;errorInput=$null;cancel=$token;errorStream=$null;errorDrain=$null;comparison=$binding}
    $script:RetainedServicePeers.Add($peer,$sealed)
    try{
        Denied {Get-RetainedServiceComparisonPins $peer $repo 'python' $nonce} 'comparison-stage'
        $peer.payloadSha256='a'*64
        $peer.pins=$updatedWorkers.comparisonSourcePins
        $captured=Get-RetainedServiceComparisonPins $peer $repo 'python' $nonce
        Check ($captured -ceq $workerSnapshot.comparisonSourcePins)
        Refused {Assert-HistoricalComparisonPins $repo $captured}
        Denied {Get-RetainedServiceComparisonPins ($peer.Clone()) $repo 'python' $nonce} 'unregistered'
        Denied {Get-RetainedServiceComparisonPins $peer $repo 'Python' $nonce} 'comparison-context'
        Denied {Get-RetainedServiceComparisonPins $peer ($repo+'x') 'python' $nonce} 'comparison-context'
        Denied {Get-RetainedServiceComparisonPins $peer $repo 'python' 'wrong'} 'comparison-context'
        foreach($field in @('nonce','codePlanSha256','result','closed')){
            $old=$peer[$field];$stage=$old -is [bool]
            $peer[$field]=if($stage){$true}else{'wrong'}
            $reason=if($stage){'comparison-stage'}else{'comparison-context'}
            try{Denied {Get-RetainedServiceComparisonPins $peer $repo 'python' $nonce} $reason}finally{$peer[$field]=$old}
        }
        $token.Cancel()
        Refused {Get-RetainedServiceComparisonPins $peer $repo 'python' $nonce}
    }finally{$null=$script:RetainedServicePeers.Remove($peer);$token.Dispose();$self.Dispose()}
    Denied {Get-RetainedServiceComparisonPins $peer $repo 'python' $nonce} 'unregistered'
    $probeFiles=@('ServerBackendProbe.dll','ServerBackendProbe.deps.json','ServerBackendProbe.runtimeconfig.json','dependency.dll','probe.pdb','nested/resource.dll')
    foreach($name in $probeFiles){Write-Fixture $name ('published '+$name) $bundle}
    $bundlePin=Get-HistoricalProbeBundle $bundle
    Check ($bundlePin.files -eq 6 -and $bundlePin.entries.Count -eq 7 -and
        -not $bundlePin.runtimeDependenciesAuthenticated -and -not $bundlePin.softwareOriginAuthenticated)
    Check ((Get-HistoricalProbeBundle $bundle).sha256 -ceq $bundlePin.sha256)
    foreach($name in $probeFiles){
        $path=Join-Path $bundle $name;$bytes=[IO.File]::ReadAllBytes($path)
        try{[IO.File]::WriteAllText($path,'mutated');Check ((Get-HistoricalProbeBundle $bundle).sha256 -cne $bundlePin.sha256)}finally{[IO.File]::WriteAllBytes($path,$bytes)}
    }
    foreach($name in $probeFiles[0..2]){
        $path=Join-Path $bundle $name;$bytes=[IO.File]::ReadAllBytes($path)
        try{
            [IO.File]::Delete($path);Refused {Get-HistoricalProbeBundle $bundle}
            $null=[IO.Directory]::CreateDirectory($path);Refused {Get-HistoricalProbeBundle $bundle}
        }finally{if([IO.Directory]::Exists($path)){[IO.Directory]::Delete($path)};[IO.File]::WriteAllBytes($path,$bytes)}
    }
    Write-Fixture 'extra.dll' 'extra' $bundle
    Check ((Get-HistoricalProbeBundle $bundle).sha256 -cne $bundlePin.sha256)
    [IO.File]::Delete((Join-Path $bundle 'extra.dll'))
    foreach($name in @('execute.exe','space name.dll')){
        try{Write-Fixture $name 'unsafe' $bundle;Refused {Get-HistoricalProbeBundle $bundle}}finally{[IO.File]::Delete((Join-Path $bundle $name))}
    }
    # Directory symlinks on Linux and junctions on Windows require no privileged fixture grant.
    $link=Join-Path $bundle 'linked';$target=Join-Path $root 'outside';$null=[IO.Directory]::CreateDirectory($target)
    try{
        $null=New-Item -ItemType $(if($IsWindows){'Junction'}else{'SymbolicLink'}) -Path $link -Target $target
        Refused {Get-HistoricalProbeBundle $bundle}
    }finally{if(Test-Path -LiteralPath $link){[IO.Directory]::Delete($link)}}
    if($IsLinux){
        try{Write-Fixture 'DEPENDENCY.dll' 'alias' $bundle;Refused {Get-HistoricalProbeBundle $bundle}}finally{[IO.File]::Delete((Join-Path $bundle 'DEPENDENCY.dll'))}
    }
    $script:listText=($bundlePin.entries|ForEach-Object {$_.kind+':'+$_.path}) -join "`n"
    $script:hashText=($bundlePin.entries|Where-Object {$_.kind -ceq 'f'}|ForEach-Object {$_.sha256+'  /tool/'+$_.path}) -join "`n"
    $script:dockerCalls=0
    function Invoke-Docker([string[]]$Arguments){
        $script:dockerCalls++
        if($Arguments[2] -ceq 'find'){return @{Stdout=$script:listText;Stderr=''}}
        if($Arguments[2] -ceq 'sha256sum'){return @{Stdout=$script:hashText;Stderr=''}}
        throw 'Unexpected bundle verification command.'
    }
    $context=@{ProbeBundle=$bundlePin};$store=@{Id='a'*64}
    Assert-HistoricalProbeContainerBundle $context $store;Check ($script:dockerCalls -eq 2)
    $goodList=$script:listText;$goodHashes=$script:hashText
    foreach($changed in @($goodList+"`nf:extra.dll",($goodList -replace 'f:dependency.dll','l:dependency.dll'),($goodList -replace 'f:dependency.dll\n?',''))){
        $script:listText=$changed;Refused {Assert-HistoricalProbeContainerBundle $context $store}
    }
    $script:listText=$goodList;$script:hashText=$goodHashes.Replace($bundlePin.entries[0].sha256,'0'*64)
    Refused {Assert-HistoricalProbeContainerBundle $context $store}
    $script:hashText=$goodHashes+"`nextra";Refused {Assert-HistoricalProbeContainerBundle $context $store}
    Write-Output ('HISTORICAL INPUT PINS PASS:'+$checks+' generated assertions;active root inputs,revision,complete application bundle,links and container mismatches checked;no original inputs or runtime-origin claim.')
}finally{
    $resolved=[IO.Path]::GetFullPath($root)
    if($resolved -cne $root -or [IO.Path]::GetDirectoryName($resolved) -cne $parent -or [IO.Path]::GetFileName($resolved) -cnotmatch '^fleetory-input-pins-[a-f0-9]{32}\z'){throw 'Fixture cleanup containment failed.'}
    if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
}

# Run the two failure suites in separate script scopes after removing the Git fixture.
& (Join-Path $PSScriptRoot 'RetainedPacketCleanup.Tests.ps1')
& (Join-Path $PSScriptRoot 'RetainedServiceCleanup.Tests.ps1')
