#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
foreach($helper in @('PilotNativeProcess.ps1','../../eng/pilot/ProviderRecoveryPolicy.ps1','../../eng/pilot/ProviderRecoveryTransport.ps1',
    '../../eng/pilot/ImmuDataRoundtripPolicy.ps1','NativeSignerFixture.ps1','NativeJournalFixture.ps1',
    'NativeAuditFixture.ps1','NativeAuditDataFixture.ps1','../../eng/pilot/historical/RetainedAuditNamespace.ps1')){
    . (Join-Path $PSScriptRoot $helper)
}
$clock=[Diagnostics.Stopwatch]::StartNew();$cleaning=$false;$nativeMeter=@{calls=0;removals=@{}}
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes=$null,[int]$TimeoutSeconds=60,[switch]$AllowFailure){
    Assert-ImmuData ($cleaning -or $clock.Elapsed.TotalSeconds -lt 240) 'namespace-fixture-deadline'
    $nativeMeter.calls++
    if($Arguments[0] -ceq 'rm'){
        $id=$Arguments[-1]
        Assert-ImmuData ($id -cmatch '\A[a-f0-9]{64}\z' -and $nativeMeter.removals.ContainsKey($id)) 'namespace-removal-id'
        $nativeMeter.removals[$id]++
    }
    $reply=if($IsLinux){Invoke-NativeBytes '/bin/sh' @('-c',(Get-ProviderDockerShellCommand $Arguments -ClassicBuilder:($Arguments[0] -ceq 'build'))) $InputBytes $TimeoutSeconds}
        else{Invoke-NativeBytes 'docker' (@('--context','desktop-linux')+$Arguments) $InputBytes $TimeoutSeconds}
    if(-not $AllowFailure){Assert-ImmuData ($reply.ExitCode -eq 0) 'namespace-docker-operation'}
    return $reply
}
function Remove-NamespaceStore($Context,$Store){
    if($null -eq $Store.Id -or [Fleetory.Pilot.AuditContainerCustody]::Closed($Context,$Store,${function:Invoke-Docker})){return}
    $null=Remove-RetainedNamespaceMember $Context $Store
}
function Assert-NamespaceRemoval($Context,$Store,[bool]$ExpectedRemoval){
    $removed=Remove-RetainedNamespaceMember $Context $Store
    Assert-ImmuData ($removed -is [bool] -and $removed -eq $ExpectedRemoval -and
        [Fleetory.Pilot.AuditContainerCustody]::Closed($Context,$Store,${function:Invoke-Docker})) 'namespace-removal-result'
    $before=$nativeMeter.calls
    $refused=$false
    try{$null=Remove-RetainedNamespaceMember $Context $Store}catch{
        if($_.Exception.GetBaseException() -isnot [InvalidOperationException]){throw}
        $refused=$true
    }
    Assert-ImmuData ($refused -and $nativeMeter.calls -eq $before) 'namespace-removal-replay'
}
function Stop-NamespaceStore($Context,$Store){
    $id=[Fleetory.Pilot.AuditContainerCustody]::Id($Context,$Store,${function:Invoke-Docker})
    $stop=Invoke-Docker @('stop','--timeout','0',$id) -TimeoutSeconds 5
    # Wait for --rm without closing the original claim before the shared cleanup path.
    for($attempt=0;$attempt -lt 5;$attempt++){
        $inspection=Invoke-AuditDataContainerOperation $Context $Store 'Inspect' @('inspect',$id) -TimeoutSeconds 5
        if($inspection.ExitCode -ne 0){break}
        Start-Sleep -Milliseconds 100
    }
    Assert-ImmuData ($inspection.ExitCode -ne 0 -and
        [Fleetory.Pilot.AuditContainerCustody]::Id($Context,$Store,${function:Invoke-Docker}) -ceq $id) 'namespace-auto-remove-live-claim'
    Assert-ImmuData ($stop.ExitCode -eq 0 -and $stop.StderrBytes.Length -eq 0 -and
        $stop.Stdout -cmatch ('\A'+$id+'\r?\n\z')) 'namespace-auto-remove-stop'
}
function Assert-NamespaceAbsent([string[]]$Arguments){
    $list=Invoke-Docker $Arguments -TimeoutSeconds 5
    Assert-ImmuData ($list.ExitCode -eq 0 -and $list.StdoutBytes.Length -eq 0 -and
        $list.StderrBytes.Length -eq 0) 'namespace-empty-list'
}
$session=[Guid]::NewGuid().ToString('D');$root=Join-Path $repo ('artifacts/retained-namespace-'+$session)
$imageContext=@{Fixture=$session;Root=$root;ImageName='retained-namespace';ProbeHash=('0'*64);ImageId=$null;ImageClaimed=$false}
$parents=[Collections.Generic.List[object]]::new();$children=[Collections.Generic.List[object]]::new();$results=@()
$oldBuildKit=$env:DOCKER_BUILDKIT;$env:DOCKER_BUILDKIT='0'
try{
    $null=New-Item -ItemType Directory -Path $root
    $dockerfile="FROM $script:nativeAuditSourceImage AS upstream`nFROM $script:nativeSignerImage`nCOPY --from=upstream /usr/sbin/immudb /usr/sbin/immudb`nUSER 3322:3322`nLABEL fleetory.retained-namespace.build=$session`n"
    [IO.File]::WriteAllText((Join-Path $root 'Dockerfile'),$dockerfile,[Text.UTF8Encoding]::new($false))
    $tar=Invoke-NativeBytes 'tar' @('-cf','-','-C',$root,'Dockerfile') -TimeoutSeconds 10
    Assert-ImmuData ($tar.ExitCode -eq 0 -and $tar.StdoutBytes.Length -le 65536) 'namespace-public-build-context'
    $native=New-AuditDataNativeCall @('build','--quiet','--network','none','--pull=false','-') $tar.StdoutBytes
    $null=[Fleetory.Pilot.AuditImageCustody]::Build($imageContext,$native.Client,$tar.StdoutBytes,$native.Invoke)
    # Resolve the pinned digest even on engines that cannot inspect the tag@digest form.
    $reference=$script:nativeJournalImage -creplace '^postgres:[0-9.]+@','postgres@'
    $pgImage=@((Invoke-Docker @('image','inspect',$reference)).Stdout|ConvertFrom-Json -AsHashtable)[0].Id
    foreach($flow in @('reverse-cleanup','parent-removed','parent-stopped','owner-live-auto-remove','child-stopped')){
        $nonce=[Guid]::NewGuid().ToString('D')
        $parentContext=@{Fixture=$nonce;ImageName=$script:nativeJournalImage;ImageId=$pgImage;LifetimeSeconds=3300;Stores=[Collections.Generic.List[object]]::new()}
        $parent=@{Session=$nonce;Name=('fleetory-native-journal-'+$nonce.Replace('-',''));Role='retained-postgres-target';Started=[DateTimeOffset]::UtcNow;Id=$null}
        $parentContext.Stores.Add($parent);$parents.Add(@{Context=$parentContext;Store=$parent})
        $parent.Id=Invoke-AuditDataContainerOperation $parentContext $parent 'Create' (Get-NativeJournalArguments $nonce)
        $nativeMeter.removals.Add($parent.Id,0)
        $context=New-RetainedAuditNamespace $parentContext $parent $imageContext
        $store=@{Session=$context.Fixture;Name=('fleetory-retained-audit-'+$context.Fixture.Replace('-',''));Role='retained-coupled-audit';Started=[DateTimeOffset]::UtcNow;Id=$null}
        $context.Stores.Add($store);$children.Add(@{Context=$context;Store=$store})
        $refused=0
        $beforeRefusals=$nativeMeter.calls
        foreach($bad in @($context.Clone(),@{Fixture=$context.Fixture;ImageName=$context.ImageName;ImageId=$context.ImageId;LifetimeSeconds=3300;Stores=$context.Stores})){
            try{$null=Get-RetainedAuditNamespace $bad}catch{if($_.Exception.GetBaseException() -isnot [InvalidOperationException]){throw};$refused++;continue}
            throw 'Copied namespace context accepted.'
        }
        foreach($claim in @(@{parent=$parentContext.Clone();image=$imageContext},@{parent=$parentContext;image=$imageContext.Clone()})){
            try{$null=New-RetainedAuditNamespace $claim.parent $parent $claim.image}catch{if($_.Exception.GetBaseException() -isnot [InvalidOperationException]){throw};$refused++;continue}
            throw 'Copied upstream custody accepted.'
        }
        Assert-ImmuData ($refused -eq 4 -and $nativeMeter.calls -eq $beforeRefusals) 'namespace-copy-refused-before-native'
        $store.Id=Invoke-AuditDataContainerOperation $context $store 'Create' (Get-RetainedAuditArguments $context $store)
        $nativeMeter.removals.Add($store.Id,0)
        $null=Read-RetainedAuditNamespace $context $store
        $pair=@(@{Context=$context;Store=$store},@{Context=$parentContext;Store=$parent})
        $expectedCommand=[Text.Encoding]::ASCII.GetBytes(('/bin/sleep'+[char]0+'3300'+[char]0))
        foreach($owned in $pair){
            $id=[Fleetory.Pilot.AuditContainerCustody]::Id($owned.Context,$owned.Store,${function:Invoke-Docker})
            $command=Invoke-Docker @('exec',$id,'/bin/cat','/proc/1/cmdline') -TimeoutSeconds 5
            Assert-ImmuData ($command.ExitCode -eq 0 -and $command.StderrBytes.Length -eq 0 -and
                [Linq.Enumerable]::SequenceEqual[byte]($command.StdoutBytes,$expectedCommand)) 'namespace-pid1-command'
        }
        # Each process sees the same isolated network namespace, without opening service ports.
        $parentNet=(Invoke-Docker @('exec',$parent.Id,'readlink','/proc/self/ns/net')).Stdout.Trim()
        $childNet=(Invoke-Docker @('exec',$store.Id,'readlink','/proc/self/ns/net')).Stdout.Trim()
        Assert-ImmuData ($parentNet -ceq $childNet -and $parentNet -cmatch '^net:\[[0-9]+\]$') 'namespace-kernel-identity'
        $parentLossRefused=$false;$childLossRefused=$false
        $autoRemove=$flow -ceq 'owner-live-auto-remove'
        if($flow -ceq 'parent-removed'){
            Assert-NamespaceRemoval $parentContext $parent $true
        }elseif($flow -ceq 'parent-stopped'){
            Stop-NamespaceStore $parentContext $parent
        }elseif($flow -ceq 'child-stopped'){
            Stop-NamespaceStore $context $store
        }elseif($autoRemove){
            foreach($owned in $pair){Stop-NamespaceStore $owned.Context $owned.Store}
        }
        if($flow -cin @('parent-removed','parent-stopped','child-stopped')){
            try{$null=Read-RetainedAuditNamespace $context $store}catch{
                if($flow -ceq 'parent-removed'){
                    if($_.Exception.GetBaseException() -isnot [InvalidOperationException]){throw}
                }elseif($_.Exception.Message -cne 'Audit data fixture refused: retained-namespace-inspect'){throw}
                $childLossRefused=$flow -ceq 'child-stopped'
                $parentLossRefused=-not $childLossRefused
            }
            Assert-ImmuData ($parentLossRefused -or $childLossRefused) 'namespace-loss-work-refusal'
        }
        $childExpected=-not ($autoRemove -or $flow -ceq 'child-stopped')
        $parentExpected=-not ($autoRemove -or $flow -ceq 'parent-stopped')
        Assert-NamespaceRemoval $context $store $childExpected
        if($flow -cne 'parent-removed'){Assert-NamespaceRemoval $parentContext $parent $parentExpected}
        Assert-ImmuData ($nativeMeter.removals[$store.Id] -eq [int]$childExpected -and
            $nativeMeter.removals[$parent.Id] -eq [int]$parentExpected) 'namespace-removal-counts'
        foreach($owned in $pair){
            Assert-NamespaceAbsent @('container','ls','-a','--no-trunc','--filter',('id='+$owned.Store.Id),'--format','{{.ID}}')
        }
        $results+=@{flow=$flow;copiedContextsRefused=$refused;kernelNamespaceEqual=$true;parentLossWorkRefused=$parentLossRefused;
            childLossWorkRefused=$childLossRefused;parentRemovalCalls=$nativeMeter.removals[$parent.Id];childRemovalCalls=$nativeMeter.removals[$store.Id]
            parentPid1CommandVerified=$true;childPid1CommandVerified=$true;ownerLiveAutoRemovalVerified=($flow -ceq 'owner-live-auto-remove')
            childId=$store.Id;parentId=$parent.Id;childCleanupVerified=$true;parentCleanupVerified=$true}
    }
}finally{
    $cleaning=$true
    try{
        foreach($child in $children){Remove-NamespaceStore $child.Context $child.Store}
    }finally{
        try{foreach($parent in $parents){Remove-NamespaceStore $parent.Context $parent.Store}}
        finally{
            try{
                if($null -ne $imageContext.ImageId){
                    $native=New-AuditDataNativeCall @('image','rm','--no-prune',$imageContext.ImageId)
                    [Fleetory.Pilot.AuditImageCustody]::Remove($imageContext,$native.Client,$native.Invoke)
                    $native=New-AuditDataNativeCall @('image','inspect',$imageContext.ImageId)
                    [Fleetory.Pilot.AuditImageCustody]::ConfirmRemoval($imageContext,$native.Client,$native.Invoke)
                    Assert-ImmuData ([Fleetory.Pilot.AuditImageCustody]::Closed($imageContext,$native.Client)) 'namespace-image-closed'
                    Assert-NamespaceAbsent @('image','ls','-a','--no-trunc','--filter',('label=fleetory.retained-namespace.build='+$session),'--format','{{.ID}}')
                }
            }finally{$env:DOCKER_BUILDKIT=$oldBuildKit}
        }
    }
}
@{schema='fleetory.native-retained-audit-namespace.v1';verified=$true;cases=$results;ownImageId=$imageContext.ImageId;ownImageRemoved=$true;
    nativeDataRestored=$false;serverStarted=$false;originalInputsRead=$false;originalPkiUsed=$false;
    controllerDeathCleanupVerified=$false;unknownCreateOutcomeRecoveryVerified=$false;fullSystemRecoveryVerified=$false;phase7Complete=$false}|ConvertTo-Json -Depth 8 -Compress
