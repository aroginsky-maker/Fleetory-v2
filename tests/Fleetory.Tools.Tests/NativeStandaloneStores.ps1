#requires -Version 7.3
# Generated Server and journal fixtures. A name is only a freshness check.
$script:standaloneOwners=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()

function New-StandaloneState([string]$Session,[string]$Root,[string]$PgImageId,[string]$BaseImageId,[string]$SourceImageId){
    Assert-NativeSigner ($Session -cmatch '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' -and
        $Session -cne [guid]::Empty.ToString('D') -and [IO.Path]::IsPathFullyQualified($Root)) 'standalone-state'
    $images=@($PgImageId,$BaseImageId)
    if($SourceImageId){$images+=$SourceImageId}
    foreach($id in $images){Assert-NativeSigner ($id -cmatch '\Asha256:[0-9a-f]{64}\z') 'standalone-image'}
    Assert-NativeSigner (@($images|Sort-Object -Unique).Count -eq $images.Count) 'standalone-images'
    $suffix=$Session.Replace('-','')
    $database=@{Session=$Session;Name="fleetory-native-journal-$suffix";Role='postgres';Id=$null;Started=$null}
    $audit=@{Session=$Session;Name="fleetory-native-audit-$suffix";Role='audit';Id=$null;Started=$null}
    $state=@{
        Fixture=$Session;Root=$Root;PgImageId=$PgImageId;BaseImageId=$BaseImageId;SourceImageId=$SourceImageId
        ImageName=('fleetory-native-audit-'+$suffix+':fixture');ImageClaimed=$false;ImageId=$null;LifetimeSeconds=3300
        Database=$database;Audit=$audit;Stores=[Array]::AsReadOnly([object[]]@($database,$audit))
    }
    $script:standaloneOwners.Add($state,@{
        Original=$state.Clone();Client=${function:Invoke-Docker};Busy=$false
        Started=@{};Names=@{postgres=$database.Name;audit=$audit.Name}
    })
    return $state
}

function Assert-StandaloneOwner($State,$Owner){
    Assert-NativeSigner ([object]::ReferenceEquals($Owner.Client,${function:Invoke-Docker})) 'standalone-client'
    foreach($key in 'Fixture','Root','PgImageId','SourceImageId','BaseImageId','ImageName','LifetimeSeconds','Stores','Database','Audit'){
        Assert-NativeSigner ([object]::Equals($State[$key],$Owner.Original[$key])) 'standalone-owner'
    }
    foreach($role in 'postgres','audit'){
        $store=if($role -ceq 'audit'){$State.Audit}else{$State.Database}
        Assert-NativeSigner ([object]::Equals($store.Session,$State.Fixture) -and [object]::Equals($store.Role,$role) -and
            [object]::Equals($store.Name,$Owner.Names[$role]) -and [object]::Equals($store.Started,$Owner.Started[$role])) 'standalone-store'
        if(-not $Owner.Started.ContainsKey($role)){Assert-NativeSigner ($null -eq $store.Id) 'standalone-unclaimed'}
    }
}

function Enter-StandaloneOwner($State){
    $owner=$null
    Assert-NativeSigner ($script:standaloneOwners.TryGetValue($State,[ref]$owner) -and -not $owner.Busy) 'standalone-context'
    Assert-StandaloneOwner $State $owner
    $owner.Busy=$true
    return $owner
}

function Assert-StandaloneAuditReleased($State,$Owner){
    if($Owner.Started.ContainsKey('audit')){
        Assert-NativeSigner (Test-AuditDataStoreClosed $State $State.Audit) 'standalone-audit-unresolved'
    }
}

function New-StandaloneAuditImage($State){
    $owner=Enter-StandaloneOwner $State
    try{
        Assert-NativeSigner ($State.SourceImageId -and $owner.Started.Count -eq 0 -and
            -not [Fleetory.Pilot.AuditImageCustody]::Attempted($State)) 'standalone-build'
        $absent=Invoke-Docker @('image','inspect',$State.ImageName) -AllowFailure
        Assert-StandaloneOwner $State $owner
        Assert-NativeNameAbsent $absent $State.ImageName -Image
        $definition=[Text.Encoding]::UTF8.GetBytes((Get-NativeAuditBuildDefinition $State.Fixture))
        $null=Invoke-AuditDataImageOperation $State 'Build' @('build','--quiet','--network','none','--pull=false','-') $definition
        Read-StandaloneAuditImage $State $owner
    }finally{$owner.Busy=$false}
}

function Read-StandaloneAuditImage($State,$Owner,[switch]$AllowAbsent){
    $client=$Owner.Client
    $id=[Fleetory.Pilot.AuditImageCustody]::Id($State,$client)
    Assert-NativeSigner ($id -cnotin @($State.PgImageId,$State.BaseImageId,$State.SourceImageId)) 'audit-image-source'
    $reply=Invoke-AuditDataImageOperation $State 'Inspect' @('image','inspect',$id)
    Assert-StandaloneOwner $State $Owner
    if($AllowAbsent -and $reply.ExitCode -ne 0){
        [Fleetory.Pilot.AuditImageCustody]::Absent($State,$client)
        return
    }
    $image=Read-NativeInspection $reply $id
    $created=ConvertTo-ProviderTimestamp $image.Created
    $started=[Fleetory.Pilot.AuditImageCustody]::Started($State,$client)
    $config=$image.Config
    Assert-NativeSigner ($config -is [Collections.IDictionary] -and $config.User -is [string] -and
        $config.User -ceq '3322:3322' -and $config.Labels -is [Collections.IDictionary] -and
        $config.Labels['fleetory.native-audit.build'] -is [string] -and
        $config.Labels['fleetory.native-audit.build'] -ceq $State.Fixture -and
        $created -ge $started -and $created -le [DateTimeOffset]::UtcNow.AddSeconds(5)) 'audit-image-profile'
    foreach($key in 'RepoTags','RepoDigests'){
        $references=$image[$key]
        Assert-NativeSigner ($image.Contains($key) -and ($null -eq $references -or
            ($references -is [array] -and $references.Length -eq 0))) 'audit-image-references'
    }
    $fs=$image.RootFS
    Assert-NativeSigner ($fs -is [Collections.IDictionary] -and $fs.Type -is [string] -and
        $fs.Type -ceq 'layers' -and $fs.Layers -is [array] -and
        $fs.Layers.Length -ge 1 -and $fs.Layers.Length -le 128) 'audit-image-layers'
}

function Remove-StandaloneAuditImage($State){
    $owner=Enter-StandaloneOwner $State
    try{
        Assert-StandaloneAuditReleased $State $owner
        if(-not [Fleetory.Pilot.AuditImageCustody]::Attempted($State)){
            Assert-NativeSigner ([object]::Equals($State.ImageClaimed,$false) -and $null -eq $State.ImageId) 'standalone-unbuilt'
            return
        }
        $id=[Fleetory.Pilot.AuditImageCustody]::Id($State,$owner.Client)
        Read-StandaloneAuditImage $State $owner -AllowAbsent
        if(Test-AuditDataImageClosed $State){return}
        Invoke-AuditDataImageOperation $State 'Remove' @('image','rm','--no-prune',$id)
        Invoke-AuditDataImageOperation $State 'ConfirmRemoval' @('image','inspect',$id)
    }finally{$owner.Busy=$false}
}

function Start-StandaloneStore($State,[ValidateSet('postgres','audit',IgnoreCase=$false)][string]$Role){
    $owner=Enter-StandaloneOwner $State
    try{
        Assert-NativeSigner (-not $owner.Started.ContainsKey($Role)) 'standalone-replay'
        $store=if($Role -ceq 'postgres'){$State.Database}else{$State.Audit}
        $absent=Invoke-Docker @('inspect',$store.Name) -AllowFailure
        Assert-StandaloneOwner $State $owner
        Assert-NativeNameAbsent $absent $store.Name
        if($State.SourceImageId){Read-StandaloneAuditImage $State $owner}
        if($Role -ceq 'audit'){
            $parent=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$State.Database,$owner.Client)
            $image=[Fleetory.Pilot.AuditImageCustody]::Id($State,$owner.Client)
            $arguments=Get-NativeAuditArguments $State.Fixture $parent -Untagged -PairImageId $image
        }else{
            $arguments=Get-NativeJournalArguments $State.Fixture
        }
        $native=New-AuditDataNativeCall $arguments -QuietCreate
        $store.Started=[DateTimeOffset]::UtcNow
        $owner.Started.Add($Role,$store.Started)
        $id=[Fleetory.Pilot.AuditContainerCustody]::Create($State,$store,$native.Client,$native.Invoke)
        Assert-StandaloneOwner $State $owner
        if($Role -ceq 'audit'){Assert-NativeSigner ($id -cne $parent) 'standalone-parent'}
    }finally{$owner.Busy=$false}
}

function Invoke-StandaloneStoreCheck($State,[ValidateSet('postgres','audit',IgnoreCase=$false)][string]$Role,[switch]$Remove){
    $owner=Enter-StandaloneOwner $State
    try{
        $audit=$Role -ceq 'audit'
        if($Remove -and -not $audit){Assert-StandaloneAuditReleased $State $owner}
        if($Remove -and -not $owner.Started.ContainsKey($Role)){return}
        $store=if($audit){$State.Audit}else{$State.Database}
        $id=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$store,$owner.Client)
        if($audit){
            $parent=[Fleetory.Pilot.AuditContainerCustody]::Id($State,$State.Database,$owner.Client)
            Assert-NativeSigner ($id -cne $parent) 'standalone-parent'
        }
        $reply=Invoke-AuditDataContainerOperation $State $store 'Inspect' @('inspect',$id)
        Assert-StandaloneOwner $State $owner
        if($Remove -and $reply.ExitCode -ne 0){
            [Fleetory.Pilot.AuditContainerCustody]::Absent($State,$store,$owner.Client)
            return
        }
        $info=Read-NativeInspection $reply $id
        if($audit){
            Assert-NativeSigner ($parent -ceq [Fleetory.Pilot.AuditContainerCustody]::Id($State,$State.Database,$owner.Client)) 'standalone-parent'
            $image=[Fleetory.Pilot.AuditImageCustody]::Id($State,$owner.Client)
            Assert-NativeAudit $info $id $State.Fixture $image $parent $store.Started -Untagged -CleanupOnly:$Remove
        }else{
            Assert-NativeJournal $info $id $State.Fixture $State.PgImageId $store.Started -CleanupOnly:$Remove
        }
        if($Remove){
            Invoke-AuditDataContainerOperation $State $store 'Remove' @('rm','-f','-v',$id)
            Invoke-AuditDataContainerOperation $State $store 'ConfirmRemoval' @('inspect',$id)
        }
    }finally{$owner.Busy=$false}
}

function Read-StandaloneStore($State,[string]$Role){
    Invoke-StandaloneStoreCheck $State $Role
}

function Remove-StandaloneStore($State,[string]$Role){
    Invoke-StandaloneStoreCheck $State $Role -Remove
}
