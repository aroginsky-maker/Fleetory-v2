#requires -Version 7.3
# Test fixture only. The live build claim stays in the parent process.
function New-ExpiryCreatorContext([string]$Session,[string]$Image,[string]$PostgresImage){
    Assert-NativeSigner ($Session -cmatch '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' -and
        ([Guid]$Session).ToString('D') -ceq $Session -and $Session[14] -ceq '4' -and
        '89ab'.Contains($Session[19]) -and $Image -cmatch '\Asha256:[a-f0-9]{64}\z' -and
        $PostgresImage -cmatch '\Asha256:[a-f0-9]{64}\z' -and $Image -cne $PostgresImage) 'expiry-input'
    $suffix=$Session.Replace('-','')
    $db=@{Session=$Session;Role='postgres';Name="fleetory-native-journal-$suffix";Started=$null;Id=$null}
    $audit=@{Session=$Session;Role='audit';Name="fleetory-native-audit-$suffix";Started=$null;Id=$null}
    $db.Audit=$null
    $audit.Side=$db
    return @{Fixture=$Session;ImageName=$Image;ImageId=$Image;PgImageId=$PostgresImage;LifetimeSeconds=3300
        Stores=[Array]::AsReadOnly([object[]]@($db,$audit))}
}

function Read-ExpiryMembers([string]$Session,[string]$PgImage,[string]$Image,[string]$Parent,[string]$Child,[DateTimeOffset]$Opened,[switch]$Services){
    Assert-NativeSigner ($Parent -cmatch '\A[a-f0-9]{64}\z' -and $Child -cmatch '\A[a-f0-9]{64}\z' -and $Parent -cne $Child) 'expiry-ids'
    $db=Read-NativeInspection (Invoke-Docker @('inspect',$Parent)) $Parent
    Assert-NativeJournal $db $Parent $Session $PgImage $Opened
    $audit=Read-NativeInspection (Invoke-Docker @('inspect',$Child)) $Child
    Assert-NativeAudit $audit $Child $Session $Image $Parent $Opened -Untagged -PairSecrets:$Services
    Assert-NativeSigner ($db.State.Pid -ne $audit.State.Pid) 'expiry-pids'
    $dbTime=ConvertTo-ProviderTimestamp $db.State.StartedAt
    $auditTime=ConvertTo-ProviderTimestamp $audit.State.StartedAt
    Assert-NativeSigner ($dbTime -ge $Opened -and $dbTime -lt $auditTime -and
        $auditTime -le [DateTimeOffset]::UtcNow.AddSeconds(5)) 'expiry-starts'
    return [ordered]@{dbPid=$db.State.Pid;auditPid=$audit.State.Pid;parent=$Parent;child=$Child
        dbStart=$dbTime.UtcDateTime.Ticks;auditStart=$auditTime.UtcDateTime.Ticks}
}

function Start-ExpiryMember($Context,[switch]$Audit,[switch]$Services){
    $Store=$Context.Stores[[int]$Audit.IsPresent]
    if($Audit){
        $parent=[Fleetory.Pilot.AuditContainerCustody]::Id($Context,$Context.Stores[0],${function:Invoke-Docker})
        $Arguments=Get-NativeAuditArguments $Context.Fixture $parent -PairImageId $Context.ImageId -Untagged -PairSecrets:$Services
    }else{
        $Arguments=Get-NativeJournalArguments $Context.Fixture
    }
    Assert-NativeSigner ($null -eq $Store.Started -and $null -eq $Store.Id -and
        $Arguments[4] -ceq $Store.Name -and $Arguments[-1] -ceq 'exec /bin/sleep 3300' -and $Arguments[2] -ceq '--rm') 'expiry-create'
    Assert-NativeNameAbsent (Invoke-Docker @('inspect',$Store.Name) -AllowFailure) $Store.Name
    $native=New-AuditDataNativeCall $Arguments -QuietCreate
    $Store.Started=[DateTimeOffset]::UtcNow
    return [Fleetory.Pilot.AuditContainerCustody]::Create($Context,$Store,$native.Client,$native.Invoke)
}

function Start-ExpiryCreator($Context,[switch]$Services){
    $opened=[DateTimeOffset]::UtcNow
    $nonce=$Context.Fixture
    $parent=Start-ExpiryMember $Context
    $db=Read-NativeInspection (Invoke-Docker @('inspect',$parent)) $parent
    Assert-NativeJournal $db $parent $nonce $Context.PgImageId $Context.Stores[0].Started
    $child=Start-ExpiryMember $Context -Audit -Services:$Services
    $ready=Read-ExpiryMembers $nonce $Context.PgImageId $Context.ImageId $parent $child $opened -Services:$Services
    foreach($entry in $Context.Stores){
        $null=[Fleetory.Pilot.AuditContainerCustody]::Id($Context,$entry,${function:Invoke-Docker})
    }
    $ready.nonce=$nonce
    $ready.image=$Context.ImageId
    $ready.creatorPid=$PID
    return $ready
}
