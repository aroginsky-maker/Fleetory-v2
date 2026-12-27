#requires -Version 7.3
# Inert create acknowledgements exercise the actual in-process ownership tables.
. (Join-Path $pilot 'historical/RetainedAuditNamespace.ps1')
function New-DispatchResource([string]$Id,[string]$Role){
    $context=@{Fixture=[guid]::NewGuid().ToString('D');ImageName='generated';ImageId='sha256:'+('e'*64)
        LifetimeSeconds=3300;Stores=[Collections.Generic.List[object]]::new()}
    $store=@{Name='fixture';Role=$Role;Session=$context.Fixture;Started=[DateTimeOffset]::UtcNow;Id=$null}
    $context.Stores.Add($store)
    $reply=[Text.Encoding]::ASCII.GetBytes($Id+"`n")
    $operation=[Func[Tuple[int,byte[],byte[]]]]{
        [Tuple[int,byte[],byte[]]]::new(0,$reply,[byte[]]::new(0))
    }.GetNewClosure()
    $null=[Fleetory.Pilot.AuditContainerCustody]::Create($context,$store,${function:Invoke-Docker},$operation)
    return @{context=$context;store=$store}
}
function New-DispatchPeer {
    return @{flow='complete';projection=$null;lease=$null;workRequests=0;workStatusRequests=0;workStatusChecks=0;
        workAdmitted=$false;expiredLiveCleanup=$false;allocationRequests=1;holder=@{HasExited=$false};
        cancel=@{IsCancellationRequested=$false;Token=[Threading.CancellationToken]::None};
        input=[object]::new();output=[object]::new()}
}
function New-DispatchFixture($Owner,[string]$PgId=('a'*64),[string]$AuditId='',$Image=$null,
    [switch]$BeforeWork,[scriptblock]$Callback=$observer,$Packets=$null,$Configuration=$null){
    $pg=New-DispatchResource $PgId 'retained-postgres-target'
    $audit=@{context=$null;store=$null}
    if($AuditId){
        $audit=New-DispatchResource $AuditId 'retained-coupled-audit'
        [Fleetory.Pilot.RetainedAuditNamespace]::Bind($audit.context,${function:Invoke-Docker},$pg.context,$pg.store,$Image)
    }
    $peer=New-DispatchPeer
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $delivery=$null
    if($null -ne $Packets){
        $pins=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach($kind in 'application-postgres','signer-postgres','audit-immudb'){$pins.Add($kind,(Get-ImmuDataHash $Packets[$kind]))}
        $delivery=New-RetainedDeliveryPolicy $Packets ([Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($pins)) $Configuration
    }
    $work=Register-RetainedCoordinator $Owner $peer $clock $peer.flow $pg.context.Fixture $Callback -DeliveryPolicy $delivery
    $scope=Open-RetainedDispatch $Owner $pg.context $pg.store $audit.context $audit.store $pg.context.Fixture $Owner.Fixture $work
    if(-not $BeforeWork){
        $bytes=[Text.Encoding]::ASCII.GetBytes($pg.context.Fixture)
        $peer.projection=Get-ImmuDataHash $bytes
        $peer.lease=[Diagnostics.Stopwatch]::StartNew()
        Set-RetainedDispatchProjection $Owner $scope $peer $clock $bytes
        $peer.workRequests=1
        $peer.workAdmitted=$true
    }
    return @{pg=$pg;audit=$audit;scope=$scope;work=$work}
}
function Confirm-DispatchFixture($Owner,$Pair,[switch]$Observation){
    $peer=$Pair.work.peer
    $clock=$Pair.work.clock
    for($i=0;$i -lt 2-[int]$Observation.IsPresent;$i++){
        Confirm-RetainedDispatchStatus $Owner $Pair.scope $peer $clock before $Observation.IsPresent
        $peer.workStatusRequests++
        $peer.workStatusChecks++
        Confirm-RetainedDispatchStatus $Owner $Pair.scope $peer $clock after $Observation.IsPresent ('alive:'+$peer.projection)
    }
}
