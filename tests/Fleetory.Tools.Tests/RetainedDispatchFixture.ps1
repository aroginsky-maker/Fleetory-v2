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
function New-DispatchFixture($Owner,[string]$PgId=('a'*64),[string]$AuditId='',$Image=$null){
    $pg=New-DispatchResource $PgId 'retained-postgres-target'
    $audit=@{context=$null;store=$null}
    if($AuditId){
        $audit=New-DispatchResource $AuditId 'retained-coupled-audit'
        [Fleetory.Pilot.RetainedAuditNamespace]::Bind($audit.context,${function:Invoke-Docker},$pg.context,$pg.store,$Image)
    }
    $scope=Open-RetainedDispatch $Owner $pg.context $pg.store $audit.context $audit.store $pg.context.Fixture $Owner.Fixture
    return @{pg=$pg;audit=$audit;scope=$scope}
}
