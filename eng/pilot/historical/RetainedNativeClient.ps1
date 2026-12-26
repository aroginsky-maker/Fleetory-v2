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
        $slot.pending=$null;$slot.active=$null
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
function Initialize-RetainedDockerClient([hashtable]$Owner,$Expected,$Publication=$null){
    $slot=$null
    if($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)){
        Close-RetainedDockerClient $Owner
        throw 'observed-client-registration-replay'
    }
    $slot=@{phase='spent';claimed=$false;attempts=0;completed=0;lease=$null;path=$null;fixture=$Owner.Fixture;
        active=$null;pending=$null;retired=$null;used=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        publication=$Publication;image=$null;probePlan=$null;probeChecks=0}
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
function Get-RetainedProbePublication([hashtable]$Owner){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair ($slot.publication -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]] -and
        $slot.attempts -eq 0 -and -not $slot.claimed -and $null -eq $slot.image -and
        [StringComparer]::Ordinal.Equals($Owner.ProbeHash,$slot.publication.Main)) 'observed-client-publication'
    $slot.phase='ready'
    return $slot.publication
}
function Register-RetainedProbeImage([hashtable]$Owner,$Context,$Publication,[string]$ArchiveHash,[int]$ArchiveBytes){
    $held=Get-RetainedProbePublication $Owner
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair ([object]::ReferenceEquals($Publication,$held) -and $Context.ImageClaimed -and
        $Context.ImageId -cmatch '^sha256:[a-f0-9]{64}\z' -and $ArchiveHash -cmatch '^[a-f0-9]{64}\z' -and
        [StringComparer]::Ordinal.Equals($Context.ProbeHash,$held.Main)) 'observed-client-build'
    foreach($size in $Owner.ProbeSourceArchiveBytes,$ArchiveBytes){
        Assert-Pair ($size -is [int] -and $size -gt 0 -and $size -le 16777216 -and $size%512 -eq 0) 'observed-client-build-size'
    }
    $slot.sourceArchiveBytes=$Owner.ProbeSourceArchiveBytes
    $slot.archiveBytes=$ArchiveBytes
    $slot.image=$Context
    $slot.imageId=$Context.ImageId
    $slot.archiveHash=$ArchiveHash
    $slot.phase='ready'
}
function Assert-RetainedProbeImage($Slot,$ImageContext){
    Assert-Pair ($null -ne $Slot.publication -and $null -ne $Slot.image -and [object]::ReferenceEquals($Slot.image,$ImageContext) -and
        $ImageContext.ImageClaimed -and [StringComparer]::Ordinal.Equals($ImageContext.ImageId,$Slot.imageId) -and
        [StringComparer]::Ordinal.Equals($ImageContext.ProbeHash,$Slot.publication.Main)) 'observed-client-probe-image'
}
function Start-RetainedProbeReadback([hashtable]$Owner,$ImageContext,[string]$Identifier){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-RetainedProbeImage $slot $ImageContext
    Assert-Pair ($slot.claimed -and $null -eq $slot.probePlan -and $slot.attempts -eq 0) 'observed-client-probe-replay'
    $slot.probePlan=New-RetainedProbeReadback ($slot.publication.Manifest|ConvertFrom-Json -AsHashtable) $Identifier $slot.archiveHash
    $slot.phase='ready'
    return $slot.probePlan
}
function Add-RetainedProbeProof($Slot,$Target){
    $verified=$Slot.probeChecks -eq 2
    Assert-Pair ($null -ne $Slot.probePlan -and [StringComparer]::Ordinal.Equals($Slot.probePlan.Id,$Target.auditContainerId) -and
        $Target.nativeAuditRestored -is [bool] -and $Target.nativeAuditRestored -eq $verified -and
        ($verified -or $Slot.probeChecks -eq 0)) 'observed-client-probe-proof'
    $bundle=$Slot.publication.Manifest|ConvertFrom-Json -AsHashtable
    $Target.nativeProbeBundle=@{sha256=$Slot.publication.Digest;archiveSha256=$Slot.archiveHash;files=$bundle.files;bytes=$bundle.bytes;
        sourceArchiveBytes=$Slot.sourceArchiveBytes;archiveBytes=$Slot.archiveBytes;
        imageId=$Slot.imageId;liveReadbackVerified=$verified;observedChecks=$Slot.probeChecks;softwareOriginAuthenticated=$false}
}
function Get-RetainedLiveId($Resource){
    try{return [Fleetory.Pilot.AuditContainerCustody]::Id($Resource.context,$Resource.store,${function:Invoke-Docker})}
    catch{throw 'observed-client-live-id'}
}
function New-RetainedCoordinatorTicket($Peer,$Clock,[string]$Flow){
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($Peer.flow,$Flow) -and $null -eq $Peer.projection -and $null -eq $Peer.lease -and
        $Peer.workRequests -eq 0 -and $Peer.workStatusRequests -eq 0 -and $Peer.workStatusChecks -eq 0 -and
        -not $Peer.workAdmitted -and $Peer.expiredLiveCleanup -is [bool] -and -not $Peer.expiredLiveCleanup) 'observed-client-ticket-registration'
    $ticket=@{peer=$Peer;flow=$Flow;clock=$Clock;projection=$null;lease=$null;state='new';replies=0;checks=0;dispatches=0;work=0;observations=0;resources=0}
    foreach($key in 'holder','input','output','cancel'){
        Assert-ImmuData ($null -ne $Peer[$key]) 'observed-client-ticket-handle'
        $ticket[$key]=$Peer[$key]
    }
    Assert-RetainedCoordinatorIdentity $ticket $Peer $Clock
    return $ticket
}
function Assert-RetainedCoordinatorIdentity($Ticket,$Peer,$Clock){
    Assert-ImmuData ([object]::ReferenceEquals($Ticket.peer,$Peer) -and [object]::ReferenceEquals($Ticket.clock,$Clock) -and
        [StringComparer]::Ordinal.Equals($Ticket.flow,$Peer.flow)) 'observed-client-ticket-peer'
    foreach($key in 'holder','input','output','cancel'){
        Assert-ImmuData ([object]::ReferenceEquals($Ticket[$key],$Peer[$key])) 'observed-client-ticket-handle'
    }
    Assert-ImmuData ($Clock.IsRunning -and $Clock.Elapsed.TotalSeconds -lt 75 -and -not $Ticket.holder.HasExited -and
        -not $Ticket.cancel.IsCancellationRequested -and $Peer.allocationRequests -is [int] -and $Peer.allocationRequests -eq 1 -and
        $Peer.expiredLiveCleanup -is [bool] -and -not $Peer.expiredLiveCleanup) 'observed-client-ticket-liveness'
    Assert-ImmuData ($Peer.workRequests -is [int] -and $Peer.workAdmitted -is [bool] -and
        $Peer.workStatusRequests -is [int] -and $Peer.workStatusChecks -is [int]) 'observed-client-ticket-counters'
}
function Set-RetainedCoordinatorTicket($Ticket,$Peer,$Clock,[byte[]]$Commitment){
    $previous=$Ticket.state
    $Ticket.state='spent'
    Assert-RetainedCoordinatorIdentity $Ticket $Peer $Clock
    $hash=Get-ImmuDataHash $Commitment
    Assert-ImmuData ($previous -ceq 'new' -and $Commitment.Length -gt 0 -and $Peer.lease.IsRunning -and
        [StringComparer]::Ordinal.Equals($Peer.projection,$hash) -and $Peer.workRequests -eq 0 -and -not $Peer.workAdmitted -and
        $Peer.workStatusRequests -eq 0 -and $Peer.workStatusChecks -eq 0) 'observed-client-ticket-projection'
    $Ticket.projection=$hash
    $Ticket.lease=$Peer.lease
    $Ticket.state='ready'
}
# No extra frames. A polling callback cannot replace the second confirmation after inspection.
function Confirm-RetainedCoordinatorTicket($Ticket,$Peer,$Clock,[ValidateSet('before','after','dispatch')][string]$At,
    [bool]$Observer=$false,[string]$Reply=''){
    $previous=$Ticket.state
    $Ticket.state='spent'
    Assert-RetainedCoordinatorIdentity $Ticket $Peer $Clock
    Assert-ImmuData ([object]::ReferenceEquals($Ticket.lease,$Peer.lease) -and $Ticket.lease.IsRunning -and
        [StringComparer]::Ordinal.Equals($Ticket.projection,$Peer.projection) -and $Peer.workAdmitted -and
        $Peer.workRequests -eq 1) 'observed-client-ticket-admission'
    $expected=$Ticket.replies+[int]($At -ceq 'after')
    Assert-ImmuData ($Peer.workStatusRequests -eq $expected -and $Peer.workStatusChecks -eq $expected -and
        $expected -le 256) 'observed-client-ticket-sequence'
    if($At -ceq 'after'){
        Assert-ImmuData ($previous -ceq 'waiting' -and $Ticket.poll -eq $Observer -and
            [StringComparer]::Ordinal.Equals($Reply,('alive:'+$Ticket.projection))) 'observed-client-ticket-response'
        $Ticket.replies++
        if($Observer){$Ticket.observations++}else{$Ticket.work++;$Ticket.checks++}
        $Ticket.state='ready'
        return
    }
    Assert-ImmuData ($previous -ceq 'ready') 'observed-client-ticket-state'
    if($At -ceq 'before'){
        Assert-ImmuData ($expected -lt 256 -and (($Observer -and $Ticket.dispatches -gt 0 -and $Ticket.checks -eq 0) -or
            (-not $Observer -and $Ticket.checks -lt 2))) 'observed-client-ticket-window'
        $Ticket.poll=$Observer
        $Ticket.state='waiting'
        return
    }
    Assert-ImmuData (-not $Observer -and $Ticket.checks -eq 2) 'observed-client-ticket-pair'
    $Ticket.checks=0
    $Ticket.dispatches++
    $Ticket.state='ready'
}
# Freeze lengths and digests at capture admission. Do not retain packet or credential bytes on the owner.
function New-RetainedDeliveryPolicy($Packets,$RestorePins,$Configuration){
    $pins=[Collections.Generic.Dictionary[string,Tuple[int,string]]]::new([StringComparer]::Ordinal)
    Assert-Pair ($RestorePins -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]]) 'observed-client-input-pins'
    foreach($kind in 'application-postgres','signer-postgres','audit-immudb'){
        $packet=$Packets[$kind]
        Assert-Pair ($packet -is [byte[]] -and $packet.Length -gt 0 -and $packet.Length -le 16777216 -and
            $RestorePins.ContainsKey($kind) -and (Get-ImmuDataHash $packet) -ceq $RestorePins[$kind]) 'observed-client-input-capture'
        $pins.Add($kind,[Tuple]::Create($packet.Length,$RestorePins[$kind]))
    }
    if($null -ne $Configuration){
        $values=$Configuration.Values
        Assert-Pair ($values -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]]) 'observed-client-input-values'
        foreach($key in $values.Keys){
            if($key -cnotmatch '^(postgres|audit):/' -and $key -cne 'credential:audit/admin'){continue}
            $encoded=[Text.Encoding]::UTF8.GetBytes($values[$key])
            try{
                Assert-Pair ($encoded.Length -gt 0 -and $encoded.Length -le 16384) 'observed-client-input-value'
                $pins.Add($key,[Tuple]::Create($encoded.Length,(Get-ImmuDataHash $encoded)))
            }finally{[Array]::Clear($encoded,0,$encoded.Length)}
        }
    }
    return ,([Collections.ObjectModel.ReadOnlyDictionary[string,Tuple[int,string]]]::new($pins))
}
# Both boundaries validate the complete command grammar before selecting a fixed packet.
function Get-RetainedDeliveryKey([string]$Role,[string[]]$Vector){
    if($Vector -ccontains 'pg_restore'){
        if($Vector[-1] -ceq '--dbname=fleetory'){return 'application-postgres'}
        Assert-Pair ($Vector[-1] -ceq '--dbname=fleetory_signer') 'observed-client-input-database'
        return 'signer-postgres'
    }
    if($Vector -ccontains '/usr/local/bin/immuadmin'){
        if($Vector -ccontains 'hot-restore'){return 'audit-immudb'}
        Assert-Pair ($Vector -ccontains 'login') 'observed-client-input-verb'
        return 'credential:audit/admin'
    }
    if($Vector -ccontains '/bin/sh'){return $Role+':'+$Vector[-1]}
}
function Set-RetainedDeliveryIntent($Owner,$Scope,[string]$Role,[string[]]$Vector){
    if($null -eq (Get-RetainedDeliveryKey $Role $Vector)){return}
    $slot=Get-RetainedDockerSlot $Owner
    $active=$slot.active
    Assert-Pair ($null -ne $active -and [object]::ReferenceEquals($active.binding,$Scope) -and
        $Role -cin @('postgres','audit') -and $null -ne $active[$Role].store -and $null -eq $active.controller.intent -and
        $active.controller.ticket.state -ceq 'ready' -and $active.controller.ticket.checks -eq 2) 'observed-client-input-scope'
    $active.controller.intent=[Tuple]::Create($Role,$Vector.Clone())
    $slot.phase='ready'
}
function Copy-RetainedDeliveryInput($Controller,[string]$Role,[string[]]$Vector,[byte[]]$Packet){
    $intent=$Controller.intent
    $Controller.intent=$null
    $key=Get-RetainedDeliveryKey $Role $Vector
    if($null -eq $intent -and $null -eq $key){return}
    Assert-Pair ($null -ne $key -and $null -ne $intent -and $intent.Item1 -ceq $Role -and
        [Linq.Enumerable]::SequenceEqual[string]($intent.Item2,$Vector,[StringComparer]::Ordinal)) 'observed-client-input-intent'
    Assert-Pair ($null -ne $Controller.bodies -and $Controller.bodies.ContainsKey($key)) 'observed-client-input-key'
    $pin=$Controller.bodies[$key]
    Assert-Pair ($null -ne $Packet -and $Packet.Length -eq $pin.Item1) 'observed-client-input-length'
    $snapshot=$Packet.Clone()
    try{
        Assert-Pair ((Get-ImmuDataHash $snapshot) -ceq $pin.Item2) 'observed-client-input-bytes'
        return ,$snapshot
    }catch{
        [Array]::Clear($snapshot,0,$snapshot.Length)
        throw
    }
}
# The caller receives only the references needed by the wrapper. The ticket stays with the client.
function Register-RetainedCoordinator($Owner,$Peer,$Clock,[string]$Flow,[string]$Nonce,[scriptblock]$Observer,$RuntimeValues=$null,$DeliveryPolicy=$null){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair ($null -eq $slot.active -and $null -eq $slot.pending -and $null -ne $Observer -and
        (-not $slot.claimed -or $null -eq $slot.retired)) 'observed-client-registration-scope'
    $ticket=New-RetainedCoordinatorTicket $Peer $Clock $Flow
    $policy=New-RetainedSqlPolicy $Nonce $Flow $RuntimeValues
    Assert-Pair ($null -eq $DeliveryPolicy -or
        $DeliveryPolicy -is [Collections.ObjectModel.ReadOnlyDictionary[string,Tuple[int,string]]]) 'observed-client-input-policy'
    $context=@{peer=$Peer;clock=$Clock;policy=$policy}
    $slot.pending=@{ticket=$ticket;context=$context;policy=$policy;observer=$Observer;nonce=$Nonce;bodies=$DeliveryPolicy;intent=$null}
    $slot.phase='ready'
    return $context
}
function Set-RetainedDispatchProjection($Owner,$Scope,$Peer,$Clock,[byte[]]$Commitment){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair ($null -ne $slot.active -and [object]::ReferenceEquals($slot.active.binding,$Scope)) 'observed-client-projection-scope'
    Set-RetainedCoordinatorTicket $slot.active.controller.ticket $Peer $Clock $Commitment
    $slot.phase='ready'
}
function Confirm-RetainedDispatchStatus($Owner,$Scope,$Peer,$Clock,[string]$At,[bool]$Observer,[string]$Reply=''){
    # Status I/O occurs both outside and inside the native call. Never reopen a spent executable lease.
    $slot=$null
    Assert-Pair ($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)) 'observed-client-registration'
    $phase=$slot.phase
    $slot.phase='spent'
    $expected=if($Observer){'observing'}else{'ready'}
    Assert-Pair ($phase -ceq $expected -and $At -cin @('before','after') -and $null -ne $slot.active -and
        [object]::ReferenceEquals($slot.active.binding,$Scope)) 'observed-client-status-scope'
    Confirm-RetainedCoordinatorTicket $slot.active.controller.ticket $Peer $Clock $At $Observer $Reply
    $slot.phase=$phase
}
function Block-RetainedDispatch($Owner,$Scope){
    # An input refusal after the second status must not leave two usable confirmations.
    $slot=$null
    if($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot) -and $null -ne $slot.active -and
        [object]::ReferenceEquals($slot.active.binding,$Scope)){
        $slot.phase='spent'
        $slot.active.controller.ticket.state='spent'
    }
}
function Assert-RetainedLivePair($Active){
    foreach($role in 'postgres','audit'){
        $id=$Active.binding[$role]
        if($id.Length -gt 0){
            Assert-Pair ([StringComparer]::Ordinal.Equals($id,(Get-RetainedLiveId $Active[$role]))) 'observed-client-live-pair'
            $Active.controller.ticket.resources++
        }
    }
}
# The executor may outlive several generated targets. Each live pair has a separate, non-transferable binding.
function Open-RetainedDispatch([hashtable]$Owner,$PgContext,$PgStore,$AuditContext,$AuditStore,[string]$CoordinatorNonce,[string]$CaptureNonce,$WorkContext){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair ($null -eq $slot.active -and (-not $slot.claimed -or $null -eq $slot.retired) -and
        [StringComparer]::Ordinal.Equals($slot.fixture,$CaptureNonce) -and
        [StringComparer]::Ordinal.Equals($CoordinatorNonce,$PgContext.Fixture) -and
        [StringComparer]::Ordinal.Equals($CoordinatorNonce,$PgStore.Session) -and
        [StringComparer]::Ordinal.Equals($PgStore.Role,'retained-postgres-target') -and
        ($null -eq $AuditContext) -eq ($null -eq $AuditStore)) 'observed-client-scope'
    $pg=@{context=$PgContext;store=$PgStore;calls=0}
    $pgId=Get-RetainedLiveId $pg
    $audit=@{context=$AuditContext;store=$AuditStore;calls=0}
    $auditId=''
    if($null -ne $AuditStore){
        $link=[Fleetory.Pilot.RetainedAuditNamespace]::Read($AuditContext,${function:Invoke-Docker})
        Assert-Pair ([object]::ReferenceEquals($link[0],$PgContext) -and [object]::ReferenceEquals($link[1],$PgStore) -and
            ($null -eq $slot.image -or [object]::ReferenceEquals($link[2],$slot.image)) -and
            [StringComparer]::Ordinal.Equals($AuditContext.Fixture,$AuditStore.Session) -and
            [StringComparer]::Ordinal.Equals($AuditStore.Role,'retained-coupled-audit')) 'observed-client-namespace'
        $auditId=Get-RetainedLiveId $audit
    }
    Assert-Pair ($null -eq $slot.publication -or ($slot.claimed -and $null -ne $slot.probePlan -and
        [StringComparer]::Ordinal.Equals($slot.probePlan.Id,$auditId))) 'observed-client-probe-unbound'
    $scope=New-RetainedDispatchBinding $pgId $auditId $CoordinatorNonce $CaptureNonce
    Assert-Pair ($slot.used.Add($CoordinatorNonce) -and $slot.used.Add($pgId) -and
        ($auditId.Length -eq 0 -or $slot.used.Add($auditId))) 'observed-client-reused-scope'
    Assert-Pair ($null -ne $slot.pending -and [object]::ReferenceEquals($slot.pending.context,$WorkContext) -and
        [StringComparer]::Ordinal.Equals($slot.pending.nonce,$CoordinatorNonce)) 'observed-client-allocation-scope'
    Assert-RetainedCoordinatorIdentity $slot.pending.ticket $WorkContext.peer $WorkContext.clock
    $slot.active=@{binding=$scope;postgres=$pg;audit=$audit;start=$slot.attempts;controller=$slot.pending}
    $slot.pending=$null
    $slot.phase='ready'
    return $scope
}
function Close-RetainedDispatch([hashtable]$Owner,$Scope,[ref]$Proof){
    # Never turn an interrupted or spent lease back into a ready lease during cleanup.
    $slot=$null
    Assert-Pair ($script:retainedDockerClients.TryGetValue($Owner,[ref]$slot)) 'observed-client-registration'
    $active=$slot.active
    $slot.active=$null
    if($null -eq $active -or -not [object]::ReferenceEquals($active.binding,$Scope) -or
        $active.postgres.calls+$active.audit.calls -ne $slot.attempts-$active.start){
        $slot.phase='spent'
        throw 'observed-client-scope-close'
    }
    $ticket=$active.controller.ticket
    $checks=@{workConfirmations=$ticket.work;observerConfirmations=$ticket.observations;dispatches=$ticket.dispatches;
        resourceChecks=$ticket.resources;projectionBound=($null -ne $ticket.projection)}
    if($null -ne $Proof){$Proof.Value=$checks.Clone()}
    $slot.retired=@{binding=$Scope;proof=$checks;postgres=$active.postgres.calls;audit=$active.audit.calls}
    return @{postgres=$active.postgres.calls;audit=$active.audit.calls}
}
function Enter-RetainedDockerUse([hashtable]$Owner,$Expected,$ImageContext=$null,$Commitments=$null){
    $slot=Get-RetainedDockerSlot $Owner
    Assert-Pair (-not $slot.claimed -and $slot.attempts -eq 0 -and $null -eq $slot.active -and $null -eq $slot.pending -and $null -eq $slot.retired) 'observed-client-registration-replay'
    $null=Read-RetainedDockerIdentity $slot $Expected
    if($PSBoundParameters.ContainsKey('ImageContext') -or $null -ne $slot.publication){
        Assert-RetainedProbeImage $slot $ImageContext
        Assert-Pair ([StringComparer]::Ordinal.Equals($Commitments.imageId,$slot.imageId) -and
            [StringComparer]::Ordinal.Equals($Commitments.probeSha256,$slot.publication.Main)) 'observed-client-probe-binding'
    }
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
    $last=$slot.retired
    Assert-Pair ($null -eq $slot.active -and $null -ne $last -and
        [StringComparer]::Ordinal.Equals($last.binding.postgres,$Target.containerId) -and
        [StringComparer]::Ordinal.Equals($last.binding.audit,[string]$Target.auditContainerId) -and
        $Target.nativeDispatchChecks.postgres -is [int] -and $Target.nativeDispatchChecks.postgres -eq $last.postgres -and
        $Target.nativeDispatchChecks.audit -is [int] -and $Target.nativeDispatchChecks.audit -eq $last.audit) 'observed-client-terminal-scope'
    Assert-Pair ($null -eq $slot.pending -and $last.proof.workConfirmations -eq 2*$count -and
        $last.proof.observerConfirmations -eq $Target.processObservationChecks -and $last.proof.dispatches -eq $count -and
        $last.proof.resourceChecks -eq $count*(1+[int]($last.binding.audit.Length -gt 0)) -and
        $last.proof.projectionBound -eq (-not $BeforeWork) -and $Target.nativeCoordinatorChecks -is [hashtable] -and
        $Target.nativeCoordinatorChecks.Count -eq $last.proof.Count) 'observed-client-terminal-controller'
    foreach($key in $last.proof.Keys){
        Assert-Pair ([object]::Equals($Target.nativeCoordinatorChecks[$key],$last.proof[$key])) 'observed-client-terminal-proof'
    }
    $held=Read-RetainedDockerIdentity $slot $Expected
    if($null -ne $slot.publication){Add-RetainedProbeProof $slot $Target}
    if($BeforeWork){return $null}
    return @{schema='fleetory.native-docker-executable-binding.v1';path=$held.Item1;
        sha256=$held.Item2;bytes=$held.Item3;originAuthenticated=$false;cleanupAuthorized=$false;
        fullRuntimeInventoryVerified=$false}
}
function Invoke-ObservedDockerClient($Binding,[string[]]$Arguments,[byte[]]$InputBytes,[int]$TimeoutSeconds,[scriptblock]$ObserveProcess,
    $WorkBinding,[string]$WorkRole,$WorkContext,[string]$SqlPurpose){
    $active=$Binding.active
    Assert-Pair ($null -ne $active -and [object]::ReferenceEquals($active.binding,$WorkBinding) -and
        ($WorkRole -cmatch '^(postgres|audit)\z') -and $null -ne $active[$WorkRole].store) 'observed-client-live-binding'
    Assert-Pair ([object]::ReferenceEquals($active.controller.observer,$ObserveProcess) -and
        [object]::ReferenceEquals($active.controller.context,$WorkContext) -and
        [object]::ReferenceEquals($active.controller.policy,$WorkContext.policy)) 'observed-client-live-controller'
    $liveId=$active.binding[$WorkRole]
    $probe=$Binding.probePlan
    Assert-Pair ($null -eq $Binding.publication -or $null -ne $probe) 'observed-client-probe-unbound'
    $Arguments=$Arguments.Clone()
    Assert-RetainedObservedWorkArguments $Arguments -ExpectedRole $WorkRole -ExpectedIdentifier $liveId -Dispatch $WorkBinding `
        -TimeoutSeconds $TimeoutSeconds -ProbePlan $probe -InputBytes $InputBytes -ProbeChecks $Binding.probeChecks
    $readback=$null -ne $probe -and $Arguments[2] -cin @('find','sha256sum')
    $io=@{}
    if($readback){
        $io.OutputLimit=65536
    }
    foreach($name in @('DOCKER_API_VERSION','DOCKER_CUSTOM_HEADERS')){
        Assert-Pair ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) 'observed-client-no-ambient-override'
    }
    $endpoint=if($IsLinux){'unix:///var/run/docker.sock'}else{'npipe:////./pipe/dockerDesktopLinuxEngine'}
    $privateConfig=Join-Path $root ('observed-client-'+[Guid]::NewGuid().ToString('N'))
    $delivery=$null
    [Fleetory.Pilot.ExclusiveAuditDirectory]::Create($privateConfig)
    try{
        $command=@('--config',$privateConfig,'--host',$endpoint)+$Arguments
        if($readback -and $IsWindows){
            # Reserve space for quotes and escaping around the executable and config directory.
            Assert-Pair (($Binding.path.Length*2+$privateConfig.Length+($command -join ' ').Length+16) -lt 32767) 'observed-client-probe-argv'
        }
        Assert-RetainedSqlPacket $Arguments $InputBytes $SqlPurpose $active.controller.policy
        $delivery=Copy-RetainedDeliveryInput $active.controller $WorkRole $Arguments $InputBytes
        if($null -ne $delivery){$InputBytes=$delivery}
        Assert-RetainedLivePair $active
        $ticket=$active.controller.ticket
        Confirm-RetainedCoordinatorTicket $ticket $WorkContext.peer $WorkContext.clock dispatch
        if($Binding.attempts -eq 0){$state.DockerExecutableLease=$Binding.lease}
        $active[$WorkRole].calls++
        $Binding.attempts++
        $observed=$ticket.observations
        $Binding.phase='observing'
        try{
            $result=Invoke-NativeBytes $Binding.path $command $InputBytes $TimeoutSeconds -ObserveProcess $ObserveProcess -DockerClientEnvironment -ExecutableLease $Binding.lease @io
            Assert-Pair ($Binding.phase -ceq 'observing' -and $ticket.state -ceq 'ready' -and $ticket.observations -gt $observed) 'observed-client-no-poll'
        }finally{$Binding.phase='spent'}
        if($readback){
            $listing=$Binding.probeChecks -eq 0
            $expected=if($listing){$probe.Inventory}else{$probe.Digests}
            Assert-RetainedProbeReadback $result $expected -Inventory:$listing
            $Binding.probeChecks++
        }
        return $result
    }catch{
        if($_.Exception.GetBaseException() -is [OperationCanceledException]){$Binding.phase='interrupted'}
        throw
    }finally{
        if($null -ne $delivery){[Array]::Clear($delivery,0,$delivery.Length)}
        [IO.Directory]::Delete($privateConfig,$false)
    }
}
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes=$null,[int]$TimeoutSeconds=60,[switch]$AllowFailure,[scriptblock]$ObserveProcess=$null,
    $WorkBinding=$null,[string]$WorkRole='',$WorkContext=$null,[string]$SqlPurpose=''){
    Assert-Pair ($cleaning -or $watch.Elapsed.TotalSeconds -lt 600) 'fixture-deadline'
    $external=Get-Variable -Name retainedExternalController -ValueOnly -ErrorAction SilentlyContinue
    $cleanupCommand=$Arguments.Count -gt 0 -and ($Arguments[0] -cin @('inspect','rm') -or
        ($Arguments[0] -ceq 'image' -and $Arguments.Count -gt 1 -and $Arguments[1] -cin @('inspect','rm')))
    if($null -ne $external -and -not $cleaning -and -not $cleanupCommand){Assert-RetainedControllerPipe $external}
    if($null -ne $ObserveProcess){
        $binding=Get-RetainedDockerSlot $state
        $result=Invoke-ObservedDockerClient $binding $Arguments $InputBytes $TimeoutSeconds $ObserveProcess $WorkBinding $WorkRole $WorkContext $SqlPurpose
    }else{
        if($null -ne $WorkBinding -or $WorkRole.Length -gt 0 -or $null -ne $WorkContext -or $SqlPurpose.Length -gt 0){
            $null=Get-RetainedDockerSlot $state
            throw 'observed-client-observer-required'
        }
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
