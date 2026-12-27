#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'AuditDataResourceOwnership.ps1')
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'historical/RetainedInFlightSql.ps1')
. (Join-Path $pilot 'historical/RetainedNativeClient.ps1')
. (Join-Path $PSScriptRoot 'RetainedDispatchFixture.ps1')
. (Join-Path $pilot 'historical/RetainedDataStageHost.ps1')
. (Join-Path $pilot 'ProviderRecoveryPolicy.ps1')
. (Join-Path $pilot 'HistoricalAuditInputPins.ps1')

function Assert-Pair([bool]$Condition,[string]$Category){
    if(-not $Condition){throw $Category}
}
function Resolve-RetainedDockerPath { $script:selected }
function Invoke-NativeBytes([string]$Executable,[string[]]$Arguments,[byte[]]$InputBytes,
    [int]$TimeoutSeconds,[scriptblock]$ObserveProcess,[switch]$DockerClientEnvironment,$ExecutableLease,[int]$OutputLimit){
    $ExecutableLease.ValidateRequest($Executable)
    $script:delivered++
    $null=& $ObserveProcess
    if($script:cancel){throw [OperationCanceledException]::new('synthetic-interruption')}
    if($Arguments[6] -ceq 'pg_isready'){return @{ExitCode=0;Stdout='';Stderr=''}}
    Assert-Pair ($OutputLimit -eq 65536 -and $TimeoutSeconds -eq 15) 'fixture-output-limit'
    $output=if($Arguments[6] -ceq 'find'){$plan.Inventory}else{$plan.Digests}
    if(($case -ceq 'list-failed' -and $Arguments[6] -ceq 'find') -or ($case -ceq 'hash-failed' -and $Arguments[6] -ceq 'sha256sum')){
        $output='X'+$output.Substring(1)
    }
    @{ExitCode=0;Stdout=$output;Stderr='';StdoutBytes=[Text.Encoding]::ASCII.GetBytes($output);StderrBytes=[byte[]]::new(0)}
}

# In-memory dependencies for the normal OriginalPurpose host path.
function Open-OriginalFourServiceUsePeer($Repository,$Python,$InputRoot,$RawMetadata,$Commitments,$ExpectedBinding,$Mode){
    if($Mode -cne 'normal'){throw 'fixture-normal-only'}
    @{
        cancel=@{Token=[Threading.CancellationToken]::None}
        statusChecks=0
        codeFiles=1
        codePlanSha256=('a'*64)
        closed=$false
    }
}

function Receive-RetainedServicePayload($Admission){
    @{generatedFixtureOnly=$true}
}

function Confirm-RetainedServiceUseLive($Admission,$Token){
    if($Admission.closed){throw 'fixture-peer-closed'}
    $Admission.statusChecks++
}

function Invoke-RetainedPostgresTarget($Repository,$Python,$Payload,$Expected,$Flow,$AuditStage){
    if($Flow -cne 'complete'){throw 'fixture-complete-only'}
    $AuditStage.AdmissionPeer.statusChecks+=8 # Two allocations and two fully observed calls.
    $inspected=2
    $observed=2
    $coordinator=@{workStatusRequests=6;workStatusChecks=6}
    $id='a'*64
    $ctx=$AuditStage.ImageContext
    if($case -ceq 'image-clone'){$ctx=$ctx.Clone()}
    $plan=Start-RetainedProbeReadback $state $ctx $id
    $pair=New-DispatchFixture $state ('c'*64) $id $ctx
    if($case -cnotin 'never-launched','absent'){
        $list=$plan.ListCommand.Split([char]0)
        $hash=$plan.HashCommand.Split([char]0)
        if($case -ceq 'wrong-order'){$list=$hash}
        Confirm-DispatchFixture $state $pair
        $null=Invoke-Docker $list -TimeoutSeconds 15 -ObserveProcess $observer -WorkBinding $pair.scope -WorkContext $pair.work -WorkRole audit
        if($case -ceq 'list-replay'){$hash=$list}
        Confirm-DispatchFixture $state $pair
        $null=Invoke-Docker $hash -TimeoutSeconds 15 -ObserveProcess $observer -WorkBinding $pair.scope -WorkContext $pair.work -WorkRole audit
    }
    $proof=$null
    $checks=Close-RetainedDispatch $state $pair.scope ([ref]$proof)
    if($case -ceq 'other-target'){$id='b'*64}
    switch($case){
        'other-parent' {$pair.pg.store.Id='d'*64}
        'wrong-role-totals' {$checks.postgres=1;$checks.audit=1}
        'typed-role-total' {$checks.postgres=$false}
        'controller-count' {$proof.workConfirmations--}
        'controller-typed' {$proof.projectionBound=1}
        'controller-poll' {$proof.observerConfirmations++}
        'controller-resources' {$proof.resourceChecks=2}
        'controller-extra' {$proof.extra=1}
        'zero' {$script:dispatches=0}
        'overcount' {$script:dispatches=3}
        'typed' {$script:dispatches=$true}
        'closed' {$state.DockerExecutableLease.Dispose()}
        'removed' {$state.Remove('DockerExecutableLease')}
        'clone' {$script:state=$owner.Clone()}
        'substitution' {
            $script:substitute=[Fleetory.Pilot.NativeExecutableLease]::new($path,$pin.sha256)
            $state.DockerExecutableLease=$substitute
        }
        'fixture' {$state.Fixture=[guid]::NewGuid().ToString('D')}
        'path' {$script:record.path=Join-Path $root 'other.bin'}
        'hash' {$script:record.sha256='1'*64}
        'length' {$script:record.bytes=[long]4}
        'extra' {$script:record.extra=$false}
        'inspections' {$inspected=0}
        'observations' {$observed=0}
        'requests' {$coordinator.workStatusRequests=3}
        'checks' {$coordinator.workStatusChecks=5}
        'service' {$AuditStage.AdmissionPeer.statusChecks--}
        'case' {$script:record.sha256=$pin.sha256.ToUpperInvariant()}
    }

    @{
        generatedFixtureOnly=$true
        verified=$true
        cleanupVerified=$true
        nativePgRestores=2
        nativeAuditRestored=$true
        containerId=$pair.pg.store.Id
        nativeCoordinatorChecks=$proof
        nativeDispatchChecks=$checks
        auditContainerId=$id
        serverStarted=$true
        runtimeLoginVerified=$true
        admissionLossAfterPgRestoreVerified=$false
        ownRemovalCalls=1
        ownedAuditRemovalCalls=1
        configurationSha256=$script:commit.configurationSha256
        nativeWorkDispatches=$script:dispatches
        runtimeWorkInspections=$inspected
        processObservationChecks=$observed
        coordinator=$coordinator
        server=@{
            boundedRestartVerified=$true
            sameTargetBackendRestartVerified=$true
            postgresOutageRefusedBeforeHost=$true
            auditOutageRefusedBeforeHost=$true
            nativeApplicationStarts=2
            nativeApplicationStops=2
        }
    }
}

function Remove-AuditDataImage($ImageContext){
    $script:removed++
    $ImageContext.ImageClaimed=$false
}

function Test-AuditDataImageClosed($ImageContext){
    return -not $ImageContext.ImageClaimed
}

function Complete-RetainedServiceUse($Admission,[byte[]]$Result){
    $script:frames++
    if($script:loseReceipt){
        $script:lostReceipts++
        throw 'fixture-receipt-lost'
    }
    $script:receipts++
    $script:packet=$Result
    $Admission.closed=$true
    @{resultSha256=(Get-ImmuDataHash $Result)}
}

function Close-RetainedServiceUsePeer($Admission){
    $script:closes++
    if($null -ne $Admission){$Admission.closed=$true}
}

function Assert-ReceiptBinding($Binding,[string]$Source){
    Assert-Pair ($Binding.path -is [string] -and $Binding.path -ceq $pin.path -and
        $Binding.sha256 -is [string] -and $Binding.sha256 -ceq $pin.sha256 -and
        $Binding.bytes -is [long] -and $Binding.bytes -eq $pin.bytes) "$Source identity"
    foreach($role in 'originAuthenticated','cleanupAuthorized','fullRuntimeInventoryVerified'){
        Assert-Pair ($Binding[$role] -is [bool] -and -not $Binding[$role]) "$Source $role"
    }
}

function Test-ControllerLoss([bool]$BeforeWork,[bool]$Cancel,[bool]$ClaimInterruption,[bool]$Accept){
    $state=@{Fixture=[guid]::NewGuid().ToString('D');Canaries=@()}
    $script:cancel=$Cancel
    $count=[int](-not $BeforeWork)
    $target=@{nativeWorkDispatches=$count;runtimeWorkInspections=$count;processObservationChecks=$count}
    try{
        Initialize-RetainedDockerClient $state $pin
        Enter-RetainedDockerUse $state $pin
        $pair=New-DispatchFixture $state -BeforeWork:$BeforeWork
        $target.containerId=$pair.scope.postgres
        $target.auditContainerId=$null
        if(-not $BeforeWork){
            Confirm-DispatchFixture $state $pair
            $caught=$false
            try{$null=Invoke-Docker $probe -ObserveProcess $observer -WorkBinding $pair.scope -WorkContext $pair.work -WorkRole postgres -TimeoutSeconds 15}
            catch [OperationCanceledException]{$caught=$true}
            Assert-Pair ($caught -eq $Cancel) 'expected interruption'
        }
        $proof=$null
        $target.nativeDispatchChecks=Close-RetainedDispatch $state $pair.scope ([ref]$proof)
        $target.nativeCoordinatorChecks=$proof
        $reason=''
        $reply=$null
        try{$reply=Complete-RetainedDockerUse $state $pin $target -BeforeWork:$BeforeWork -Interrupted:$ClaimInterruption}
        catch{$reason=$_.Exception.GetBaseException().Message}
        if($Accept){
            Assert-Pair ($reason -ceq '') "loss completion $reason"
            if($BeforeWork){Assert-Pair ($null -eq $reply) 'pre-work description'}
            else{Assert-ReceiptBinding $reply 'interrupted'}
        }else{Assert-Pair ($reason -ceq 'observed-client-closed') 'false interruption'}
        $before=$script:delivered
        $refused=$false
        try{$null=Invoke-Docker $probe -ObserveProcess $observer -WorkBinding $pair.scope -WorkContext $pair.work -WorkRole postgres -TimeoutSeconds 15}
        catch{$refused=$_.Exception.GetBaseException().Message -ceq 'observed-client-closed'}
        Assert-Pair ($refused -and $script:delivered -eq $before) 'late native work'
    }finally{
        $script:cancel=$false
        Close-RetainedDockerClient $state
    }
}

function Test-HostCompletion([string]$Case,$Record,[bool]$ExpectSuccess){
    $script:removed=0
    $script:closes=0
    $before=$script:receipts
    $previousPacket=$script:packet
    $image=@{ImageClaimed=$true;ImageId=$commit.imageId;ProbeHash=$commit.probeSha256}
    if(-not $Case.EndsWith(' replay')){Register-RetainedProbeImage $owner $image $publication ('9'*64) 10240}
    $proof=$null
    $reason=''
    try {
        $proof=Invoke-RetainedDataStageHost 'unused' 'unused' 'generated-root' @{} $commit @{} $null $image $null `
            -OriginalExpected $binding -DockerCommitment $Record
    } catch {
        $reason=$_.Exception.GetBaseException().Message
    }
    Assert-Pair ($script:removed -eq 1 -and $script:closes -eq 1 -and -not $image.ImageClaimed) "$Case cleanup"
    if($ExpectSuccess){
        Assert-Pair ($null -ne $proof -and $proof.verified -is [bool] -and $proof.verified -and
            $script:receipts -eq $before+1 -and $null -ne $script:packet) "$Case receipt $reason"
        $decoded=[Text.Encoding]::UTF8.GetString($script:packet) | ConvertFrom-Json -AsHashtable
        Assert-ReceiptBinding $proof.nativeDockerExecutable 'host'
        Assert-ReceiptBinding $decoded.nativeDockerExecutable 'packet'
        Assert-Pair ($proof.completionResultSha256 -is [string] -and
            $proof.completionResultSha256 -ceq (Get-ImmuDataHash $script:packet)) 'receipt hash'
        Assert-Pair ($decoded.nativeWorkDispatches -is [int64] -and $decoded.nativeWorkDispatches -eq 2) 'packet dispatches'
        Assert-Pair ($decoded.nativeDispatchChecks.postgres -eq 0 -and $decoded.nativeDispatchChecks.audit -eq 2) 'packet role counts'
        $bundle=$decoded.nativeProbeBundle
        Assert-Pair ($bundle.sha256 -ceq $publication.Digest -and $bundle.archiveSha256 -ceq ('9'*64) -and
            $bundle.liveReadbackVerified -and $bundle.observedChecks -eq 2 -and $bundle.files -eq 3 -and
            $bundle.imageId -ceq $commit.imageId -and -not $bundle.softwareOriginAuthenticated) 'packet bundle'
    } else {
        $expectedReason=if($script:loseReceipt){'^fixture-receipt-lost$'}else{'^observed-client-[a-z-]+$'}
        if($Case -in 'list-failed','hash-failed'){$expectedReason='^Audit data fixture refused: probe-mismatch$'}
        if($Case -in 'wrong-order','list-replay'){$expectedReason='^Audit data fixture refused: observed-client-probe-command$'}
        Assert-Pair ($null -eq $proof -and $script:receipts -eq $before -and
            [object]::ReferenceEquals($previousPacket,$script:packet) -and
            $reason -cmatch $expectedReason) "$Case refusal $reason"
    }
}

$watch=[Diagnostics.Stopwatch]::StartNew()
$cleaning=$false
$probe=@('exec',('a'*64),'pg_isready','-q','-U','postgres')
$observer={Confirm-DispatchFixture $state $pair -Observation}
$script:commit=@{revision=('1'*40);imageId='sha256:'+('2'*64);probeSha256=('3'*64);configurationSha256=('4'*64)}
$binding=$commit.Clone()
$binding.root='generated-root'
$script:receipts=0
$script:lostReceipts=0
$script:frames=0
$script:packet=$null
$script:delivered=0
$script:cancel=$false
$cases='control','never-launched','zero','overcount','typed','closed','removed','clone','substitution',
    'fixture','path','hash','length','extra','absent','case','inspections','observations','requests','checks','service','lost-receipt',
    'list-failed','hash-failed','wrong-order','list-replay','image-clone','other-target','other-parent','wrong-role-totals','typed-role-total',
    'controller-count','controller-typed','controller-poll','controller-resources','controller-extra'
$root=[IO.Directory]::CreateTempSubdirectory('fleetory-client-receipt-').FullName
try {
    $path=Join-Path $root 'inert.bin'
    [IO.File]::WriteAllBytes($path,[byte[]](1,2,3))
    $script:selected=$path
    $pin=@{path=$path;bytes=[long]3;sha256=(Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()}
    $publish=Join-Path $root 'publish'
    $null=[IO.Directory]::CreateDirectory($publish)
    $names=@('ServerBackendProbe.dll','ServerBackendProbe.deps.json','ServerBackendProbe.runtimeconfig.json')
    foreach($name in $names){[IO.File]::WriteAllBytes((Join-Path $publish $name),[byte[]](1,2,3))}
    $publication=New-RetainedProbePublication (Get-ProviderOrdinaryItem $publish).FullName $pin.sha256
    $commit.probeSha256=$pin.sha256
    $binding.probeSha256=$pin.sha256
    foreach($case in $cases){
        $state=@{Fixture=[guid]::NewGuid().ToString('D');Canaries=@();ProbeHash=$pin.sha256;ProbeSourceArchiveBytes=10240}
        $owner=$state
        $script:dispatches=2
        $script:record=$null
        $script:loseReceipt=$case -ceq 'lost-receipt'
        $substitute=$null
        $before=$script:delivered
        try {
            Initialize-RetainedDockerClient $owner $pin $publication
            $script:record=Get-RetainedDockerCommitment $owner
            if($case -ceq 'absent'){$script:record=$null}
            Test-HostCompletion $case $record ($case -ceq 'control')
            if($case -cin 'control','hash','lost-receipt'){
                $script:loseReceipt=$false
                # Keep the original owner and lease. Repair the record before retrying.
                $record.sha256=$pin.sha256
                Test-HostCompletion "$case replay" $record $false
            }
            $expectedCalls=if($case -in 'never-launched','absent','image-clone','wrong-order'){0}
                elseif($case -in 'list-failed','list-replay'){1}else{2}
            Assert-Pair ($script:delivered -eq $before+$expectedCalls) "$case deliveries"
        } finally {
            Close-RetainedDockerClient $owner
            if($null -ne $substitute){$substitute.Dispose()}
        }
    }
    Test-ControllerLoss -BeforeWork $true -Cancel $false -ClaimInterruption $false -Accept $true
    Test-ControllerLoss -BeforeWork $false -Cancel $true -ClaimInterruption $true -Accept $true
    Test-ControllerLoss -BeforeWork $false -Cancel $true -ClaimInterruption $false -Accept $false
    Test-ControllerLoss -BeforeWork $false -Cancel $false -ClaimInterruption $true -Accept $false
    Assert-Pair ($cases.Count -eq 36 -and $script:receipts -eq 1 -and $script:lostReceipts -eq 1 -and $script:frames -eq 2) 'receipt count'
} finally {
    $owned=[IO.DirectoryInfo]::new($root)
    Assert-Pair ($owned.Parent.FullName -ceq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -and
        $owned.Name.StartsWith('fleetory-client-receipt-',[StringComparison]::Ordinal) -and
        -not ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'test-owned-namespace'
    foreach($name in $names){[IO.File]::Delete((Join-Path $publish $name))}
    [IO.Directory]::Delete($publish,$false)
    [IO.File]::Delete((Join-Path $root 'inert.bin'))
    $owned.Delete($false)
}
Write-Output 'RETAINED HOST RECEIPT PASS: 1 control, 34 refusals, 1 lost receipt, 3 replay refusals, 1 simulated receipt, 4 loss checks.'
