#requires -Version 7.3
# Generated data through the same native target; no original gate/consent authority is inferred.
# The generated rehearsal checks the same registration after capture and after host cleanup.
function Save-NativePeerObservation($Observed,[string]$Nonce,[string]$Interpreter,$Frames=$null){
    foreach($entry in $script:RetainedServicePeers){
        $peer=$entry.Key
        if($peer.nonce -cne $Nonce){continue}
        Assert-Pair ($Observed.Count -eq 0) 'generated-peer-once'
        Assert-RetainedServicePeer $peer
        $slot=$entry.Value
        [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($slot.holder)
        $image=$slot.pythonLease.Describe()
        Assert-Pair ($slot.launch.sent -and $slot.launch.planSha256 -ceq $peer.planSha256 -and
            $slot.launch.header -ceq $peer.headerSha256 -and $null -ne $peer.payloadSha256 -and
            [StringComparer]::Ordinal.Equals($image.Item1,$Interpreter) -and
            $image.Item2 -ceq (Get-HistoricalInputFileHash $Interpreter 67108864).sha256 -and
            $slot.holder.StartInfo.FileName -ceq $slot.pythonLease.GetLaunchPath()) 'generated-peer-live-binding'
        if($null -ne $Frames){
            Assert-Pair ($slot.launch.original -and $Frames.Count -eq 2 -and
                [object]::ReferenceEquals($Frames[0].pipe,$slot.input) -and
                [object]::ReferenceEquals($Frames[1].pipe,$slot.input) -and
                $Frames[0].hash -ceq $slot.launch.binding -and $Frames[1].hash -ceq $slot.launch.header -and
                $Frames[0].hash -cne $Frames[1].hash) 'original-peer-frame-order'
        }else{Assert-Pair (-not $slot.launch.original) 'generated-peer-profile'}
        $Observed.peer=$peer
        $Observed.lease=$slot.pythonLease
        $Observed.drain=$slot.errorDrain
        $Observed.pipes=@($slot.input,$slot.output,$slot.errorInput)|ForEach-Object {Get-ObservedPipeHandle $_}
    }
    Assert-Pair ($Observed.Count -eq 4 -and $Observed.pipes.Count -eq 3 -and
        $Observed.pipes.IsClosed -notcontains $true) 'generated-peer-live-handles'
}
function Assert-NativePreparationHandoff($Starts,$Observed,[bool]$Original=$false){
    $order=if($Original){'catalog,original-prepare'}else{'catalog,prepare'}
    Assert-Pair (($Starts.Keys -join ',') -ceq $order) 'generated-short-order'
    foreach($call in $Starts.Values){
        Assert-Pair ([object]::ReferenceEquals($call.lease,$Observed.lease) -and
            $call.handles.IsClosed -notcontains $false) 'generated-short-handoff'
    }
}
function Assert-NativePeerReleased($Observed){
    $remaining=$null
    Assert-Pair (-not $script:RetainedServicePeers.TryGetValue($Observed.peer,[ref]$remaining) -and
        -not $script:RetainedClosingPeers.Contains($Observed.peer) -and
        $Observed.drain.IsCompletedSuccessfully -and $Observed.pipes.IsClosed -notcontains $false) 'generated-peer-close'
    Assert-HistoricalLeaseReleased $Observed.lease
}
function Invoke-NativeRetainedServiceUseWorkflow([string]$InputRoot,[hashtable]$Metadata,[hashtable]$Expected,$AuditPoint){
    foreach($helper in @('HistoricalRecoveryInFlight.ps1','HistoricalRecoveryCoordinator.ps1','historical/RetainedConfiguration.ps1',
        'historical/RetainedServiceUseTransport.ps1','historical/RetainedDataStageHost.ps1')){. (Join-Path $repo ('eng/pilot/'+$helper))}
    $imageRoot=Join-Path $root 'retained-owned-public-build';$null=New-Item -ItemType Directory -Path $imageRoot
    $publication=Get-RetainedProbePublication $state
    $sourceDirectory=Join-Path $root 'publish'
    $buildDirectory=Join-Path $imageRoot 'publish'
    Assert-RetainedProbeDirectory $sourceDirectory $publication
    Copy-Item -LiteralPath $sourceDirectory -Destination $buildDirectory -Recurse
    Assert-RetainedProbeDirectory $buildDirectory $publication
    Assert-RetainedProbeDirectory $sourceDirectory $publication
    $imageContext=@{Fixture=[Guid]::NewGuid().ToString('D');Root=$imageRoot;ImageName=('retained-service-'+[Guid]::NewGuid().ToString('N'));
        ProbeHash=$state.ProbeHash;ImageId=$null;ImageClaimed=$false}
    $result=$null
    $expiry=$Profile -ceq 'v2-retained-service-use-expiry'
    $loss=$Profile -cin @('v2-retained-service-use-loss','v2-retained-service-use-expiry')
    try{
        Build-AuditDataImage $imageContext 'codenotary/immuadmin:1.11.2@sha256:fd52f498485dcaf792677bf7d4b5b12c3bc77af80ab0718981aea9fd085ee8bd' -Publication $publication
        $material=New-NativeRetainedMaterial 'service-use' $true
        $configuration=New-RetainedConfiguration $material $true $true
        $generated=Invoke-NativeBytes $Python @('-B',(Join-Path $PSScriptRoot 'native_retained_pg_inputs.py'),'generated-gates') -TimeoutSeconds 10
        Assert-Pair ($generated.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($generated.Stderr)) 'service-use-generated-gates'
        $gates=$generated.Stdout|ConvertFrom-Json -AsHashtable
        Assert-Pair ($gates.generatedFixtureOnly -and -not $gates.gateOriginAuthenticated) 'service-use-no-origin-authority'
        $raw=@{}
        foreach($name in @('selection','manifest','checkpoint')){$raw[$name]=[Convert]::FromBase64String($Metadata.body[$name])}
        foreach($name in @('ci','local')){$raw[$name]=[Convert]::FromBase64String($gates.body[$name])}
        $commitments=@{nonce=$fixture;revision=$gates.revision;imageId=$imageContext.ImageId;
            probeSha256=$imageContext.ProbeHash;configurationSha256=$configuration.Sha256}
        $script:stage='retained-service-open'
        $mode=if($expiry){'expire-after-restore'}elseif($loss){'exit-on-request'}else{'normal'}
        $observedPeer=@{}
        . (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')
        . (Join-Path $PSScriptRoot 'HistoricalOwnerFixture.ps1')
        $shortStarts=[ordered]@{}
        $validateShortStart=${function:Assert-PilotPreparationStart}
        function Assert-PilotPreparationStart($Child,$Lease,$Root,$Stage,$BootstrapSha256,$Pipe,$PurposePins,$CatalogPins,$ServicePins){
            & $validateShortStart $Child $Lease $Root $Stage $BootstrapSha256 $Pipe $PurposePins $CatalogPins $ServicePins
            $expectedRoot=if($Stage -ceq 'catalog'){$repo}else{$InputRoot}
            Assert-Pair ([StringComparer]::Ordinal.Equals($Root,$expectedRoot)) 'generated-short-root'
            $handles=@($Pipe,$Child.StandardOutput.BaseStream,$Child.StandardError.BaseStream) |
                ForEach-Object {Get-ObservedPipeHandle $_}
            Assert-Pair ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $true) 'generated-short-open'
            $shortStarts.Add($Stage,@{lease=$Lease;handles=$handles})
        }
        $observedControlFrames=$null
        if($OriginalPurpose){
            $observedControlFrames=[Collections.Generic.List[object]]::new()
            $sendFrame=${function:Send-IndependentFrame}
            function Send-IndependentFrame([IO.Stream]$Stream,[byte[]]$Bytes,[Threading.CancellationToken]$Token){
                if($observedControlFrames.Count -lt 2){$observedControlFrames.Add(@{pipe=$Stream;hash=(Get-ImmuDataHash $Bytes)})}
                & $sendFrame $Stream $Bytes $Token
            }
        }
        $afterCapture={
            Save-NativePeerObservation $observedPeer $fixture $Python $observedControlFrames
            Assert-NativePreparationHandoff $shortStarts $observedPeer ([bool]$OriginalPurpose)
            foreach($relative in $Metadata.generatedPaths.Values){
                $path=Join-Path $InputRoot $relative
                $null=Get-ProviderOrdinaryItem $path
                [IO.File]::WriteAllText($path,'generated path replaced after private transfer')
            }
        }
        $dockerCommitment=Get-RetainedDockerCommitment $state
        $hostOptions=@{DockerCommitment=$dockerCommitment}
        if($ControllerLossRehearsal){$hostOptions.ControllerPipe=$retainedExternalController}
        if($OriginalPurpose){
            Assert-Pair ($Metadata.generatedFixtureOnly -and $gates.generatedFixtureOnly) 'original-native-generated-scope'
            $snapshot=Get-HistoricalAuditCodeSnapshot $repo -IncludeSourcePins
            $bundle=$publication.Manifest|ConvertFrom-Json -AsHashtable
            $manifest=[Text.Encoding]::UTF8.GetString($raw.manifest)|ConvertFrom-Json -AsHashtable
            $references=@{}
            foreach($kind in @('application-postgres','signer-postgres','audit-immudb','audit-export')){$references[$kind]=$manifest.artifacts[$kind]}
            $measured=[ordered]@{schema='fleetory.generated-original-native-binding.v1';source=$snapshot;probe=$bundle;
                dockerClient=$dockerCommitment;fixture=$fixture;
                imageId=$imageContext.ImageId;configurationSha256=$configuration.Sha256;scope='generated native rehearsal; full runtime/command/resource inventory remains unverified'}
            $inventoryPin=Get-ImmuDataHash ([Text.Encoding]::UTF8.GetBytes(($measured|ConvertTo-Json -Depth 16 -Compress)))
            $policyPin=Get-HistoricalInputFileHash (Join-Path $repo 'eng/pilot/historical/original_four_use.py') 1048576
            $hostOptions.OriginalExpected=@{root=$InputRoot;artifacts=$references;revision=$commitments.revision;
                imageId=$commitments.imageId;probeSha256=$commitments.probeSha256;configurationSha256=$commitments.configurationSha256;
                executionInventorySha256=$inventoryPin;policySha256=$policyPin.sha256}
        }
        $result=Invoke-RetainedDataStageHost $repo $Python $InputRoot $raw $commitments $Expected $AuditPoint $imageContext $material -Mode $mode -GeneratedAfterCapture $afterCapture @hostOptions
        $result.schema='fleetory.native-retained-service-use-stage.v1'
        Assert-NativePeerReleased $observedPeer
        if($OriginalPurpose){
            $result.schema='fleetory.native-original-four-service-use-stage.v1'
            $result.generatedBindingSha256=$inventoryPin
            $result.fullRuntimeCommandResourceInventoryVerified=$false
            Write-Host "ORIGINAL PURPOSE PASS $mode generated frames in order, single interpreter lease, 9 pipes closed."
        }else{
            Assert-Pair ($result.actualChildExitVerified -and $result.admissionLossAfterPgRestoreVerified -eq $loss -and
                $result.admissionOriginalExpiryVerified -eq $expiry) 'generated-peer-outcome'
            Write-Host "GENERATED PREPARATION PASS $mode catalog, prepare and peer used one lease, 6 preparation pipes closed."
            Write-Host "GENERATED PEER BINDING PASS $mode interpreter and plan bound, 3 pipes and lease released."
        }
        $result.generatedDockerCommitment=$dockerCommitment
        $result.allFourGeneratedPathsReplacedAfterCapture=$true
        $result.sourceOriginalFilesRead=$false
        return $result
    }finally{
        if($imageContext.ImageClaimed -and -not (Test-AuditDataImageClosed $imageContext)){Remove-AuditDataImage $imageContext}
    }
}
