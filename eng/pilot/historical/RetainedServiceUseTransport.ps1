#requires -Version 7.3
# Native owner remains this actual PowerShell process. No Docker/resource authority comes from these frames.
# Re-import must not drop an unconfirmed child. Keep failed closes strongly
# reachable until their exact process and error drain have both finished.
if($null -eq (Get-Variable -Name RetainedServicePeers -Scope Script -ErrorAction SilentlyContinue)){
    $script:RetainedServicePeers=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
    $script:RetainedClosingPeers=[Collections.Generic.HashSet[object]]::new([Collections.Generic.ReferenceEqualityComparer]::Instance)
}
function Assert-RetainedServicePeerObject($Peer,[switch]$ForClose){
    $sealed=$null
    Assert-ImmuData ($null -ne $Peer -and $script:RetainedServicePeers.TryGetValue($Peer,[ref]$sealed)) 'service-peer-unregistered'
    foreach($name in @('owner','holder','input','output','errorInput','cancel','errorStream','errorDrain')){
        Assert-ImmuData ([object]::ReferenceEquals($Peer[$name],$sealed[$name])) 'service-peer-replaced-handle'
    }
    Assert-ImmuData ($ForClose -or -not $script:RetainedClosingPeers.Contains($Peer)) 'service-peer-closing'
}
function Assert-RetainedServicePeer($Peer){
    Assert-RetainedServicePeerObject $Peer
    Assert-ImmuData ($Peer.owner.Id -eq $PID -and -not $Peer.owner.HasExited -and
        (Get-HistoricalNativeBirth $Peer.owner).token -ceq $Peer.ownerBirth.token -and
        $null -ne $Peer.holder -and -not $Peer.holder.HasExited -and
        (Get-HistoricalNativeBirth $Peer.holder).token -ceq $Peer.childBirth.token) 'service-peer-actual-owner'
    $Peer.cancel.Token.ThrowIfCancellationRequested()
}
function Send-RetainedServiceMessage($Peer,$Message){
    Assert-RetainedServicePeerObject $Peer
    Send-IndependentFrame $Peer.input ([Text.Encoding]::UTF8.GetBytes(($Message|ConvertTo-Json -Depth 8 -Compress))) $Peer.cancel.Token
}
function Read-RetainedServiceMessage($Peer){
    Assert-RetainedServicePeerObject $Peer
    return (Read-IndependentFrame $Peer.output $Peer.cancel.Token 32768)|ConvertFrom-Json -AsHashtable -Depth 12
}
# Link the worker list to the catalog actually dispatched. The operator revision
# belongs to the code snapshot; the application evidence has its own revision.
function New-RetainedComparisonBinding($Snapshot,$Code,[string]$Nonce,[string]$Repository,[string]$Python){
    Assert-ImmuData ($Code.plan -is [string] -and $Code.plan.Length -le 174764 -and
        $Code.sha256 -is [string] -and $Code.sha256 -cmatch '^[a-f0-9]{64}\z') 'service-peer-catalog-frame'
    $bytes=[Convert]::FromBase64String($Code.plan)
    Assert-ImmuData ($bytes.Length -gt 0 -and $bytes.Length -le 131072 -and
        (Get-ImmuDataHash $bytes) -ceq $Code.sha256) 'service-peer-catalog-hash'
    $plan=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)|ConvertFrom-Json -AsHashtable -Depth 5
    Assert-ImmuData ($plan.Count -eq 4 -and $plan.schema -is [string] -and $plan.schema -ceq 'fleetory.retained-code-lease-plan.v1' -and
        [StringComparer]::Ordinal.Equals($plan.revision,$Snapshot.revision) -and
        [StringComparer]::Ordinal.Equals($plan.nonce,$Nonce) -and $plan.sourcePins -is [Collections.IDictionary] -and
        $plan.sourcePins.Count -eq $Code.files -and $plan.sourcePins.Count -le 448) 'service-peer-catalog-context'
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $exact=[Collections.Generic.HashSet[string]]::new([string[]]$Snapshot.sourcePins.Keys,[StringComparer]::Ordinal)
    foreach($name in $plan.sourcePins.Keys){
        $file=$plan.sourcePins[$name]
        Assert-ImmuData ($names.Add($name) -and $exact.Contains($name) -and $file.Count -eq 2 -and
            $file.bytes -is [long] -and $file.bytes -gt 0 -and $file.bytes -eq $Snapshot.sourcePins[$name].bytes -and
            [StringComparer]::Ordinal.Equals($file.sha256,$Snapshot.sourcePins[$name].sha256)) 'service-peer-catalog-source'
    }
    $pins=foreach($name in Get-HistoricalComparisonSources){
        Assert-ImmuData ($names.Contains($name)) 'service-peer-catalog-worker'
        $plan.sourcePins[$name].sha256
    }
    $joined=$pins -join ','
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($joined,$Snapshot.comparisonSourcePins)) 'service-peer-catalog-order'
    $directPins=New-RetainedDirectPins -SourcePins $plan.sourcePins
    Assert-ImmuData ($directPins -is [string] -and -not [string]::IsNullOrWhiteSpace($directPins)) 'service-peer-direct-pins'
    return @{repository=$Repository;python=$Python;nonce=$Nonce;codePlanSha256=$Code.sha256;pins=$joined;directPins=$directPins}
}
function Get-RetainedServiceComparisonPins($Peer,[string]$Repository,[string]$Python,[string]$Nonce,[switch]$Direct){
    Assert-RetainedServicePeer $Peer
    $sealed=$null
    Assert-ImmuData ($script:RetainedServicePeers.TryGetValue($Peer,[ref]$sealed) -and
        $null -ne $Peer.payloadSha256 -and -not $Peer.result -and -not $Peer.closed) 'service-peer-comparison-stage'
    $binding=$sealed.comparison
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($binding.repository,$Repository) -and
        [StringComparer]::Ordinal.Equals($binding.python,$Python) -and
        [StringComparer]::Ordinal.Equals($binding.nonce,$Nonce) -and
        [StringComparer]::Ordinal.Equals($binding.nonce,$Peer.nonce) -and
        [StringComparer]::Ordinal.Equals($binding.codePlanSha256,$Peer.codePlanSha256)) 'service-peer-comparison-context'
    if($Direct){
        Assert-ImmuData ($binding.directPins -is [string] -and -not [string]::IsNullOrWhiteSpace($binding.directPins)) 'service-peer-direct-pins'
        return $binding.directPins
    }
    return $binding.pins
}
function Open-RetainedServiceUsePeerCore([string]$Repository,[string]$Python,[string]$InputRoot,[hashtable]$Metadata,[hashtable]$Commitments,
    [ValidateSet('normal','exit-after-release','exit-on-request','expire-after-restore')][string]$Mode='normal',
    [hashtable]$OriginalExpected=$null){
    if($script:RetainedClosingPeers.Count){
        # At most one retry before any new preparation or allocation.
        Close-RetainedServiceUsePeer (@($script:RetainedClosingPeers)[0])
        Assert-ImmuData ($script:RetainedClosingPeers.Count -eq 0) 'service-peer-close-pending'
    }
    $expected=Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent
    Assert-ImmuData ($Repository -ceq $expected -and $Metadata.Count -eq 5) 'service-peer-repository'
    . (Join-Path $PSScriptRoot '../HistoricalAuditInputPins.ps1')
    $sourceSnapshot=Get-HistoricalAuditCodeSnapshot $Repository -IncludeSourcePins -IncludeComparisonWorkerPins
    $codeBody=[Text.Encoding]::UTF8.GetBytes((@{snapshot=$sourceSnapshot;nonce=$Commitments.nonce}|ConvertTo-Json -Depth 10 -Compress))
    $codeReply=Invoke-NativeBytes $Python @('-I','-S','-B',(Join-Path $PSScriptRoot 'retained_source_bootstrap.py'),'catalog') $codeBody 20
    Assert-ImmuData ($codeReply.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($codeReply.Stderr)) 'service-peer-code-catalog'
    $code=$codeReply.Stdout|ConvertFrom-Json -AsHashtable
    $comparison=New-RetainedComparisonBinding $sourceSnapshot $code $Commitments.nonce $Repository $Python
    $request=@{metadata=@{};nonce=$Commitments.nonce;revision=$Commitments.revision;imageId=$Commitments.imageId;
        probeSha256=$Commitments.probeSha256;configurationSha256=$Commitments.configurationSha256;mode=$Mode;codePlan=$code.plan;codePlanSha256=$code.sha256}
    foreach($name in @('selection','manifest','checkpoint','ci','local')){
        Assert-ImmuData ($Metadata.ContainsKey($name) -and $Metadata[$name] -is [byte[]]) 'service-peer-metadata'
        $request.metadata[$name]=[Convert]::ToBase64String($Metadata[$name])
    }
    # Only the trusted host wrapper selects this fixed entry. Wire metadata cannot select it.
    $original=$null -ne $OriginalExpected
    $entry=if($original){@((Join-Path $PSScriptRoot 'original_four_source_bootstrap.py'))}
        else{@((Join-Path $PSScriptRoot 'retained_source_bootstrap.py'),'peer')}
    $prepareRequest=if($original){@{request=$request;expected=$OriginalExpected}}else{$request}
    $operator=Join-Path (Split-Path $InputRoot -Parent) 'operator'
    if(-not(Test-Path -LiteralPath $operator)){[Fleetory.Pilot.ExclusiveAuditDirectory]::Create($operator)}
    $oldDirectory=[Environment]::CurrentDirectory
    try{
        [Environment]::CurrentDirectory=$InputRoot
        $prepared=Invoke-NativeBytes $Python (@('-I','-S','-B')+$entry+@('--prepare')) ([Text.Encoding]::UTF8.GetBytes(($prepareRequest|ConvertTo-Json -Depth 12 -Compress))) 20
        $category='unclassified'
        foreach($stage in @('metadata','parent-runtime','parent-identity')){
            if($prepared.Stderr.TrimEnd() -ceq ('Retained service preparation refused at '+$stage+'; no input contents logged.')){$category=$stage}
        }
        Assert-ImmuData ($prepared.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($prepared.Stderr)) ('service-peer-header-'+$category)
        $header=$prepared.Stdout|ConvertFrom-Json -AsHashtable -Depth 8
    }finally{[Environment]::CurrentDirectory=$oldDirectory}
    $self=[Diagnostics.Process]::GetCurrentProcess();$null=$self.Handle
    $selfBirth=Get-HistoricalNativeBirth $self
    Assert-ImmuData ($header.parent.pid -eq $self.Id -and $header.parent.birthKind -ceq $selfBirth.kind -and
        $header.parent.birthToken -ceq $selfBirth.token -and $header.nonce -ceq $Commitments.nonce) 'service-peer-header-parent'
    $originalClock=[Diagnostics.Stopwatch]::StartNew()
    $peer=@{holder=$null;owner=$self;ownerBirth=$selfBirth;childBirth=$null;originalClock=$originalClock;cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(108));
        input=$null;output=$null;errorInput=$null;nonce=$Commitments.nonce;headerSha256=$header.sha256;planSha256=$null;payloadSha256=$null;
        mode=$Mode;codePlanSha256=$code.sha256;codeFiles=$code.files;statusChecks=0;result=$false;closed=$false;errorStream=[Fleetory.Tests.PilotCaptureStream]::new(4096);errorDrain=$null}
    $sealed=@{comparison=$comparison;owner=$peer.owner;holder=$null;input=$null;inputClosed=$false;output=$null;errorInput=$null;
        cancel=$peer.cancel;errorStream=$peer.errorStream;errorDrain=$null}
    $script:RetainedServicePeers.Add($peer,$sealed)
    try{
        $start=New-HistoricalChildStart $Python
        $start.WorkingDirectory=$InputRoot
        $arguments=@('-I','-S','-B')+$entry+@('--header-sha256',$header.sha256)
        if($original){$arguments+=@('--binding-sha256',$header.bindingSha256)}
        foreach($part in $arguments){$start.ArgumentList.Add($part)}
        $peer.holder=[Diagnostics.Process]::Start($start)
        $sealed.holder=$peer.holder
        $peer.input=$peer.holder.StandardInput.BaseStream
        $sealed.input=$peer.input
        $null=$peer.holder.Handle
        $peer.childBirth=Get-HistoricalNativeBirth $peer.holder
        $peer.output=$peer.holder.StandardOutput.BaseStream
        $sealed.output=$peer.output
        $peer.errorInput=$peer.holder.StandardError.BaseStream
        $sealed.errorInput=$peer.errorInput
        $peer.errorDrain=$peer.errorInput.CopyToAsync($peer.errorStream)
        $sealed.errorDrain=$peer.errorDrain
        if($original){
            Assert-ImmuData ($header.bindingSha256 -cmatch '^[a-f0-9]{64}\z' -and
                $header.originalPlanSha256 -cmatch '^[a-f0-9]{64}\z') 'original-peer-binding-pins'
            $binding=[Convert]::FromBase64String($header.binding)
            Assert-ImmuData ($binding.Length -gt 0 -and $binding.Length -le 32768 -and
                (Get-ImmuDataHash $binding) -ceq $header.bindingSha256) 'original-peer-binding-frame'
            Send-IndependentFrame $peer.input $binding $peer.cancel.Token
        }
        Send-IndependentFrame $peer.input ([Convert]::FromBase64String($header.header)) $peer.cancel.Token
        $bound=Read-RetainedServiceMessage $peer
        Assert-ImmuData ($bound.Count -eq 8 -and $bound.codePlanSha256 -ceq $Peer.codePlanSha256 -and $bound.codeFiles -eq $Peer.codeFiles -and $bound.kind -ceq 'bound' -and $bound.nonce -ceq $peer.nonce -and
            $bound.headerSha256 -ceq $peer.headerSha256 -and $bound.owner.pid -eq $peer.holder.Id -and
            $bound.owner.birthKind -ceq $peer.childBirth.kind -and $bound.owner.birthToken -ceq $peer.childBirth.token -and
            $bound.consumer.pid -eq $PID -and $bound.consumer.birthToken -ceq $peer.ownerBirth.token) 'service-peer-bound'
        if($original){Assert-ImmuData ($bound.planSha256 -ceq $header.originalPlanSha256) 'original-peer-purpose-plan'}
        $peer.planSha256=$bound.planSha256
        Assert-RetainedServicePeer $peer
        return $peer
    }catch{Close-RetainedServiceUsePeer $peer;throw}
}
function Receive-RetainedServicePayload($Peer){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($null -eq $Peer.payloadSha256) 'service-peer-capture-replay'
    Send-RetainedServiceMessage $Peer @{kind='capture';nonce=$Peer.nonce}
    $envelope=Read-RetainedServiceMessage $Peer
    Assert-ImmuData ($envelope.Count -eq 6 -and $envelope.kind -ceq 'payload' -and $envelope.nonce -ceq $Peer.nonce -and
        $envelope.planSha256 -ceq $Peer.planSha256 -and $envelope.consumer.pid -eq $PID -and
        $envelope.consumer.birthToken -ceq $Peer.ownerBirth.token -and $envelope.payloadBytes -gt 0 -and
        $envelope.payloadBytes -le 25165824 -and $envelope.payloadSha256 -cmatch '^[a-f0-9]{64}\z') 'service-peer-payload'
    $raw=Read-IndependentFrame $Peer.output $Peer.cancel.Token 25165824
    $bytes=[Text.Encoding]::UTF8.GetBytes($raw)
    Assert-ImmuData ($bytes.Length -eq $envelope.payloadBytes -and (Get-ImmuDataHash $bytes) -ceq $envelope.payloadSha256) 'service-peer-payload-pin'
    $Peer.payloadSha256=$envelope.payloadSha256
    return $raw|ConvertFrom-Json -AsHashtable -Depth 20
}
function Confirm-RetainedServiceUseLive($Peer,[Threading.CancellationToken]$Token){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($null -ne $Peer.payloadSha256 -and -not $Peer.result -and $Peer.statusChecks -lt 256) 'service-peer-live-stage'
    $sequence=$Peer.statusChecks+1
    $value=@{kind='status';nonce=$Peer.nonce;sequence=$sequence;payloadSha256=$Peer.payloadSha256}
    Send-IndependentFrame $Peer.input ([Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Compress))) $Token
    $reply=(Read-IndependentFrame $Peer.output $Token 512)|ConvertFrom-Json -AsHashtable
    Assert-ImmuData ($reply.Count -eq 4 -and $reply.kind -ceq 'live' -and $reply.nonce -ceq $Peer.nonce -and
        $reply.sequence -eq $sequence -and $reply.payloadSha256 -ceq $Peer.payloadSha256) 'service-peer-live-reply'
    $Peer.statusChecks=$sequence
    Assert-RetainedServicePeer $Peer
}
function Assert-RetainedServiceReply($Peer,[Collections.Specialized.OrderedDictionary]$Expected,[string]$Reason){
    # Python sends compact, sorted ASCII keys with fixed scalar values. Compare the whole
    # frame before any JSON conversion could coerce a field or collapse duplicate keys.
    $token=$Peer.cancel.Token
    $expectedText=$Expected|ConvertTo-Json -Depth 2 -Compress
    $actual=Read-IndependentFrame $Peer.output $token 32768
    $token.ThrowIfCancellationRequested()
    Assert-ImmuData ([string]::Equals($expectedText,$actual,[StringComparison]::Ordinal)) $Reason
}
function Complete-RetainedServiceUse($Peer,[byte[]]$Result){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData (-not $Peer.result -and $null -ne $Peer.payloadSha256 -and $Result.Length -gt 0 -and $Result.Length -le 184320) 'service-peer-result-stage'
    $Peer.result=$true
    $digest=Get-ImmuDataHash $Result
    Send-RetainedServiceMessage $Peer @{kind='result';nonce=$Peer.nonce;resultSha256=$digest}
    Send-IndependentFrame $Peer.input $Result $Peer.cancel.Token
    $receipt=[ordered]@{actualParentIdentityBound=$true;codeFiles=$Peer.codeFiles;codePlanSha256=$Peer.codePlanSha256;
        executionAuthorized=$false;kind='receipt';nativeResultAuthenticated=$false;nonce=$Peer.nonce;
        phase7Complete=$false;planSha256=$Peer.planSha256;resultSha256=$digest;statusChecks=$Peer.statusChecks}
    Assert-RetainedServiceReply $Peer $receipt 'service-peer-result-receipt'
    Send-RetainedServiceMessage $Peer @{kind='close';nonce=$Peer.nonce}
    Close-RetainedServiceInput $Peer
    Assert-RetainedServiceReply $Peer ([ordered]@{kind='closed';nonce=$Peer.nonce;phase7Complete=$false}) 'service-peer-closed'
    Assert-ImmuData ($Peer.holder.WaitForExit(3500) -and $Peer.holder.ExitCode -eq 0) 'service-peer-exit'
    Assert-HistoricalWitnessEnd $Peer.output $Peer.cancel.Token 'service-peer-trailing-output'
    $Peer.closed=$true
    return $receipt
}
function Invoke-GeneratedRetainedServicePeerExit($Peer){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($Peer.mode -ceq 'exit-on-request' -and $null -ne $Peer.payloadSha256 -and -not $Peer.result) 'service-peer-generated-fault-mode'
    Send-RetainedServiceMessage $Peer @{kind='generated-fault-exit';nonce=$Peer.nonce;payloadSha256=$Peer.payloadSha256}
    Assert-ImmuData ($Peer.holder.WaitForExit(3500) -and $Peer.holder.ExitCode -eq 37) 'service-peer-generated-fault-exit'
}
function Wait-GeneratedRetainedServiceUseExpiry($Peer){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($Peer.mode -ceq 'expire-after-restore' -and $null -ne $Peer.payloadSha256 -and -not $Peer.result) 'service-peer-generated-expiry-mode'
    while(-not $Peer.cancel.IsCancellationRequested){
        Assert-ImmuData (-not $Peer.holder.HasExited) 'service-peer-exit-before-original-expiry'
        Start-Sleep -Milliseconds 50
    }
    Assert-ImmuData ($Peer.originalClock.ElapsedMilliseconds -ge 108000 -and
        $Peer.holder.WaitForExit(3500) -and $Peer.holder.ExitCode -ne 0) 'service-peer-original-expiry-exit'
    return $Peer.originalClock.ElapsedMilliseconds
}
function Close-RetainedServiceInput($Peer){
    Assert-RetainedServicePeerObject $Peer -ForClose
    $sealed=$null
    Assert-ImmuData ($script:RetainedServicePeers.TryGetValue($Peer,[ref]$sealed)) 'service-peer-unregistered'
    if($sealed.inputClosed){return}
    if($null -ne $sealed.input){
        $sealed.input.Dispose()
    }elseif($null -ne $sealed.holder -and -not $sealed.holder.HasExited){
        # Start succeeded but publishing the stream itself failed.
        $sealed.holder.StandardInput.BaseStream.Dispose()
    }
    $Peer.input=$null;$sealed.input=$null;$sealed.inputClosed=$true
}
function Close-RetainedServiceUsePeer($Peer){
    if($null -eq $Peer){return}
    Assert-RetainedServicePeerObject $Peer -ForClose
    $null=$script:RetainedClosingPeers.Add($Peer)
    Close-RetainedServiceInput $Peer
    $child=$Peer.holder
    if($null -ne $child){
        Assert-ImmuData ($child.HasExited -or $child.WaitForExit(3500)) 'service-peer-exit-unverified'
    }
    try{
        if($null -ne $Peer.errorDrain){
            $null=$Peer.errorDrain.WaitAsync([TimeSpan]::FromSeconds(3)).GetAwaiter().GetResult()
        }
    }finally{
        if($null -eq $Peer.errorDrain -or $Peer.errorDrain.IsCompleted){
            $failure=$null
            # Reading StandardOutput or StandardError leaves the corresponding pipe with this caller.
            foreach($handle in @($Peer.output,$Peer.errorInput,$child,$Peer.owner,$Peer.cancel,$Peer.errorStream)){
                if($null -ne $handle){
                    try{$handle.Dispose()}catch{if($null -eq $failure){$failure=$_}}
                }
            }
            $null=$script:RetainedServicePeers.Remove($Peer)
            $null=$script:RetainedClosingPeers.Remove($Peer)
            if($null -ne $failure){throw $failure}
        }
    }
}

# These are trusted host library APIs, not permission or resource-custody parsers.
function Open-RetainedServiceUsePeer([string]$Repository,[string]$Python,[string]$InputRoot,[hashtable]$Metadata,[hashtable]$Commitments,
    [ValidateSet('normal','exit-after-release','exit-on-request','expire-after-restore')][string]$Mode='normal'){
    return Open-RetainedServiceUsePeerCore $Repository $Python $InputRoot $Metadata $Commitments -Mode $Mode
}
function Open-OriginalFourServiceUsePeer([string]$Repository,[string]$Python,[string]$InputRoot,[hashtable]$Metadata,[hashtable]$Commitments,
    [Parameter(Mandatory)][hashtable]$ExpectedBinding,
    [ValidateSet('normal','exit-after-release','exit-on-request','expire-after-restore')][string]$Mode='normal'){
    return Open-RetainedServiceUsePeerCore $Repository $Python $InputRoot $Metadata $Commitments -Mode $Mode -OriginalExpected $ExpectedBinding
}
