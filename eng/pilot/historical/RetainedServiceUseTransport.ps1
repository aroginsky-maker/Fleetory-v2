#requires -Version 7.3
# Native owner remains this actual PowerShell process. No Docker/resource authority comes from these frames.
# Re-import must not drop an unconfirmed child. Keep failed closes strongly
# reachable until exit, drain and every owned disposal are confirmed.
if($null -eq (Get-Variable -Name RetainedServicePeers -Scope Script -ErrorAction SilentlyContinue)){
    $script:RetainedServicePeers=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()
    $script:RetainedClosingPeers=[Collections.Generic.HashSet[object]]::new([Collections.Generic.ReferenceEqualityComparer]::Instance)
}
function Get-RetainedServiceRegistration($Peer){
    $sealed=$null
    Assert-ImmuData ($null -ne $Peer -and $script:RetainedServicePeers.TryGetValue($Peer,[ref]$sealed)) 'service-peer-unregistered'
    return $sealed
}
function Assert-RetainedServicePeerObject($Peer,[switch]$ForClose){
    $sealed=Get-RetainedServiceRegistration $Peer
    foreach($name in @('owner','holder','input','output','errorInput','cancel','errorStream','errorDrain')){
        Assert-ImmuData ([object]::ReferenceEquals($Peer[$name],$sealed[$name])) 'service-peer-replaced-handle'
    }
    Assert-ImmuData ($ForClose -or -not $script:RetainedClosingPeers.Contains($Peer)) 'service-peer-closing'
    if(-not $ForClose -and $null -ne $sealed['pythonLease']){$sealed.pythonLease.RequireOpen()}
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
    $sealed=Get-RetainedServiceRegistration $Peer
    Assert-ImmuData ($null -ne $Peer.payloadSha256 -and -not $Peer.result -and -not $Peer.closed) 'service-peer-comparison-stage'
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
# The host measures the generated peer interpreter before catalog/preparation.
# Reconcile the nested plan with that measurement before handing it a frame.
function Get-RetainedGeneratedHeader($Header,[string]$PythonSha256){
    Assert-ImmuData ($Header.header -is [string] -and $Header.header.Length -le 245760 -and
        $Header.sha256 -is [string] -and $Header.sha256 -cmatch '^[a-f0-9]{64}\z') 'service-peer-generated-header'
    $frame=[Convert]::FromBase64String($Header.header)
    Assert-ImmuData ($frame.Length -gt 0 -and $frame.Length -le 184320 -and
        (Get-ImmuDataHash $frame) -ceq $Header.sha256) 'service-peer-generated-header'
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $control=$utf8.GetString($frame)|ConvertFrom-Json -AsHashtable -Depth 8
    Assert-ImmuData ($control.plan -is [string] -and $control.plan.Length -le 43692 -and
        $control.planSha256 -is [string]) 'service-peer-generated-plan'
    $body=[Convert]::FromBase64String($control.plan)
    Assert-ImmuData ($body.Length -gt 0 -and $body.Length -le 32768 -and
        (Get-ImmuDataHash $body) -ceq $control.planSha256) 'service-peer-generated-plan'
    $plan=$utf8.GetString($body)|ConvertFrom-Json -AsHashtable -Depth 8
    Assert-ImmuData ($plan.pythonSha256 -is [string] -and
        [StringComparer]::Ordinal.Equals($PythonSha256,$plan.pythonSha256)) 'service-peer-generated-interpreter'
    Assert-ImmuData ($plan.root -is [string] -and $plan.nonce -is [string] -and
        $control.codePlanSha256 -is [string] -and $control.codePlanSha256 -cmatch '^[a-f0-9]{64}\z') 'service-peer-generated-context'
    return @{bytes=$frame;planSha256=$control.planSha256;root=$plan.root;nonce=$plan.nonce;codePlanSha256=$control.codePlanSha256}
}
function Assert-RetainedGeneratedPlan($Control,$Bound){
    Assert-ImmuData ($Bound.planSha256 -is [string] -and
        [StringComparer]::Ordinal.Equals($Control.planSha256,$Bound.planSha256)) 'service-peer-generated-bound-plan'
}
function Start-RetainedPeerProcess($Peer,$Slot,$Child){
    # Association can precede a failed image check. Preserve the exact child
    # until close verifies its exit, including when native cleanup failed.
    $Peer.holder=$Slot.holder=$Child
    try{$Slot.pythonLease.Start($Child)}catch{
        try{$null=$Child.get_Id()}catch [InvalidOperationException]{
            $Peer.holder=$Slot.holder=$null
            $Child.Dispose()
        }
        throw
    }
}
function New-RetainedPreparation([string]$Python,[string]$Digest,[string]$Bootstrap,[string]$InputRoot){
    . (Join-Path $PSScriptRoot '../PilotNativeExecutableLease.ps1')
    $lease=[Fleetory.Pilot.NativeExecutableLease]::new($Python,$Digest)
    return @{lease=$lease;path=$Python;digest=$Digest;bootstrap=$Bootstrap;root=$InputRoot;stage='catalog'}
}
function Invoke-RetainedPreparation($Preparation,[string]$Stage,[byte[]]$Body){
    Assert-ImmuData ($Stage -cin @('catalog','prepare') -and $Preparation.stage -ceq $Stage -and
        $Preparation.lease -is [Fleetory.Pilot.NativeExecutableLease]) 'service-peer-preparation-order'
    $Preparation.stage='failed'
    $directory=if($Stage -ceq 'catalog'){[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))}else{$Preparation.root}
    $report=Invoke-NativeBytes -Executable $Preparation.path -InputBytes $Body -TimeoutSeconds 20 -OutputLimit 262144 `
        -ExecutableLease $Preparation.lease -RetainedPreparation $Stage -BootstrapSha256 $Preparation.bootstrap -RetainedRoot $directory
    if($report.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($report.Stderr)){
        if($Stage -ceq 'catalog'){$Preparation.stage='prepare'}
        else{
            $header=$report.Stdout|ConvertFrom-Json -AsHashtable -Depth 8
            $Preparation.control=Get-RetainedGeneratedHeader $header $Preparation.digest
            $Preparation.header=$header
            $Preparation.headerSha256=$header.sha256
            $Preparation.planSha256=$Preparation.control.planSha256
            $Preparation.stage='ready'
        }
    }
    return $report
}
function Close-RetainedPreparation($Preparation){
    if($null -ne $Preparation -and $null -ne $Preparation.lease){
        $Preparation.lease.Dispose()
        $Preparation.lease=$null
        $Preparation.stage='released'
    }
}

function Move-RetainedPreparedPeer($Peer,$Slot,$Preparation,[string]$Root){
    Assert-ImmuData ($Preparation.stage -ceq 'ready' -and
        [StringComparer]::Ordinal.Equals($Preparation.root,$Root) -and
        [StringComparer]::Ordinal.Equals($Preparation.control.root,$Root) -and
        [StringComparer]::Ordinal.Equals($Preparation.control.nonce,$Peer.nonce) -and
        [StringComparer]::Ordinal.Equals($Preparation.control.codePlanSha256,$Peer.codePlanSha256) -and
        [StringComparer]::Ordinal.Equals($Preparation.headerSha256,$Peer.headerSha256) -and
        [StringComparer]::Ordinal.Equals($Preparation.planSha256,$Preparation.control.planSha256) -and
        (Get-ImmuDataHash $Preparation.control.bytes) -ceq $Preparation.headerSha256) 'service-peer-preparation-stage'
    $HeaderSha256=$Preparation.headerSha256
    $PlanSha256=$Preparation.planSha256
    $BootstrapSha256=$Preparation.bootstrap
    $scriptPath=Join-Path $PSScriptRoot 'retained_source_bootstrap.py'
    Assert-ImmuData ($null -eq $Slot.pythonLease -and $null -eq $Slot.holder -and
        $HeaderSha256 -cmatch '^[a-f0-9]{64}\z' -and $PlanSha256 -cmatch '^[a-f0-9]{64}\z' -and
        (Get-HistoricalInputFileHash $scriptPath 1048576).sha256 -ceq $BootstrapSha256) 'service-peer-generated-launch'
    Assert-ImmuData ($Preparation.lease -is [Fleetory.Pilot.NativeExecutableLease]) 'service-peer-preparation-lease'
    $image=$Preparation.lease.Describe()
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($image.Item1,$Preparation.path) -and
        [StringComparer]::Ordinal.Equals($image.Item2,$Preparation.digest)) 'service-peer-preparation-image'
    $path=$Preparation.lease.GetLaunchPath($Preparation.path)
    $Slot.pythonLease=$Preparation.lease
    $Preparation.lease=$null
    $Preparation.stage='transferred'
    $Slot.launch=@{path=$path;root=$Root;scriptPath=$scriptPath;bootstrap=$BootstrapSha256;header=$HeaderSha256;planSha256=$PlanSha256;sent=$false;
        argv=@('-I','-S','-B',$scriptPath,'peer','--header-sha256',$HeaderSha256)}
    $start=New-HistoricalChildStart $path
    Assert-ImmuData ($start -is [Diagnostics.ProcessStartInfo] -and -not $start.UseShellExecute -and
        $start.RedirectStandardInput -and $start.RedirectStandardOutput -and $start.RedirectStandardError -and
        [string]::IsNullOrEmpty($start.Arguments) -and $start.ArgumentList.Count -eq 0 -and
        [StringComparer]::Ordinal.Equals($start.FileName,$path)) 'service-peer-generated-command'
    $start.WorkingDirectory=$Root
    foreach($part in $Slot.launch.argv){$start.ArgumentList.Add($part)}
    $process=[Diagnostics.Process]::new()
    $process.StartInfo=$start
    Start-RetainedPeerProcess $Peer $Slot $process
}
function Send-RetainedGeneratedHeader($Peer,$Control){
    $slot=Get-RetainedServiceRegistration $Peer
    $launch=$slot['launch']
    Assert-ImmuData ($null -ne $launch -and -not $launch.sent -and -not $slot.inputClosed -and
        $null -ne $slot.input) 'service-peer-generated-send'
    Assert-RetainedServicePeer $Peer
    $start=$slot.holder.StartInfo
    Assert-ImmuData (-not $start.UseShellExecute -and $start.RedirectStandardInput -and $start.RedirectStandardOutput -and
        $start.RedirectStandardError -and [string]::IsNullOrEmpty($start.Arguments) -and
        [StringComparer]::Ordinal.Equals($start.FileName,$launch.path) -and
        [StringComparer]::Ordinal.Equals($start.WorkingDirectory,$launch.root) -and
        $start.ArgumentList.Count -eq $launch.argv.Count) 'service-peer-generated-command'
    for($i=0;$i -lt $launch.argv.Count;$i++){
        Assert-ImmuData ([StringComparer]::Ordinal.Equals($start.ArgumentList[$i],$launch.argv[$i])) 'service-peer-generated-command'
    }
    Assert-ImmuData ((Get-HistoricalInputFileHash $launch.scriptPath 1048576).sha256 -ceq $launch.bootstrap) 'service-peer-generated-bootstrap'
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($Control.planSha256,$launch.planSha256) -and
        (Get-ImmuDataHash $Control.bytes) -ceq $launch.header) 'service-peer-generated-frame'
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($slot.holder)
    Assert-RetainedServicePeerObject $Peer
    $slot.cancel.Token.ThrowIfCancellationRequested()
    # Consume the send before the first write. A partial write cannot be retried.
    $launch.sent=$true
    Send-IndependentFrame $slot.input $Control.bytes $slot.cancel.Token
}
function Register-RetainedServicePeer($Header,$Commitments,$Code,$Comparison,[string]$Mode){
    $self=[Diagnostics.Process]::GetCurrentProcess()
    $cancel=$null
    $errors=$null
    try{
        $null=$self.Handle
        $selfBirth=Get-HistoricalNativeBirth $self
        Assert-ImmuData ($header.parent.pid -eq $self.Id -and $header.parent.birthKind -ceq $selfBirth.kind -and
            $header.parent.birthToken -ceq $selfBirth.token -and $header.nonce -ceq $Commitments.nonce) 'service-peer-header-parent'
        $originalClock=[Diagnostics.Stopwatch]::StartNew()
        $cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(108))
        $errors=[Fleetory.Tests.PilotCaptureStream]::new(4096)
        $peer=@{holder=$null;owner=$self;ownerBirth=$selfBirth;childBirth=$null;originalClock=$originalClock;cancel=$cancel;
            input=$null;output=$null;errorInput=$null;nonce=$Commitments.nonce;headerSha256=$header.sha256;planSha256=$null;payloadSha256=$null;
            mode=$Mode;codePlanSha256=$code.sha256;codeFiles=$code.files;statusChecks=0;result=$false;closed=$false;errorStream=$errors;errorDrain=$null}
        $sealed=@{comparison=$comparison;pythonLease=$null;owner=$peer.owner;holder=$null;input=$null;inputClosed=$false;output=$null;errorInput=$null;
            cancel=$peer.cancel;errorStream=$peer.errorStream;errorDrain=$null}
        $script:RetainedServicePeers.Add($peer,$sealed)
        return $peer
    }catch{
        Close-PilotNativeResources @($errors,$cancel,$self) $_.Exception
        throw
    }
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
    $original=$null -ne $OriginalExpected
    if(-not $original){
        Assert-ImmuData ([IO.Path]::IsPathFullyQualified($Python)) 'service-peer-generated-path'
        $interpreter=[IO.FileInfo]::new($Python)
        $resolved=$interpreter.ResolveLinkTarget($true)
        $launchPython=if($null -ne $resolved){$resolved.FullName}else{$interpreter.FullName}
        $digest=(Get-HistoricalInputFileHash $launchPython 67108864).sha256
    }
    $sourceSnapshot=Get-HistoricalAuditCodeSnapshot $Repository -IncludeSourcePins -IncludeComparisonWorkerPins
    $preparation=$null
    if(-not $original){
        $bootstrap=$sourceSnapshot.sourcePins['eng/pilot/historical/retained_source_bootstrap.py'].sha256
        $preparation=New-RetainedPreparation $launchPython $digest $bootstrap $InputRoot
    }
    try{
        $codeBody=[Text.Encoding]::UTF8.GetBytes((@{snapshot=$sourceSnapshot;nonce=$Commitments.nonce}|ConvertTo-Json -Depth 10 -Compress))
        $codeReply=if($original){
            Invoke-NativeBytes $Python @('-I','-S','-B',(Join-Path $PSScriptRoot 'retained_source_bootstrap.py'),'catalog') $codeBody 20
        }else{Invoke-RetainedPreparation $preparation 'catalog' $codeBody}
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
        if($original){$entry=@((Join-Path $PSScriptRoot 'original_four_source_bootstrap.py'))}
        $prepareRequest=if($original){@{request=$request;expected=$OriginalExpected}}else{$request}
        $operator=Join-Path (Split-Path $InputRoot -Parent) 'operator'
        if(-not(Test-Path -LiteralPath $operator)){[Fleetory.Pilot.ExclusiveAuditDirectory]::Create($operator)}
        $oldDirectory=[Environment]::CurrentDirectory
        try{
            if($original){[Environment]::CurrentDirectory=$InputRoot}
            $body=[Text.Encoding]::UTF8.GetBytes(($prepareRequest|ConvertTo-Json -Depth 12 -Compress))
            $prepared=if($original){
                Invoke-NativeBytes $Python (@('-I','-S','-B')+$entry+@('--prepare')) $body 20
            }else{Invoke-RetainedPreparation $preparation 'prepare' $body}
            $category='unclassified'
            foreach($stage in @('metadata','parent-runtime','parent-identity')){
                if($prepared.Stderr.TrimEnd() -ceq ('Retained service preparation refused at '+$stage+'; no input contents logged.')){$category=$stage}
            }
            Assert-ImmuData ($prepared.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($prepared.Stderr)) ('service-peer-header-'+$category)
            $header=if($original){$prepared.Stdout|ConvertFrom-Json -AsHashtable -Depth 8}else{$preparation.header}
        }finally{if($original){[Environment]::CurrentDirectory=$oldDirectory}}
        $peer=Register-RetainedServicePeer $header $Commitments $code $comparison $Mode
        try{
            $sealed=Get-RetainedServiceRegistration $peer
            if($original){
                $start=New-HistoricalChildStart $Python
                $start.WorkingDirectory=$InputRoot
                foreach($part in (@('-I','-S','-B')+$entry+@('--header-sha256',$header.sha256,'--binding-sha256',$header.bindingSha256))){
                    $start.ArgumentList.Add($part)
                }
                $peer.holder=$sealed.holder=[Diagnostics.Process]::Start($start)
            }else{
                Move-RetainedPreparedPeer $peer $sealed $preparation $InputRoot
            }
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
                Assert-RetainedServicePeer $peer
                Send-IndependentFrame $sealed.input $binding $sealed.cancel.Token
                Assert-RetainedServicePeer $peer
                Send-IndependentFrame $sealed.input ([Convert]::FromBase64String($header.header)) $sealed.cancel.Token
            }else{
                Send-RetainedGeneratedHeader $peer $preparation.control
            }
            $bound=Read-RetainedServiceMessage $peer
            Assert-ImmuData ($bound.Count -eq 8 -and $bound.codePlanSha256 -ceq $Peer.codePlanSha256 -and $bound.codeFiles -eq $Peer.codeFiles -and $bound.kind -ceq 'bound' -and $bound.nonce -ceq $peer.nonce -and
                $bound.headerSha256 -ceq $peer.headerSha256 -and $bound.owner.pid -eq $peer.holder.Id -and
                $bound.owner.birthKind -ceq $peer.childBirth.kind -and $bound.owner.birthToken -ceq $peer.childBirth.token -and
                $bound.consumer.pid -eq $PID -and $bound.consumer.birthToken -ceq $peer.ownerBirth.token) 'service-peer-bound'
            if($original){Assert-ImmuData ($bound.planSha256 -ceq $header.originalPlanSha256) 'original-peer-purpose-plan'}
            else{
                Assert-RetainedGeneratedPlan $sealed.launch $bound
                [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($sealed.holder)
            }
            $peer.planSha256=$bound.planSha256
            Assert-RetainedServicePeer $peer
            return $peer
        }catch{
            $failure=$_.Exception
            try{Close-RetainedServiceUsePeer $peer}
            catch{throw [AggregateException]::new('Service startup and close failed.',[Exception[]]@($failure,$_.Exception))}
            throw
        }
    }finally{Close-RetainedPreparation $preparation}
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
    $sealed=Get-RetainedServiceRegistration $Peer
    if($sealed.inputClosed){return}
    if($null -eq $sealed.input -and $null -ne $sealed.holder -and -not $sealed.holder.HasExited){
        # Retain this exact stream if the first close after a partial start fails.
        $sealed.input=$sealed.holder.StandardInput.BaseStream
        $Peer.input=$sealed.input
    }
    if($null -ne $sealed.input){$sealed.input.Dispose()}
    $Peer.input=$null;$sealed.input=$null;$sealed.inputClosed=$true
}
function Confirm-RetainedServiceExit($Peer,$Slot){
    $inputFailure=$null
    try{Close-RetainedServiceInput $Peer}catch{$inputFailure=$_.Exception}
    try{
        if(-not $Slot['exitConfirmed']){
            $child=$Slot.holder
            Assert-ImmuData ($null -eq $child -or $child.HasExited -or $child.WaitForExit(3500)) 'service-peer-exit-unverified'
            $Slot.exitConfirmed=$true
        }
    }catch{
        if($null -ne $inputFailure){
            throw [AggregateException]::new('Service input and exit failed.',[Exception[]]@($inputFailure,$_.Exception))
        }
        throw
    }
    if($null -ne $inputFailure){throw $inputFailure}
}
function Initialize-RetainedServiceRelease($Peer,$Slot,$Failures){
    Confirm-RetainedServiceExit $Peer $Slot
    $drain=$Slot.errorDrain
    if($null -ne $drain){
        try{$null=$drain.WaitAsync([TimeSpan]::FromSeconds(3)).GetAwaiter().GetResult()}
        catch{
            if(-not $drain.IsCompleted){throw}
            $Failures.Add($_.Exception)
        }
        Assert-ImmuData $drain.IsCompleted 'service-peer-drain-unverified'
    }
    # Keep the reference pins intact. Only these entries still need disposal.
    $Slot.remaining=@('output','errorInput','holder','owner','cancel','errorStream','pythonLease')
}
function Close-RetainedServiceUsePeer($Peer){
    if($null -eq $Peer){return}
    Assert-RetainedServicePeerObject $Peer -ForClose
    $null=$script:RetainedClosingPeers.Add($Peer)
    $sealed=Get-RetainedServiceRegistration $Peer
    $failures=[Collections.Generic.List[Exception]]::new()
    if($null -eq $sealed['remaining']){
        Initialize-RetainedServiceRelease $Peer $sealed $failures
    }
    $retry=[Collections.Generic.List[string]]::new()
    foreach($name in $sealed.remaining){
        $handle=$sealed[$name]
        if($null -eq $handle){continue}
        try{$handle.Dispose()}
        catch{$retry.Add($name);$failures.Add($_.Exception)}
    }
    $sealed.remaining=$retry
    if($retry.Count -eq 0){
        $null=$script:RetainedServicePeers.Remove($Peer)
        $null=$script:RetainedClosingPeers.Remove($Peer)
    }
    if($failures.Count -eq 1){throw $failures[0]}
    if($failures.Count -gt 1){throw [AggregateException]::new('Service peer cleanup failed.',$failures.ToArray())}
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
