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
function Assert-RetainedBoundPlan($Control,$Bound){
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
function New-RetainedPreparation([string]$Python,[string]$Digest,[string]$Bootstrap,[string]$InputRoot,[string]$OriginalBootstrap,$PurposePins,$ServicePins){
    $original=$PSBoundParameters.ContainsKey('OriginalBootstrap')
    Assert-ImmuData ($original -eq $PSBoundParameters.ContainsKey('PurposePins') -and
        $original -ne $PSBoundParameters.ContainsKey('ServicePins')) 'service-peer-original-bootstrap'
    $snapshot=$null
    if($original){
        Assert-ImmuData ($PurposePins -is [hashtable] -and $PurposePins.psbase.Count -eq 46 -and
            [object]::Equals($OriginalBootstrap,$PurposePins['original_four_source_bootstrap.py']) -and
            [object]::Equals($Bootstrap,$PurposePins['retained_source_bootstrap.py'])) 'service-peer-original-bootstrap'
        $snapshot=$PurposePins.Clone()
    }else{
        Assert-ImmuData ($ServicePins -is [hashtable] -and
            [object]::Equals($Bootstrap,$ServicePins['retained_source_bootstrap.py'])) 'service-peer-generated-bootstrap'
        $snapshot=$ServicePins.Clone()
    }
    Assert-RetainedPurposeFiles $snapshot -Service:(-not $original)
    . (Join-Path $PSScriptRoot '../PilotNativeExecutableLease.ps1')
    $lease=[Fleetory.Pilot.NativeExecutableLease]::new($Python,$Digest)
    return @{lease=$lease;path=$Python;digest=$Digest;bootstrap=$Bootstrap;root=$InputRoot;stage='catalog';
        original=$original;originalBootstrap=$OriginalBootstrap;purposePins=$snapshot;catalogRevision=$null}
}
function Invoke-RetainedPreparation($Preparation,[string]$Stage,[byte[]]$Body,$CatalogPins){
    $next=if($Preparation.original){'original-prepare'}else{'prepare'}
    Assert-ImmuData ($Stage -cin @('catalog',$next) -and $Preparation.stage -ceq $Stage -and
        (($Stage -ceq 'catalog') -eq $PSBoundParameters.ContainsKey('CatalogPins')) -and
        $Preparation.lease -is [Fleetory.Pilot.NativeExecutableLease]) 'service-peer-preparation-order'
    $Preparation.stage='failed'
    $directory=if($Stage -ceq 'catalog'){[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))}else{$Preparation.root}
    $bootstrapPin=if($Stage -ceq 'original-prepare'){$Preparation.originalBootstrap}else{$Preparation.bootstrap}
    $options=@{}
    if($Stage -ceq 'original-prepare'){$options.PurposePins=$Preparation.purposePins}
    if($Stage -ceq 'catalog'){$options.CatalogPins=$CatalogPins}
    if($Stage -ceq 'prepare'){$options.ServicePins=$Preparation.purposePins}
    $report=Invoke-NativeBytes -Executable $Preparation.path -InputBytes $Body -TimeoutSeconds 20 -OutputLimit 262144 `
        -ExecutableLease $Preparation.lease -RetainedPreparation $Stage -BootstrapSha256 $bootstrapPin -RetainedRoot $directory @options
    if($report.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($report.Stderr)){
        if($Stage -ceq 'catalog'){$Preparation.stage=$next}
        else{
            if($Preparation.original){
                $header=Read-RetainedOriginalPreparation $Body $report.Stdout $Preparation.digest $Preparation.catalogRevision
                $Preparation.control=$header
                $Preparation.bindingSha256=$header.bindingSha256
            }else{
                $header=$report.Stdout|ConvertFrom-Json -AsHashtable -Depth 8
                $Preparation.control=Get-RetainedGeneratedHeader $header $Preparation.digest
            }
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
    $binding=$null
    $pins=$null
    if($Preparation.original){
        $binding=$Preparation.bindingSha256
        $pins=$Preparation.control.purposePins
        Assert-ImmuData ($binding -cmatch '^[a-f0-9]{64}\z' -and
            (Get-ImmuDataHash $Preparation.control.bindingBytes) -ceq $binding -and
            $pins['original_four_source_bootstrap.py'] -ceq $Preparation.originalBootstrap -and
            $pins['retained_source_bootstrap.py'] -ceq $Preparation.bootstrap) 'service-peer-purpose-binding'
        foreach($name in (Get-RetainedPurposePaths).Keys){
            Assert-ImmuData ([object]::Equals($pins[$name],$Preparation.purposePins[$name])) 'service-peer-purpose-binding'
        }
        $BootstrapSha256=$Preparation.originalBootstrap
        $scriptPath=Join-Path $PSScriptRoot 'original_four_source_bootstrap.py'
        $argv=@(Get-PilotPurposeArguments $scriptPath $pins)+@('--header-sha256',$HeaderSha256,'--binding-sha256',$binding)
    }else{
        $BootstrapSha256=$Preparation.bootstrap
        $pins=$Preparation.purposePins
        Assert-ImmuData ([object]::Equals($BootstrapSha256,$pins['retained_source_bootstrap.py'])) 'service-peer-generated-bootstrap'
        $scriptPath=Join-Path $PSScriptRoot 'retained_source_bootstrap.py'
        $argv=@(Get-PilotPurposeArguments $scriptPath $pins -Service)+@('peer','--header-sha256',$HeaderSha256)
    }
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
        argv=$argv;original=$Preparation.original;binding=$binding;purposePins=$pins}
    $start=New-HistoricalChildStart $path
    Assert-ImmuData ($start -is [Diagnostics.ProcessStartInfo] -and -not $start.UseShellExecute -and
        $start.RedirectStandardInput -and $start.RedirectStandardOutput -and $start.RedirectStandardError -and
        [string]::IsNullOrEmpty($start.Arguments) -and $start.ArgumentList.Count -eq 0 -and
        [StringComparer]::Ordinal.Equals($start.FileName,$path)) 'service-peer-generated-command'
    $start.WorkingDirectory=$Root
    foreach($part in $Slot.launch.argv){$start.ArgumentList.Add($part)}
    Assert-PilotPurposeCommand $start
    $process=[Diagnostics.Process]::new()
    $process.StartInfo=$start
    Start-RetainedPeerProcess $Peer $Slot $process
}
function Assert-RetainedFrameTarget($Peer,$Control,$Slot){
    $launch=$Slot.launch
    Assert-ImmuData (-not $Slot.inputClosed -and $null -ne $Slot.input) 'service-peer-generated-send'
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
    Assert-RetainedPurposeFiles $launch.purposePins -Service:(-not $launch.original)
    if($launch.original){
        Assert-ImmuData ((Get-ImmuDataHash $Control.bindingBytes) -ceq $launch.binding) 'service-peer-purpose-binding'
    }
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($slot.holder)
    Assert-RetainedServicePeerObject $Peer
    $slot.cancel.Token.ThrowIfCancellationRequested()
}
function Send-RetainedPreparedFrames($Peer,$Control){
    $slot=Get-RetainedServiceRegistration $Peer
    $launch=$slot['launch']
    Assert-ImmuData ($null -ne $launch -and -not $launch.sent) 'service-peer-generated-send'
    Assert-RetainedFrameTarget $Peer $Control $slot
    # Consume both frames before the first write. A partial pair cannot be retried.
    $launch.sent=$true
    if($launch.original){
        Send-IndependentFrame $slot.input $Control.bindingBytes $slot.cancel.Token
        Assert-RetainedFrameTarget $Peer $Control $slot
    }
    Send-IndependentFrame $slot.input $Control.bytes $slot.cancel.Token
}
function New-RetainedProcessIdentity($Process,$Birth,[string]$Digest){
    return [ordered]@{birthKind=$Birth.kind;birthToken=$Birth.token;executableSha256=$Digest;pid=$Process.Id}
}
function Get-RetainedConsumerIdentity($Process,$Birth){
    $digest=(Get-HistoricalInputFileHash ([Environment]::ProcessPath) 67108864).sha256
    return New-RetainedProcessIdentity $Process $Birth $digest
}
function Register-RetainedServicePeer($Header,$Commitments,$Code,$Comparison,[string]$Mode){
    $self=[Diagnostics.Process]::GetCurrentProcess()
    $cancel=$null
    $errors=$null
    try{
        $null=$self.Handle
        $selfBirth=Get-HistoricalNativeBirth $self
        Assert-ImmuData ($header.parent.pid -is [long] -and $header.parent.pid -eq $self.Id -and
            [StringComparer]::Ordinal.Equals($header.parent.birthKind,$selfBirth.kind) -and
            [StringComparer]::Ordinal.Equals($header.parent.birthToken,$selfBirth.token) -and
            [StringComparer]::Ordinal.Equals($header.nonce,$Commitments.nonce)) 'service-peer-header-parent'
        $originalClock=[Diagnostics.Stopwatch]::StartNew()
        $cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(108))
        $errors=[Fleetory.Tests.PilotCaptureStream]::new(4096)
        $peer=@{holder=$null;owner=$self;ownerBirth=$selfBirth;childBirth=$null;originalClock=$originalClock;cancel=$cancel;
            input=$null;output=$null;errorInput=$null;nonce=$Commitments.nonce;headerSha256=$header.sha256;planSha256=$null;payloadSha256=$null;
            mode=$Mode;codePlanSha256=$code.sha256;codeFiles=$code.files;statusChecks=0;result=$false;closed=$false;errorStream=$errors;errorDrain=$null}
        $sealed=@{comparison=$comparison;pythonLease=$null;owner=$peer.owner;holder=$null;input=$null;inputClosed=$false;output=$null;errorInput=$null;
            cancel=$peer.cancel;errorStream=$peer.errorStream;errorDrain=$null}
        $sealed.exchange=@{stage='starting';nonce=$Commitments.nonce;codePlanSha256=$Code.sha256;codeFiles=$Code.files;
            consumer=(Get-RetainedConsumerIdentity $self $selfBirth);statusChecks=0;payloadSha256=$null}
        $script:RetainedServicePeers.Add($peer,$sealed)
        return $peer
    }catch{
        Close-PilotNativeResources @($errors,$cancel,$self) $_.Exception
        throw
    }
}
# The original-purpose reply binds two different plans. Verify the bytes before
# registering a live consumer. The trusted request remains the source of the expected values.
function Read-RetainedObject([string]$Json){
    $opts=[Text.Json.JsonDocumentOptions]::new()
    $opts.MaxDepth=12
    $doc=[Text.Json.JsonDocument]::Parse($Json,$opts)
    try{return $doc.RootElement.Clone()}finally{$doc.Dispose()}
}
function Get-RetainedFields([Text.Json.JsonElement]$Object,[string]$Keys){
    $fields=[hashtable]::new([StringComparer]::Ordinal)
    foreach($field in $Object.EnumerateObject()){$fields.Add($field.Name,$field.Value)}
    if($Keys){
        $required=$Keys.Split(' ')
        if($fields.Count -ne $required.Length){throw [FormatException]::new()}
        foreach($key in $required){if(-not $fields.ContainsKey($key)){throw [FormatException]::new()}}
    }
    return $fields
}
function Assert-RetainedText([string]$Expected,[string]$Actual){
    if([string]::IsNullOrEmpty($Expected) -or -not [StringComparer]::Ordinal.Equals($Expected,$Actual)){
        throw [FormatException]::new()
    }
}
function Assert-RetainedSameObject($Expected,$Observed){
    $left=Get-RetainedFields $Expected
    $right=Get-RetainedFields $Observed
    if($left.Count -ne $right.Count){throw [FormatException]::new()}
    foreach($name in $left.Keys){
        $field=$left[$name];$other=$right[$name]
        if($field.ValueKind -ne $other.ValueKind){throw [FormatException]::new()}
        switch($field.ValueKind){
            'Object' {Assert-RetainedSameObject $field $other}
            'String' {Assert-RetainedText $field.GetString() $other.GetString()}
            'Number' {if($field.GetInt64() -ne $other.GetInt64()){throw [FormatException]::new()}}
            default {throw [FormatException]::new()}
        }
    }
}
function Read-RetainedPinnedObject($Text,$Pin,[int]$Limit){
    $value=$Text.GetString()
    if($value.Length -gt (4*[Math]::Ceiling($Limit/3))){throw [FormatException]::new()}
    $raw=[Convert]::FromBase64String($value)
    if($raw.Length -gt $Limit -or $raw.Length -eq 0){throw [FormatException]::new()}
    Assert-RetainedText $value ([Convert]::ToBase64String($raw))
    Assert-RetainedText $Pin.GetString() (Get-ImmuDataHash $raw)
    return @{bytes=$raw;node=(Read-RetainedObject ([Text.UTF8Encoding]::new($false,$true).GetString($raw)))}
}
function Assert-RetainedPurposePlan($Binding,$Purpose,$Control,$Expected,$Request,$Reply){
    Assert-RetainedText 'fleetory.original-four-peer-binding.v1' $Binding.schema.GetString()
    Assert-RetainedText 'fleetory.original-four-use-plan.v1' $Purpose.schema.GetString()
    Assert-RetainedText 'existing-original-four-private-consumer.v1' $Purpose.purpose.GetString()
    Assert-RetainedText $Reply.originalPlanSha256.GetString() $Binding.planSha256.GetString()
    Assert-RetainedText $Control.codePlanSha256.GetString() $Binding.sourceCodePlanSha256.GetString()
    Assert-RetainedText $Control.planSha256.GetString() $Purpose.servicePlanSha256.GetString()
    Assert-RetainedText $Request.nonce.GetString() $Purpose.nonce.GetString()
    Assert-RetainedText $Expected.root.GetString() $Purpose.root.GetString()
    Assert-RetainedText $Expected.executionInventorySha256.GetString() $Purpose.executionInventorySha256.GetString()
    Assert-RetainedSameObject $Expected.artifacts $Purpose.artifacts
    # Match the exact sorted ASCII identity hashed by the Python policy.
    $self=[Diagnostics.Process]::GetCurrentProcess()
    try{$parent=Get-RetainedConsumerIdentity $self (Get-HistoricalNativeBirth $self)|ConvertTo-Json -Compress}
    finally{$self.Dispose()}
    Assert-RetainedText $parent $Control.parent.GetRawText()
    Assert-RetainedText $parent $Reply.parent.GetRawText()
    Assert-RetainedText (Get-ImmuDataHash ([Text.Encoding]::UTF8.GetBytes($parent))) $Purpose.consumerIdentitySha256.GetString()
}
function Assert-RetainedSourceSet($Catalog,$Observed,[string]$Names){
    $values=Get-RetainedFields $Observed $Names
    foreach($name in $values.Keys){
        $pin=$Catalog['eng/pilot/'+$name]
        Assert-RetainedText $pin.GetProperty('sha256').GetString() $values[$name].GetString()
    }
}
function Get-RetainedPurposeNames{
    return 'original_four_source_bootstrap.py','original_four_peer.py','original_four_use.py','retained_source_bootstrap.py'
}
function Get-RetainedDependencyNames{
    # Fixed ordinal order shared with bind_dependencies in the isolated child.
    return @(
        'audit_archive.py', 'audit_archive_input.py', 'audit_backend_binding.py',
        'audit_cleanup_attempt.py', 'audit_cleanup_protocol.py', 'audit_control_identity.py',
        'audit_expectation_source.py', 'audit_image_binding.py', 'audit_launch_bundle.py',
        'audit_linked_binding.py', 'audit_native_preparation.py', 'audit_native_publication.py',
        'audit_observation.py', 'audit_payload_binding.py', 'audit_probe_bundle.py',
        'audit_probe_image.py', 'audit_probe_runtime.py', 'audit_process_fence.py',
        'audit_process_posix.py', 'audit_process_windows.py', 'audit_publication_continuation.py',
        'audit_publication_namespace.py', 'audit_retained_runtime.py', 'audit_supervisor_identity.py',
        'audit_use_admission.py', 'audit_use_transaction.py', 'fresh_server_pair.py',
        'historical/postgres_pair_capture.py', 'historical/retained_code_catalog.py',
        'historical/retained_code_lease.py', 'historical/retained_private_session.py',
        'historical/retained_service_inputs.py', 'historical/retained_service_payload.py',
        'historical/retained_service_peer.py', 'historical/retained_service_use.py',
        'historical_audit_observation.py', 'historical_audit_restore.py', 'recovery_composition.py',
        'recovery_files.py', 'recovery_isolation.py', 'retained_input_selection.py',
        'retained_pair_review.py'
    )
}
function Get-RetainedCatalogNames{
    return @(
        'audit_archive.py', 'audit_control_identity.py', 'audit_native_preparation.py',
        'audit_observation.py', 'audit_process_fence.py', 'fresh_server_pair.py',
        'historical/retained_code_catalog.py', 'historical/retained_code_lease.py',
        'historical_audit_observation.py', 'historical_audit_restore.py', 'recovery_files.py'
    )
}
function Get-RetainedPurposePaths([switch]$Catalog,[switch]$Service){
    $paths=[ordered]@{}
    $roots=if($Catalog -or $Service){'retained_source_bootstrap.py'}else{Get-RetainedPurposeNames}
    $imports=if($Catalog){Get-RetainedCatalogNames}else{Get-RetainedDependencyNames}
    foreach($name in $roots){$paths.Add($name,'historical/'+$name)}
    foreach($name in $imports){$paths.Add($name,$name)}
    $count=if($Catalog){12}elseif($Service){43}else{46}
    Assert-ImmuData ($paths.Count -eq $count) 'service-peer-purpose-source'
    return $paths
}
function Get-RetainedSnapshotPins($Snapshot,[switch]$Catalog,[switch]$Service){
    $paths=Get-RetainedPurposePaths -Catalog:$Catalog -Service:$Service
    $pins=@{}
    $exact=[Collections.Generic.HashSet[string]]::new([string[]]$Snapshot.sourcePins.Keys,[StringComparer]::Ordinal)
    foreach($name in $paths.Keys){
        $key='eng/pilot/'+$paths[$name]
        Assert-ImmuData ($exact.Contains($key)) 'service-peer-snapshot-source'
        $pins.Add($name,$Snapshot.sourcePins[$key].sha256)
    }
    return $pins
}
function Assert-RetainedPurposeFiles($Pins,[switch]$Catalog,[switch]$Service){
    $paths=Get-RetainedPurposePaths -Catalog:$Catalog -Service:$Service
    if($Pins -isnot [hashtable] -or $Pins.psbase.Count -ne $paths.Count){
        throw 'Retained preparation bootstrap refused.'
    }
    $exact=[Collections.Generic.HashSet[string]]::new([string[]]$Pins.psbase.Keys,[StringComparer]::Ordinal)
    $pilot=Split-Path $PSScriptRoot -Parent
    [long]$bytes=0
    foreach($name in $paths.Keys){
        if(-not $exact.Contains($name) -or $Pins[$name] -isnot [string] -or $Pins[$name] -cnotmatch '^[a-f0-9]{64}\z'){
            throw 'Retained preparation bootstrap refused.'
        }
        $file=Get-HistoricalInputFileHash (Join-Path $pilot $paths[$name]) 1048576
        $bytes+=$file.bytes
        Assert-ImmuData ($file.bytes -gt 0 -and $bytes -le 8388608 -and
            [StringComparer]::Ordinal.Equals($file.sha256,$Pins[$name])) 'service-peer-purpose-source'
    }
}
function Get-RetainedPreparationSources($Control,$Service,$Expected,[string]$CatalogRevision){
    $decoded=Read-RetainedPinnedObject $Control.codePlan $Control.codePlanSha256 131072
    $code=Get-RetainedFields $decoded.node 'schema revision nonce sourcePins'
    Assert-RetainedText 'fleetory.retained-code-lease-plan.v1' $code.schema.GetString()
    Assert-RetainedText $Service.nonce.GetString() $code.nonce.GetString()
    Assert-RetainedText $CatalogRevision $code.revision.GetString()
    $catalog=Get-RetainedFields $code.sourcePins
    Assert-RetainedSourceSet $catalog $Control.sources ('historical/retained_service_peer.py '+
        'historical/RetainedServiceUseTransport.ps1 historical/retained_source_bootstrap.py')
    Assert-RetainedSourceSet $catalog $Service.sourcePins ('historical/retained_service_use.py '+
        'historical/retained_service_inputs.py historical/retained_service_payload.py historical/postgres_pair_capture.py '+
        'audit_archive_input.py audit_expectation_source.py retained_input_selection.py recovery_files.py '+
        'audit_cleanup_attempt.py audit_control_identity.py audit_use_transaction.py audit_use_admission.py '+
        'audit_supervisor_identity.py audit_process_fence.py')
    $pins=@{}
    $paths=Get-RetainedPurposePaths
    $pilot=Split-Path $PSScriptRoot -Parent
    foreach($name in $paths.Keys){
        $file=Get-RetainedFields $catalog['eng/pilot/'+$paths[$name]] 'bytes sha256'
        $pins.Add($name,$file.sha256.GetString())
        if($file.bytes.GetInt64() -ne (Get-ProviderOrdinaryItem (Join-Path $pilot $paths[$name])).Length){throw [FormatException]::new()}
    }
    Assert-RetainedText $Expected.policySha256.GetString() $pins['original_four_use.py']
    Assert-RetainedPurposeFiles $pins
    return $pins
}
function Assert-RetainedServicePlan($Service,$Control,$Expected,$Request,[string]$PythonSha256){
    Assert-RetainedText 'fleetory.retained-service-peer-header.v1' $Control.schema.GetString()
    Assert-RetainedText 'fleetory.retained-service-use-plan.v1' $Service.schema.GetString()
    Assert-RetainedText 'retained-four-input-private-consumer.v1' $Service.purpose.GetString()
    Assert-RetainedText $PythonSha256 $Service.pythonSha256.GetString()
    Assert-RetainedText $Expected.root.GetString() $Service.root.GetString()
    Assert-RetainedText $Request.nonce.GetString() $Service.nonce.GetString()
    foreach($field in 'revision','imageId','probeSha256','configurationSha256'){
        Assert-RetainedText $Expected[$field].GetString() $Request[$field].GetString()
        Assert-RetainedText $Expected[$field].GetString() $Service[$field].GetString()
    }
    foreach($field in 'codePlan','codePlanSha256','mode'){
        Assert-RetainedText $Request[$field].GetString() $Control[$field].GetString()
    }
    Assert-RetainedSameObject $Request.metadata $Control.metadata
    $names='selection manifest checkpoint ci local'
    $meta=Get-RetainedFields $Request.metadata $names
    $pins=Get-RetainedFields $Service.pins $names
    foreach($name in $meta.Keys){
        Assert-RetainedText $pins[$name].GetString() (Get-ImmuDataHash ([Convert]::FromBase64String($meta[$name].GetString())))
    }
}
function Read-RetainedOriginalPreparation([byte[]]$Body,[string]$Response,[string]$PythonSha256,[string]$CatalogRevision){
    try{
        if($Body.Length -gt 184320 -or [Text.Encoding]::UTF8.GetByteCount($Response) -gt 294912){throw [FormatException]::new()}
        $raw=Get-RetainedFields (Read-RetainedObject ([Text.UTF8Encoding]::new($false,$true).GetString($Body))) 'request expected'
        $request=Get-RetainedFields $raw.request 'metadata nonce revision imageId probeSha256 configurationSha256 mode codePlan codePlanSha256'
        $expected=Get-RetainedFields $raw.expected 'root artifacts revision imageId probeSha256 configurationSha256 executionInventorySha256 policySha256'
        $reply=Get-RetainedFields (Read-RetainedObject $Response) 'header sha256 nonce parent binding bindingSha256 originalPlanSha256'
        Assert-RetainedText $request.nonce.GetString() $reply.nonce.GetString()
        $header=Read-RetainedPinnedObject $reply.header $reply.sha256 184320
        $control=Get-RetainedFields $header.node 'schema plan planSha256 metadata parent mode sources codePlan codePlanSha256'
        $service=Read-RetainedPinnedObject $control.plan $control.planSha256 32768
        $servicePlan=Get-RetainedFields $service.node 'schema purpose nonce revision root pins sourcePins pythonSha256 imageId probeSha256 configurationSha256'
        Assert-RetainedServicePlan $servicePlan $control $expected $request $PythonSha256
        $pins=Get-RetainedPreparationSources $control $servicePlan $expected $CatalogRevision
        $frame=Read-RetainedPinnedObject $reply.binding $reply.bindingSha256 32768
        $binding=Get-RetainedFields $frame.node 'schema expected plan planSha256 sourceCodePlanSha256'
        Assert-RetainedSameObject $raw.expected $binding.expected
        $purpose=Read-RetainedPinnedObject $binding.plan $binding.planSha256 8192
        $plan=Get-RetainedFields $purpose.node 'schema purpose nonce root artifacts servicePlanSha256 executionInventorySha256 consumerIdentitySha256'
        Assert-RetainedPurposePlan $binding $plan $control $expected $request $reply
        return @{sha256=$reply.sha256.GetString();bindingSha256=$reply.bindingSha256.GetString();bindingBytes=$frame.bytes;
            planSha256=$reply.originalPlanSha256.GetString();bytes=$header.bytes;nonce=$reply.nonce.GetString();
            root=$servicePlan.root.GetString();codePlanSha256=$control.codePlanSha256.GetString();purposePins=$pins;
            parent=($reply.parent.GetRawText()|ConvertFrom-Json -AsHashtable -Depth 4)}
    }catch{throw 'Audit data fixture refused: original-peer-preparation'}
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
    Assert-ImmuData ([IO.Path]::IsPathFullyQualified($Python)) 'service-peer-generated-path'
    $interpreter=[IO.FileInfo]::new($Python)
    $resolved=$interpreter.ResolveLinkTarget($true)
    $launchPython=if($null -ne $resolved){$resolved.FullName}else{$interpreter.FullName}
    $digest=(Get-HistoricalInputFileHash $launchPython 67108864).sha256
    $sourceSnapshot=Get-HistoricalAuditCodeSnapshot $Repository -IncludeSourcePins -IncludeComparisonWorkerPins
    $catalogPins=Get-RetainedSnapshotPins $sourceSnapshot -Catalog
    $bootstrap=$catalogPins['retained_source_bootstrap.py']
    $options=@{}
    if($original){
        $pins=Get-RetainedSnapshotPins $sourceSnapshot
        Assert-ImmuData ([StringComparer]::Ordinal.Equals($pins['original_four_use.py'],$OriginalExpected.policySha256)) 'service-peer-purpose-policy'
        Assert-RetainedPurposeFiles $pins
        $options.PurposePins=$pins
        $options.OriginalBootstrap=$pins['original_four_source_bootstrap.py']
    }else{
        $options.ServicePins=Get-RetainedSnapshotPins $sourceSnapshot -Service
    }
    $preparation=New-RetainedPreparation $launchPython $digest $bootstrap $InputRoot @options
    try{
        $preparation.catalogRevision=$sourceSnapshot.revision
        $codeBody=[Text.Encoding]::UTF8.GetBytes((@{snapshot=$sourceSnapshot;nonce=$Commitments.nonce}|ConvertTo-Json -Depth 10 -Compress))
        $codeReply=Invoke-RetainedPreparation $preparation 'catalog' $codeBody -CatalogPins $catalogPins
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
        $prepareRequest=if($original){@{request=$request;expected=$OriginalExpected}}else{$request}
        $operator=Join-Path (Split-Path $InputRoot -Parent) 'operator'
        if(-not(Test-Path -LiteralPath $operator)){[Fleetory.Pilot.ExclusiveAuditDirectory]::Create($operator)}
        $body=[Text.Encoding]::UTF8.GetBytes(($prepareRequest|ConvertTo-Json -Depth 12 -Compress))
        $prepared=if($original){
            Assert-RetainedPurposeFiles $pins
            Invoke-RetainedPreparation $preparation 'original-prepare' $body
        }else{Invoke-RetainedPreparation $preparation 'prepare' $body}
        $category='unclassified'
        foreach($stage in @('metadata','parent-runtime','parent-identity')){
            if($prepared.Stderr.TrimEnd() -ceq ('Retained service preparation refused at '+$stage+'; no input contents logged.')){$category=$stage}
        }
        Assert-ImmuData ($prepared.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($prepared.Stderr)) ('service-peer-header-'+$category)
        $header=$preparation.header
        $peer=Register-RetainedServicePeer $header $Commitments $code $comparison $Mode
        try{
            $sealed=Get-RetainedServiceRegistration $peer
            Move-RetainedPreparedPeer $peer $sealed $preparation $InputRoot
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
            Send-RetainedPreparedFrames $peer $preparation.control
            $image=$sealed.pythonLease.Describe()
            $owner=New-RetainedProcessIdentity $sealed.holder $peer.childBirth $image.Item2
            Confirm-RetainedServiceBinding $peer $owner
            [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($sealed.holder)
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
# The private peer sends sorted, compact JSON. Check the entire frame so a
# duplicate key or a coerced PID, digest, length or sequence cannot pass.
function Assert-RetainedReplyText([string]$Actual,[Collections.Specialized.OrderedDictionary]$Expected,[string]$Reason){
    $text=ConvertTo-Json -InputObject $Expected -Depth 2 -Compress
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($text,$Actual)) $Reason
}
function Assert-RetainedServiceReply($Peer,$Expected,[string]$Reason){
    Assert-RetainedServicePeerObject $Peer
    $token=$Peer.cancel.Token
    $actual=Read-IndependentFrame $Peer.output $token 32768
    $token.ThrowIfCancellationRequested()
    Assert-RetainedReplyText $actual $Expected $Reason
}
function Confirm-RetainedServiceBinding($Peer,$Owner){
    Assert-RetainedServicePeer $Peer
    $slot=Get-RetainedServiceRegistration $Peer
    $exchange=$slot.exchange
    Assert-ImmuData ($exchange.stage -ceq 'starting' -and $slot.launch.sent) 'service-peer-binding-stage'
    $exchange.stage='failed'
    $expected=[ordered]@{codeFiles=$exchange.codeFiles;codePlanSha256=$exchange.codePlanSha256;
        consumer=$exchange.consumer;headerSha256=$slot.launch.header;kind='bound';nonce=$exchange.nonce;
        owner=$Owner;planSha256=$slot.launch.planSha256}
    Assert-RetainedServiceReply $Peer $expected 'service-peer-bound'
    $Peer.planSha256=$slot.launch.planSha256
    $exchange.stage='bound'
}
function Get-RetainedExchange($Peer,[string]$Stage){
    $slot=Get-RetainedServiceRegistration $Peer
    $exchange=$slot.exchange
    Assert-RetainedBoundPlan $slot.launch $Peer
    Assert-ImmuData ($exchange.stage -ceq $Stage -and
        [object]::Equals($exchange.nonce,$Peer.nonce) -and
        [object]::Equals($slot.launch.header,$Peer.headerSha256) -and
        [object]::Equals($exchange.codePlanSha256,$Peer.codePlanSha256) -and
        [object]::Equals($exchange.codeFiles,$Peer.codeFiles) -and
        [object]::Equals($exchange.payloadSha256,$Peer.payloadSha256) -and
        [object]::Equals($exchange.statusChecks,$Peer.statusChecks)) 'service-peer-exchange'
    return $exchange
}
function Read-RetainedPayloadEnvelope($Peer,$Exchange){
    Assert-RetainedServicePeerObject $Peer
    $wire=Read-IndependentFrame $Peer.output $Peer.cancel.Token 32768
    $Peer.cancel.Token.ThrowIfCancellationRequested()
    try{
        $fields=Get-RetainedFields (Read-RetainedObject $wire) 'consumer kind nonce payloadBytes payloadSha256 planSha256'
        $count=$fields.payloadBytes.GetInt32()
        $pin=$fields.payloadSha256.GetString()
    }catch{throw 'Audit data fixture refused: service-peer-payload'}
    Assert-ImmuData ($count -gt 0 -and $count -le 25165824 -and $pin -cmatch '^[a-f0-9]{64}\z') 'service-peer-payload'
    $expected=[ordered]@{consumer=$Exchange.consumer;kind='payload';nonce=$Exchange.nonce;
        payloadBytes=$count;payloadSha256=$pin;planSha256=$Peer.planSha256}
    Assert-RetainedReplyText $wire $expected 'service-peer-payload'
    return $expected
}
function Receive-RetainedServicePayload($Peer){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($null -eq $Peer.payloadSha256) 'service-peer-capture-replay'
    $exchange=Get-RetainedExchange $Peer 'bound'
    # Capture consumes its one attempt before sending. A malformed response
    # cannot be repaired by queueing another capture on this pipe.
    $exchange.stage='failed'
    Send-RetainedServiceMessage $Peer @{kind='capture';nonce=$exchange.nonce}
    $envelope=Read-RetainedPayloadEnvelope $Peer $exchange
    # Exit-after-release may already have closed the child. Keep checking
    # ownership and cancellation while draining its buffered body.
    Assert-RetainedServicePeerObject $Peer
    $raw=Read-IndependentFrame $Peer.output $Peer.cancel.Token 25165824
    $Peer.cancel.Token.ThrowIfCancellationRequested()
    $bytes=[Text.Encoding]::UTF8.GetBytes($raw)
    Assert-ImmuData ($bytes.Length -eq $envelope.payloadBytes -and (Get-ImmuDataHash $bytes) -ceq $envelope.payloadSha256) 'service-peer-payload-pin'
    $payload=$raw|ConvertFrom-Json -AsHashtable -Depth 20
    $exchange.payloadSha256=$Peer.payloadSha256=$envelope.payloadSha256
    $exchange.stage='active'
    return $payload
}
function Confirm-RetainedServiceUseLive($Peer,[Threading.CancellationToken]$Token){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData ($null -ne $Peer.payloadSha256 -and -not $Peer.result -and $Peer.statusChecks -lt 256) 'service-peer-live-stage'
    $exchange=Get-RetainedExchange $Peer 'active'
    $exchange.stage='failed'
    $sequence=$exchange.statusChecks+1
    $value=@{kind='status';nonce=$exchange.nonce;sequence=$sequence;payloadSha256=$exchange.payloadSha256}
    Send-IndependentFrame $Peer.input ([Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Compress))) $Token
    $reply=Read-IndependentFrame $Peer.output $Token 512
    $Token.ThrowIfCancellationRequested()
    $expected=[ordered]@{kind='live';nonce=$exchange.nonce;payloadSha256=$exchange.payloadSha256;sequence=$sequence}
    Assert-RetainedReplyText $reply $expected 'service-peer-live-reply'
    Assert-RetainedServicePeer $Peer
    $exchange.statusChecks=$Peer.statusChecks=$sequence
    $exchange.stage='active'
}
function Complete-RetainedServiceUse($Peer,[byte[]]$Result){
    Assert-RetainedServicePeer $Peer
    Assert-ImmuData (-not $Peer.result -and $null -ne $Peer.payloadSha256 -and $Result.Length -gt 0 -and $Result.Length -le 184320) 'service-peer-result-stage'
    $exchange=Get-RetainedExchange $Peer 'active'
    $exchange.stage='result'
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
