#requires -Version 7.3
# Public source pins, actual process identities and generated control bytes only.
param([string]$InterpreterPin,[string]$Interpreter)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $repo 'eng/pilot/historical/RetainedServiceUseTransport.ps1')
function Get-PurposeCaseBytes($Value){
    return ,([Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Compress -Depth 10)))
}
function Set-PurposeCaseFrame($Target,$Field,$Pin,$Value){
    $bytes=Get-PurposeCaseBytes $Value
    $Target[$Field]=[Convert]::ToBase64String($bytes)
    $Target[$Pin]=Get-ImmuDataHash $bytes
}
$serviceNames=@('historical/retained_service_use.py','historical/retained_service_inputs.py',
    'historical/retained_service_payload.py','historical/postgres_pair_capture.py','audit_archive_input.py',
    'audit_expectation_source.py','retained_input_selection.py','recovery_files.py','audit_cleanup_attempt.py',
    'audit_control_identity.py','audit_use_transaction.py','audit_use_admission.py','audit_supervisor_identity.py','audit_process_fence.py')
$peerNames=@('historical/retained_service_peer.py','historical/RetainedServiceUseTransport.ps1','historical/retained_source_bootstrap.py')
$nonce=[Guid]::NewGuid().ToString('D')
$zero='0'*64
$self=[Diagnostics.Process]::GetCurrentProcess()
try{$birth=Get-HistoricalNativeBirth $self}finally{$self.Dispose()}
$identity=[ordered]@{birthKind=$birth.kind;birthToken=$birth.token;
    executableSha256=(Get-HistoricalInputFileHash ([Environment]::ProcessPath) 67108864).sha256;pid=$PID}
$actual=@{}
foreach($name in Get-RetainedPurposeNames){
    $actual['historical/'+$name]=Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/historical/'+$name)) 1048576
}
$dependencies=@(Get-RetainedDependencyNames)
foreach($name in $dependencies){
    $actual[$name]=Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/'+$name)) 1048576
}
Assert-ImmuData ($dependencies.Count -eq 42 -and $actual.Count -eq 46) 'purpose-dependency-count'
$transport='historical/RetainedServiceUseTransport.ps1'
$actual[$transport]=Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/'+$transport)) 1048576
$operatorRevision='8'*40
function New-PurposeCase([string]$Fault){
    $parent=[ordered]@{}
    foreach($key in $identity.Keys){$parent[$key]=$identity[$key]}
    switch($Fault){
        'birth' {$parent.birthToken='0'}
        'kind' {$parent.birthKind='unknown'}
        'pid' {$parent.pid++}
        'pid-type' {$parent.pid=[string]$PID}
        'executable' {$parent.executableSha256=$zero}
    }
    $expected=@{root=$PSScriptRoot;artifacts=@{};revision='1'*40;imageId='sha256:'+('2'*64);
        probeSha256='3'*64;configurationSha256='4'*64;executionInventorySha256='5'*64;policySha256=$actual['historical/original_four_use.py'].sha256}
    foreach($kind in 'application-postgres','signer-postgres','audit-immudb','audit-export'){
        $expected.artifacts[$kind]=@{path=$kind;bytes=1;sha256=(Get-ImmuDataHash (Get-PurposeCaseBytes $kind))}
    }
    $catalog=@{schema='fleetory.retained-code-lease-plan.v1';nonce=$nonce;revision=$operatorRevision;sourcePins=@{}}
    $call=@{metadata=@{};nonce=$nonce;mode='normal'}
    $control=@{schema='fleetory.retained-service-peer-header.v1';parent=$parent;sources=@{};mode='normal'}
    $service=@{schema='fleetory.retained-service-use-plan.v1';purpose='retained-four-input-private-consumer.v1';
        pythonSha256=$InterpreterPin;root=$expected.root;nonce=$nonce;pins=@{};sourcePins=@{}}
    foreach($name in 'revision','imageId','probeSha256','configurationSha256'){$call[$name]=$service[$name]=$expected[$name]}
    foreach($name in 'selection','manifest','checkpoint','ci','local'){
        $packet=Get-PurposeCaseBytes $name
        $call.metadata[$name]=[Convert]::ToBase64String($packet)
        $service.pins[$name]=Get-ImmuDataHash $packet
    }
    foreach($name in $actual.Keys){$catalog.sourcePins['eng/pilot/'+$name]=$actual[$name].Clone()}
    foreach($name in $serviceNames){$service.sourcePins[$name]=$actual[$name].sha256}
    foreach($name in $peerNames){$control.sources[$name]=$actual[$name].sha256}
    $common='historical/retained_source_bootstrap.py'
    $dependency='eng/pilot/audit_archive.py'
    switch($Fault){
        'service-catalog' {$service.sourcePins[$serviceNames[0]]=$catalog.sourcePins['eng/pilot/'+$serviceNames[0]].sha256=$zero}
        'dependency-missing' {$catalog.sourcePins.Remove($dependency)}
        'dependency-case' {
            $catalog.sourcePins.Remove($dependency)
            $catalog.sourcePins[$dependency.ToUpperInvariant()]=$actual['audit_archive.py'].Clone()
        }
        'dependency-digest' {$catalog.sourcePins[$dependency].sha256=$zero}
        'dependency-size' {$catalog.sourcePins[$dependency].bytes++}
        'operator' {$catalog.revision=$expected.revision}
        'policy-pin' {$expected.policySha256=$zero}
        'policy-file' {$expected.policySha256=$catalog.sourcePins['eng/pilot/historical/original_four_use.py'].sha256=$zero}
        'peer-file' {$catalog.sourcePins['eng/pilot/historical/original_four_peer.py'].sha256=$zero}
        'peer-size' {$catalog.sourcePins['eng/pilot/historical/original_four_peer.py'].bytes++}
        'bootstrap' {$catalog.sourcePins.Remove('eng/pilot/historical/original_four_source_bootstrap.py')}
        'common' {$control.sources[$common]=$catalog.sourcePins['eng/pilot/'+$common].sha256=$zero}
    }
    Set-PurposeCaseFrame $call 'codePlan' 'codePlanSha256' $catalog
    $control.metadata=$call.metadata.Clone()
    $control.codePlan=$call.codePlan
    $control.codePlanSha256=$call.codePlanSha256
    $body=Get-PurposeCaseBytes @{request=$call;expected=$expected}
    # Keep both artifact maps independent so a fault reaches exactly one comparison.
    $copy=$expected.Clone()
    $copy.artifacts=@{}
    foreach($kind in $expected.artifacts.Keys){$copy.artifacts[$kind]=$expected.artifacts[$kind].Clone()}
    $binding=@{schema='fleetory.original-four-peer-binding.v1';expected=$copy;sourceCodePlanSha256=$call.codePlanSha256}
    $outer=@{nonce=$nonce;parent=$parent}
    switch($Fault){
        'python' {$service.pythonSha256=$zero}
        'service-root' {$service.root+='-other'}
        'revision' {$service.revision='9'*40}
        'image' {$service.imageId='sha256:'+$zero}
        'probe' {$service.probeSha256=$zero}
        'configuration' {$service.configurationSha256=$zero}
        'metadata-pin' {$service.pins.local=$zero}
        'metadata' {$control.metadata.ci=$control.metadata.local;$service.pins.ci=$service.pins.local}
        'service-source' {$service.sourcePins[$serviceNames[0]]=$zero}
        'peer-source' {$control.sources[$peerNames[0]]=$zero}
        'code' {$control.codePlanSha256=$zero}
        'mode' {$control.mode='exit-on-request'}
        'unknown' {$control.allow=$true}
    }
    Set-PurposeCaseFrame $control 'plan' 'planSha256' $service
    Set-PurposeCaseFrame $outer 'header' 'sha256' $control
    $purpose=@{schema='fleetory.original-four-use-plan.v1';purpose='existing-original-four-private-consumer.v1';
        nonce=$nonce;root=$expected.root;artifacts=$expected.artifacts;servicePlanSha256=$control.planSha256;
        executionInventorySha256=$expected.executionInventorySha256;consumerIdentitySha256=(Get-ImmuDataHash (Get-PurposeCaseBytes $parent))}
    switch($Fault){
        'identity' {$purpose.consumerIdentitySha256=$zero}
        'policy' {$binding.expected.policySha256=$zero}
        'purpose' {$purpose.purpose=$service.purpose}
        'purpose-root' {$purpose.root+='-other'}
        'nonce' {$purpose.nonce='unknown'}
        'inventory' {$purpose.executionInventorySha256=$zero}
        'artifact' {$purpose.artifacts.'audit-export'.bytes=2}
        'artifact-type' {$purpose.artifacts.'audit-immudb'.bytes='1'}
        'artifact-commitment' {$binding.expected.artifacts.'application-postgres'.sha256=$zero}
        'type' {$binding.expected.artifacts.'signer-postgres'.bytes='1'}
        'source-plan' {$binding.sourceCodePlanSha256=$zero}
        'service-plan' {$purpose.servicePlanSha256=$zero}
    }
    Set-PurposeCaseFrame $binding 'plan' 'planSha256' $purpose
    Set-PurposeCaseFrame $outer 'binding' 'bindingSha256' $binding
    $outer.originalPlanSha256=$binding.planSha256
    switch($Fault){
        'outer-plan' {$outer.originalPlanSha256=$zero}
        'binding' {$outer.bindingSha256=$zero}
        'encoding' {$outer.header+=' '}
        'size' {$outer.binding='A'*43696}
        'missing' {$outer.Remove('parent')}
    }
    $reply=$outer|ConvertTo-Json -Compress -Depth 6
    if($Fault -ceq 'duplicate'){$reply='{"nonce":"unused",'+$reply.Substring(1)}
    return Read-RetainedOriginalPreparation $body $reply $InterpreterPin $operatorRevision
}
$valid=New-PurposeCase 'valid'
Assert-ImmuData ($valid.nonce -ceq $nonce -and (Get-ImmuDataHash $valid.bytes) -ceq $valid.sha256 -and
    (Get-ImmuDataHash $valid.bindingBytes) -ceq $valid.bindingSha256) 'verified-purpose-control'
$faults='birth','kind','pid','pid-type','executable','operator','policy-pin','policy-file','peer-file','peer-size','bootstrap','common',
    'dependency-missing','dependency-case','dependency-digest','dependency-size','service-catalog',
    'python','service-root','revision','image','probe','configuration','metadata-pin','metadata','service-source',
    'peer-source','code','mode','unknown','identity','policy','purpose','purpose-root','nonce','inventory','artifact',
    'artifact-type','artifact-commitment','type','source-plan','service-plan','outer-plan','binding','encoding','size','missing','duplicate'
foreach($fault in $faults){
    $reason=''
    try{$null=New-PurposeCase $fault}catch{$reason=$_.Exception.Message}
    Assert-ImmuData ($reason -ceq 'Audit data fixture refused: original-peer-preparation') "purpose-case-$fault"
}
Assert-ImmuData ($valid.purposePins.Count -eq 46) 'verified-purpose-pin-count'
foreach($name in $dependencies){
    Assert-ImmuData ($valid.purposePins[$name] -ceq $actual[$name].sha256) 'verified-purpose-dependency'
}
Write-Output "RETAINED PURPOSE PASS $($faults.Count) refusals, both control frames preserved."
# A synthetic ready pair exercises the real launch. Only the binding may
# cross the pipe. A changed header must stop the exchange before admission.
$ticket=New-RetainedPreparation $Interpreter $InterpreterPin $valid.purposePins['retained_source_bootstrap.py'] $valid.root `
    -OriginalBootstrap $valid.purposePins['original_four_source_bootstrap.py'] -PurposePins $valid.purposePins
$held=$ticket.lease
$registration=$null
try{
    $ticket.stage='ready'
    $ticket.control=$valid
    $ticket.planSha256=$valid.planSha256
    $ticket.headerSha256=$valid.sha256
    $ticket.bindingSha256=$valid.bindingSha256
    $registration=Register-RetainedServicePeer $valid @{nonce=$nonce} @{sha256=$valid.codePlanSha256;files=$actual.Count} @{} 'normal'
    $slot=Get-RetainedServiceRegistration $registration
    $dependency=$dependencies[-1]
    $ticket.purposePins[$dependency]=$zero
    try{
        Move-RetainedPreparedPeer $registration $slot $ticket $valid.root
        throw 'Changed preparation dependency accepted.'
    }catch{
        if($_.Exception.Message -cne 'Audit data fixture refused: service-peer-purpose-binding'){throw}
    }finally{$ticket.purposePins[$dependency]=$valid.purposePins[$dependency]}
    Assert-ImmuData ($ticket.stage -ceq 'ready' -and [object]::ReferenceEquals($held,$ticket.lease) -and
        $null -eq $slot.pythonLease -and $null -eq $slot.holder) 'purpose-transfer-refused'
    Move-RetainedPreparedPeer $registration $slot $ticket $valid.root
    Assert-ImmuData ($ticket.stage -ceq 'transferred' -and [object]::ReferenceEquals($held,$slot.pythonLease) -and
        $slot.launch.original -and $slot.holder.StartInfo.ArgumentList.Count -eq 15) 'purpose-started'
    $argv=$slot.holder.StartInfo.ArgumentList
    $expected=@('-I','-S','-B','-c',$argv[4],(Join-Path $repo 'eng/pilot/historical/original_four_source_bootstrap.py'))
    foreach($name in Get-RetainedPurposeNames){$expected+=$valid.purposePins[$name]}
    $packed=foreach($name in $dependencies){$actual[$name].sha256}
    $expected+=($packed -join '')
    Assert-ImmuData ($expected[10] -cmatch '\A[0-9a-f]{2688}\z') 'purpose-packed-pins'
    $expected+=@('--header-sha256',$valid.sha256,'--binding-sha256',$valid.bindingSha256)
    Assert-ImmuData ($argv[4].Length -gt 0 -and
        [StringComparer]::Ordinal.Equals(($argv -join [char]0),($expected -join [char]0))) 'purpose-argv'
    $registration.childBirth=Get-HistoricalNativeBirth $slot.holder
    $slot.input=$registration.input=$slot.holder.StandardInput.BaseStream
    $slot.output=$registration.output=$slot.holder.StandardOutput.BaseStream
    $slot.errorInput=$registration.errorInput=$slot.holder.StandardError.BaseStream
    $slot.errorDrain=$registration.errorDrain=$slot.errorInput.CopyToAsync($slot.errorStream)
    $pipes=@($slot.input,$slot.output,$slot.errorInput)|ForEach-Object {Get-ObservedPipeHandle $_}
    $writes=@{count=0}
    $originalSend=${function:Send-IndependentFrame}
    function Send-IndependentFrame($Stream,$Bytes,$Token){
        $writes.count++
        Assert-ImmuData ($writes.count -eq 1 -and [object]::ReferenceEquals($Bytes,$valid.bindingBytes)) 'purpose-first-write'
        & $originalSend $Stream $Bytes $Token
        $valid.bytes[0]=$valid.bytes[0] -bxor 1
    }
    function Assert-PurposeWriteRefusal($Pair,[string]$Reason){
        try{Send-RetainedPreparedFrames $registration $Pair}
        catch{
            if($_.Exception.Message -cne ('Audit data fixture refused: service-peer-'+$Reason)){throw}
            return
        }
        throw 'Unexpected original-purpose frame accepted.'
    }
    $savedDependency=$valid.purposePins[$dependency]
    $valid.purposePins[$dependency]=$zero
    try{Assert-PurposeWriteRefusal $valid 'purpose-source'}finally{$valid.purposePins[$dependency]=$savedDependency}
    $wrong=$valid.Clone()
    $wrong.bindingBytes=[byte[]]@(1,2)
    Assert-PurposeWriteRefusal $wrong 'purpose-binding'
    $argv[13]='--header-sha256'
    try{Assert-PurposeWriteRefusal $valid 'generated-command'}finally{$argv[13]='--binding-sha256'}
    Assert-ImmuData (-not $slot.launch.sent -and $writes.count -eq 0) 'purpose-no-write'
    $argumentRefusals=0
    foreach($index in 0..14){
        $saved=$argv[$index]
        try{
            $argv[$index]=if($index -eq 10){('0'*64)+$saved.Substring(64)}else{'unexpected'}
            Assert-PurposeWriteRefusal $valid 'generated-command'
            Assert-ImmuData (-not $slot.launch.sent -and $writes.count -eq 0) 'purpose-argument-no-write'
            $argumentRefusals++
        }finally{$argv[$index]=$saved}
    }
    Assert-ImmuData ($argumentRefusals -eq 15) 'purpose-argument-count'
    Assert-PurposeWriteRefusal $valid 'generated-frame'
    $valid.bytes[0]=$valid.bytes[0] -bxor 1
    Assert-PurposeWriteRefusal $valid 'generated-send'
    Assert-ImmuData ($writes.count -eq 1 -and $slot.launch.sent) 'purpose-send-consumed'
}finally{
    try{Close-RetainedServiceUsePeer $registration}finally{Close-RetainedPreparation $ticket}
}
Assert-HistoricalLeaseReleased $held
Assert-ImmuData ($pipes.Count -eq 3 -and $pipes.IsClosed -notcontains $false -and $slot.errorDrain.IsCompletedSuccessfully) 'purpose-closed'
Write-Output 'PURPOSE PIPE PASS 3 pre-write refusals, changed second frame and replay blocked, 3 pipes and lease released.'
Write-Output 'PURPOSE ARGUMENTS PASS 15 substitutions refused, zero frame writes.'
