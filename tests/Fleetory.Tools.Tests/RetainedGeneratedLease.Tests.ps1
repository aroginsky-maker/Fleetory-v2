#requires -Version 7.3
# The generated control stops at peer refusal. No catalog capture, resources or real inputs.
param([Parameter(Mandatory)][string]$Python)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$pilot=Join-Path $repo 'eng/pilot'
foreach($name in 'ProviderRecoveryPolicy','HistoricalAuditInputPins','ImmuDataRoundtripPolicy','HistoricalRecoveryCoordinator',
        'HistoricalRecoveryInFlight','historical/RetainedServiceUseTransport'){
    . (Join-Path $pilot ($name+'.ps1'))
}
. (Join-Path $PSScriptRoot 'NativePipeHandle.ps1')
. (Join-Path $PSScriptRoot 'HistoricalOwnerFixture.ps1')
. (Join-Path $PSScriptRoot 'PilotNativeProcess.ps1')
. (Join-Path $PSScriptRoot 'NativeRetainedServiceUseWorkflow.ps1')
function Assert-Pair([bool]$Condition,[string]$Label){Assert-ImmuData $Condition $Label}
$script:refusals=0
$exe=Resolve-FixturePython $Python
$hash=(Get-HistoricalInputFileHash $exe 67108864).sha256
$bootstrap=Join-Path $pilot 'historical/retained_source_bootstrap.py'
$source=(Get-HistoricalInputFileHash $bootstrap 1048576).sha256
$servicePins=@{'retained_source_bootstrap.py'=$source}
$dependencies=@(Get-RetainedDependencyNames)
foreach($name in $dependencies){
    $servicePins.Add($name,(Get-HistoricalInputFileHash (Join-Path $pilot $name) 1048576).sha256)
}
$digests=foreach($name in $dependencies){$servicePins[$name]}
$packed=$digests -join ''
Assert-ImmuData ($servicePins.Count -eq 43 -and $packed.Length -eq 2688) 'ordinary-service-pins'
$other='0'*64
$sampleNonce=[Guid]::NewGuid().ToString('D')
function New-TestHeader($Pin,[switch]$WrongPlan){
    $planBytes=[Text.Encoding]::UTF8.GetBytes((@{pythonSha256=$Pin;root=$repo;nonce=$sampleNonce}|ConvertTo-Json -Compress))
    $control=@{codePlanSha256=$other;plan=[Convert]::ToBase64String($planBytes);planSha256=(Get-ImmuDataHash $planBytes)}
    if($WrongPlan){$control.planSha256=$other}
    $raw=[Text.Encoding]::UTF8.GetBytes(($control|ConvertTo-Json -Compress))
    return @{sha256=(Get-ImmuDataHash $raw);header=[Convert]::ToBase64String($raw)}
}
function Test-GeneratedRefusal([scriptblock]$Action,[string]$Reason){
    try{$null=& $Action}catch{
        if($_.Exception.GetBaseException().Message -cne $Reason){throw}
        $script:refusals++
        return
    }
    throw "Expected generated service refusal $Reason"
}
$header=New-TestHeader $hash
$wrong=$header.Clone()
$wrong.sha256=$other
$prefix='Audit data fixture refused: service-peer-generated-'
Test-GeneratedRefusal {Get-RetainedGeneratedHeader $wrong $hash} ($prefix+'header')
Test-GeneratedRefusal {Get-RetainedGeneratedHeader (New-TestHeader $hash -WrongPlan) $hash} ($prefix+'plan')
Test-GeneratedRefusal {Get-RetainedGeneratedHeader (New-TestHeader $other) $hash} ($prefix+'interpreter')
$checked=Get-RetainedGeneratedHeader $header $hash
Assert-RetainedBoundPlan $checked @{planSha256=$checked.planSha256}
Test-GeneratedRefusal {Assert-RetainedBoundPlan $checked @{planSha256=$other}} ($prefix+'bound-plan')
Test-GeneratedRefusal {Assert-RetainedBoundPlan $checked @{planSha256=@($checked.planSha256)}} ($prefix+'bound-plan')
# This focused caller opens a real lease but sends a deliberately incomplete control.
# Only the real generated workflow can confirm a successful preparation and capture.
function Start-TestPeer($Target,$Holder,$Image,$Digest,$Directory,$Pin,$FrameHash,$PlanHash){
    $ownerToken=New-RetainedPreparation $Image $Digest $Pin $Directory -ServicePins $servicePins
    # Model only the ready state for the malformed test frame. No valid catalog is asserted.
    $ownerToken.stage='ready'
    $ownerToken.headerSha256=$Target.headerSha256=$FrameHash
    $ownerToken.planSha256=$PlanHash
    $Target.nonce=$checked.nonce
    $Target.codePlanSha256=$checked.codePlanSha256
    $ownerToken.control=$checked
    try{Move-RetainedPreparedPeer $Target $Holder $ownerToken $Directory}
    finally{Close-RetainedPreparation $ownerToken}
}
$subject=@{holder=$null}
$startChild=${function:New-HistoricalChildStart}
$slot=@{pythonLease=$null;holder=$null}
Test-GeneratedRefusal {Start-TestPeer $subject $slot $exe $hash $repo $other $header.sha256 $checked.planSha256} ($prefix+'bootstrap')
Test-GeneratedRefusal {Start-TestPeer $subject $slot $exe $other $repo $source $header.sha256 $checked.planSha256} 'Native executable lease refused.'
Assert-ImmuData ($null -eq $slot.holder -and $null -eq $slot.pythonLease) 'generated-no-publish'
try{
    function New-HistoricalChildStart($Executable){
        $start=& $startChild $Executable
        $start.ArgumentList.Add('-c')
        return $start
    }
    Test-GeneratedRefusal {Start-TestPeer $subject $slot $exe $hash $repo $source $header.sha256 $checked.planSha256} ($prefix+'command')
    Assert-ImmuData ($null -eq $slot.holder -and $null -ne $slot.pythonLease) 'generated-command-refused'
}finally{
    ${function:New-HistoricalChildStart}=$startChild
    if($null -ne $slot.pythonLease){$slot.pythonLease.Dispose()}
}

# Model an exception both before and after process association. No handle
# can be released while child exit remains unconfirmed.
function Test-GeneratedStartFailure([bool]$Associated){
    $partial=@{owner=[IO.MemoryStream]::new();holder=$null;input=$null;output=$null;errorInput=$null;
        cancel=[Threading.CancellationTokenSource]::new();errorStream=[IO.MemoryStream]::new();errorDrain=$null}
    $saved=$partial.Clone()
    $saved.inputClosed=$false
    $saved.pythonLease=[IO.MemoryStream]::new()
    Add-Member -InputObject $saved.pythonLease -MemberType ScriptMethod -Name Start -Value {
        param($Process)
        throw [IO.IOException]::new('Generated startup failure.')
    }
    $script:RetainedServicePeers.Add($partial,$saved)
    if($Associated){
        $candidate=[pscustomobject]@{HasExited=$false;StandardInput=@{BaseStream=[IO.MemoryStream]::new()};waits=0;disposed=0}
        Add-Member -InputObject $candidate -MemberType ScriptMethod -Name get_Id -Value {return 101}
        Add-Member -InputObject $candidate -MemberType ScriptMethod -Name WaitForExit -Value {
            param($Milliseconds)
            if($Milliseconds -ne 3500){throw 'Changed wait.'}
            $this.waits++
            return $false
        }
        Add-Member -InputObject $candidate -MemberType ScriptMethod -Name Dispose -Value {$this.disposed++}
    }else{$candidate=[Diagnostics.Process]::new()}
    Test-GeneratedRefusal {Start-RetainedPeerProcess $partial $saved $candidate} 'Generated startup failure.'
    if($Associated){
        Test-GeneratedRefusal {Close-RetainedServiceUsePeer $partial} 'Audit data fixture refused: service-peer-exit-unverified'
        Assert-ImmuData ($script:RetainedClosingPeers.Contains($partial) -and $saved.pythonLease.CanWrite -and
            $candidate.disposed -eq 0 -and $candidate.waits -eq 1 -and -not $candidate.StandardInput.BaseStream.CanWrite -and
            [object]::ReferenceEquals($partial.holder,$candidate) -and [object]::ReferenceEquals($saved.holder,$candidate)) 'generated-start-pending'
        $candidate.HasExited=$true
    }else{Assert-ImmuData ($null -eq $saved.holder -and $null -eq $partial.holder) 'generated-not-associated'}
    Close-RetainedServiceUsePeer $partial
    Assert-ImmuData (-not $saved.pythonLease.CanWrite -and -not $script:RetainedClosingPeers.Contains($partial) -and
        (-not $Associated -or $candidate.disposed -eq 1)) 'generated-start-released'
}
Test-GeneratedStartFailure $false
Test-GeneratedStartFailure $true

# The peer reads only a synthetic header without the required fields, then refuses it.
$self=[Diagnostics.Process]::GetCurrentProcess()
$client=@{owner=$self;ownerBirth=(Get-HistoricalNativeBirth $self);holder=$null;input=$null;output=$null;errorInput=$null;
    errorStream=[Fleetory.Tests.PilotCaptureStream]::new(4096);errorDrain=$null;cancel=[Threading.CancellationTokenSource]::new(15000)}
$slot=$client.Clone()
$slot.inputClosed=$false
$slot.pythonLease=$null
$script:RetainedServicePeers.Add($client,$slot)
try{
    Start-TestPeer $client $slot $exe $hash $repo $source $header.sha256 $checked.planSha256
    $child=$client.holder
    Assert-ImmuData ([object]::ReferenceEquals($child,$slot.holder)) 'generated-holder'
    $lease=$slot.pythonLease
    $client.input=$slot.input=$child.StandardInput.BaseStream
    $client.output=$slot.output=$child.StandardOutput.BaseStream
    $client.errorInput=$slot.errorInput=$child.StandardError.BaseStream
    $client.errorDrain=$slot.errorDrain=$client.errorInput.CopyToAsync($client.errorStream)
    $client.childBirth=Get-HistoricalNativeBirth $child
    $pipes=@($client.input,$client.output,$client.errorInput)|ForEach-Object {Get-ObservedPipeHandle $_}
    Assert-RetainedServicePeer $client
    [Fleetory.Pilot.NativeExecutableLease]::AssertStarted($child)
    Test-GeneratedRefusal {Start-TestPeer $client $slot $exe $hash $repo $source $header.sha256 $checked.planSha256} ($prefix+'launch')
    $identity=$lease.Describe()
    $expected=@('-I','-S','-B','-c',$slot.launch.argv[4],$bootstrap,$source,$packed,'peer','--header-sha256',$header.sha256)
    Assert-ImmuData ($identity.Item1 -ceq $exe -and $identity.Item2 -ceq $hash -and $child.StartInfo.ArgumentList.Count -eq 11 -and
        [StringComparer]::Ordinal.Equals(($child.StartInfo.ArgumentList -join [char]0),($expected -join [char]0)) -and
        $child.StartInfo.WorkingDirectory -ceq $repo -and $pipes.Count -eq 3 -and $pipes.IsClosed -notcontains $true) 'peer-held'
    # A registered but unbound child must not satisfy the live native observation.
    $client.nonce=[Guid]::NewGuid().ToString('D')
    Test-GeneratedRefusal {Save-NativePeerObservation @{} $client.nonce $exe} 'Audit data fixture refused: generated-peer-live-binding'
    Assert-ImmuData ($script:refusals -eq 13) 'generated-refusal-count'
    $wire=@{calls=0}
    $sendOriginal=${function:Send-IndependentFrame}
    $send={Send-RetainedPreparedFrames $client $checked}
    try{
        function Send-IndependentFrame($Stream,$Bytes,$Token){
            $wire.calls++
            & $sendOriginal $Stream $Bytes $Token
        }
        $fake=[IO.MemoryStream]::new()
        try{
            $client.input=$fake
            Test-GeneratedRefusal $send 'Audit data fixture refused: service-peer-replaced-handle'
            Assert-ImmuData ($fake.Length -eq 0) 'generated-replaced-input'
        }finally{$client.input=$slot.input;$fake.Dispose()}
        $start=$child.StartInfo
        foreach($key in 'WorkingDirectory','FileName'){
            $prior=$start.$key
            try{
                $start.$key='unexpected'
                Test-GeneratedRefusal $send ($prefix+'command')
            }finally{$start.$key=$prior}
        }
        $start.ArgumentList[8]='catalog'
        try{Test-GeneratedRefusal $send ($prefix+'command')}finally{$start.ArgumentList[8]='peer'}
        $start.ArgumentList.Add('unexpected')
        try{Test-GeneratedRefusal $send ($prefix+'command')}finally{$start.ArgumentList.RemoveAt(11)}
        $slot.launch.bootstrap=$other
        try{Test-GeneratedRefusal $send ($prefix+'bootstrap')}finally{$slot.launch.bootstrap=$source}
        foreach($field in 'bytes','planSha256'){
            $changed=$checked.Clone()
            $changed[$field]=if($field -ceq 'bytes'){,([byte[]]@(1,2))}else{$other}
            Test-GeneratedRefusal {Send-RetainedPreparedFrames $client $changed} ($prefix+'frame')
        }
        Assert-ImmuData ($wire.calls -eq 0 -and -not $slot.launch.sent -and $script:refusals -eq 21) 'generated-no-early-frame'
        Assert-ImmuData (-not [string]::IsNullOrWhiteSpace($expected[4])) 'ordinary-launcher'
        $before=$script:refusals
        for($i=0;$i -lt $expected.Count;$i++){
            Assert-ImmuData ([StringComparer]::Ordinal.Equals($start.ArgumentList[$i],$expected[$i])) 'ordinary-argument'
            $start.ArgumentList[$i]='unexpected'
            try{Test-GeneratedRefusal $send ($prefix+'command')}finally{$start.ArgumentList[$i]=$expected[$i]}
            Assert-ImmuData ($wire.calls -eq 0 -and -not $slot.launch.sent) 'ordinary-no-early-frame'
        }
        Assert-ImmuData ($script:refusals -eq ($before+11)) 'ordinary-refusals'
        & $send
        Test-GeneratedRefusal $send ($prefix+'send')
        Assert-ImmuData ($wire.calls -eq 1 -and $slot.launch.sent) 'generated-only-one-frame'
    }finally{${function:Send-IndependentFrame}=$sendOriginal}
    Close-RetainedServiceInput $client
    Assert-ImmuData ($child.WaitForExit(3500) -and $child.ExitCode -eq 1) 'peer-generated-rejected'
    $null=$client.errorDrain.WaitAsync([TimeSpan]::FromSeconds(3)).GetAwaiter().GetResult()
    Assert-ImmuData ([Text.Encoding]::UTF8.GetString($client.errorStream.ToArray()).TrimEnd() -ceq
        'Retained service peer refused; no input contents logged.') 'peer-typed-refusal'
    $lease.RequireOpen()
}finally{Close-RetainedServiceUsePeer $client}
Assert-HistoricalLeaseReleased $lease
Assert-ImmuData ($pipes.IsClosed -notcontains $false -and $script:RetainedClosingPeers.Count -eq 0) 'peer-clean'
& (Join-Path $PSScriptRoot 'RetainedPurposeCases.ps1') -InterpreterPin $hash -Interpreter $exe
& (Join-Path $PSScriptRoot 'RetainedPreparationCases.ps1') -Exe $exe -Hash $hash -Source $source
Write-Output 'GENERATED SERVICE PEER PASS: 9 initial refusals, 2 startup failures, unbound observation refused, 8 pre-write refusals, 1 send, replay refused, 3 closed pipes.'
Write-Output 'ORDINARY SERVICE PEER PASS: 43 pins, 11 arguments, 11 pre-write refusals.'
