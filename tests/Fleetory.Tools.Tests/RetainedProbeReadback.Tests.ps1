#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
foreach($file in 'ImmuDataRoundtripPolicy.ps1','HistoricalAuditInputPins.ps1','historical/RetainedInFlightSql.ps1'){
    . (Join-Path $pilot $file)
}
function Refuse([scriptblock]$Action){
    try{$null=& $Action}
    catch{
        if($_.Exception.Message -cnotmatch '^Audit data fixture refused: (observed-client-|probe-)'){throw}
        $script:denied++
        return
    }
    throw "Accepted unexpected probe operation at $script:denied"
}
function Check-Command([string[]]$Command,[int]$Step,[string]$Role='audit',[byte[]]$Payload=$null){
    Assert-RetainedObservedWorkArguments $Command -ExpectedIdentifier $id -ExpectedRole $Role -ProbePlan $plan -ProbeChecks $Step -InputBytes $Payload
}
function New-Reply([string]$Body){
    @{ExitCode=0;StderrBytes=[byte[]]::new(0);StdoutBytes=[Text.Encoding]::Latin1.GetBytes($Body)}
}

$id='a'*64
$denied=0
$names=@('ServerBackendProbe.deps.json','ServerBackendProbe.dll','ServerBackendProbe.runtimeconfig.json','sub/Dep.dll')
$entries=@(foreach($n in 0..3){
    if($n -eq 3){@{kind='d';bytes=0;path='sub';sha256='-'}}
    @{kind='f';path=$names[$n];bytes=[long]($n+1);sha256=([string]$n*64)}
})
$bundle=@{schema='fleetory.historical-probe-bundle.v1';files=4;entries=$entries;sha256=('4'*64)}
$plan=New-RetainedProbeReadback $bundle $id ('5'*64)
$list=@('exec',$id,'find','/tool','-type','d','-printf','d:%P\0','-o','-printf','%y:%n:%s:%P\0')
$hash=@('exec',$id,'sha256sum','--zero','--')+@($names|ForEach-Object {'/tool/'+$_})
$run=@('exec','-i','-e','SSL_CERT_FILE=/tmp/ca.pem','-e','SSL_CERT_DIR=/tmp/empty-ca-dir',$id,'dotnet','/tool/ServerBackendProbe.dll','audit-health')
Check-Command $list 0
Check-Command $hash 1
Check-Command $run 2
foreach($step in 0,1){
    $vector=if($step -eq 0){$list}else{$hash}
    for($n=0;$n -lt $vector.Length;$n++){
        $change=$vector.Clone()
        $change[$n]+='x'
        Refuse {Check-Command $change $step}
    }
    Refuse {Check-Command $vector $step 'postgres'}
    Refuse {Check-Command $vector $step 'audit' ([byte[]](1))}
    Refuse {Check-Command $vector (1-$step)}
    Refuse {Check-Command $vector 2}
    Refuse {Check-Command $run $step}
    Refuse {Check-Command ($vector+@('')) $step}
    Refuse {Check-Command (@('exec','-i')+$vector[1..($vector.Length-1)]) $step}
    Refuse {Assert-RetainedObservedWorkArguments $vector}
}
Refuse {Check-Command @('exec',$id,'sha256sum','/tool/ServerBackendProbe.dll') 1}
Refuse {Check-Command ($hash[0..6]+@($hash[7]+[char]0+$hash[8])) 1}
Refuse {Check-Command ($hash[0..6]+@($hash[8],$hash[7])) 1}
Refuse {Assert-RetainedObservedWorkArguments $list -ExpectedIdentifier ('f'*64) -ExpectedRole audit -ProbePlan $plan}
$commands=$denied
$listing=@('d:','f:1:4:sub/Dep.dll','d:sub','f:1:1:ServerBackendProbe.deps.json','f:1:2:ServerBackendProbe.dll','f:1:3:ServerBackendProbe.runtimeconfig.json')
$raw=[string]::Join([char]0,[string[]]$listing)+[char]0
$lines=@(foreach($n in 0..3){([string]$n*64)+'  /tool/'+$names[$n]})
$digests=[string]::Join([char]0,[string[]]$lines)+[char]0
Assert-RetainedProbeReadback (New-Reply $raw) $plan.Inventory -Inventory
Assert-RetainedProbeReadback (New-Reply $digests) $plan.Digests
foreach($bad in @($raw.Replace('f:1:4','l:1:4'),$raw.Replace('f:1:4','f:2:4'),$raw.Replace('f:1:4','f:1:5'),
    $raw.Replace('Dep','dep'),$raw.Replace([char]0,[char]10),$raw.Replace('sub/','sub'+[char]10),
    $raw.Substring(3),($raw+'d:sub'+[char]0),($raw+'f:1:0:.extra'+[char]0))){
    Refuse {Assert-RetainedProbeReadback (New-Reply $bad) $plan.Inventory -Inventory}
}
foreach($bad in @($digests.Replace('0000','1000'),$digests.Replace('Dep','dep'),$digests.Replace([char]0,[char]10),
    $digests.Substring(0,$digests.Length-1),($digests+[char]0),('x'*65537))){
    Refuse {Assert-RetainedProbeReadback (New-Reply $bad) $plan.Digests}
}
[Array]::Reverse($lines)
Refuse {Assert-RetainedProbeReadback (New-Reply (($lines -join [char]0)+[char]0)) $plan.Digests}
$failed=New-Reply $digests
$failed.StderrBytes=[byte[]](32)
Refuse {Assert-RetainedProbeReadback $failed $plan.Digests}
$failed.StderrBytes=[byte[]]::new(0);$failed.ExitCode=1
Refuse {Assert-RetainedProbeReadback $failed $plan.Digests}
$replies=$denied-$commands
foreach($bad in 'sub/../Dep.dll','sub/./Dep.dll','sub/.//Dep.dll','sub/Dep.exe','/sub/Dep.dll','sub/Dep.dll '){
    $bundle.entries[-1].path=$bad
    Refuse {New-RetainedProbeReadback $bundle $id ('5'*64)}
}
if($commands -ne 40 -or $replies -ne 18 -or $denied -ne 64){throw "Probe coverage mismatch $commands $replies $denied"}
"RETAINED PROBE READBACK PASS $commands command, $replies reply, 6 path refusals"

# Exercise the nested dispatcher without any ambient probe variables.
function Test-RetainedAuditDispatch {
    $errors=$null
    $tree=[Management.Automation.Language.Parser]::ParseFile((Join-Path $pilot 'historical/RetainedPostgresTarget.ps1'),[ref]$null,[ref]$errors)
    $nodes=@($tree.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-RetainedAuditNative'
    },$true))
    if($errors.Count -or $nodes.Count -ne 1){throw 'Expected a single audit dispatcher.'}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
    $state=@{}
    function Block-RetainedDispatch($Owner,$Scope){
        if(-not [object]::ReferenceEquals($Scope,$meter.dispatch)){throw 'Wrong blocked scope.'}
        $meter.blocks++
    }
    function Confirm-RetainedLiveWork {$meter.confirmations++}
    function Read-RetainedAuditNamespace {return $id}
    function Assert-RetainedRestoreInput {}
    function Assert-RetainedConfigurationInput {}
    function Observe-RetainedNativeProcess {}
    function Invoke-Docker($Arguments,$InputBytes,$TimeoutSeconds,[switch]$AllowFailure,[scriptblock]$ObserveProcess,$WorkBinding,$WorkRole,$WorkContext){
        if(-not [object]::ReferenceEquals($WorkContext,$meter.workContext) -or
            $WorkRole -cne 'audit' -or -not [object]::ReferenceEquals($WorkBinding,$meter.dispatch)){throw 'Dispatch scope lost.'}
        if($TimeoutSeconds -ne 15 -or $null -ne $InputBytes -or $null -eq $ObserveProcess){throw 'Unexpected audit transport.'}
        $meter.deliveries++
        return $Arguments[2]
    }
    $auditContext=$auditStore=$restorePins=$configuration=$null
    $meter=@{blocks=0;workContext=@{};workInspections=0;nativeDispatches=0;confirmations=0;deliveries=0}
    $meter.dispatch=New-RetainedDispatchBinding ('c'*64) $id ([guid]::NewGuid().ToString('D')) ([guid]::NewGuid().ToString('D'))
    $legacy=@('exec',$id,'sha256sum','/tool/ServerBackendProbe.dll')
    if((Invoke-RetainedAuditNative $legacy) -cne 'sha256sum'){throw 'Unbound hash reply lost.'}
    Refuse {Invoke-RetainedAuditNative $list}
    $meter.probePlan=$plan
    $meter.probeChecks=0
    Refuse {Invoke-RetainedAuditNative $hash}
    Refuse {Invoke-RetainedAuditNative $legacy}
    if((Invoke-RetainedAuditNative $list) -cne 'find'){throw 'Inventory reply lost.'}
    Refuse {Invoke-RetainedAuditNative $run}
    if((Invoke-RetainedAuditNative $hash) -cne 'sha256sum'){throw 'Digest reply lost.'}
    Refuse {Invoke-RetainedAuditNative $list}
    $null=Invoke-RetainedAuditNative $run
    if($meter.probeChecks -ne 2 -or $meter.deliveries -ne 4 -or $meter.nativeDispatches -ne 4 -or
        $meter.workInspections -ne 9 -or $meter.confirmations -ne 18 -or $meter.blocks -ne 5){throw 'Audit dispatch counters changed.'}
}
Test-RetainedAuditDispatch
if($denied -ne 69){throw 'Expected five dispatch refusals.'}
'RETAINED AUDIT DISPATCH PASS 4 deliveries, 5 refusals, 2 readbacks'
