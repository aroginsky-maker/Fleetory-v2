#requires -Version 7.3
param([switch]$PassThru)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/ProviderRecoveryPolicy.ps1')
. (Join-Path $PSScriptRoot 'NativeSignerFixture.ps1')
. (Join-Path $PSScriptRoot 'NativeAuditDataFixture.ps1')
. (Join-Path $PSScriptRoot 'NativeWorkerRuntime.ps1')
$session=[Guid]::NewGuid().ToString('D');$provider='a'*64;$id='b'*64;$imageId='sha256:'+('c'*64)
$image=@{Id=$imageId;Config=@{Env=@('PATH=/bin')}}
$directory=[IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) 'generated-probe'))
$name='fleetory-native-signer-'+$session.Replace('-','')
$other='d'*64
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes=$null,[int]$TimeoutSeconds=60,[switch]$AllowFailure){
    $reply=Invoke-WorkerStub $Arguments
    $reply.StdoutBytes=[Text.Encoding]::UTF8.GetBytes($reply.Stdout)
    $reply.StderrBytes=[Text.Encoding]::UTF8.GetBytes($reply.Stderr)
    return $reply
}
function Invoke-WorkerStub([string[]]$Arguments){
    $script:calls+=($Arguments -join '|')
    $result=@{ExitCode=0;Stdout='';Stderr=''}
    switch -CaseSensitive ($Arguments[0]){
        'run' {
            $expected=Get-NativeSignerWorkerArguments $session $provider $directory
            if(($Arguments -join '|') -cne ($expected -join '|')){throw 'Wrong worker launch.'}
            if($script:scenario -ceq 'lost'){Assert-NativeSigner $false 'lost-run'}
            if($script:scenario -ceq 'noisy'){$result.Stderr='unexpected diagnostic'}
            if($script:scenario -ceq 'failed'){$result.ExitCode=1}
            $result.Stdout=$script:reply
            return $result
        }
        'exec' {
            if($script:scenario -ceq 'drift-write' -and $Arguments[1] -ceq '-i' -and $Arguments[2] -ceq $id){
                $script:mutating.Id=$other
                return $result
            }
            if($Arguments[1] -cne $id){throw 'Unexpected probe target.'}
            $result.Stdout=if($script:scenario -ceq 'probe'){'eth0: 0'}else{'lo: 0'}
            return $result
        }
        'rm' {
            if(($Arguments -join '|') -cne ('rm|-f|-v|'+$id)){throw 'Cleanup escaped owned ID.'}
            $script:removed++
            $result.Stdout="$id`n"
            if($script:scenario -ceq 'wrong-rm'){$result.Stdout="$other`n"}
            if($script:scenario -ceq 'lost-rm'){Assert-NativeSigner $false 'lost-removal'}
            return $result
        }
        'inspect' {
            $lookup=$Arguments[1]
            if($lookup -ceq $name -and $script:calls.Count -eq 1){
                if($script:scenario -ceq 'reentry'){
                    Assert-Refused {Remove-NativeWorker $script:starting}
                    $script:blocked=$true
                }
                return @{ExitCode=1;Stdout="[]`n";Stderr="error: no such object: $name`n"}
            }
            if($lookup -cne $id){throw 'Unexpected inspection target.'}
            if($script:scenario -ceq 'error'){return @{ExitCode=1;Stdout='';Stderr='permission denied'}}
            if($script:scenario -cin @('gone','wrong-absence') -or $script:removed -gt 0){
                $missing=if($script:scenario -cin @('wrong-absence','wrong-confirmation')){$other}else{$id}
                return @{ExitCode=1;Stdout="[]`n";Stderr="Error: No such object: $missing`n"}
            }
            $found=@{Id=$id;Name='/'+$name;Image=$imageId;Created=[DateTimeOffset]::UtcNow.ToString('O')
                State=@{Running=$true};NetworkSettings=@{Networks=@{}}
                Config=@{Image=$script:nativeSignerImage;Labels=@{'fleetory.native-signer.session'=$session;'fleetory.native-signer.role'='worker'}
                    User='1654:1654';Entrypoint=@('/bin/sh');Cmd=@('-c','exec /bin/sleep 3300')
                    Env=@('PATH=/bin','HOME=/tmp','SSL_CERT_FILE=/tmp/ca.pem','SSL_CERT_DIR=/tmp/empty-ca-dir')}
                HostConfig=@{NetworkMode='container:'+$provider;AutoRemove=$true;ReadonlyRootfs=$true;Privileged=$false;PublishAllPorts=$false
                    PortBindings=@{};PidMode='';IpcMode='private';CapAdd=$null;CapDrop=@('ALL');SecurityOpt=@('no-new-privileges')
                    Memory=268435456;NanoCpus=500000000;PidsLimit=64;Binds=$null;Devices=$null;DeviceRequests=$null;VolumesFrom=$null
                    Tmpfs=@{'/tmp'=$script:nativeSignerTmpfs;'/run/fleetory-native'=$script:nativeSignerTmpfs}
                    Ulimits=@(@{Name='core';Soft=0;Hard=0})}
                Mounts=@(@{Type='bind';Destination='/tool';RW=$false;Source=$directory})}
            if($script:scenario -ceq 'foreign'){$found.Config.Labels['fleetory.native-signer.session']=[Guid]::NewGuid().ToString('D')}
            if($script:scenario -ceq 'source'){$found.Id=$provider}
            if($script:scenario -ceq 'swap'){$found.Id=$other}
            $result.Stdout=$found|ConvertTo-Json -AsArray -Depth 8
            if($script:scenario -ceq 'duplicate'){$result.Stdout='[{"Id":"'+$other+'",'+($found|ConvertTo-Json -Depth 8).Substring(1)+']'}
            return $result
        }
        default {throw 'Unexpected fixture operation.'}
    }
}
$script:denied=0
function Assert-Refused([scriptblock]$Operation){
    try{& $Operation}
    catch{
        $cause=$_.Exception.GetBaseException().Message
        if($cause -cnotmatch '^(Native signer fixture refused: |Audit native ID |Audit container live custody refused: |Ambiguous native create response\.)'){throw}
        $script:denied++
        return
    }
    throw 'Unsafe worker operation accepted.'
}
function New-CleanupContext([string]$Case='valid',[string]$Reply="$id`n"){
    $script:scenario=$Case
    $script:reply=$Reply
    $script:removed=0
    $script:calls=@()
    $ctx=New-NativeWorkerContext $session $provider $directory $image
    if($Case -ceq 'reentry'){$script:starting=$ctx}
    if($Case -cin @('valid','reentry')){Start-NativeWorkerContext $ctx}
    else{Assert-Refused {Start-NativeWorkerContext $ctx}}
    if($Case -ceq 'probe' -and $script:calls[-1] -cne "exec|$id|/bin/cat|/proc/net/dev"){throw 'Network probe not reached.'}
    if($script:calls.Count -lt 2 -or $script:calls[1] -cnotlike 'run|*'){throw 'Run was never dispatched.'}
    return $ctx
}
$script:calls=@()
Remove-NativeWorker $null
Remove-NativeWorker (New-NativeWorkerContext $session $provider $directory $image)
if($script:calls.Count){throw 'Pre-dispatch cleanup contacted Docker.'}
foreach($case in @('lost','failed','noisy','empty','missing-lf','uppercase','space','extra','short','parent')){
    $reply=switch($case){
        'empty' {''}
        'missing-lf' {$id}
        'uppercase' {"$($id.ToUpperInvariant())`n"}
        'space' {" $id`n"}
        'extra' {"$id`n`n"}
        'short' {"$($id.Substring(1))`n"}
        'parent' {"$provider`n"}
        default {"$id`n"}
    }
    $ctx=New-CleanupContext $case $reply
    Assert-Refused {Remove-NativeWorker $ctx}
    if($script:calls.Count -ne 2){throw "Unconfirmed run contacted Docker again ($case)."}
}
$script:blocked=$false
$owner=New-CleanupContext reentry
if(-not $script:blocked){throw 'Preflight reentry skipped.'}
Remove-NativeWorker $owner
$script:mutating=New-CleanupContext
$script:scenario='drift-write'
Assert-Refused {Write-NativeWorkerFile $script:mutating '/tmp/ca.pem' ([byte[]]@(1))}
if($script:mutating.Id -cne $other -or $script:calls[-1] -cnotlike "exec|-i|$id|*"){throw 'Worker drift reached stat.'}
$script:mutating.Id=$id
Remove-NativeWorker $script:mutating
$owned=New-CleanupContext
$countBefore=$script:calls.Count
& {
    function Invoke-Docker {throw 'Replacement client was called.'}
    Assert-Refused {Remove-NativeWorker $owned}
}
if($script:calls.Count -ne $countBefore){throw 'Client swap reached Docker.'}
Remove-NativeWorker $owned
if($script:removed -ne 1){throw 'Original live owner lost its valid claim.'}
foreach($case in @('foreign','source','swap','error','wrong-absence','clone','id','intent','duplicate','flag','environment')){
    $ctx=New-CleanupContext
    $script:scenario=$case
    if($case -ceq 'clone'){$ctx=$ctx.Clone()}
    if($case -ceq 'id'){$ctx.Id=$other}
    if($case -ceq 'flag'){$ctx.RunClaimed=$false}
    if($case -ceq 'environment'){$ctx.Environment[0]='PATH=/other'}
    if($case -ceq 'intent'){$ctx.ProviderId=$other}
    Assert-Refused {Remove-NativeWorker $ctx}
    if($script:removed){throw "Unowned removal attempted ($case)."}
}
$ctx=New-CleanupContext
$script:scenario='gone'
$before=$script:calls.Count
Remove-NativeWorker $ctx
if($script:calls.Count -ne ($before+1) -or $script:removed -or $script:calls[-1] -cne "inspect|$id"){throw 'Already absent worker was removed again.'}
foreach($case in @('valid','probe','lost-rm','wrong-confirmation','wrong-rm')){
    $ctx=if($case -ceq 'probe'){New-CleanupContext probe "$id`r`n"}else{New-CleanupContext}
    $script:scenario=$case
    if($case -cin @('lost-rm','wrong-confirmation','wrong-rm')){Assert-Refused {Remove-NativeWorker $ctx}}
    else{
        Remove-NativeWorker $ctx
        if($script:calls[-1] -cne "inspect|$id"){throw 'Missing absence confirmation.'}
    }
    $count=$script:calls.Count
    Assert-Refused {Remove-NativeWorker $ctx}
    if($script:removed -ne 1 -or $script:calls.Count -ne $count){throw "Cleanup was not once-only ($case)."}
}
& {
    function Remove-NativePublicPayload {
        $script:payloadCalls++
        if($script:scenario -ceq 'payload'){throw 'Simulated payload failure.'}
    }
    $publicRoot=Split-Path $directory -Parent
    $directory=Join-Path $publicRoot 'publish'
    foreach($case in @('valid','lost','mount','payload','lost-rm')){
        $script:payloadCalls=0
        $failures=[Collections.Generic.List[string]]::new()
        $ctx=if($case -ceq 'lost'){New-CleanupContext lost}else{New-CleanupContext}
        $script:scenario=$case
        $before=$script:calls.Count
        Assert-Refused {Start-NativeWorkerContext $ctx}
        if($script:calls.Count -ne $before){throw 'Duplicate start contacted Docker.'}
        $dir=if($case -ceq 'mount'){Join-Path $publicRoot 'swapped'}else{$publicRoot}
        $gone=Close-NativeWorkerBranch $ctx 'fixture' $dir $failures
        $expected=$case -cin @('valid','payload')
        if($script:removed -ne [int]($expected -or $case -ceq 'lost-rm')){throw 'Unexpected worker removals.'}
        if($expected -and ($script:calls[-3..-1] -join ',') -cne "inspect|$id,rm|-f|-v|$id,inspect|$id"){throw 'Invalid cleanup order.'}
        $expectedFailed=if($case -ceq 'valid'){''}elseif($expected){'public-payload'}else{'worker,public-payload-blocked'}
        if($gone -isnot [bool] -or $gone -ne $expected -or $script:payloadCalls -ne [int]$expected -or
            ($failures -join ',') -cne $expectedFailed){throw "Worker dependency release drift ($case)."}
        if($case -cin @('lost','mount') -and $script:calls.Count -ne $before){throw 'Unconfirmed worker cleanup contacted Docker.'}
    }
}
$refused=0
foreach($operation in @(
    {Invoke-NativeWorker $null 'source' 'ready' $null @()},
    {Invoke-NativeWorker $null 'SignerJournalProbe' '../source' $null @()},
    {Invoke-NativeWorker $null 'SignerJournalProbe' 'ready' ([byte[]]::new(16386)) @()},
    {Write-NativeWorkerFile $null '/operator/key' ([byte[]]@(1))},
    {Write-NativeWorkerFile $null '/run/fleetory-native/signer/signer-postgresql' ([byte[]]::new(16385))},
    {Publish-NativeProbe '' 'source' ''}
)){
    try{& $operation}
    catch{
        $reason=@('worker-probe-input','worker-probe-input','worker-probe-input','worker-file-slot','worker-file-slot','probe-project')[$refused]
        if($_.Exception.Message -cne ('Native signer fixture refused: '+$reason)){throw}
        $refused++;continue
    }
    throw 'Unsafe worker input accepted.'
}
if($refused -ne 6){throw 'Shared worker refusal cases incomplete.'}
Write-Host 'NATIVE WORKER CONTRACT PASS: 2 callback refusals, 10 unconfirmed replies, 12 inspection, client or context refusals, 5 once-only cases, 5 dependency cases, 6 input refusals. No Docker or original inputs.'

# A failed exclusive create must leave the old directory entirely untouched.
$fixture=(Get-Item -LiteralPath ([IO.Directory]::CreateTempSubdirectory('native-worker-').FullName)).FullName
try{
    $root=New-NativeWorkerPayload $fixture server $session
    $marker=Join-Path $root 'keep'
    [IO.File]::WriteAllText($marker,'existing')
    $unclaimed=$null
    $collision=$false
    try{$unclaimed=New-NativeWorkerPayload $fixture server $session}
    catch{if($_.Exception.GetBaseException().Message -cne 'Exclusive audit directory creation refused.'){throw};$collision=$true}
    $errors=[Collections.Generic.List[string]]::new()
    if(-not $collision -or $unclaimed -or -not (Close-NativeWorkerBranch $null $fixture $unclaimed $errors) -or
        $errors.Count -or [IO.File]::ReadAllText($marker) -cne 'existing'){throw 'Foreign payload cleanup.'}
    if(-not (Close-NativeWorkerBranch $null $fixture $root $errors) -or $errors.Count -or
        [IO.Directory]::Exists($root)){throw 'Owned payload cleanup.'}
}finally{
    if([IO.Directory]::Exists((Join-Path $fixture 'artifacts'))){[IO.Directory]::Delete((Join-Path $fixture 'artifacts'),$false)}
    [IO.Directory]::Delete($fixture,$false)
}
$total=$script:denied+$refused+1
Write-Host "NATIVE WORKER REFUSALS PASS $total including exclusive payload collision"
if($PassThru){return $total}
