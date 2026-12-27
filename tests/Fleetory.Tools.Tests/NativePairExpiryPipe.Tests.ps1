#requires -Version 7.3
param([switch]$Creator,[switch]$Services,[switch]$Probe)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/NativeSignerFixture.ps1"
. "$PSScriptRoot/NativePairExpiryCreator.ps1"
. "$PSScriptRoot/NativePairExpiryPipe.ps1"
$timer=[Diagnostics.Stopwatch]::StartNew()
$pg='sha256:'+('3'*64)
$img='sha256:'+('4'*64)
$dbId='a'*64
$auditId='b'*64
if($Probe){
    foreach($stage in 'before','after'){
        $request=Read-ExpiryFrame ([Console]::In) $timer
        Assert-NativeSigner ($request -cmatch ('\A'+$stage+' [a-f0-9]{32}\z')) 'test-probe'
        if($stage -ceq 'after'){Assert-NativeSigner ([Console]::In.Read() -eq -1) 'test-eof'}
        Send-ExpiryFrame ([Console]::Out) "live $request 43 1798393123456789 72 9834521"
    }
    exit 0
}
if($Creator){
    $received=Read-ExpiryRequest $timer
    Assert-NativeSigner ($received.PgImageId -ceq $pg -and $received.ImageId -ceq $img) 'test-image'
    $claim=@{creatorPid=$PID;nonce=$received.Fixture;image=$img;parent=$dbId;child=$auditId;dbPid=11;auditPid=12}
    if($Services){
        $start=[Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
        $start.UseShellExecute=$false
        foreach($a in '-NoProfile','-NonInteractive','-File',$PSCommandPath,'-Probe'){$start.ArgumentList.Add($a)}
        Start-ExpiryObserver $start $claim
    }
    Complete-ExpiryRequest $claim
    throw 'Child unexpectedly returned.'
}
$session=[guid]::NewGuid().ToString('D')
$profile=New-ExpiryCreatorContext $session $img $pg
$script:reads=0
$script:expectServices=$false
function Read-ExpiryMembers($Nonce,$PgImage,$Image,$Parent,$Child,$Opened,[switch]$Services){
    Assert-NativeSigner ($Nonce -ceq $session -and $PgImage -ceq $pg -and $Image -ceq $img -and
        $Parent -ceq $dbId -and $Child -ceq $auditId) 'test-read'
    Assert-NativeSigner ($Services.IsPresent -eq $script:expectServices) 'test-services'
    $script:reads++
    return [ordered]@{parent=$Parent;child=$Child;dbPid=11;auditPid=12}
}
$report=Invoke-ExpiryInterruption $PSCommandPath $profile ([DateTimeOffset]::UtcNow) $timer
if($report.creatorPid -eq $PID -or $report.creatorBirth -lt 1 -or $script:reads -ne 2 -or
    $report.bothLive.parent -cne $dbId -or $report.bothLive.child -cne $auditId){throw 'Child identity proof'}
$self=[Diagnostics.Process]::GetCurrentProcess()
try{
    $actual=Get-ExpiryHello $self
    $expected=if($IsLinux){(Get-HistoricalNativeBirth $self).token}else{$self.StartTime.ToUniversalTime().Ticks}
    if((Confirm-ExpiryHello $self $actual) -ne [long]$expected){throw 'Wrong process birth'}
    $denied=0
    foreach($bad in @("expiry-v1 $PID 0","expiry-v1 0 $expected","$actual 0")){
        try{$null=Confirm-ExpiryHello $self $bad;throw 'Accepted changed greeting'}
        catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-greeting'){throw};$denied++}
    }
    if($denied -ne 3){throw 'Missing process identity checks'}
    Write-Host "NATIVE PAIR HELLO PASS $denied refusals on $([Environment]::OSVersion.Platform)"
}finally{$self.Dispose()}
$timer.Restart()
$count=0
foreach($bad in @("x","x`r`n","yes`nno`n","wrong`tframe`n",("a"*512+"`n"),"`n")){
    $source=[IO.StringReader]::new($bad)
    try{
        $null=Read-ExpiryFrame $source $timer
    }catch{
        if($_.Exception.Message -cnotin @('Native signer fixture refused: expiry-pipe','Native signer fixture refused: expiry-framing',
            'Oversized expiry frame.')){throw}
        $count++
        continue
    }finally{$source.Dispose()}
    throw 'Invalid framing admitted'
}
$frame="ready $session $img $dbId $auditId 11 12"
foreach($bad in @($frame.Replace('ready','begin'),$frame.Replace($img,$pg),$frame.Replace($session,[guid]::NewGuid().ToString('D')),
    $frame.Replace(' 11 ',' 011 '),($frame+' 2'),$frame.Replace(' 11 ',' 21 '))){
    try{$null=Confirm-ExpiryPair $profile $bad ([DateTimeOffset]::UtcNow)}
    catch{
        if($_.Exception.Message -cnotin @('Native signer fixture refused: expiry-response','Native signer fixture refused: expiry-replaced')){throw}
        $count++
        continue
    }
    throw 'Invalid child reply admitted'
}
$stopped=[Diagnostics.Stopwatch]::new()
try{$null=Invoke-ExpiryInterruption $PSCommandPath $profile ([DateTimeOffset]::UtcNow) $stopped;throw 'Stopped clock accepted'}
catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-open'){throw};$count++}
foreach($bad in @("hi`nthere",("a"*512),'',('a'+[char]128+'a'))){
    $writer=[IO.StringWriter]::new()
    try{Send-ExpiryFrame $writer $bad;throw 'Unsafe write accepted'}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-framing' -or $writer.ToString().Length){throw};$count++}
    finally{$writer.Dispose()}
}
if($count -ne 17){throw 'Missing malformed frame checks'}
Write-Host "NATIVE PAIR PIPE PASS $count refusals, 1 held child exit, 2 simulated live reads"

$script:reads=0
$script:expectServices=$true
$timer.Restart()
$proof=Invoke-ExpiryInterruption $PSCommandPath $profile ([DateTimeOffset]::UtcNow) $timer -Services
if($script:reads -ne 2 -or $proof.creatorPid -eq $PID -or $proof.services.before.identity.backendPid -ne 43 -or
    $proof.services.after.identity.daemonBirth -ne 9834521 -or
    $proof.services.before.challenge -ceq $proof.services.after.challenge){throw 'Service proof failed'}
$initial=$proof.services.before
$final=$proof.services.after
$good="live after $($final.challenge) 43 1798393123456789 72 9834521"
$refused=0
foreach($bad in @('',($good+"!"),$good.Replace('after','before'),$good.Replace($final.challenge,$initial.challenge),
    $good.Replace(' 43 ',' 1 '),$good.Replace(' 72 ',' 2147483648 '),$good.Replace(' 43 ',' 043 '),
    $good.Replace('9834521','0'),$good.Replace('9834521','9999999999999999999'),($good+' 0'),($good+[Char]10+$good))){
    $line=if($bad){$bad+[char]10}else{''}
    $source=[IO.StringReader]::new($line)
    try{$null=Read-ExpiryServiceObservation $source $timer 'after' $final.challenge;throw 'Invalid observation admitted'}
    catch{
        if($_.Exception.Message -cnotmatch '^Native signer fixture refused: expiry-(challenge|observation|framing|pipe)$'){throw}
        $refused++
    }finally{$source.Dispose()}
}
foreach($key in $final.identity.Keys){
    $copy=@{}+$final.identity
    $copy[$key]++
    try{Assert-ExpiryStable $initial @{challenge=$final.challenge;identity=$copy};throw 'Service replacement admitted'}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-service-replaced'){throw};$refused++}
}
try{Assert-ExpiryStable $initial $initial;throw 'Replay admitted'}
catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-replay'){throw};$refused++}
foreach($stage in 'before','after'){
    try{$null=Request-ExpiryObservation @{HasExited=($stage -ceq 'before')} $timer $stage;throw 'Wrong stage'}
    catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-stage'){throw};$refused++}
}
try{$null=Request-ExpiryObservation @{HasExited=$false} $stopped 'before';throw 'Expired clock'}
catch{if($_.Exception.Message -cne 'Native signer fixture refused: expiry-stage'){throw};$refused++}
if($refused -ne 19){throw 'Missing service refusals'}
Write-Host "NATIVE PAIR SERVICE PIPE PASS $refused refusals, 1 creator exit, 2 held observer replies"
