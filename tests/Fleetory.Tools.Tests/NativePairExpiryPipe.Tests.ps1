#requires -Version 7.3
param([switch]$Creator)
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
if($Creator){
    $received=Read-ExpiryRequest $timer
    Assert-NativeSigner ($received.PgImageId -ceq $pg -and $received.ImageId -ceq $img) 'test-image'
    Complete-ExpiryRequest @{creatorPid=$PID;nonce=$received.Fixture;image=$img;parent=$dbId;child=$auditId;dbPid=11;auditPid=12}
    throw 'Child unexpectedly returned.'
}
$session=[guid]::NewGuid().ToString('D')
$profile=New-ExpiryCreatorContext $session $img $pg
$script:reads=0
function Read-ExpiryMembers($Nonce,$PgImage,$Image,$Parent,$Child,$Opened){
    Assert-NativeSigner ($Nonce -ceq $session -and $PgImage -ceq $pg -and $Image -ceq $img -and
        $Parent -ceq $dbId -and $Child -ceq $auditId) 'test-read'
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
