#requires -Version 7.3
# The creator is our own PowerShell child. Only its original process handle can be signalled.
if($IsLinux){
    . (Join-Path $PSScriptRoot '../../eng/pilot/ImmuDataRoundtripPolicy.ps1')
    . (Join-Path $PSScriptRoot '../../eng/pilot/HistoricalRecoveryInFlight.ps1')
}

function Get-ExpiryWallNs {
    return ([DateTimeOffset]::UtcNow.UtcTicks - [DateTimeOffset]::UnixEpoch.UtcTicks) * 100L
}

function Read-ExpiryFrame([IO.TextReader]$Reader,[Diagnostics.Stopwatch]$Clock) {
    $buf=[char[]]::new(512)
    $offset=0
    while($offset -lt $buf.Length){
        $remaining=[int][Math]::Floor(74000 - $Clock.Elapsed.TotalMilliseconds)
        Assert-NativeSigner ($remaining -gt 0) 'expiry-read-window'
        $read=$Reader.ReadAsync($buf,$offset,$buf.Length-$offset)
        Assert-NativeSigner ($read.Wait($remaining) -and $read.Result -gt 0) 'expiry-pipe'
        $offset+=$read.Result
        $frame=[string]::new($buf,0,$offset)
        if($frame.Contains([char]10)){
            Assert-NativeSigner ($frame -cmatch '\A[0-9a-z: -]+\n\z' -and $Clock.ElapsedMilliseconds -lt 75000) 'expiry-framing'
            return $frame.Substring(0,$offset-1)
        }
    }
    throw 'Oversized expiry frame.'
}

function Send-ExpiryFrame([IO.TextWriter]$Writer,[string]$Frame){
    Assert-NativeSigner ($Frame.Length -lt 512 -and $Frame -cmatch '\A[0-9a-z: -]+\z') 'expiry-framing'
    $Writer.Write($Frame+[char]10)
    $Writer.Flush()
}

function Get-ExpiryHello([Diagnostics.Process]$Peer){
    Assert-NativeSigner (-not $Peer.HasExited -and $Peer.Id -gt 0) 'expiry-peer'
    # Linux peers must compare kernel start ticks without estimating the UTC boot time.
    if($IsLinux){
        $birth=(Get-HistoricalNativeBirth $Peer).token
    }else{
        Assert-NativeSigner ($IsWindows -and $Peer.StartTime.ToUniversalTime().Ticks -gt 0) 'expiry-platform'
        $birth=$Peer.StartTime.ToUniversalTime().Ticks
    }
    return "expiry-v1 $($Peer.Id) $birth"
}

function Confirm-ExpiryHello([Diagnostics.Process]$Peer,[string]$Frame){
    Assert-NativeSigner ($Frame -ceq (Get-ExpiryHello $Peer)) 'expiry-greeting'
    return [long]($Frame.Split(' ')[2])
}

function Read-ExpiryRequest([Diagnostics.Stopwatch]$Clock){
    $peer=[Diagnostics.Process]::GetCurrentProcess()
    try{Send-ExpiryFrame ([Console]::Out) (Get-ExpiryHello $peer)}finally{$peer.Dispose()}
    $frame=Read-ExpiryFrame ([Console]::In) $Clock
    $tokens=$frame.Split(' ')
    Assert-NativeSigner ($tokens.Length -eq 4 -and $tokens[0] -ceq 'launch') 'expiry-request'
    return New-ExpiryCreatorContext $tokens[1] $tokens[2] $tokens[3]
}

function Send-ExpiryReady($Ready){
    Assert-NativeSigner ($Ready.creatorPid -eq $PID) 'expiry-sender'
    $fields='ready',$Ready.nonce,$Ready.image,$Ready.parent,$Ready.child,$Ready.dbPid,$Ready.auditPid
    Send-ExpiryFrame ([Console]::Out) ($fields -join ' ')
}

function Complete-ExpiryRequest($Ready){
    Send-ExpiryReady $Ready
    # Wait for the owner to end this child. EOF or any more input is a failed exchange.
    $null=[Console]::In.Read()
    throw 'Unexpected continuation of pair creator.'
}


function Read-ExpiryServiceObservation([IO.TextReader]$Reader,[Diagnostics.Stopwatch]$Clock,[string]$Stage,[string]$Nonce){
    Assert-NativeSigner ($Clock.IsRunning -and $Stage -cin 'before','after' -and $Nonce -cmatch '\A[0-9a-f]{32}\z') 'expiry-challenge'
    $fields=(Read-ExpiryFrame $Reader $Clock).Split(' ')
    Assert-NativeSigner ($fields.Count -eq 7 -and $fields[0] -ceq 'live' -and $fields[1] -ceq $Stage -and
        $fields[2] -ceq $Nonce) 'expiry-challenge'
    foreach($n in 3..6){
        $value=0L
        Assert-NativeSigner ($fields[$n] -cmatch '\A[1-9][0-9]{0,18}\z' -and
            [long]::TryParse($fields[$n],[ref]$value)) 'expiry-observation'
        if($n -in 3,5){
            Assert-NativeSigner ($value -gt 1 -and $value -le [int]::MaxValue) 'expiry-observation'
        }
    }
    return [ordered]@{backendPid=[int]$fields[3];postmasterUs=[long]$fields[4];daemonPid=[int]$fields[5];daemonBirth=[long]$fields[6]}
}

function Request-ExpiryObservation($Peer,[Diagnostics.Stopwatch]$Clock,[string]$Stage){
    $nonce=[Guid]::NewGuid().ToString('N')
    $final=$Stage -ceq 'after'
    Assert-NativeSigner ($Clock.IsRunning -and $Clock.ElapsedMilliseconds -lt 74000 -and
        $Stage -cin 'before','after' -and $Peer.HasExited -eq $final) 'expiry-stage'
    Send-ExpiryFrame $Peer.StandardInput "$Stage $nonce"
    if($final){$Peer.StandardInput.Close()}
    $result=Read-ExpiryServiceObservation $Peer.StandardOutput $Clock $Stage $nonce
    return [ordered]@{challenge=$nonce;identity=$result}
}

function Assert-ExpiryStable($First,$Second){
    Assert-NativeSigner ($First.challenge -cne $Second.challenge) 'expiry-replay'
    foreach($name in 'backendPid','postmasterUs','daemonPid','daemonBirth'){
        Assert-NativeSigner ([object]::Equals($First.identity[$name],$Second.identity[$name])) 'expiry-service-replaced'
    }
}

function Start-ExpiryObserver([Diagnostics.ProcessStartInfo]$Start,$Ready){
    # The observer inherits the existing pipe. The creator never reads another request.
    Assert-NativeSigner (-not ($Start.UseShellExecute -or $Start.RedirectStandardInput -or
        $Start.RedirectStandardOutput -or $Start.RedirectStandardError)) 'expiry-inheritance'
    $observer=[Diagnostics.Process]::Start($Start)
    try{
        Assert-NativeSigner (-not $observer.HasExited) 'expiry-observer'
        Send-ExpiryReady $Ready
        $null=$observer.WaitForExit(32000)
        throw 'Expiry observer terminated before creator loss.'
    }finally{$observer.Dispose()}
}

function Confirm-ExpiryPair($Context,$Frame,[DateTimeOffset]$Opened,[switch]$Services){
    $fields=$Frame.Split(' ')
    Assert-NativeSigner ($fields.Count -eq 7 -and $fields[0] -ceq 'ready' -and
        $fields[1] -ceq $Context.Fixture -and $fields[2] -ceq $Context.ImageId -and
        $fields[5] -cmatch '\A[1-9][0-9]{0,9}\z' -and $fields[6] -cmatch '\A[1-9][0-9]{0,9}\z') 'expiry-response'
    $observed=Read-ExpiryMembers $Context.Fixture $Context.PgImageId $Context.ImageId $fields[3] $fields[4] $Opened -Services:$Services
    Assert-NativeSigner ($observed.dbPid.ToString() -ceq $fields[5] -and $observed.auditPid.ToString() -ceq $fields[6]) 'expiry-replaced'
    return $observed
}

function Invoke-ExpiryInterruption([string]$EntryPoint,$Context,[DateTimeOffset]$Opened,[Diagnostics.Stopwatch]$Clock,[switch]$Services) {
    Assert-NativeSigner ($Clock.IsRunning -and $Clock.ElapsedMilliseconds -lt 75000) 'expiry-open'
    $start=[Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$start.RedirectStandardOutput=$start.RedirectStandardError=$true
    foreach($a in '-NoProfile','-NoLogo','-NonInteractive','-File',$EntryPoint,'-Creator'){$start.ArgumentList.Add($a)}
    if($Services){$start.ArgumentList.Add('-Services')}
    $peer=[Diagnostics.Process]::Start($start)
    try{
        $err=$peer.StandardError.ReadAsync([char[]]::new(1),0,1)
        $hello=Read-ExpiryFrame $peer.StandardOutput $Clock
        $birth=Confirm-ExpiryHello $peer $hello
        $request='launch',$Context.Fixture,$Context.ImageId,$Context.PgImageId
        Send-ExpiryFrame $peer.StandardInput ($request -join ' ')
        $ready=Read-ExpiryFrame $peer.StandardOutput $Clock
        $first=Confirm-ExpiryPair $Context $ready $Opened -Services:$Services
        if($Services){$initial=Request-ExpiryObservation $peer $Clock 'before'}
        $before=Get-ExpiryWallNs
        Assert-NativeSigner ($hello -ceq (Get-ExpiryHello $peer) -and $Clock.ElapsedMilliseconds -lt 75000) 'expiry-pre-exit'
        $peer.Kill()
        Assert-NativeSigner ($peer.WaitForExit(3000)) 'expiry-still-running'
        $killed=Get-ExpiryWallNs
        $expectedCode=if($IsWindows){-1}else{137}
        Assert-NativeSigner ($peer.ExitCode -eq $expectedCode) 'expiry-exit'
        if($Services){
            $final=Request-ExpiryObservation $peer $Clock 'after'
            Assert-ExpiryStable $initial $final
        }
        $tail=$peer.StandardOutput.ReadAsync([char[]]::new(1),0,1)
        Assert-NativeSigner ($tail.Wait(3000) -and $err.Wait(1000) -and $tail.Result -eq 0 -and $err.Result -eq 0) 'expiry-tail'
        $second=Confirm-ExpiryPair $Context $ready $Opened -Services:$Services
        $after=Get-ExpiryWallNs
        foreach($key in $first.Keys){Assert-NativeSigner ([object]::Equals($first[$key],$second[$key])) 'expiry-drift'}
        $begin=($Opened.UtcTicks-[DateTimeOffset]::UnixEpoch.UtcTicks)*100L
        $activeNs=$Clock.Elapsed.Ticks * 100L
        Assert-NativeSigner ($begin -lt $before -and $before -lt $killed -and $killed -lt $after -and
            $after-$begin -lt 75000000000L -and $Clock.IsRunning -and $activeNs -gt 0 -and $activeNs -lt 75000000000L) 'expiry-order'
        $report=[ordered]@{opened=$begin;before=$before;killed=$killed;after=$after;active_ns=$activeNs
            creatorPid=$peer.Id;creatorBirth=$birth;exitCode=$peer.ExitCode;bothLive=$second}
        if($Services){$report.services=[ordered]@{before=$initial;after=$final}}
        return $report
    }finally{
        if(-not $peer.HasExited){$peer.Kill();$null=$peer.WaitForExit(3000)}
        $peer.Dispose()
    }
}
