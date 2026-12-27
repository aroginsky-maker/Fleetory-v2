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

function Complete-ExpiryRequest($Ready){
    Assert-NativeSigner ($Ready.creatorPid -eq $PID) 'expiry-sender'
    $fields='ready',$Ready.nonce,$Ready.image,$Ready.parent,$Ready.child,$Ready.dbPid,$Ready.auditPid
    Send-ExpiryFrame ([Console]::Out) ($fields -join ' ')
    # Wait for the owner to end this child. EOF or any more input is a failed exchange.
    $null=[Console]::In.Read()
    throw 'Unexpected continuation of pair creator.'
}

function Confirm-ExpiryPair($Context,$Frame,[DateTimeOffset]$Opened){
    $fields=$Frame.Split(' ')
    Assert-NativeSigner ($fields.Count -eq 7 -and $fields[0] -ceq 'ready' -and
        $fields[1] -ceq $Context.Fixture -and $fields[2] -ceq $Context.ImageId -and
        $fields[5] -cmatch '\A[1-9][0-9]{0,9}\z' -and $fields[6] -cmatch '\A[1-9][0-9]{0,9}\z') 'expiry-response'
    $observed=Read-ExpiryMembers $Context.Fixture $Context.PgImageId $Context.ImageId $fields[3] $fields[4] $Opened
    Assert-NativeSigner ($observed.dbPid.ToString() -ceq $fields[5] -and $observed.auditPid.ToString() -ceq $fields[6]) 'expiry-replaced'
    return $observed
}

function Invoke-ExpiryInterruption([string]$EntryPoint,$Context,[DateTimeOffset]$Opened,[Diagnostics.Stopwatch]$Clock) {
    Assert-NativeSigner ($Clock.IsRunning -and $Clock.ElapsedMilliseconds -lt 75000) 'expiry-open'
    $start=[Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$start.RedirectStandardOutput=$start.RedirectStandardError=$true
    foreach($a in '-NoProfile','-NoLogo','-NonInteractive','-File',$EntryPoint,'-Creator'){$start.ArgumentList.Add($a)}
    $peer=[Diagnostics.Process]::Start($start)
    try{
        $err=$peer.StandardError.ReadToEndAsync()
        $hello=Read-ExpiryFrame $peer.StandardOutput $Clock
        $birth=Confirm-ExpiryHello $peer $hello
        $request='launch',$Context.Fixture,$Context.ImageId,$Context.PgImageId
        Send-ExpiryFrame $peer.StandardInput ($request -join ' ')
        $ready=Read-ExpiryFrame $peer.StandardOutput $Clock
        $tail=$peer.StandardOutput.ReadToEndAsync()
        $first=Confirm-ExpiryPair $Context $ready $Opened
        $before=Get-ExpiryWallNs
        Assert-NativeSigner ($hello -ceq (Get-ExpiryHello $peer) -and $Clock.ElapsedMilliseconds -lt 75000) 'expiry-pre-exit'
        $peer.Kill()
        Assert-NativeSigner ($peer.WaitForExit(3000)) 'expiry-still-running'
        $killed=Get-ExpiryWallNs
        $expectedCode=if($IsWindows){-1}else{137}
        Assert-NativeSigner ($peer.ExitCode -eq $expectedCode -and $tail.Wait(1000) -and $err.Wait(1000) -and
            $tail.Result.Length -eq 0 -and $err.Result.Length -eq 0) 'expiry-exit'
        $second=Confirm-ExpiryPair $Context $ready $Opened
        $after=Get-ExpiryWallNs
        foreach($key in $first.Keys){Assert-NativeSigner ([object]::Equals($first[$key],$second[$key])) 'expiry-drift'}
        $begin=($Opened.UtcTicks-[DateTimeOffset]::UnixEpoch.UtcTicks)*100L
        $activeNs=$Clock.Elapsed.Ticks * 100L
        Assert-NativeSigner ($begin -lt $before -and $before -lt $killed -and $killed -lt $after -and
            $after-$begin -lt 75000000000L -and $Clock.IsRunning -and $activeNs -gt 0 -and $activeNs -lt 75000000000L) 'expiry-order'
        return [ordered]@{opened=$begin;before=$before;killed=$killed;after=$after;active_ns=$activeNs
            creatorPid=$peer.Id;creatorBirth=$birth;exitCode=$peer.ExitCode;bothLive=$second}
    }finally{
        if(-not $peer.HasExited){$peer.Kill();$null=$peer.WaitForExit(3000)}
        $peer.Dispose()
    }
}
