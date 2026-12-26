# Generated-only native create. The original client remains held until coordinator exit is observed.
function New-HistoricalChildStart([string]$Executable){
    $start=[Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
    $start.Environment.Clear()
    foreach($name in @('PATH','SystemRoot','WINDIR','HOME','USERPROFILE','APPDATA','LOCALAPPDATA','ProgramData','TEMP','TMP','TMPDIR')){
        $value=[Environment]::GetEnvironmentVariable($name)
        if($null -ne $value){$start.Environment[$name]=$value}
    }
    return $start
}

function Get-HistoricalNativeBirth([Diagnostics.Process]$Process){
    Assert-ImmuData ($null -ne $Process -and -not $Process.HasExited -and $Process.Id -gt 0) 'inflight-native-live'
    if($IsWindows){
        return @{kind='windows-filetime';token=$Process.StartTime.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)}
    }
    Assert-ImmuData $IsLinux 'inflight-native-platform'
    $stream=[IO.File]::Open('/proc/'+$Process.Id+'/stat',[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try{
        $buffer=[byte[]]::new(4097);$count=0
        while($count -lt $buffer.Length){
            $read=$stream.Read($buffer,$count,$buffer.Length-$count)
            if($read -eq 0){break};$count+=$read
        }
        Assert-ImmuData ($count -gt 0 -and $count -le 4096) 'inflight-native-stat-bound'
        $text=[Text.Encoding]::ASCII.GetString($buffer,0,$count)
    }finally{$stream.Dispose()}
    $end=$text.LastIndexOf(')')
    Assert-ImmuData ($text.StartsWith(([string]$Process.Id+' ('),[StringComparison]::Ordinal) -and $end -gt 0) 'inflight-native-stat'
    $fields=$text.Substring($end+1).Trim().Split(' ',[StringSplitOptions]::RemoveEmptyEntries)
    Assert-ImmuData ($fields.Count -ge 20 -and $fields[0] -cnotin @('Z','X') -and
        $fields[19] -cmatch '^[1-9][0-9]{0,19}\z' -and -not $Process.HasExited) 'inflight-native-stat'
    return @{kind='linux-proc-start-ticks';token=$fields[19]}
}

function Get-HistoricalCreateScalar([Text.Json.JsonProperty]$Field){
    $name=$Field.Name
    $element=$Field.Value
    if($name -cin @('pid','port','nativePid','nativeStdoutBytes')){
        $number=$element.GetInt64()
        if($number -lt 0 -or $number -gt [int]::MaxValue -or
            $element.GetRawText() -cne $number.ToString([Globalization.CultureInfo]::InvariantCulture)){throw [FormatException]::new()}
        return $number
    }elseif($name -ceq 'nativeDaemonStreamExited'){
        if(-not $element.GetBoolean()){throw [FormatException]::new()}
        return $true
    }else{
        $text=$element.GetString()
        if($null -eq $text){
            if($name -cne 'prefix'){throw [FormatException]::new()}
        }elseif($text -cnotmatch '^[!-~]+\z'){throw [FormatException]::new()}
        return $text
    }
}

function Assert-HistoricalCreateFields([hashtable]$Frame,[string]$Stage){
    foreach($key in 'id','responseSha256','replySha256'){
        if($Frame.ContainsKey($key) -and $Frame[$key] -cnotmatch '^[a-f0-9]{64}\z'){throw [FormatException]::new()}
    }
    if($Frame.ContainsKey('nonce')){
        $nonce=[Guid]::ParseExact($Frame.nonce,'D')
        if($nonce -eq [Guid]::Empty -or $nonce.ToString('D') -cne $Frame.nonce){throw [FormatException]::new()}
    }
    switch -CaseSensitive ($Stage){
        'bound' {
            if($Frame.port -lt 1 -or $Frame.port -gt 65535 -or $Frame.version -cnotmatch '^1\.(?:4[89]|[5-9][0-9])\z'){throw [FormatException]::new()}
        }
        'inflight' {
            $kind=if($IsWindows){'windows-filetime'}else{'linux-proc-start-ticks'}
            if($Frame.nativePid -eq 0 -or $Frame.nativePid -in @($PID,$Frame.pid) -or
                $Frame.nativeBirthKind -cne $kind -or $Frame.nativeBirthToken -cnotmatch '^[1-9][0-9]{0,19}\z' -or
                $Frame.nativeStdoutBytes -ne 0){throw [FormatException]::new()}
        }
        'created' {
            if($null -ne $Frame.prefix){
                $bytes=[Convert]::FromBase64String($Frame.prefix)
                if([Text.Encoding]::ASCII.GetString($bytes) -cnotmatch '^[a-f0-9]{12}\z' -or
                    [Convert]::ToBase64String($bytes) -cne $Frame.prefix){throw [FormatException]::new()}
            }
        }
        'closed' {
            $reply=[Convert]::FromBase64String($Frame.nativeReply)
            if([Convert]::ToBase64String($reply) -cne $Frame.nativeReply -or
                [Text.Encoding]::ASCII.GetString($reply) -cnotmatch ('^'+$Frame.id+'\r?\n\z')){throw [FormatException]::new()}
        }
    }
}

# Decode the five generated witness replies without implicit PowerShell conversions.
# Read-IndependentFrame already bounds the original UTF-8 bytes before allocation.
function ConvertFrom-HistoricalCreateFrame([string]$Json,[string]$Stage,[int]$ExpectedPid){
    $document=$null
    try{
        if($ExpectedPid -le 0 -or [Text.Encoding]::UTF8.GetByteCount($Json) -gt 512){throw [FormatException]::new()}
        $fields=switch -CaseSensitive ($Stage){
            'bound'    {'port version'}
            'held'     {'responseSha256 nativeDaemonStreamExited'}
            'inflight' {'nonce nativePid nativeBirthKind nativeBirthToken responseSha256 nativeStdoutBytes'}
            'created'  {'nonce replySha256 prefix'}
            'closed'   {'nonce id nativeReply'}
            default    {throw [FormatException]::new()}
        }
        $names=[Collections.Generic.HashSet[string]]::new(('stage pid '+$fields).Split(' '),[StringComparer]::Ordinal)
        $options=[Text.Json.JsonDocumentOptions]::new()
        $options.MaxDepth=1
        $document=[Text.Json.JsonDocument]::Parse($Json,$options)
        $frame=[hashtable]::new([StringComparer]::Ordinal)
        foreach($field in $document.RootElement.EnumerateObject()){
            $name=$field.Name
            if(-not $names.Remove($name)){throw [FormatException]::new()}
            $frame.Add($name,(Get-HistoricalCreateScalar $field))
        }
        if($names.Count -ne 0 -or $frame.stage -cne $Stage -or $frame.pid -ne $ExpectedPid){throw [FormatException]::new()}
        Assert-HistoricalCreateFields $frame $Stage
        return $frame
    }catch{
        throw 'Audit data fixture refused: create-frame'
    }finally{
        if($null -ne $document){$document.Dispose()}
    }
}

function Invoke-HistoricalInFlightDocker([string[]]$Arguments,$Request,$Token,$InputStream,$OutputStream){
    Assert-ImmuData ($Arguments.Count -gt 2 -and $Arguments[0] -ceq 'run' -and $Arguments[1] -ceq '-d') 'inflight-original-arguments'
    $docker=(Get-Command $(if($IsWindows){'docker.exe'}else{'docker'}) -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    Assert-ImmuData ($Request.python -is [string] -and [IO.Path]::IsPathFullyQualified($Request.python) -and
        (Test-Path -LiteralPath $Request.python -PathType Leaf)) 'inflight-python'
    $secret=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
    $clientApi=(Invoke-Docker @('version','--format','{{.Client.APIVersion}}')).Stdout.Trim()
    Assert-ImmuData ($clientApi -cmatch '^1\.[0-9]{2}\z') 'inflight-client-api'
    $gateRequest=@{image=$Request.imageId;nonce=$Request.session;token=$secret;docker=$docker;clientApiVersion=$clientApi;
        dockerSha256=(Get-ImmuDataHash ([IO.File]::ReadAllBytes($docker)))}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($gateRequest|ConvertTo-Json -Compress))
    $gateStart=New-HistoricalChildStart $Request.python
    foreach($part in @('-B',(Join-Path $PSScriptRoot 'historical/historical_create_gate.py'),'--request-sha256',(Get-ImmuDataHash $bytes))){$gateStart.ArgumentList.Add($part)}
    $gate=$null;$native=$null;$output=[Fleetory.Tests.PilotCaptureStream]::new(128)
    $errorOutput=[Fleetory.Tests.PilotCaptureStream]::new(4096);$gateError=[Fleetory.Tests.PilotCaptureStream]::new(8192)
    $copies=@();$directory=$null;$configuration=$null;$phase='startup'
    $drain=$null
    try{
        $gate=[Diagnostics.Process]::Start($gateStart)
        $gateErrors=$gate.StandardError.BaseStream.CopyToAsync($gateError);$copies+=,$gateErrors
        Send-IndependentFrame $gate.StandardInput.BaseStream $bytes $Token
        $bound=ConvertFrom-HistoricalCreateFrame (Read-IndependentFrame $gate.StandardOutput.BaseStream $Token 512) 'bound' $gate.Id
        Assert-ImmuData ([int]$bound.version.Substring(2) -le [int]$clientApi.Substring(2)) 'inflight-gate-bound'
        $phase='configuration'
        $parent=Join-Path $repo ('artifacts/native-audit-controller-'+$Request.fixture)
        Assert-ImmuData ((Test-Path -LiteralPath $parent -PathType Container) -and
            ((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'inflight-parent'
        $directory=Join-Path $parent ('create-config-'+$Request.session)
        Assert-ImmuData (-not (Test-Path -LiteralPath $directory)) 'inflight-config-fresh'
        $null=New-Item -ItemType Directory -Path $directory
        if(-not $IsWindows){[IO.File]::SetUnixFileMode($directory,[IO.UnixFileMode]448)}
        $configuration=Join-Path $directory 'config.json'
        [IO.File]::WriteAllText($configuration,(@{HttpHeaders=@{'X-Fleetory-Create-Nonce'=$secret}}|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
        if(-not $IsWindows){[IO.File]::SetUnixFileMode($configuration,[IO.UnixFileMode]384)}
        $start=New-HistoricalChildStart $docker
        $createArguments=[Collections.Generic.List[string]]::new();$privateScratch=0
        for($index=2;$index -lt $Arguments.Count;$index++){
            $part=$Arguments[$index]
            if($index -gt 2 -and $Arguments[$index-1] -ceq '--tmpfs' -and
                $part -ceq ('/tmp:'+$script:nativeAuditTmpfs['/tmp'])){
                $part='/run/fleetory-native-create:'+$script:nativeAuditTmpfs['/tmp'];$privateScratch++
            }
            $createArguments.Add($part)
        }
        Assert-ImmuData ($privateScratch -eq 1) 'inflight-private-scratch'
        foreach($part in (@('--config',$directory,'--host',('tcp://127.0.0.1:'+$bound.port),'create','--pull=never')+$createArguments.ToArray())){
            $start.ArgumentList.Add($part)
        }
        $phase='native-start'
        $native=[Diagnostics.Process]::Start($start)
        $null=$native.Handle
        $birth=Get-HistoricalNativeBirth $native
        $stdout=$native.StandardOutput.BaseStream.CopyToAsync($output);$stderr=$native.StandardError.BaseStream.CopyToAsync($errorOutput)
        $copies+=,$stdout;$copies+=,$stderr;$native.StandardInput.Close()
        $phase='held-response'
        $held=ConvertFrom-HistoricalCreateFrame (Read-IndependentFrame $gate.StandardOutput.BaseStream $Token 512) 'held' $gate.Id
        Assert-ImmuData (
            -not $native.HasExited -and (Get-HistoricalNativeBirth $native).token -ceq $birth.token -and
            $output.Length -eq 0 -and -not $stdout.IsCompleted -and -not $stdout.IsFaulted -and -not $stderr.IsFaulted) 'inflight-native-client-held'
        Write-HistoricalWitnessFrame $OutputStream $Token @{stage='inflight';nonce=$Request.nonce;pid=$PID;
            nativePid=$native.Id;nativeBirthKind=$birth.kind;nativeBirthToken=$birth.token;responseSha256=$held.responseSha256;nativeStdoutBytes=0}
        $released=$false
        try{$released=(Read-IndependentFrame $InputStream $Token 96) -ceq ('release:'+$Request.nonce)}catch{}
        # Always drain this original invocation, even if its requester has gone away.
        $drain=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(15))
        Send-IndependentFrame $gate.StandardInput.BaseStream ([Text.Encoding]::ASCII.GetBytes(('release:'+$Request.session))) $drain.Token
        $gate.StandardInput.Close()
        $null=$native.WaitForExitAsync($drain.Token).GetAwaiter().GetResult()
        $null=$gate.WaitForExitAsync($drain.Token).GetAwaiter().GetResult()
        foreach($task in $copies){$null=$task.WaitAsync($drain.Token).GetAwaiter().GetResult()}
        Assert-ImmuData ($native.ExitCode -eq 0 -and $errorOutput.Length -eq 0 -and $gate.ExitCode -eq 0 -and
            $gateError.Length -eq 0) 'inflight-original-native-reply'
        Assert-HistoricalWitnessEnd $gate.StandardOutput.BaseStream $drain.Token 'inflight-original-native-reply'
        $reply=@{ExitCode=$native.ExitCode;StdoutBytes=$output.ToArray();StderrBytes=$errorOutput.ToArray();RequesterReleased=$released}
        $drain.Token.ThrowIfCancellationRequested()
        return $reply
    }catch{
        $category='inflight-'+$phase
        if($null -ne $gate -and $gate.HasExited){
            try{$null=$gateErrors.Wait(2000)}catch{}
            $captured=[Text.Encoding]::UTF8.GetString($gateError.ToArray())
            $causes=[regex]::Matches($captured,'(?m)^GateRefusal: Historical create gate refused: ([a-z-]{1,32})\.\r?$')
            if($causes.Count -gt 0){$category+='-'+$causes[$causes.Count-1].Groups[1].Value}
            else{
                $types=[regex]::Matches($captured,'(?m)^([A-Za-z0-9]+Error):')
                if($types.Count -gt 0){$category+='-'+$types[$types.Count-1].Groups[1].Value.ToLowerInvariant()}
            }
        }
        Assert-ImmuData $false $category
    }finally{
        foreach($process in @($native,$gate)){
            if($null -ne $process){
                if(-not $process.HasExited){try{$process.Kill($true);$null=$process.WaitForExit(2000)}catch{}}
                $process.Dispose()
            }
        }
        foreach($task in $copies){if(-not $task.IsCompleted){try{$null=$task.Wait(2000)}catch{}}}
        $output.Dispose();$errorOutput.Dispose();$gateError.Dispose();if($null -ne $drain){$drain.Dispose()}
        if($null -ne $configuration -and (Test-Path -LiteralPath $configuration)){[IO.File]::Delete($configuration)}
        if($null -ne $directory -and (Test-Path -LiteralPath $directory)){[IO.Directory]::Delete($directory,$false)}
    }
}

function Assert-HistoricalInFlightClient($Peer){
    Assert-ImmuData ($null -ne $Peer.inFlight -and $null -ne $Peer.nativeObserver -and
        -not $Peer.nativeObserver.HasExited) 'inflight-native-live'
    Assert-ImmuData ($Peer.nativeObserver.Id -eq $Peer.inFlight.nativePid) 'inflight-native-pid'
    $birth=Get-HistoricalNativeBirth $Peer.nativeObserver
    Assert-ImmuData ($birth.kind -ceq $Peer.inFlight.nativeBirthKind -and
        $birth.token -ceq $Peer.inFlight.nativeBirthToken) 'inflight-native-birth'
}

function Complete-HistoricalInFlightWitness($Peer,$Request){
    Assert-HistoricalInFlightClient $Peer
    Send-IndependentFrame $Peer.input ([Text.Encoding]::ASCII.GetBytes(('release:'+$Request.nonce))) $Peer.cancel.Token
    $ack=ConvertFrom-HistoricalCreateFrame (Read-IndependentFrame $Peer.output $Peer.cancel.Token 512) 'created' $Peer.process.Id
    Assert-ImmuData ($ack.nonce -ceq $Request.nonce -and $null -eq $ack.prefix -and
        $Peer.nativeObserver.HasExited) 'inflight-native-reply-after-release'
    $Peer.ack=$ack
    return Complete-HistoricalCreateWitness $Peer $Request
}
