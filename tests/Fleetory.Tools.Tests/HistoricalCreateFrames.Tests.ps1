#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$pilot = Join-Path $PSScriptRoot '../../eng/pilot'
foreach ($scriptName in 'ImmuDataRoundtripPolicy','HistoricalRecoveryCoordinator','HistoricalRecoveryCreateFault','HistoricalRecoveryInFlight') {
    . (Join-Path $pilot ($scriptName + '.ps1'))
}

function Test-HistoricalCreateFrames {
    $expectedPid = 1234
    $nonce = '01234567-89ab-cdef-0123-456789abcdef'
    $id = 'a1' * 32
    $digest = 'b2' * 32
    $encode = {
        param([string]$value)
        [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($value))
    }
    $prefix = & $encode $id.Substring(0,12)
    $reply = & $encode ($id + "`n")
    $kind = if ($IsWindows) { 'windows-filetime' } else { 'linux-proc-start-ticks' }
    $frames = @(
        @{stage='bound'; pid=1234L; port=65535L; version='1.48'}
        @{stage='held'; pid=1234L; responseSha256=$digest; nativeDaemonStreamExited=$true}
        @{stage='inflight'; pid=1234L; nonce=$nonce; nativePid=$(if($PID -eq 5678){5679L}else{5678L}); nativeBirthKind=$kind
          nativeBirthToken='123456789012345678'; responseSha256=$digest; nativeStdoutBytes=0L}
        @{stage='created'; pid=1234L; nonce=$nonce; replySha256=$digest; prefix=$null}
        @{stage='closed'; pid=1234L; nonce=$nonce; id=$id; nativeReply=$reply}
    )
    $valid = 0
    $refused = 0
    $accept = {
        param([hashtable]$frame)
        $pipe = [IO.MemoryStream]::new()
        try {
            Write-HistoricalWitnessFrame $pipe ([Threading.CancellationToken]::None) $frame
            $pipe.Position = 0
            $json = Read-IndependentFrame $pipe ([Threading.CancellationToken]::None) 512
            if ($pipe.Position -ne $pipe.Length) { throw 'Extra witness frame bytes' }
        } finally { $pipe.Dispose() }
        $actual = ConvertFrom-HistoricalCreateFrame $json $frame.stage $expectedPid
        if ($actual -isnot [hashtable] -or $actual.Count -ne $frame.Count) {
            throw "Invalid frame result for $($frame.stage)"
        }
        foreach ($key in $frame.Keys) {
            if ($actual.Keys -cnotcontains $key -or -not [object]::Equals($frame[$key], $actual[$key])) {
                throw "Invalid frame field $($frame.stage).$key"
            }
        }
    }
    $reject = {
        param([string]$json, [string]$stage, [string]$case)
        try {
            $null = ConvertFrom-HistoricalCreateFrame -Json $json -Stage $stage -ExpectedPid $expectedPid
        } catch {
            if ($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: create-frame') {
                throw "Unexpected refusal for $stage $case"
            }
            return
        }
        throw "Accepted invalid frame for $stage $case"
    }
    foreach ($frame in $frames) {
        $stage = $frame.stage
        & $accept $frame
        $valid++
        $json = ConvertTo-Json -InputObject $frame -Compress
        $bad = @{
            duplicate = '{"pid":1234,' + $json.Substring(1)
            escapedDuplicate = '{"p\u0069d":1234,' + $json.Substring(1)
            wrongCase = $json.Replace('"pid"', '"Pid"')
            additional = '{"extra":null,' + $json.Substring(1)
            trailing = $json + '{}'
            wrongPid = $json.Replace('"pid":1234', '"pid":1235')
            wrongStage = $json.Replace('"' + $stage + '"', '"other"')
            control = $json.Replace('"' + $stage + '"', '"' + $stage + '\u0000"')
            array = '[' + $json + ']'
            oversize = (' ' * 513) + $json
            missingType = $json.Replace('"pid":1234', '"pid":null')
            exponent = $json.Replace('"pid":1234', '"pid":1234e0')
            comment = '/* extra */' + $json
            trailingComma = $json.Substring(0,$json.Length-1) + ',}'
        }
        foreach ($key in $frame.Keys) {
            $copy = $frame.Clone()
            $copy.Remove($key)
            $bad["missing-$key"] = ConvertTo-Json -InputObject $copy -Compress
            if ($frame[$key] -is [long]) {
                $copy[$key] = [string]$frame[$key]
                $bad["string-$key"] = ConvertTo-Json -InputObject $copy -Compress
            }
        }
        if ($frame.ContainsKey('nonce')) {
            foreach ($value in @($nonce.ToUpperInvariant(), [guid]::Empty.ToString('D'), $nonce.Replace('-', ''))) {
                $bad["nonce-$value"] = $json.Replace($nonce, $value)
            }
        }
        if ($json.Contains($digest)) {
            $bad.shortDigest = $json.Replace($digest, $digest.Substring(1))
            $bad.upperDigest = $json.Replace($digest, $digest.ToUpperInvariant())
        }
        switch ($stage) {
            'bound' {
                $bad.portZero = $json.Replace('65535','0')
                $bad.portNegative = $json.Replace('65535','-1')
                $bad.portLarge = $json.Replace('65535','2147483648')
                $bad.oldApi = $json.Replace('1.48','1.47')
                $bad.port = $json.Replace('65535', '65536')
                $bad.version = $json.Replace('1.48', '1.4')
            }
            'held' {
                foreach ($value in @('false', '1', '"true"', '[true]')) {
                    $bad["boolean-$value"] = $json.Replace('true', $value)
                }
            }
            'inflight' {
                $bad.nativeZero = $json.Replace('"nativePid":'+$frame.nativePid, '"nativePid":0')
                $bad.birthKind = $json.Replace($kind, 'invalid-kind')
                $bad.priorOutput = $json.Replace('"nativeStdoutBytes":0', '"nativeStdoutBytes":1')
                $bad.negativeZero = $json.Replace('"nativeStdoutBytes":0', '"nativeStdoutBytes":-0')
                $bad.fraction = $json.Replace('"nativeStdoutBytes":0', '"nativeStdoutBytes":0.0')
                $bad.birth = $json.Replace($frame.nativeBirthToken, '0123')
                $bad.nativePid = $json.Replace('"nativePid":'+$frame.nativePid, '"nativePid":1234')
            }
            'created' {
                $frame.prefix = $prefix
                & $accept $frame
                $valid++
                foreach ($value in @('!', ($prefix + ' '), (& $encode 'abcdef12345'), (& $encode 'ABCDEF123456'))) {
                    $bad["prefix-$value"] = $json.Replace('null', '"' + $value + '"')
                }
            }
            'closed' {
                $frame.nativeReply = & $encode ($id + "`r`n")
                & $accept $frame
                $valid++
                foreach ($value in @('!', ($reply + ' '), (& $encode $id), (& $encode ($id + "`r")), (& $encode ($digest + "`n")))) {
                    $bad["reply-$value"] = $json.Replace($reply, $value)
                }
                $bad.upperId = $json.Replace($id, $id.ToUpperInvariant())
            }
        }
        foreach ($case in $bad.Keys) {
            if ($bad[$case] -ceq $json) { throw "Unchanged mutation for $stage $case" }
            & $reject $bad[$case] $stage $case
            $refused++
        }
    }
    if ($valid -ne 7 -or $refused -ne 146) { throw "Unexpected create-frame test count $valid / $refused" }
    "HISTORICAL CREATE FRAME PASS $valid valid, $refused refused"
}

Test-HistoricalCreateFrames

# Simulated transport and process exit only. No Docker command or resource claim.
function Test-SyntheticTerminal([string]$Mode) {
    $request=@{nonce='01234567-89ab-cdef-0123-456789abcdef';fault='truncated'}
    $id='a1'*32
    $ending=if($Mode -ceq 'crlf'){"`r`n"}else{"`n"}
    $bytes=[Text.Encoding]::ASCII.GetBytes($id+$ending)
    $prefix=[Convert]::ToBase64String([byte[]]$bytes[0..11])
    $ack=@{replySha256=Get-ImmuDataHash $bytes;prefix=$prefix}
    $terminal=@{stage='closed';id=$id;nonce=$request.nonce;pid=1234L;nativeReply=[Convert]::ToBase64String($bytes)}
    $cancel=[Threading.CancellationTokenSource]::new(3000)
    $stderr=[IO.MemoryStream]::new()
    $process=[pscustomobject]@{Id=1234;ExitCode=0;StandardError=@{BaseStream=$stderr};Waits=0;Deadline=$cancel;Expire=($Mode -ceq 'expired')}
    $process | Add-Member -MemberType ScriptMethod -Name WaitForExitAsync -Value {
        param($cancelToken)
        $cancelToken.ThrowIfCancellationRequested()
        $this.Waits++
        if($this.Expire){$this.Deadline.Cancel()}
        return [Threading.Tasks.Task]::CompletedTask
    }
    $peer=@{process=$process;output=[IO.MemoryStream]::new();input=[IO.MemoryStream]::new();cancel=$cancel;ack=$ack;closed=$false}
    try {
        $reason='create-witness-close'
        switch($Mode) {
            'pid' { $terminal.pid++;$reason='create-frame' }
            'nonce' { $terminal.nonce='12234567-89ab-cdef-0123-456789abcdef' }
            'stage' { $terminal.stage='created';$reason='create-frame' }
            'id' { $terminal.id='d'*64;$reason='create-frame' }
            'digest' { $peer.ack.replySha256='0'*64;$reason='create-witness-complete-reply' }
            'prefix' { $peer.ack.prefix='a'*16;$reason='create-witness-truncated-reply' }
            'stderr' { $stderr.WriteByte(33);$stderr.Position=0 }
            'exit' { $process.ExitCode=44 }
            'lost' { $request.fault='lost';$peer.ack.prefix=$null }
        }
        Write-HistoricalWitnessFrame $peer.output $cancel.Token $terminal
        if($Mode -ceq 'tail'){ $peer.output.WriteByte(33) }
        $peer.output.Position=0
        $result=$null
        try {
            $result=Complete-HistoricalCreateWitness $peer $request
            if($Mode -cnotin @('lf','crlf','lost')){throw 'invalid success'}
        } catch {
            $cause=$_.Exception.GetBaseException()
            if($Mode -ceq 'expired'){
                if(-not $cancel.IsCancellationRequested -or $cause -isnot [OperationCanceledException]){throw}
            }elseif($Mode -cin @('lf','crlf','lost') -or $cause.Message -cne ('Audit data fixture refused: '+$reason)){throw}
        }
        if($null -eq $result){
            if($peer.closed){throw 'false closure'}
        }elseif(-not $peer.closed -or $result.id -cne $id -or [Convert]::ToBase64String($result.native) -cne $terminal.nativeReply){throw 'incorrect reply'}
        $waits=if($reason -ceq 'create-frame'){0}else{1}
        if($process.Waits -ne $waits){throw 'unexpected wait'}
        $stream=[IO.MemoryStream]::new($peer.input.ToArray(),$false)
        try{
            $msg=Read-IndependentFrame $stream ([Threading.CancellationToken]::None) 96
            if($msg -cne ('dispose:'+$request.nonce) -or $stream.Position -ne $stream.Length){throw 'wrong disposal request'}
        }finally{$stream.Dispose()}
        $before=$peer.input.ToArray().Length
        $read=$peer.output.Position
        $closed=$peer.closed
        $failed=$false
        try{$null=Complete-HistoricalCreateWitness $peer $request}catch{
            $cause=$_.Exception.GetBaseException()
            if($Mode -ceq 'expired'){
                if($cause -isnot [OperationCanceledException]){throw}
            }elseif($cause -isnot [ObjectDisposedException]){throw}
            $failed=$true
        }
        if(-not $failed -or $peer.input.ToArray().Length -ne $before -or $process.Waits -ne $waits -or
            $peer.output.Position -ne $read -or $peer.closed -ne $closed){throw 'replay'}
    }finally{
        $peer.input.Dispose()
        $peer.output.Dispose()
        $stderr.Dispose()
        $cancel.Dispose()
    }
}
foreach($case in 'lf','crlf','lost','pid','nonce','stage','id','digest','prefix','stderr','exit','tail','expired'){
    Test-SyntheticTerminal $case
}
'WITNESS CLOSE PASS 3 exact replies, 10 refusals, 13 blocked replays'

function Test-CoordinatorCompletion([string]$Mode,[switch]$OverrideToken){
    $peer=$null
    $plan=@{nonce='e4d722f9b3d548d59f5465d683e3e54b'}
    $life=[Threading.CancellationTokenSource]::new(5000)
    $other=[Threading.CancellationTokenSource]::new(3000)
    $chosen=if($OverrideToken){$other}else{$life}
    $output=[IO.MemoryStream]::new()
    $diagnostics=[IO.MemoryStream]::new()
    try{
        if($Mode -ceq 'stdout'){$output.WriteByte(1);$output.Position=0}
        if($Mode -ceq 'stderr'){$diagnostics.WriteByte(1);$diagnostics.Position=0}
        $holder=[pscustomobject]@{Id=740001;ExitCode=0;StandardError=@{BaseStream=$diagnostics};Waits=0;Deadline=$chosen;Expire=($Mode -ceq 'expired')}
        $holder | Add-Member -MemberType ScriptMethod -Name WaitForExitAsync -Value {
            param($Token)
            if(-not $Token.Equals($this.Deadline.Token)){throw 'incorrect token'}
            $Token.ThrowIfCancellationRequested()
            $this.Waits++
            if($this.Expire){$this.Deadline.Cancel()}
            return [Threading.Tasks.Task]::CompletedTask
        }
        $lease=[pscustomobject]@{Checks=0}
        $lease | Add-Member ScriptMethod Check {$this.Checks++}
        $peer=@{holder=$holder;cancel=$life;output=$output;input=$null;ownerLease=$lease;errorInput=$diagnostics;
            flow='fixture';projection='fixture';allocationReplayRefused=$false;
            allocationRequests=1;workRequests=1;workAdmitted=$true;expiredLiveCleanup=$false;workStatusRequests=0;workStatusChecks=0}
        $script:RecoveryOwnerHandles.Add($peer,$peer.Clone())
        $proof=@{schema='fleetory.historical-recovery-coordinator.v1';nonce=$plan.nonce;flow=$peer.flow;projection=$peer.projection;
            supervisorPid=$holder.Id;coordinatorPid=740002;identityVerified=$true;membersAbsent=$true;exitObservedHeld=$true;
            fence=$(if($IsLinux){'linux-process-group'}else{'windows-job-object'});coordinatorExitCode=0;
            lateRequestRefused=$false;allocationReplayRefused=$false}
        if($Mode -ceq 'invalid'){$proof.membersAbsent=$false}
        $frame=$proof|ConvertTo-Json -Depth 3 -Compress
        if($proof.Count -ne 13){throw 'wrong coordinator fixture size'}
        $result=$null
        try{
            if($OverrideToken){$result=Receive-HistoricalCoordinatorCompletion $peer completed $frame -Token $chosen.Token}
            else{$result=Receive-HistoricalCoordinatorCompletion $peer completed $frame}
            if($Mode -cne 'valid'){throw 'invalid coordinator success'}
        }catch{
            $cause=$_.Exception.GetBaseException()
            if($Mode -ceq 'expired'){
                if($cause -isnot [OperationCanceledException] -or -not $chosen.IsCancellationRequested){throw}
            }elseif($Mode -ceq 'valid' -or $cause.Message -cne 'Audit data fixture refused: coordinator-evidence'){throw}
        }
        if($holder.Waits -ne 1 -or ($OverrideToken -and $life.IsCancellationRequested)){throw 'wrong coordinator deadline'}
        if($Mode -ceq 'valid'){
            if($lease.Checks -ne 1){throw 'Coordinator lease check missing.'}
            if($null -eq $result -or $result.ownerPid -ne $PID -or $result.Count -ne 20){throw 'incorrect coordinator result'}
            foreach($key in 'allocationRequests','workRequests','workAdmitted','expiredLiveCleanup','workStatusRequests','workStatusChecks'){
                if($result[$key] -cne $peer[$key]){throw 'changed coordinator counters'}
            }
            foreach($key in $proof.Keys){
                if($result[$key] -cne $proof[$key]){throw 'changed coordinator evidence'}
            }
        }elseif($null -ne $result){throw 'unexpected coordinator evidence'}
    }finally{
        if($null -ne $peer){$null=$script:RecoveryOwnerHandles.Remove($peer)}
        $output.Dispose()
        $diagnostics.Dispose()
        $other.Dispose()
        $life.Dispose()
    }
}
foreach($override in $false,$true){
    foreach($case in 'valid','invalid','stdout','stderr','expired'){
        Test-CoordinatorCompletion $case -OverrideToken:$override
    }
}
'COORDINATOR COMPLETION PASS 2 exact receipts, 2 damaged receipts refused, 4 trailing bytes refused, 2 cancellations at exit (default and explicit tokens)'

function Test-WitnessRefusalReader([string]$Message,[string]$Expected,[switch]$Expired){
    $deadline=[Threading.CancellationTokenSource]::new(3000)
    $data=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Message))
    $reader=[IO.StreamReader]::new($data,[Text.Encoding]::UTF8,$false,128)
    try{
        if($Expired){$deadline.Cancel()}
        try{
            $code=Get-HistoricalWitnessRefusal $reader $deadline.Token
            if($Expired){throw 'witness read after cancellation'}
            if($Expected){
                if(-not [StringComparer]::Ordinal.Equals($code,$Expected)){throw 'wrong witness classification'}
            }elseif($null -ne $code){throw 'unexpected witness diagnostic'}
        }catch{
            if(-not $Expired -or $_.Exception.GetBaseException() -isnot [OperationCanceledException]){throw}
        }
    }finally{
        $reader.Dispose()
        $deadline.Dispose()
    }
}
$start='Generated create witness refused: '
$line=$start+'InvalidOperationException; line=71; reason=create-witness-close.'
Test-WitnessRefusalReader ($line+"`n") 'create-witness-close'
Test-WitnessRefusalReader ($start+"IOException; line=41; reason=unknown.`r`n") 'ioexception-41'
Test-WitnessRefusalReader ($start+('X'*50)+'; line=12345; reason='+('a'*64)+".`r`n") ('a'*64)
Test-WitnessRefusalReader ($line+"`n") '' -Expired
foreach($invalid in @('', $line, ($line+"`nextra"), ($line+"`n`n"), ("extra"+$line+"`n"), ($line.ToUpperInvariant()+"`n"), ('x'*256), ('x'*4096))){
    Test-WitnessRefusalReader $invalid ''
}
'WITNESS DIAGNOSTIC PASS 3 exact classifications, 8 unclassified messages, expiry refused'
