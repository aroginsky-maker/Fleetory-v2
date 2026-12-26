#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'HistoricalRecoveryCoordinator.ps1')
. (Join-Path $pilot 'historical/RetainedServiceUseTransport.ps1')

# The holder is simulated. Object and stream ownership still use the real registry.
function Assert-RetainedServicePeer($Peer){
    Assert-RetainedServicePeerObject $Peer
    $Peer.cancel.Token.ThrowIfCancellationRequested()
}

# ASCII values and ordinal key order match compact Python sort_keys=True frames.
function ConvertTo-FrameJson($Fields){
    $keys=[string[]]@($Fields.Keys)
    [Array]::Sort($keys,[StringComparer]::Ordinal)
    $sorted=[ordered]@{}
    foreach($key in $keys){$sorted[$key]=$Fields[$key]}
    ConvertTo-Json -InputObject $sorted -Compress
}

function Test-Completion([string]$Case,[string]$Receipt,[string]$Closed,[string]$Refusal,[string]$Fault=''){
    $inputStream=[IO.MemoryStream]::new()
    $outputStream=[IO.MemoryStream]::new()
    $cancel=[Threading.CancellationTokenSource]::new()
    $peer=$null
    try {
        $holder=[pscustomobject]@{ExitCode=0;Fault=$Fault;Cancel=$cancel;Waits=0}
        $holder | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
            param([int]$Milliseconds)
            $this.Waits++
            if($Milliseconds -ne 3500){throw 'unexpected exit deadline'}
            if($this.Fault -ceq 'cancel'){$this.Cancel.Cancel()}
            return $this.Fault -cne 'timeout'
        }
        $peer=@{
            input=$inputStream;output=$outputStream;cancel=$cancel;holder=$holder
            result=$false;closed=$false;payloadSha256=('a'*64)
            nonce=$valid.nonce;planSha256=$valid.planSha256;codePlanSha256=$valid.codePlanSha256
            codeFiles=$valid.codeFiles;statusChecks=$valid.statusChecks
        }
        if($Case -ceq 'control'){
            $reason=''
            try{Send-RetainedServiceMessage $peer @{kind='close'}}catch{$reason=$_.Exception.GetBaseException().Message}
            Assert-ImmuData ($reason -ceq 'Audit data fixture refused: service-peer-unregistered' -and
                $inputStream.Length -eq 0) 'unregistered frame must not reach the wire'
        }
        $registered=$peer.Clone()
        $registered.inputClosed=$false
        $peer.headerSha256='4'*64
        $registered.launch=@{planSha256=$peer.planSha256;header=$peer.headerSha256}
        $registered.exchange=@{stage='active';nonce=$peer.nonce;codePlanSha256=$peer.codePlanSha256;
            codeFiles=$peer.codeFiles;payloadSha256=$peer.payloadSha256;statusChecks=$peer.statusChecks}
        $script:RetainedServicePeers.Add($peer,$registered)
        foreach($json in $Receipt,$Closed){
            Send-IndependentFrame $outputStream ([Text.Encoding]::UTF8.GetBytes($json)) $cancel.Token
        }
        if($Fault -ceq 'trailing'){$outputStream.WriteByte(0)}
        $outputStream.Position=0
        $bytes=$payload
        if($Fault -ceq 'oversize'){$bytes=[byte[]]::new(184321)}
        $reply=$null
        $reason=''
        try {
            $reply=Complete-RetainedServiceUse $peer $bytes
        } catch {
            $cause=$_.Exception.GetBaseException()
            $reason=$cause.Message
            if($cause -is [OperationCanceledException]){$reason='cancelled'}
        }
        $sent=$inputStream.ToArray()
        if($Refusal){
            $expected="Audit data fixture refused: service-peer-$Refusal"
            if($Fault -ceq 'cancel'){$expected='cancelled'}
            Assert-ImmuData ($reason -ceq $expected -and $null -eq $reply -and -not $peer.closed) "$Case $reason"
            $script:refusals++
        } else {
            Assert-ImmuData ($reason -ceq '' -and $peer.closed -and $holder.Waits -eq 1 -and
                $reply.resultSha256 -ceq $valid.resultSha256) "control $reason"
            $wire=[IO.MemoryStream]::new($sent)
            try {
                $header=(Read-IndependentFrame $wire $cancel.Token) | ConvertFrom-Json -AsHashtable
                $body=Read-IndependentFrame $wire $cancel.Token
                $close=(Read-IndependentFrame $wire $cancel.Token) | ConvertFrom-Json -AsHashtable
                Assert-ImmuData ($header.kind -ceq 'result' -and $header.nonce -ceq $valid.nonce -and
                    $header.resultSha256 -ceq $valid.resultSha256 -and
                    $body -ceq [Text.Encoding]::UTF8.GetString($payload) -and
                    $close.kind -ceq 'close' -and $close.nonce -ceq $valid.nonce -and
                    $wire.Position -eq $wire.Length) 'control outbound frames'
            } finally {
                $wire.Dispose()
            }
        }
        $sentClose=$holder.Waits -ne 0 -or $Refusal -ceq 'closed'
        Assert-ImmuData ($registered.inputClosed -eq $sentClose -and
            [object]::ReferenceEquals($peer.input,$registered.input) -and
            $inputStream.CanWrite -ne $sentClose) "$Case registered EOF"
        if($Fault -ceq 'oversize'){
            Assert-ImmuData ($sent.Length -eq 0 -and -not $peer.result) 'oversize sent data'
            return
        }
        Assert-ImmuData ($peer.result -and $sent.Length -gt 0) "$Case result stage"
        if($Refusal -ceq 'result-receipt'){
            Assert-ImmuData ($peer.input -eq $inputStream -and $holder.Waits -eq 0) "$Case early close"
        }
        if($Fault -ceq 'cancel'){return}
        $position=$outputStream.Position
        $reason=''
        try {
            $null=Complete-RetainedServiceUse $peer $payload
        } catch {
            $reason=$_.Exception.GetBaseException().Message
        }
        Assert-ImmuData ($reason -ceq 'Audit data fixture refused: service-peer-result-stage' -and
            $inputStream.ToArray().Length -eq $sent.Length -and $outputStream.Position -eq $position) "$Case replay"
        $script:replays++
    } finally {
        if($null -ne $peer){$null=$script:RetainedServicePeers.Remove($peer)}
        $inputStream.Dispose()
        $outputStream.Dispose()
        $cancel.Dispose()
    }
}

$payload=[Text.Encoding]::UTF8.GetBytes(('x'*184320))
$valid=@{
    kind='receipt';nonce=('1'*64);planSha256=('2'*64);codePlanSha256=('3'*64)
    resultSha256=Get-ImmuDataHash $payload;codeFiles=1;statusChecks=3
    actualParentIdentityBound=$true;nativeResultAuthenticated=$false;executionAuthorized=$false;phase7Complete=$false
}
$closed=@{kind='closed';nonce=$valid.nonce;phase7Complete=$false}
$receiptJson=ConvertTo-FrameJson $valid
$closedJson=ConvertTo-FrameJson $closed
$script:refusals=0
$script:replays=0
Test-Completion 'control' $receiptJson $closedJson ''
foreach($stage in 'result-receipt','closed'){
    $fields=if($stage -ceq 'closed'){$closed}else{$valid}
    $cases=@{}
    foreach($key in $fields.Keys){
        $value=$fields[$key]
        $changed=$fields.Clone()
        $changed.Remove($key)
        $cases["missing $key"]=ConvertTo-FrameJson $changed
        if($value -is [bool]){$changed[$key]=-not $value}
        elseif($value -is [int]){$changed[$key]=$value+1}
        else{$changed[$key]=if($key -ceq 'kind'){'invalid'}else{'f'*64}}
        $cases["wrong $key"]=ConvertTo-FrameJson $changed
        if($value -is [bool] -or $value -is [int]){
            $changed[$key]=[string]$value
            $cases["string $key"]=ConvertTo-FrameJson $changed
            $changed[$key]=@($value)
            $cases["array $key"]=ConvertTo-FrameJson $changed
        }
    }
    $extra=$fields.Clone()
    $extra.extra=$false
    $cases.extra=ConvertTo-FrameJson $extra
    $original=ConvertTo-FrameJson $fields
    $cases.duplicate=$original.Replace('"kind":',('"kind":"'+$fields.kind+'","kind":'))
    $cases.casing=$original.Replace('"kind":','"Kind":')
    foreach($name in $cases.Keys){
        if($stage -ceq 'closed'){
            Test-Completion "$stage $name" $receiptJson $cases[$name] $stage
        } else {
            Test-Completion "$stage $name" $cases[$name] $closedJson $stage
        }
    }
}
Test-Completion 'trailing' $receiptJson $closedJson 'trailing-output' 'trailing'
Test-Completion 'timeout' $receiptJson $closedJson 'exit' 'timeout'
Test-Completion 'cancel' $receiptJson $closedJson 'cancelled' 'cancel'
Test-Completion 'oversize' $receiptJson $closedJson 'result-stage' 'oversize'
Assert-ImmuData ($script:refusals -eq 52 -and $script:replays -eq 51) 'frame case counts'
Write-Output 'RETAINED RECEIPT FRAMES PASS: 1 control, 52 refusals, 51 replay refusals, 184320 bytes.'
. (Join-Path $PSScriptRoot 'RetainedExchangeCases.ps1')
