# Dot-sourced by RetainedReceiptFrames.Tests.ps1. Real frame reader and
# registration, synthetic peers and streams. No child or service artifacts.
function Get-MalformedServiceFrames([string]$Kind,[string]$Canonical){
    $cases=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $doc=[Text.Json.JsonDocument]::Parse($Canonical)
    try{
        $root=$doc.RootElement
        $cases.Add("$Kind-space",$Canonical+' ')
        $cases.Add("$Kind-escaped-name",$Canonical.Replace('"kind":','"\u006bind":'))
        $objects=@{$Kind=$root}
        if($Kind -cin 'bound','payload'){$objects["$Kind-consumer"]=$root.GetProperty('consumer')}
        if($Kind -ceq 'bound'){
            $owner=$root.GetProperty('owner')
            $consumer=$root.GetProperty('consumer')
            $objects["$Kind-owner"]=$owner
            $cases.Add('bound-roles-swapped',$Canonical.Replace(
                '"consumer":'+$consumer.GetRawText(),'"consumer":'+$owner.GetRawText()).Replace(
                '"owner":'+$owner.GetRawText(),'"owner":'+$consumer.GetRawText()))
        }
        foreach($scope in $objects.Keys){
            $node=$objects[$scope]
            $raw=$node.GetRawText()
            $fields=@($node.EnumerateObject())
            $cases.Add("$scope-extra",$Canonical.Replace($raw,$raw.Substring(0,$raw.Length-1)+',"zExtra":0}'))
            for($i=0;$i -lt $fields.Count;$i++){
                $field=$fields[$i]
                $name=$field.Name
                $key="$scope-$name"
                $value=$field.Value.GetRawText()
                $pair='"'+$name+'":'+$value
                $remove=if($i -eq 0){$pair+','}else{','+$pair}
                $cases.Add("$key-missing",$Canonical.Replace($raw,$raw.Replace($remove,'')))
                $cases.Add("$key-duplicate",$Canonical.Replace($raw,$raw.Replace($pair,$pair+','+$pair)))
                $cases.Add("$key-case",$Canonical.Replace($raw,$raw.Replace($pair,'"'+$name.ToUpperInvariant()+'":'+$value)))
                $variants=@{null='null';array='['+$value+']'}
                switch($field.Value.ValueKind){
                    'Number' {
                        $variants.quoted='"'+$value+'"'
                        $variants.boolean='true'
                        $variants.decimal=$value+'.0'
                        $variants.exponent=$value+'e0'
                        $variants.wrong=([long]$value+1).ToString([Globalization.CultureInfo]::InvariantCulture)
                        $variants.zero='0'
                        $variants.negative='-1'
                    }
                    'String' {
                        $variants.number='1'
                        $variants.wrong=$value.Substring(0,$value.Length-1)+'-wrong"'
                        if($name.EndsWith('Sha256',[StringComparison]::Ordinal) -or $name -ceq 'nonce'){
                            $first=if($value[1] -ceq '0'){'1'}else{'0'}
                            $variants.wrong='"'+$first+$value.Substring(2)
                        }
                    }
                    'Object' {$variants.string='"identity"'}
                }
                if($Kind -ceq 'payload' -and $name -cin 'payloadBytes','payloadSha256'){
                    # A different valid length or digest requires the body to disprove it.
                    $variants.Remove('wrong')
                    if($name -ceq 'payloadBytes'){$variants.tooLarge='25165825'}
                    else{$variants.invalid='"'+('z'*64)+'"'}
                }
                foreach($mutation in $variants.Keys){
                    $replacement='"'+$name+'":'+$variants[$mutation]
                    $cases.Add("$key-$mutation",$Canonical.Replace($raw,$raw.Replace($pair,$replacement)))
                }
            }
        }
    }finally{$doc.Dispose()}
    return $cases
}

function Invoke-ExchangeCase([string]$Kind,[string]$Wire,[string]$Reason,[string]$Fault=''){
    $requests=[IO.MemoryStream]::new()
    $responses=[IO.MemoryStream]::new()
    $cancel=[Threading.CancellationTokenSource]::new()
    $work=[Threading.CancellationTokenSource]::new()
    $peer=$null
    try{
        $peer=@{input=$requests;output=$responses;cancel=$cancel;holder=[object]::new();result=$false;closed=$false;
            nonce=$bound.nonce;planSha256=$null;headerSha256=$bound.headerSha256;codePlanSha256=$bound.codePlanSha256;
            codeFiles=$bound.codeFiles;payloadSha256=$null;statusChecks=0}
        $slot=$peer.Clone()
        $slot.inputClosed=$false
        $slot.launch=@{sent=$true;planSha256=$bound.planSha256;header=$bound.headerSha256}
        $slot.exchange=@{stage='starting';nonce=$bound.nonce;consumer=$bound.consumer;codePlanSha256=$bound.codePlanSha256;
            codeFiles=$bound.codeFiles;payloadSha256=$null;statusChecks=0}
        $script:RetainedServicePeers.Add($peer,$slot)
        foreach($stage in 'bound','payload','body','live'){
            $json=if($Kind -ceq $stage){$Wire}else{$frames[$stage]}
            Send-IndependentFrame $responses ([Text.Encoding]::UTF8.GetBytes($json)) $cancel.Token
            if($stage -ceq $Kind){$end=$responses.Position}
        }
        $responses.Position=0
        $failure=''
        try{
            Confirm-RetainedServiceBinding $peer $bound.owner
            if($Fault -ceq 'context'){$peer.nonce='different'}
            $report=Receive-RetainedServicePayload $peer
            if($Fault -ceq 'cancel'){$work.Cancel()}
            if($Fault -ceq 'counter'){$peer.statusChecks=255}
            Confirm-RetainedServiceUseLive $peer $work.Token
        }catch{
            $cause=$_.Exception.GetBaseException()
            $failure=if($cause -is [OperationCanceledException]){'cancelled'}else{$cause.Message}
        }
        if(-not $Reason){
            Assert-ImmuData ($failure -ceq '' -and $report.generated -and $peer.statusChecks -eq 1 -and
                $slot.exchange.stage -ceq 'active' -and $responses.Position -eq $responses.Length) "exchange-control-$failure"
            return
        }
        $expectedCount=if($Fault -ceq 'counter'){255}else{0}
        $expected=if($Reason -ceq 'cancelled'){$Reason}else{'Audit data fixture refused: service-peer-'+$Reason}
        Assert-ImmuData ($failure -ceq $expected -and $responses.Position -eq $end -and $peer.statusChecks -eq $expectedCount) "exchange-refusal-$Kind-$Reason-$failure"
        $length=$requests.Length
        if($Kind -ceq 'bound'){Assert-ImmuData ($length -eq 0) 'exchange-no-capture'}
        if($Fault -cin 'counter','context'){return}
        foreach($retry in @({Confirm-RetainedServiceBinding $peer $bound.owner},{Receive-RetainedServicePayload $peer},
            {Confirm-RetainedServiceUseLive $peer $cancel.Token},{Complete-RetainedServiceUse $peer $payload})){
            try{$null=& $retry;throw 'Unexpected replay success.'}
            catch{if($_.Exception.Message -cnotmatch '^Audit data fixture refused: service-peer-(binding-stage|exchange|generated-bound-plan|capture-replay|live-stage|result-stage)$'){throw}}
            Assert-ImmuData ($requests.Length -eq $length -and $responses.Position -eq $end) 'exchange-retry-io'
            $script:blocked++
        }
    }finally{
        if($null -ne $peer){$null=$script:RetainedServicePeers.Remove($peer)}
        $work.Dispose()
        $cancel.Dispose()
        $requests.Dispose()
        $responses.Dispose()
    }
}
$consumer=[ordered]@{birthKind='linux-proc-start-ticks';birthToken='12345';executableSha256='a'*64;pid=123}
$owner=[ordered]@{birthKind='linux-proc-start-ticks';birthToken='45678';executableSha256='b'*64;pid=456}
$bound=[ordered]@{codeFiles=88;codePlanSha256='c'*64;consumer=$consumer;headerSha256='d'*64;kind='bound';
    nonce='743472d7-168b-4e51-9b25-2c2d62f303c9';owner=$owner;planSha256='e'*64}
$frames=@{body='{"generated":true}'}
$payload=[Text.Encoding]::UTF8.GetBytes($frames.body)
$digest=Get-ImmuDataHash $payload
$envelope=[ordered]@{consumer=$consumer;kind='payload';nonce=$bound.nonce;payloadBytes=$payload.Length;
    payloadSha256=$digest;planSha256=$bound.planSha256}
$live=[ordered]@{kind='live';nonce=$bound.nonce;payloadSha256=$digest;sequence=1}
$frames.bound=$bound|ConvertTo-Json -Compress
$frames.payload=$envelope|ConvertTo-Json -Compress
$frames.live=$live|ConvertTo-Json -Compress
$script:blocked=0
Invoke-ExchangeCase 'bound' $frames.bound ''
$caseCounts=[ordered]@{}
foreach($kind in 'bound','payload','live'){
    $mutations=Get-MalformedServiceFrames $kind $frames[$kind]
    $caseCounts[$kind]=$mutations.Count
    $label=if($kind -ceq 'live'){'live-reply'}else{$kind}
    foreach($record in $mutations.GetEnumerator()){
        Assert-ImmuData ($record.Value -cne $frames[$kind]) "unchanged-$($record.Key)"
        Invoke-ExchangeCase $kind $record.Value $label
    }
}
Invoke-ExchangeCase 'body' '{"generated":true} ' 'payload-pin'
Invoke-ExchangeCase 'body' '{"generated":null}' 'payload-pin'
Invoke-ExchangeCase 'bound' $frames.bound 'exchange' 'context'
Invoke-ExchangeCase 'body' $frames.body 'exchange' 'counter'
Invoke-ExchangeCase 'body' $frames.body 'cancelled' 'cancel'
Assert-ImmuData ($caseCounts.bound -eq 131 -and $caseCounts.payload -eq 83 -and $caseCounts.live -eq 36 -and
    $script:blocked -eq 1012) 'exchange-case-counts'
Write-Output "RETAINED EXCHANGE PASS $($caseCounts.bound) bound, $($caseCounts.payload) payload, $($caseCounts.live) live, 2 body, 2 context and 1 cancellation refusal, $script:blocked blocked retries."
