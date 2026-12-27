#requires -Version 7.3
param([switch]$PassThru)
$ErrorActionPreference='Stop'

Set-StrictMode -Version Latest
. "$PSScriptRoot/NativePairExpiryServices.ps1"

# Use inert material for the contract tests.
class ExpiryTestKey {
    [string] ExportECPrivateKeyPem(){ return 'test-key' }
    [void] Dispose(){ $script:trace.Add('dispose') }
}
function New-ExpirySigningKey {
    $script:trace.Add('key')
    return [ExpiryTestKey]::new()
}
function New-ExpiryRandomBytes {
    $script:trace.Add('bytes')
    if($script:trace.FindAll({param($item) $item -eq 'bytes'}).Count -eq 1){return ,([byte[]](@(10)*32))}
    return ,([byte[]](@(11)*32))
}
function Assert-Pair([bool]$Condition,[string]$Category){
    if(!$Condition){throw "Native pair refused: $Category"}
}
function Check([bool]$Condition,[string]$Message){
    if(!$Condition){
        $script:stubFailure=$Message
        throw "$script:caseName - $Message"
    }
}
function Reset-Case([string]$Name){
    $script:caseName=$Name
    $script:stubFailure=$null
    $script:trace=[Collections.Generic.List[string]]::new()
    $script:packet=$null
    $script:captured=$null
    $script:db=@{Role='postgres';Session='fixture';Id='parent';Audit=$null}
    $script:audit=@{Role='audit';Session='fixture';Id='child';Side=$script:db}
    $script:context=@{Stores=@($script:db,$script:audit);Fixture='fixture';ImageName='image';ImageId='image'}
}
function Read-PairStore($State,$Store,[string]$Kind){
    $expected=if($Kind -ceq 'audit'){$script:audit}else{$script:db}
    Check ([object]::ReferenceEquals($State,$script:context) -and [object]::ReferenceEquals($Store,$expected)) 'store identity'
    $script:trace.Add($Kind)
    if($script:caseName -ceq "lost-$Kind" -or ($script:caseName -ceq 'lost-after-hash' -and $script:trace.Contains('hash'))){
        throw 'lost custody'
    }
}
function New-PilotDisposableTlsMaterial([switch]$IncludeClient){
    Check $IncludeClient 'client TLS flag'
    $script:trace.Add('tls')
    if($script:caseName -eq 'tls-error'){throw 'stub failure'}
    return 'test-tls'
}
function Initialize-PairPostgres($State,$Side,[switch]$Expiry){
    Check $Expiry.IsPresent 'unbounded postgres'
    $script:trace.Add('init-db')
    $script:captured=$Side.Secrets
    Check ($State.Tls -ceq 'test-tls' -and $State.SigningPem -ceq 'test-key' -and
        $Side.Secrets.database -ceq ('0a'*32) -and $Side.Secrets.admin -ceq ('0b'*32)) 'material'
    if($script:caseName -eq 'db-error'){throw 'stub failure'}
}
function Pair-Sql($State,$Side,$Database,$Text){
    $script:trace.Add('sql')
    Check ($Database -ceq 'fleetory' -and $Text -ceq 'SELECT 1;') 'SQL'
    $reply=@{ExitCode=0;Stdout="1`n";Stderr=''}
    switch($script:caseName){
        'sql-exit' {$reply.ExitCode=1}
        'sql-output' {$reply.Stdout='0'}
        'sql-stderr' {$reply.Stderr='warning'}
    }
    return $reply
}
function Initialize-PairAudit($State,$Side,[switch]$HealthOnly,[switch]$Expiry){
    Check $Expiry.IsPresent 'unbounded audit'
    $script:trace.Add('health')
    Check ($HealthOnly -and [object]::ReferenceEquals($Side.Audit,$script:audit)) 'health-only audit'
    if($script:caseName -eq 'health-error'){throw 'stub failure'}
}
function Invoke-Docker([string[]]$Arguments,[byte[]]$InputBytes,[int]$TimeoutSeconds){
    Check ($TimeoutSeconds -eq 5) 'timeout'
    $reply=@{ExitCode=0;Stdout='';Stderr=''}
    $path='/run/fleetory-native/expiry.json'
    switch($Arguments[1] + $Arguments[2]){
        'childsha256sum' {
            $script:trace.Add('hash')
            Check (($Arguments -join '|') -ceq 'exec|child|sha256sum|/tool/ServerBackendProbe.dll') 'hash command'
            $reply.Stdout="$script:probe  /tool/ServerBackendProbe.dll`n"
            if($script:caseName -eq 'wrong-hash'){$reply.Stdout=('b'*64)+'  /tool/ServerBackendProbe.dll'}
            if($script:caseName -eq 'hash-stderr'){$reply.Stderr='warning'}
        }
        '-ichild' {
            $script:trace.Add('write')
            $script:packet=$InputBytes
            Check (($Arguments -join '|') -ceq ('exec|-i|child|/bin/sh|-c|umask 077; set -C; cat > "$1"|fixture|'+$path)) 'fixed writer'
            Check ([Text.Encoding]::ASCII.GetString($InputBytes) -ceq ('{"database":"'+('0a'*32)+'"}')) 'packet body'
            if($script:caseName -eq 'write-error'){$reply.ExitCode=1}
            if($script:caseName -eq 'write-output'){$reply.Stdout='unexpected'}
        }
        'childstat' {
            $script:trace.Add('stat')
            Check (($Arguments -join '|') -ceq ('exec|child|stat|-c|%a:%u:%h:%s|'+$path)) 'stat command'
            $reply.Stdout='600:3322:1:79'
            switch($script:caseName){
                'mode' {$reply.Stdout='644:3322:1:79'}
                'owner' {$reply.Stdout='600:0:1:79'}
                'links' {$reply.Stdout='600:3322:2:79'}
                'length' {$reply.Stdout='600:3322:1:78'}
            }
        }
        default {throw 'Unexpected stub command'}
    }
    return $reply
}

function Check-Trace([string]$Expected){
    if($script:stubFailure){throw "$script:caseName - $script:stubFailure"}
    Check (($script:trace -join ',') -ceq $Expected) 'call order'
    if($null -ne $script:packet){
        Check (@($script:packet | Where-Object {$_ -ne 0}).Count -eq 0) 'packet not cleared'
    }
}
function Check-Refusal([scriptblock]$Action,[string]$Expected){
    try{ $null=& $Action }
    catch{
        Check ($_.Exception.GetBaseException().Message -ceq $Expected) 'wrong refusal'
        return
    }
    throw "$script:caseName - expected refusal"
}
$probe='a'*64
$start={Start-ExpiryServices $script:context $script:probe}
$preflight='postgres,audit,hash,postgres,audit'
$init="$preflight,tls,key,dispose,bytes,bytes,init-db"
$writer='postgres,audit,write,audit,stat'
$complete="$init,sql,$writer,health"
$cases=0
foreach($name in 'wrong-hash','hash-stderr','lost-postgres','lost-audit','lost-after-hash','bad-input','foreign-side','wrong-role','foreign-session','image','replay'){
    Reset-Case $name
    $expected='Native pair refused: expiry-pair'
    $calls=''
    switch($name){
        'bad-input' {$start={Start-ExpiryServices $script:context 'bad'};$expected='Native pair refused: expiry-context'}
        'image' {$context.ImageId='other';$expected='Native pair refused: expiry-context'}
        'foreign-side' {$audit.Side=$db.Clone()}
        'wrong-role' {$db.Role='source'}
        'foreign-session' {$audit.Session='different'}
        'replay' {$context.ProbeHash=$probe}
        'lost-postgres' {$calls='postgres';$expected='lost custody'}
        'lost-audit' {$calls='postgres,audit';$expected='lost custody'}
        'lost-after-hash' {$calls='postgres,audit,hash,postgres';$expected='lost custody'}
        default {$calls='postgres,audit,hash';$expected='Native pair refused: expiry-probe'}
    }
    Check-Refusal $start $expected
    Check-Trace $calls
    Check (!$db.ContainsKey('Secrets') -and $null -eq $db.Audit -and !$context.ContainsKey('Tls')) 'preflight mutation'
    $start={Start-ExpiryServices $script:context $script:probe}
    $cases++
}
foreach($name in 'success','tls-error','db-error','sql-exit','sql-output','sql-stderr','write-error','mode','health-error'){
    Reset-Case $name
    if($name -eq 'success'){
        Check (@(& $start).Count -eq 0) 'unexpected output'
        Check-Refusal $start 'Native pair refused: expiry-pair'
    }else{
        Check-Refusal $start 'Native pair refused: expiry-service-startup'
    }
    $calls=switch($name){
        'tls-error' {"$preflight,tls"}
        'db-error' {$init}
        'write-error' {"$init,sql,postgres,audit,write"}
        'mode' {"$init,sql,$writer"}
        {$_ -like 'sql-*'} {"$init,sql"}
        default {$complete}
    }
    Check-Trace $calls
    Check (!$db.ContainsKey('Secrets') -and !$context.ContainsKey('Tls') -and !$context.ContainsKey('SigningPem')) 'material retained'
    if($null -ne $captured){Check ($captured.Count -eq 0) 'referenced material retained'}
    $cases++
}
foreach($name in 'success','mode','owner','links','length','write-error','write-output','uppercase','short','newline'){
    Reset-Case $name
    $db.Audit=$audit
    $db.Secrets=@{database=('0a'*32);admin='sentinel'}
    $action={Write-ExpiryDatabasePacket $script:context}
    $calls=$writer
    $expected='expiry-permissions'
    switch($name){
        'uppercase' {$db.Secrets.database='A'*64}
        'short' {$db.Secrets.database='a'*63}
        'newline' {$db.Secrets.database+="`n"}
        {$_ -like 'write-*'} {$calls='postgres,audit,write';$expected='expiry-write'}
    }
    if($name -in 'uppercase','short','newline'){$calls='';$expected='expiry-database'}
    if($name -eq 'success'){& $action}else{Check-Refusal $action "Native pair refused: $expected"}
    Check-Trace $calls
    $cases++
}
if($PassThru){[pscustomobject]@{Cases=$cases;Passed=$true}}else{Write-Host "Expiry services tests passed ($cases cases)"}
