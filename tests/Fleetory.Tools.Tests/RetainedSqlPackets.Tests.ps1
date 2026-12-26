#requires -Version 7.3
param([Parameter(Mandatory)][string]$Python)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'historical/RetainedInFlightSql.ps1')
. (Join-Path $pilot 'historical/RetainedInFlightRestore.ps1')

function Test-Packet([string]$Database,[string]$Purpose,[byte[]]$Body,[string]$Reason='',$Policy=$full){
    $vector=@('exec','-i','-e','PGCLIENTENCODING=UTF8',$binding.postgres,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d',$Database)
    Assert-RetainedObservedWorkArguments $vector -ExpectedRole postgres -ExpectedIdentifier $binding.postgres -Dispatch $binding -TimeoutSeconds 15 -InputBytes $Body
    $message=''
    try{Assert-RetainedSqlPacket $vector $Body $Purpose $Policy}
    catch{$message=$_.Exception.GetBaseException().Message}
    if($Reason){
        if($message -cne ('Audit data fixture refused: observed-client-sql-'+$Reason)){throw "Wrong SQL refusal for $Purpose"}
        $script:refused++
    }else{
        if($message){throw "Rejected control $Purpose"}
        $script:allowed++
    }
}
function Test-Text([string]$Name,[string]$Text,[string]$Db='postgres'){
    $bytes=[Text.Encoding]::UTF8.GetBytes($Text)
    Test-Packet $Db $Name $bytes
    Test-Packet $Db $Name ($bytes+[byte]10) packet
    Test-Packet $Db $Name $bytes packet $drift
}
$script:allowed=$script:refused=0
$binding=New-RetainedDispatchBinding ('a'*64) '' ([Guid]::NewGuid().ToString('D')) ([Guid]::NewGuid().ToString('D'))
function New-Values([string]$A,[string]$B){
    $d=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $d.Add('credential:postgres/fleetory_server',$A*64)
    $d.Add('credential:postgres/fleetory_signer',$B*64)
    return [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($d)
}
$full=New-RetainedSqlPolicy $binding.Coordinator inflight-restore-exit (New-Values a b)
$drift=New-RetainedSqlPolicy $binding.Capture inflight-restore-exit (New-Values b a)
$basic=New-RetainedSqlPolicy $binding.Coordinator complete $null
Test-Text password-fleetory_server ("ALTER ROLE fleetory_server PASSWORD '"+('a'*64)+"';")
Test-Text password-fleetory_signer ("ALTER ROLE fleetory_signer PASSWORD '"+('b'*64)+"';")
Test-Text restore-check (Get-RetainedLockCheck $binding.Coordinator) fleetory
foreach($kind in 'password-fleetory_server','password-fleetory_signer','restore-check','scram'){
    Test-Packet postgres $kind ([byte[]](1)) purpose $basic
}
$roles=''
foreach($role in 'fleetory_migrator NOLOGIN','fleetory_server LOGIN','fleetory_signer_owner NOLOGIN','fleetory_signer LOGIN'){
    $roles+='CREATE ROLE '+$role+' NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;'
}
$fixed=@{
    roles=$roles
    scram='SELECT count(*)=2 AND bool_and(rolpassword LIKE ''SCRAM-SHA-256$%'') FROM pg_authid WHERE rolname IN (''fleetory_server'',''fleetory_signer'');'
    'create-fleetory'='CREATE DATABASE fleetory OWNER fleetory_migrator;REVOKE ALL ON DATABASE fleetory FROM PUBLIC;GRANT CONNECT ON DATABASE fleetory TO fleetory_server;'
    'create-fleetory_signer'='CREATE DATABASE fleetory_signer OWNER fleetory_signer_owner;REVOKE ALL ON DATABASE fleetory_signer FROM PUBLIC;GRANT CONNECT ON DATABASE fleetory_signer TO fleetory_signer;'
}
foreach($k in $fixed.Keys){
    $bytes=[Text.Encoding]::ASCII.GetBytes($fixed[$k])
    Test-Packet postgres $k $bytes
    Test-Packet fleetory $k $bytes packet
    Test-Packet postgres $k.ToUpperInvariant() $bytes purpose
    $bytes[0]=0
    Test-Packet postgres $k $bytes packet
}
# The inventory producer must preserve bytes even if decoded stdout is unusable.
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $pilot 'historical/RetainedPostgresTarget.ps1'),[ref]$null,[ref]$errors)
$fn=@($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Read-RetainedInventory'
},$true))
if($errors.Count -or $fn.Count -ne 1){throw 'Inventory wrapper missing'}
. ([scriptblock]::Create($fn[0].Extent.Text))
function Test-Transfer([string]$Db,[byte[]]$Source){
    function Invoke-NativeBytes {
        return @{ExitCode=0;Stderr='';Stdout='changed text';StdoutBytes=$Source}
    }
    function Pg-Sql([string]$Database,[string]$Purpose,[byte[]]$InventoryPacket){
        if($Db -cne $Database -or $Purpose -cne ('inventory-'+$Db) -or -not [object]::ReferenceEquals($Source,$InventoryPacket)){
            throw 'Wrong inventory delivery'
        }
        throw [OperationCanceledException]::new('Generated transfer boundary')
    }
    try{$null=Read-RetainedInventory $Db}
    catch [OperationCanceledException]{
        if($_.Exception.Message -cne 'Generated transfer boundary'){throw}
        return
    }
    throw 'Inventory transfer skipped'
}
$worker=Join-Path $pilot 'historical/retained_source_bootstrap.py'
foreach($db in 'fleetory','fleetory_signer'){
    $result=Invoke-NativeBytes $Python @('-I','-S','-B',$worker,'inventory','sql','--database',$db) -TimeoutSeconds 10
    if($result.ExitCode -ne 0 -or $result.StderrBytes.Length){throw 'Inventory generator failed'}
    $bytes=$result.StdoutBytes
    Test-Transfer $db $bytes
    $other=if($db -ceq 'fleetory'){'fleetory_signer'}else{'fleetory'}
    $kind='inventory-'+$db
    Test-Packet $db $kind $bytes
    Test-Packet $db '' $bytes purpose
    Test-Packet $db ($kind+[char]0) $bytes purpose
    Test-Packet $other $kind $bytes packet
    Test-Packet postgres $kind $bytes packet
    Test-Packet $db ('inventory-'+$other) $bytes packet
    Test-Packet $db $kind ($bytes[0..($bytes.Length-2)]) packet
    $text=[Text.Encoding]::UTF8.GetString($bytes)
    $opposite=if($IsWindows){$text.Replace("`r`n","`n")}else{$text.Replace("`n","`r`n")}
    Test-Packet $db $kind ([Text.Encoding]::UTF8.GetBytes($opposite)) packet
    $changed=$bytes.Clone()
    $changed[[int]($bytes.Length/2)]=0
    Test-Packet $db $kind $changed packet
    Test-Packet $db $kind ([byte[]]::new(50248)) purpose
}
$failed=$false
try{Assert-RetainedSqlPacket @('exec',$binding.postgres,'pg_isready','-q','-U','postgres') $null roles $full}
catch{$failed=$_.Exception.Message -ceq 'Audit data fixture refused: observed-client-sql-extra-purpose'}
if(-not $failed -or $script:allowed -ne 9 -or $script:refused -ne 40){throw "Unexpected controls $script:allowed or refusals $script:refused"}
Write-Output 'RETAINED SQL PACKETS PASS: 9 controls, 41 refusals, 2 generated inventories.'
