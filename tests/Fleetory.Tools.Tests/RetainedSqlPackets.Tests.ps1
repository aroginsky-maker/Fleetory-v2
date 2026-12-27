#requires -Version 7.3
param([Parameter(Mandatory)][string]$Python)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repository=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$pilot=Join-Path $repository 'eng/pilot'
. (Join-Path $pilot 'PilotNativeExecutableLease.ps1')
. (Join-Path $PSScriptRoot 'PilotNativeProcess.ps1')
. (Join-Path $pilot 'ProviderRecoveryPolicy.ps1')
. (Join-Path $pilot 'HistoricalAuditInputPins.ps1')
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
if($errors.Count){throw 'Inventory wrapper parse failure.'}
foreach($name in 'Confirm-RetainedDataTool','Invoke-RetainedDataTool','Read-RetainedInventory'){
    $fn=@($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    },$true))
    if($fn.Count -ne 1){throw 'Expected one inventory helper.'}
    . ([scriptblock]::Create($fn[0].Extent.Text))
}
function Assert-DisposedTransfer($Transfer){
    if($Transfer.Lease -isnot [Fleetory.Pilot.NativeExecutableLease]){throw 'Missing inventory lease.'}
    try{$Transfer.Lease.RequireOpen()}
    catch [InvalidOperationException]{
        if($_.Exception.GetBaseException().Message -cne 'Native executable lease refused.'){throw}
        return
    }
    throw 'Inventory lease still open.'
}
function Test-Transfer([string]$Db,[byte[]]$Source,[switch]$RejectObserver,[switch]$WrongPin){
    $transfer=@{Lease=$null}
    if($WrongPin){$comparisonPythonHash='0'*64}
    function Invoke-NativeBytes($Executable,$Arguments,$InputBytes,$TimeoutSeconds,[switch]$ObserveBeforeInput,$ObserveProcess,
        [switch]$DirectPython,$ExecutableLease,[switch]$DockerClientEnvironment,[switch]$ClassicDockerEnvironment){
        if($WrongPin -or $null -ne $transfer.Lease -or -not $DirectPython -or $DockerClientEnvironment -or
           $ClassicDockerEnvironment -or $ExecutableLease -isnot [Fleetory.Pilot.NativeExecutableLease]){
            throw 'Unexpected inventory launch profile.'
        }
        $transfer.Lease=$ExecutableLease
        $ExecutableLease.ValidateRequest($comparisonPython)
        if($ExecutableLease.Describe().Item2 -cne $comparisonPythonHash){throw 'Unexpected inventory pin.'}
        if($Executable -cne $comparisonPython -or $TimeoutSeconds -ne 10 -or $null -ne $InputBytes -or
           -not $ObserveBeforeInput -or $ObserveProcess -isnot [scriptblock] -or $Arguments.Count -ne 11 -or
           ($Arguments[0..3] -join ' ') -cne '-I -S -B -c' -or
           ($Arguments[7..10] -join ' ') -cne ('inventory sql --database '+$Db)){throw 'Unexpected inventory launch.'}
        if($RejectObserver){$peer.expiredLiveCleanup=$true}
        try{& $ObserveProcess}
        finally{if($RejectObserver){$peer.expiredLiveCleanup=$false}}
        if($RejectObserver){throw 'Observer accepted expired work.'}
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
        if($RejectObserver -or $WrongPin -or $_.Exception.Message -cne 'Generated transfer boundary'){throw}
        Assert-DisposedTransfer $transfer
        return
    }
    catch{
        $reason=$_.Exception.GetBaseException().Message
        if($WrongPin -and $null -eq $transfer.Lease -and $reason -ceq 'Native executable lease refused.'){return}
        if($RejectObserver -and $reason -ceq 'Audit data fixture refused: direct-work-window'){
            Assert-DisposedTransfer $transfer
            return
        }
        throw
    }
    throw 'Inventory transfer skipped'
}
# The generated standalone profile needs no service peer or Docker access.
$comparisonPython=Resolve-FixturePython $Python
$comparisonPythonHash=(Get-FileHash -LiteralPath $comparisonPython -Algorithm SHA256).Hash.ToLowerInvariant()
$directPins=Get-StandaloneDirectPins $repository (Get-HistoricalComparisonPins $repository)
$admitted=$false
$externalController=$null
$clock=[Diagnostics.Stopwatch]::StartNew()
$self=[Diagnostics.Process]::GetCurrentProcess()
$cancel=[Threading.CancellationTokenSource]::new()
$peer=@{holder=$self;cancel=$cancel;workAdmitted=$true;workRequests=1;expiredLiveCleanup=$false;workStatusRequests=17}
try{
    Test-Transfer 'fleetory' $null -WrongPin
    Test-Transfer 'fleetory' $null -RejectObserver
    foreach($db in 'fleetory','fleetory_signer'){
        $result=Invoke-RetainedDataTool 'inventory' @('sql','--database',$db)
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
    if($peer.workStatusRequests -ne 17 -or $peer.workRequests -ne 1){throw 'Inventory consumed coordinator frames.'}
    $peer.expiredLiveCleanup=$true
    $failure=''
    try{$null=Read-RetainedInventory 'fleetory'}catch{$failure=$_.Exception.GetBaseException().Message}
    if($failure -cne 'Audit data fixture refused: direct-work-window'){throw 'Expired inventory accepted.'}
}finally{
    $clock.Stop()
    $cancel.Dispose()
    $self.Dispose()
}
& (Join-Path $PSScriptRoot 'RetainedDirectPython.Tests.ps1') -Python $comparisonPython
& (Join-Path $PSScriptRoot 'HistoricalCoordinatorClose.Tests.ps1')
& (Join-Path $PSScriptRoot 'HistoricalCoordinatorLease.Tests.ps1') -Python $comparisonPython
Write-Output 'RETAINED DIRECT LEASE PASS: 2 disposed transfers, wrong pin and observer refusal.'
Write-Output 'RETAINED INVENTORY BRIDGE PASS: 2 pinned launches, byte identity, no status frames, expired work refused.'
$failed=$false
try{Assert-RetainedSqlPacket @('exec',$binding.postgres,'pg_isready','-q','-U','postgres') $null roles $full}
catch{$failed=$_.Exception.Message -ceq 'Audit data fixture refused: observed-client-sql-extra-purpose'}
if(-not $failed -or $script:allowed -ne 9 -or $script:refused -ne 40){throw "Unexpected controls $script:allowed or refusals $script:refused"}
Write-Output 'RETAINED SQL PACKETS PASS: 9 controls, 41 refusals, 2 generated inventories.'
