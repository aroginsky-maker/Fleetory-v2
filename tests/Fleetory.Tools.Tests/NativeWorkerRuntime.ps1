#requires -Version 7.3
# Shared generated-only worker lifecycle; caller's Invoke-Docker is local and bounded.
function Publish-NativeProbe([string]$Repository,[string]$Project,[string]$Directory){
    Assert-NativeSigner ($Project -cin @('SignerBackendProbe','SignerJournalProbe','ServerBackendProbe')) 'probe-project'
    $null=Get-ProviderOrdinaryItem $Directory
    $published=Join-Path $Directory 'publish'
    $result=Invoke-NativeBytes 'dotnet' @('publish',(Join-Path $Repository ('eng/'+$Project+'/'+$Project+'.csproj')),
        '-c','Release','--no-restore','--disable-build-servers','-p:UseAppHost=false','-o',$published) -TimeoutSeconds 120
    Assert-NativeSigner ($result.ExitCode -eq 0) 'probe-publish'
    $files=@(Get-ChildItem -LiteralPath $published -File -Recurse)
    Assert-NativeSigner ($files.Count -gt 0 -and $files.Count -le 128 -and
        (Test-Path -LiteralPath (Join-Path $published ($Project+'.dll')))) 'probe-payload'
    foreach($file in $files){$null=Get-ProviderOrdinaryItem $file.FullName;Assert-NativeSigner ($file.Extension -cin @('.dll','.json','.pdb') -and $file.Length -le 33554432) 'probe-payload-file'}
    return $published
}
function New-NativeWorkerPayload([string]$Repository,[ValidateSet('server','journal','signer')][string]$Component,[string]$Session){
    Assert-NativeSigner ($Session -cmatch '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' -and
        $Session -cne [Guid]::Empty.ToString('D') -and [IO.Path]::IsPathFullyQualified($Repository)) 'payload-session'
    $parent=Join-Path $Repository 'artifacts'
    $null=[IO.Directory]::CreateDirectory($parent)
    $ordinary=Get-ProviderOrdinaryItem $parent
    Assert-NativeSigner ($ordinary.PSIsContainer -and $ordinary.FullName -ceq $parent) 'payload-parent'
    $path=Join-Path $parent "native-$Component-$Session"
    [Fleetory.Pilot.ExclusiveAuditDirectory]::Create($path)
    return $path
}

$script:nativeWorkerClaims=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()

function New-NativeWorkerContext([string]$Session,[string]$ProviderId,[string]$Directory,$Image){
    $context=@{Role='worker';Id=$null;Name=('fleetory-native-signer-'+$Session.Replace('-',''));Session=$Session;ProviderId=$ProviderId;
        Directory=$Directory;ImageId=[string]$Image.Id;Environment=@($Image.Config.Env);Started=$null;RunClaimed=$false}
    $intent=[System.Collections.Generic.Dictionary[string,object]]::new()
    foreach($key in 'Name','Session','ProviderId','Directory','ImageId'){
        $intent.Add($key,$context[$key])
    }
    $intent.Add('Environment',[Array]::AsReadOnly([string[]]$context.Environment))
    $script:nativeWorkerClaims.Add($context,@{
        Intent=[System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($intent)
        Attempted=$false;CheckingName=$false;Started=$null
        Owner=@{Fixture=$Session;ImageName=$script:nativeSignerImage;ImageId=$context.ImageId;LifetimeSeconds=3300;Stores=@($context)}
    })
    return $context
}

function Get-NativeWorkerClaim($Context){
    $claim=$null
    Assert-NativeSigner ($script:nativeWorkerClaims.TryGetValue($Context,[ref]$claim)) 'worker-context'
    Assert-NativeSigner (-not $claim.CheckingName) 'worker-checking-name'
    $intent=$claim.Intent
    foreach($key in 'Name','Session','ProviderId','Directory','ImageId'){
        Assert-NativeSigner ([string]::Equals($intent[$key],$Context[$key],[StringComparison]::Ordinal) -and
            $Context[$key] -is [string]) 'worker-intent'
    }
    Assert-NativeSigner ($Context.Environment -is [array] -and
        $Context.Environment.Length -eq $intent.Environment.Count -and
        [object]::Equals($Context.Started,$claim.Started) -and
        [object]::Equals($Context.RunClaimed,($null -ne $claim.Started)) -and
        $Context.Role -ceq 'worker') 'worker-claim'
    if($null -eq $claim.Started){
        Assert-NativeSigner ($null -eq $Context.Id) 'worker-fresh'
    }else{
        Assert-NativeSigner ($null -ne $Context.Id) 'worker-reply'
        $id=[Fleetory.Pilot.AuditContainerCustody]::Id($claim.Owner,$Context,${function:Invoke-Docker})
        Assert-NativeSigner ($id -cne $intent.ProviderId) 'worker-parent'
    }
    for($i=0;$i -lt $intent.Environment.Count;$i++){
        Assert-NativeSigner ([object]::Equals($intent.Environment[$i],$Context.Environment[$i])) 'worker-environment'
    }
    return $claim
}

function Assert-NativeNameAbsent($Result,[string]$Lookup,[switch]$Image){
    $kind=if($Image){'image'}else{'container'}
    $pattern='\A(?i:(?:Error: |Error response from daemon: )?No such (?:object|'+$kind+'): )'+[regex]::Escape($Lookup)+'(?:\r?\n)?\z'
    Assert-NativeSigner ($Result.ExitCode -eq 1 -and $Result.Stdout -is [string] -and ($Result.Stdout.Length -eq 0 -or $Result.Stdout -cmatch '\A\[\]\r?\n\z') -and
        $Result.Stderr -is [string] -and $Result.Stderr -cmatch $pattern) 'name-absence'
}

function Assert-NativeInspectionKeys([System.Text.Json.JsonElement]$Element){
    if($Element.ValueKind -eq 'Object'){
        $keys=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($property in $Element.EnumerateObject()){
            Assert-NativeSigner ($keys.Add($property.Name)) 'inspection-key'
            Assert-NativeInspectionKeys $property.Value
        }
    }elseif($Element.ValueKind -eq 'Array'){
        foreach($item in $Element.EnumerateArray()){
            Assert-NativeInspectionKeys $item
        }
    }
}

function Read-NativeInspection($Result,[string]$Id){
    Assert-NativeSigner ($Result.ExitCode -eq 0 -and $Result.Stdout -is [string] -and
        $Result.Stderr -is [string] -and $Result.Stderr.Length -eq 0 -and
        $Result.Stdout.Length -le 1048576 -and -not $Result.Stdout.Contains([char]0xfffd)) 'inspection'
    $document=[System.Text.Json.JsonDocument]::Parse($Result.Stdout)
    try{Assert-NativeInspectionKeys $document.RootElement}
    finally{$document.Dispose()}
    $info=ConvertFrom-Json -InputObject $Result.Stdout -AsHashtable -Depth 32 -NoEnumerate
    Assert-NativeSigner ($info -is [array] -and $info.Length -eq 1 -and $info[0].Id -is [string] -and
        [object]::Equals($info[0].Id,$Id)) 'inspection'
    return $info[0]
}

function Assert-NativeWorkerInspection($Result,$Claim,[string]$Id,[switch]$CleanupOnly){
    $info=Read-NativeInspection $Result $Id
    $intent=$Claim.Intent
    Assert-NativeSignerWorker $info $Id $intent.Session $intent.ProviderId $intent.Directory $intent.ImageId $Claim.Started $intent.Environment -CleanupOnly:$CleanupOnly
}

function Read-NativeWorkerContext($Context){
    $claim=Get-NativeWorkerClaim $Context
    Assert-NativeSigner ($null -ne $claim.Started) 'worker-id'
    $id=$Context.Id
    $reply=Invoke-AuditDataContainerOperation $claim.Owner $Context 'Inspect' @('inspect',$id)
    Assert-NativeWorkerInspection $reply $claim $id
    $null=Get-NativeWorkerClaim $Context
}

function Start-NativeWorkerContext($Context){
    $claim=Get-NativeWorkerClaim $Context
    Assert-NativeSigner (-not $claim.Attempted) 'worker-start'
    $claim.Attempted=$true
    $intent=$claim.Intent
    $claim.CheckingName=$true
    try{Assert-NativeNameAbsent (Invoke-Docker @('inspect',$intent.Name) -AllowFailure) $intent.Name}
    finally{$claim.CheckingName=$false}
    $null=Get-NativeWorkerClaim $Context
    $arguments=Get-NativeSignerWorkerArguments $intent.Session $intent.ProviderId $intent.Directory
    $claim.Started=[DateTimeOffset]::UtcNow
    $Context.Started=$claim.Started
    $Context.RunClaimed=$true
    $native=New-AuditDataNativeCall $arguments -QuietCreate
    $id=[Fleetory.Pilot.AuditContainerCustody]::Create($claim.Owner,$Context,$native.Client,$native.Invoke)
    Read-NativeWorkerContext $Context
    $net=(Invoke-Docker @('exec',$id,'/bin/cat','/proc/net/dev')).Stdout
    $interfaces=@($net -split "`n"|Where-Object {$_ -match ':'}|ForEach-Object {($_ -split ':',2)[0].Trim()})
    Assert-NativeSigner (($interfaces -join '|') -ceq 'lo') 'worker-network-interfaces'
}
function Write-NativeWorkerFile($Context,[string]$Path,[byte[]]$Bytes){
    $names=@('infrastructure-ca','signer-policy','signer-postgresql','signer-server-ca','signer-server-cert','signer-server-key','signer-transit-public-key','signer-transit-token')
    $allowed=@('/tmp/ca.pem','/tmp/wrong-ca.pem')+@($names|ForEach-Object {'/run/fleetory-native/signer/'+$_})
    $serverNames=@('fleetory-postgresql','agent-gateway-root-ca','agent-gateway-server-cert','agent-gateway-server-key',
        'admin-gateway-root-ca','admin-gateway-server-cert','admin-gateway-server-key','audit-immudb-password','infrastructure-ca',
        'agent-gateway-client-cert','agent-gateway-client-key','admin-gateway-client-cert','admin-gateway-client-key',
        'agent-gateway-identity-cert','agent-gateway-identity-key','admin-gateway-identity-cert','admin-gateway-identity-key')
    $allowed+=@($serverNames|ForEach-Object {'/run/fleetory-native/server/'+$_})
    Assert-NativeSigner ($Path -cin $allowed -and $Bytes.Length -gt 0 -and $Bytes.Length -le 16384) 'worker-file-slot'
    Read-NativeWorkerContext $Context
    $id=$Context.Id
    $null=Invoke-Docker @('exec','-i',$id,'/bin/sh','-c','umask 077; cat > "$1"','private-fixture',$Path) $Bytes
    $null=Get-NativeWorkerClaim $Context
    $stat=Invoke-Docker @('exec',$id,'/usr/bin/stat','-c','%a:%u:%h',$Path)
    Assert-NativeSigner ($stat.Stdout.Trim() -ceq '600:1654:1') 'worker-file-permissions'
}
function Invoke-NativeWorker($Context,[string]$Assembly,[string]$Mode,[byte[]]$Packet,[string[]]$Canaries,[switch]$WrongTrust){
    Assert-NativeSigner ($Assembly -cin @('SignerBackendProbe','SignerJournalProbe','ServerBackendProbe') -and $Mode -cmatch '^[a-z-]{1,32}$' -and
        ($null -eq $Packet -or $Packet.Length -le 16385)) 'worker-probe-input'
    Read-NativeWorkerContext $Context
    $ca=if($WrongTrust){'/tmp/wrong-ca.pem'}else{'/tmp/ca.pem'}
    $result=Invoke-Docker @('exec','-i','-e',('SSL_CERT_FILE='+$ca),$Context.Id,'dotnet',('/tool/'+$Assembly+'.dll'),$Mode) $Packet -TimeoutSeconds 25 -AllowFailure
    foreach($secret in $Canaries){Assert-NativeSigner ($secret.Length -lt 12 -or -not ($result.Stdout+$result.Stderr).Contains($secret,[StringComparison]::Ordinal)) 'worker-output-canary'}
    return $result
}
function Remove-NativeWorker($Context){
    if($null -eq $Context){return}
    $claim=Get-NativeWorkerClaim $Context
    if($null -eq $claim.Started){return}
    $id=$Context.Id
    $inspection=Invoke-AuditDataContainerOperation $claim.Owner $Context 'Inspect' @('inspect',$id)
    if($inspection.ExitCode -ne 0){
        [Fleetory.Pilot.AuditContainerCustody]::Absent($claim.Owner,$Context,${function:Invoke-Docker})
        return
    }
    Assert-NativeWorkerInspection $inspection $claim $id -CleanupOnly
    $null=Get-NativeWorkerClaim $Context
    Invoke-AuditDataContainerOperation $claim.Owner $Context 'Remove' @('rm','-f','-v',$id)
    Invoke-AuditDataContainerOperation $claim.Owner $Context 'ConfirmRemoval' @('inspect',$id)
}
# The parent namespace and read-only payload remain in use until the worker is gone.
function Close-NativeWorkerBranch($Context,[string]$Repository,[string]$Directory,[Collections.Generic.List[string]]$Failures){
    try{
        if($null -ne $Context){
            Assert-NativeSigner ([object]::Equals($Context.Directory,(Join-Path $Directory 'publish'))) 'worker-mount'
        }
        $null=Remove-NativeWorker $Context
    }catch{
        $Failures.Add('worker')
        $Failures.Add('public-payload-blocked')
        return $false
    }
    if([string]::IsNullOrEmpty($Directory)){return $true}
    try{$null=Remove-NativePublicPayload $Repository $Directory}catch{$Failures.Add('public-payload')}
    return $true
}
function Remove-NativePublicPayload([string]$Repository,[string]$Directory){
    if(Test-Path -LiteralPath $Directory){
        $ordinary=Get-ProviderOrdinaryItem $Directory
        Assert-NativeSigner ($ordinary.FullName -ceq $Directory -and
            $ordinary.FullName.StartsWith((Join-Path $Repository 'artifacts')+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'public-cleanup-path'
        Remove-Item -LiteralPath $ordinary.FullName -Recurse -Force
    }
}
