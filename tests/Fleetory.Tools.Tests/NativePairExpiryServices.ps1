#requires -Version 7.3
# The original creator supplies Invoke-Docker and loads NativePairFixture and PilotDisposableTls.
function New-ExpirySigningKey {
    return [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
}

function New-ExpiryRandomBytes {
    return ,([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
}

function Write-ExpiryDatabasePacket($Context){
    $side=$Context.Stores[0]
    $audit=$Context.Stores[1]
    Assert-Pair ($side.Secrets.database -cmatch '\A[0-9a-f]{64}\z') 'expiry-database'
    $path='/run/fleetory-native/expiry.json'
    $packet=[Text.Encoding]::ASCII.GetBytes(('{"database":"'+$side.Secrets.database+'"}'))
    try{
        Assert-Pair ($packet.Length -eq 79) 'expiry-packet'
        Read-PairStore $Context $side 'postgres'
        Read-PairStore $Context $audit 'audit'
        $write=Invoke-Docker @('exec','-i',$audit.Id,'/bin/sh','-c','umask 077; set -C; cat > "$1"','fixture',$path) $packet -TimeoutSeconds 5
        Assert-Pair ($write.ExitCode -eq 0 -and $write.Stdout.Length -eq 0 -and $write.Stderr.Length -eq 0) 'expiry-write'
        Read-PairStore $Context $audit 'audit'
        $stat=Invoke-Docker @('exec',$audit.Id,'stat','-c','%a:%u:%h:%s',$path) -TimeoutSeconds 5
        Assert-Pair ($stat.ExitCode -eq 0 -and $stat.Stderr.Length -eq 0 -and $stat.Stdout.Trim() -ceq '600:3322:1:79') 'expiry-permissions'
    }finally{
        [Array]::Clear($packet)
    }
}

function Start-ExpiryServices($Context,[string]$ProbeHash){
    $ErrorActionPreference='Stop'
    Assert-Pair ($Context.Stores.Count -eq 2 -and $Context.ImageName -ceq $Context.ImageId -and
        $ProbeHash -cmatch '\A[0-9a-f]{64}\z') 'expiry-context'
    $side=$Context.Stores[0]
    $audit=$Context.Stores[1]
    Assert-Pair ($side.Role -ceq 'postgres' -and $audit.Role -ceq 'audit' -and
        $side.Session -ceq $Context.Fixture -and $audit.Session -ceq $Context.Fixture -and
        [object]::ReferenceEquals($audit.Side,$side) -and $null -eq $side.Audit -and
        -not $side.ContainsKey('Secrets') -and -not $Context.ContainsKey('Tls') -and
        -not $Context.ContainsKey('SigningPem') -and -not $Context.ContainsKey('SigningPems') -and
        -not $Context.ContainsKey('ProbeHash')) 'expiry-pair'
    Read-PairStore $Context $side 'postgres'
    Read-PairStore $Context $audit 'audit'
    $hash=Invoke-Docker @('exec',$audit.Id,'sha256sum','/tool/ServerBackendProbe.dll') -TimeoutSeconds 5
    Assert-Pair ($hash.ExitCode -eq 0 -and $hash.Stderr.Length -eq 0 -and
        $hash.Stdout.TrimEnd("`r","`n") -ceq ($ProbeHash+'  /tool/ServerBackendProbe.dll')) 'expiry-probe'
    Read-PairStore $Context $side 'postgres'
    Read-PairStore $Context $audit 'audit'
    $side.Audit=$audit
    $Context.ProbeHash=$ProbeHash
    $side.Secrets=@{}
    try{
        $Context.Tls=New-PilotDisposableTlsMaterial -IncludeClient
        $key=New-ExpirySigningKey
        try{$Context.SigningPem=$key.ExportECPrivateKeyPem()}finally{$key.Dispose()}
        foreach($slot in @('database','admin')){
            $side.Secrets[$slot]=[Convert]::ToHexString((New-ExpiryRandomBytes)).ToLowerInvariant()
        }
        Initialize-PairPostgres $Context $side -Expiry
        $sql=Pair-Sql $Context $side 'fleetory' 'SELECT 1;'
        Assert-Pair ($sql.ExitCode -eq 0 -and $sql.Stderr.Length -eq 0 -and $sql.Stdout.Trim() -ceq '1') 'expiry-sql'
        Write-ExpiryDatabasePacket $Context
        Initialize-PairAudit $Context $side -HealthOnly -Expiry
    }catch{
        throw 'Native pair refused: expiry-service-startup'
    }finally{
        $side.Secrets.Clear()
        $side.Remove('Secrets')
        $Context.Remove('SigningPem')
        $Context.Remove('Tls')
    }
}
