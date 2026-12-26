#requires -Version 7.3
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
foreach($name in @('PilotNativeProcess.ps1','ProviderRecoveryPolicy.ps1','ImmuDataRoundtripPolicy.ps1','HistoricalAuditInputPins.ps1')){
    . (Join-Path $PSScriptRoot ('../../eng/pilot/'+$name))
}

function New-FixtureArchive {
    $result=Invoke-NativeBytes 'tar' @('-cf','-','-C',$root,'Dockerfile','publish') -TimeoutSeconds 10 -OutputLimit 16777216
    if($result.ExitCode -ne 0 -or $result.StderrBytes.Length){throw 'Generated tar fixture failed.'}
    return ,$result.StdoutBytes
}

function Assert-Refused([string]$Case,[byte[]]$Bytes){
    try{
        Assert-RetainedProbeArchiveBytes $Bytes $bundle $definition
    }catch{
        if($_.Exception.Message -cnotlike 'Audit data fixture refused: archive-*'){throw}
        $script:refusals++
        return
    }
    throw "Accepted invalid probe archive ($Case)."
}

function New-ChangedHeader([int]$Field,[byte]$Value){
    $bytes=$archive.Clone()
    $bytes[$offset+$Field]=$Value
    # Keep the checksum valid so the changed field itself must be detected.
    $sum=256
    for($i=0;$i -lt 512;$i++){
        if($i -lt 148 -or $i -gt 155){$sum+=$bytes[$offset+$i]}
    }
    $digits=[Convert]::ToString($sum,8).PadLeft(6,'0')
    [Text.Encoding]::ASCII.GetBytes($digits).CopyTo($bytes,$offset+148)
    return ,$bytes
}

$root=[IO.Directory]::CreateTempSubdirectory('fleetory-probe-archive-').FullName
$refusals=0
$publicationRefusals=0
function Refuse-Publication([scriptblock]$Operation,[string]$Category){
    try{$null=& $Operation}catch{
        if($_.Exception.Message -cne ('Audit data fixture refused: '+$Category)){throw}
        $script:publicationRefusals++
        return
    }
    throw 'Changed publication accepted.'
}
try{
    $publish=Join-Path $root 'publish'
    $null=[IO.Directory]::CreateDirectory((Join-Path $publish 'nested'))
    $definition="FROM scratch`nCOPY publish/ /tool/`n"
    [IO.File]::WriteAllText((Join-Path $root 'Dockerfile'),$definition)
    [IO.File]::WriteAllText((Join-Path $publish 'ServerBackendProbe.dll'),'probe')
    [IO.File]::WriteAllText((Join-Path $publish 'ServerBackendProbe.deps.json'),'{}')
    [IO.File]::WriteAllText((Join-Path $publish 'ServerBackendProbe.runtimeconfig.json'),'{}')
    $dependency=Join-Path $publish 'nested/dependency.dll'
    $payload='first'
    [IO.File]::WriteAllText($dependency,$payload)
    $publish=(Get-ProviderOrdinaryItem $publish).FullName
    $main=(Get-FileHash -LiteralPath (Join-Path $publish 'ServerBackendProbe.dll')).Hash.ToLowerInvariant()
    $held=New-RetainedProbePublication $publish $main
    $bundle=$held.Manifest|ConvertFrom-Json -AsHashtable
    Assert-RetainedProbeDirectory $publish $held
    Refuse-Publication {New-RetainedProbePublication $publish ('1'*64)} 'probe-publication-main'
    $archive=(New-RetainedProbeBuild $root $held $definition).StdoutBytes
    Assert-RetainedProbeArchiveBytes (New-FixtureArchive) $bundle $definition
    $reply=@{ExitCode=0;StderrBytes=[byte[]]::new(0);StdoutBytes=$archive}
    Assert-RetainedProbeBuild $reply $held $definition
    Refuse-Publication {Assert-RetainedProbeBuild $reply $null $definition} 'probe-archive-result'
    $reply.StderrBytes=[byte[]](32)
    Refuse-Publication {Assert-RetainedProbeBuild $reply $held $definition} 'probe-archive-result'
    $reply.StderrBytes=[byte[]]::new(0);$reply.ExitCode=1
    Refuse-Publication {Assert-RetainedProbeBuild $reply $held $definition} 'probe-archive-result'

    $extra=Join-Path $publish 'extra.dll'
    [IO.File]::WriteAllText($extra,'extra')
    Assert-Refused 'extra member' (New-FixtureArchive)
    [IO.File]::Delete($extra)
    [IO.File]::Delete($dependency)
    Assert-Refused 'missing member' (New-FixtureArchive)
    [IO.File]::WriteAllText($dependency,'other')
    Refuse-Publication {Assert-RetainedProbeDirectory $publish $held} 'probe-publication-drift'
    Assert-Refused 'same length dependency' (New-FixtureArchive)
    [IO.File]::WriteAllText($dependency,'longer')
    Assert-Refused 'changed length' (New-FixtureArchive)

    $path='publish/nested/dependency.dll'
    $offset=[Text.Encoding]::ASCII.GetString($archive).IndexOf($path+[char]0,[StringComparison]::Ordinal)
    if($offset -lt 0 -or $offset%512){throw 'Dependency header missing from fixture.'}
    Assert-Refused 'case change' (New-ChangedHeader $path.IndexOf('dependency.dll') ([byte][char]'D'))
    Assert-Refused 'hidden name suffix' (New-ChangedHeader ($path.Length+1) 65)
    Assert-Refused 'hard link' (New-ChangedHeader 156 49)
    Assert-Refused 'symbolic link' (New-ChangedHeader 156 50)
    Assert-Refused 'PAX metadata' (New-ChangedHeader 156 120)
    Assert-Refused 'GNU long name' (New-ChangedHeader 156 76)
    $duplicate=$archive[0..($offset+1023)]+$archive[$offset..($archive.Length-1)]
    Assert-Refused 'duplicate member' $duplicate

    $changed=$archive.Clone()
    $changed[512]=[byte][char]'f'
    Assert-Refused 'recipe payload' $changed
    $changed=$archive.Clone()
    $changed[$offset+512+$payload.Length]=1
    Assert-Refused 'payload padding' $changed
    $changed=$archive.Clone()
    $changed[$offset+100]=$changed[$offset+100] -bxor 1
    Assert-Refused 'checksum' $changed
    $changed=$archive.Clone()
    $changed[$changed.Length-1]=1
    Assert-Refused 'trailing data' $changed
    Assert-Refused 'partial block' $archive[0..($archive.Length-2)]
    Assert-Refused 'oversize' ([byte[]]::new(16MB+512))
    if($refusals -ne 17 -or $publicationRefusals -ne 5){throw 'Missing probe archive refusals.'}
    "RETAINED PROBE ARCHIVE PASS $refusals archive, $publicationRefusals publication refusals"
}finally{
    $owned=[IO.DirectoryInfo]::new($root)
    if($owned.Parent.FullName -cne [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -or
        -not $owned.Name.StartsWith('fleetory-probe-archive-',[StringComparison]::Ordinal) -or
        ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Probe archive ownership lost.'}
    $owned.Delete($true)
}
