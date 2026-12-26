#requires -Version 7.3
# Public build/application snapshots only; not runtime/origin or retained execution continuity.
function Get-HistoricalAuditRevision([string]$Repository,[string]$Git='git'){
    $r=Invoke-NativeBytes $Git @('-C',$Repository,'rev-parse','--verify','HEAD') -TimeoutSeconds 10
    Assert-ImmuData ($r.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($r.Stderr) -and
        $r.Stdout.Trim() -cmatch '^[a-f0-9]{40}\z') 'controller-code-revision'
    return $r.Stdout.Trim()
}
function Get-HistoricalInputFileHash([string]$Path,[long]$Limit){
    $before=Get-ProviderOrdinaryItem $Path
    Assert-ImmuData (-not $before.PSIsContainer -and $before.Length -ge 0 -and $before.Length -le $Limit) 'controller-input-file'
    $stamp=@($before.Length,$before.LastWriteTimeUtc.Ticks,$before.CreationTimeUtc.Ticks)
    $stream=$null;$hash=$null
    try{
        $stream=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        $buffer=[byte[]]::new(65536);[long]$count=0
        while(($n=$stream.Read($buffer,0,$buffer.Length)) -gt 0){
            $count+=$n;Assert-ImmuData ($count -le $Limit) 'controller-input-bound';$hash.AppendData($buffer,0,$n)
        }
        $after=Get-ProviderOrdinaryItem $Path
        Assert-ImmuData ($count -eq $stamp[0] -and $after.Length -eq $stamp[0] -and
            $after.LastWriteTimeUtc.Ticks -eq $stamp[1] -and $after.CreationTimeUtc.Ticks -eq $stamp[2]) 'controller-input-changed'
        return @{bytes=$count;sha256=[Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()}
    }finally{if($null -ne $hash){$hash.Dispose()};if($null -ne $stream){$stream.Dispose()}}
}
# Ordered like SOURCES in historical_audit_observation.py. Keep the bootstrap last.
function Get-HistoricalComparisonSources {
    return @('eng/pilot/historical_audit_observation.py','eng/pilot/audit_observation.py',
        'eng/pilot/audit_process_fence.py','eng/pilot/audit_process_posix.py',
        'eng/pilot/audit_process_windows.py','eng/pilot/audit_control_identity.py',
        'eng/pilot/recovery_files.py','eng/pilot/fresh_server_pair.py',
        'eng/pilot/audit_archive.py','eng/pilot/historical/retained_source_bootstrap.py')
}
function Get-HistoricalComparisonPins([string]$Repository){
    $pins=foreach($name in Get-HistoricalComparisonSources){
        (Get-HistoricalInputFileHash (Join-Path $Repository $name) 1048576).sha256
    }
    return $pins -join ','
}
function Assert-HistoricalComparisonPins([string]$Repository,[string]$Expected){
    Assert-ImmuData ((Get-HistoricalComparisonPins $Repository) -ceq $Expected) 'controller-comparison-source-drift'
}
# Ten source hashes cover only the seven direct data-stage calls.
# The controller keeps its existing independent ten-entry wire order.
function Get-RetainedDirectSources {
    return @('eng/pilot/historical/retained_source_bootstrap.py','eng/pilot/fresh_server_pair.py',
        'eng/pilot/audit_observation.py','eng/pilot/historical_audit_observation.py',
        'eng/pilot/pg_inventory_v2.py','eng/pilot/audit_archive.py','eng/pilot/identity_backup.py',
        'eng/pilot/retained_pair_review.py','eng/pilot/recovery_composition.py','eng/pilot/recovery_files.py')
}
function New-RetainedDirectPins([Collections.IDictionary]$SourcePins){
    $names=[string[]]$SourcePins.Keys
    $exact=[Collections.Generic.HashSet[string]]::new($names,[StringComparer]::Ordinal)
    $unique=[Collections.Generic.HashSet[string]]::new($names,[StringComparer]::OrdinalIgnoreCase)
    Assert-ImmuData ($unique.Count -eq $names.Length) 'service-peer-direct-names'
    $hashes=foreach($name in Get-RetainedDirectSources){
        Assert-ImmuData ($exact.Contains($name)) 'service-peer-direct-source'
        $digest=$SourcePins[$name].sha256
        Assert-ImmuData ($digest -is [string] -and $digest -cmatch '\A[a-f0-9]{64}\z') 'service-peer-direct-digest'
        $digest
    }
    return $hashes -join ','
}
# Standalone generated profiles already have a comparison snapshot. Reuse
# all six shared hashes. An admitted peer must never use this fallback.
function Get-StandaloneDirectPins([string]$Repository,[string]$ComparisonPins){
    $hashes=$ComparisonPins.Split(',')
    $workers=Get-HistoricalComparisonSources
    Assert-ImmuData ($hashes.Count -eq $workers.Count) 'standalone-comparison-count'
    $selected=@{}
    for($i=0;$i -lt $workers.Count;$i++){$selected[$workers[$i]]=@{sha256=$hashes[$i]}}
    foreach($name in Get-RetainedDirectSources){
        if(-not $selected.ContainsKey($name)){
            $selected[$name]=Get-HistoricalInputFileHash (Join-Path $Repository $name) 1048576
        }
    }
    return New-RetainedDirectPins $selected
}
function Get-RetainedDirectArguments([string]$Pilot,[string]$Pins,[string]$Mode,[string[]]$Operation=@()){
    Assert-ImmuData ($Pins -cmatch '\A[0-9a-f]{64}(,[0-9a-f]{64}){9}\z') 'direct-input-pins'
    $names=Get-RetainedDirectSources
    $hashes=$Pins.Split(',')
    $selection=switch -CaseSensitive ($Mode){
        'inventory'{0,1,4,5,6,7,8,9}
        'historical-observation'{0,1,2,3}
        'observation'{0,1,2}
        default{throw 'Direct mode refused.'}
    }
    $pairs=foreach($index in $selection){$names[$index].Substring('eng/pilot/'.Length)+'='+$hashes[$index]}
    # Never interpolate data or paths into the trusted program. The CPython
    # runtime and standard library remain outside this project-source check.
    $launcher=@'
import sys
import _frozen_importlib_external as external

def code(loader, name):
    path = loader.get_filename(name)
    return loader.source_to_code(loader.get_data(path), path)

def refuse(*args):
    raise ImportError('Sourceless code refused')

def invoke():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError('Isolation required')
    external.SourceFileLoader.get_code = code
    external.SourcelessFileLoader.get_code = refuse
    if sys.stdin.buffer.read(1) != bytes([1]):
        raise ValueError('Direct admission missing')
    import hashlib
    file, manifest, mode = sys.argv[1:4]
    if not 0 < len(manifest) <= 2048:
        raise ValueError('Bad manifest')
    parts = manifest.split(',')
    pins = dict(pair.split('=') for pair in parts)
    if len(pins) != len(parts):
        raise ValueError('Duplicate pin')
    with open(file, 'rb') as stream:
        raw = stream.read(1048577)
    if not 0 < len(raw) <= 1048576 or hashlib.sha256(raw).hexdigest() != pins['historical/retained_source_bootstrap.py']:
        raise ImportError('Bootstrap mismatch')
    target = {'__file__': file, '__name__': '_retained_direct'}
    exec(compile(raw, file, 'exec'), target)
    target['direct'](pins, mode, sys.argv[4:])

try:
    invoke()
except Exception:
    sys.stderr.write('Direct source entry refused.\n')
    sys.exit(1)
'@
    return @('-I','-S','-B','-c',$launcher,(Join-Path $Pilot 'historical/retained_source_bootstrap.py'),($pairs -join ','),$Mode)+$Operation
}
function Get-HistoricalAuditCodeSnapshot([string]$Repository,[string]$Git='git',[switch]$IncludeComparisonWorkerPins,[switch]$IncludeSourcePins){
    $root=Get-ProviderOrdinaryItem $Repository
    Assert-ImmuData ($root.PSIsContainer -and $root.FullName -ceq $Repository) 'controller-code-root'
    $revision=Get-HistoricalAuditRevision $Repository $Git
    $listed=Invoke-NativeBytes $Git @('-C',$Repository,'ls-files','--','eng','src','tests/Fleetory.Tools.Tests') -TimeoutSeconds 10
    Assert-ImmuData ($listed.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($listed.Stderr)) 'controller-code-list'
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($name in ($listed.Stdout -split '\r?\n')){
        if(-not $name){continue}
        Assert-ImmuData ($name -cmatch '^(eng|src|tests/Fleetory\.Tools\.Tests)/[A-Za-z0-9_./-]+\z' -and
            -not ($name -split '/').Contains('..') -and $names.Add($name)) 'controller-code-path'
    }
    $roots=@('.config/dotnet-tools.json','.editorconfig','Directory.Build.props','Directory.Packages.props',
        'Directory.Solution.targets','Fleetory.sln','NuGet.Config','global.json')
    foreach($name in $roots){Assert-ImmuData ($names.Add($name)) 'controller-root-input-duplicate'}
    Assert-ImmuData ($names.Count -gt $roots.Count -and $names.Count -le 768) 'controller-code-count'
    $ordered=[string[]]@($names);[Array]::Sort($ordered,[StringComparer]::Ordinal)
    $lines=[Text.StringBuilder]::new("fleetory.historical.native-controller-code.v2`n$revision`n")
    $comparisonSources=Get-HistoricalComparisonSources
    $selected=@{}
    $sourcePins=@{}
    [long]$total=0
    foreach($name in $ordered){
        $path=[IO.Path]::GetFullPath((Join-Path $Repository $name))
        Assert-ImmuData ($path.StartsWith($Repository+[IO.Path]::DirectorySeparatorChar,[StringComparison]::Ordinal)) 'controller-code-containment'
        $file=Get-HistoricalInputFileHash $path 1048576
        if($IncludeSourcePins){$sourcePins[$name]=@{bytes=$file.bytes;sha256=$file.sha256}}
        if($IncludeComparisonWorkerPins -and $name -cin $comparisonSources){$selected[$name]=$file.sha256}
        $total+=$file.bytes;Assert-ImmuData ($total -le 67108864) 'controller-code-total'
        $null=$lines.Append($name).Append("`n").Append($file.bytes.ToString([Globalization.CultureInfo]::InvariantCulture)).Append("`n").Append($file.sha256).Append("`n")
    }
    Assert-ImmuData ((Get-HistoricalAuditRevision $Repository $Git) -ceq $revision) 'controller-code-revision-changed'
    $snapshot=@{schema='fleetory.historical-code-snapshot.v2';revision=$revision;sha256=(Get-ImmuDataHash ([Text.Encoding]::UTF8.GetBytes($lines.ToString())));
        files=$ordered.Length;rootBuildInputs=$roots.Count;bytes=$total;activeSdkInputMeasured=$true;repositoryCleanClaimed=$false;
        softwareOriginAuthenticated=$false;executionContinuityVerified=$false}
    if($IncludeComparisonWorkerPins){
        Assert-ImmuData ($selected.Count -eq $comparisonSources.Count) 'controller-worker-source-set'
        $snapshot.comparisonSourcePins=($comparisonSources|ForEach-Object {$selected[$_]}) -join ','
    }
    if($IncludeSourcePins){$snapshot.sourcePins=$sourcePins}
    return $snapshot
}
function Get-HistoricalProbeBundle([string]$Directory){
    $root=Get-ProviderOrdinaryItem $Directory
    Assert-ImmuData ($root.PSIsContainer -and $root.FullName -ceq $Directory) 'controller-probe-root'
    $pending=[Collections.Generic.Stack[string]]::new();$pending.Push($Directory)
    $entries=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $aliases=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [long]$total=0;$files=0
    while($pending.Count){
        $parent=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $parent -Force)){
            $ordinary=Get-ProviderOrdinaryItem $item.FullName
            $relative=[IO.Path]::GetRelativePath($Directory,$ordinary.FullName).Replace([IO.Path]::DirectorySeparatorChar,[char]'/')
            Assert-ImmuData ($relative -cmatch '^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,7}\z' -and
                -not ($relative -split '/').Contains('..') -and $aliases.Add($relative) -and $entries.Count -lt 256) 'controller-probe-entry'
            if($ordinary.PSIsContainer){
                $entries.Add($relative,@{kind='d';path=$relative;bytes=0;sha256='-'})
                $pending.Push($ordinary.FullName)
            }else{
                Assert-ImmuData ($ordinary.Extension -cin @('.dll','.json','.pdb') -and $files -lt 128) 'controller-probe-file-type'
                $file=Get-HistoricalInputFileHash $ordinary.FullName 33554432
                $total+=$file.bytes;Assert-ImmuData ($total -le 67108864) 'controller-probe-total'
                $files++;$entries.Add($relative,@{kind='f';path=$relative;bytes=$file.bytes;sha256=$file.sha256})
            }
        }
    }
    Assert-ImmuData ($files -gt 0 -and $entries.ContainsKey('ServerBackendProbe.dll') -and
        $entries.ContainsKey('ServerBackendProbe.deps.json') -and $entries.ContainsKey('ServerBackendProbe.runtimeconfig.json') -and
        $entries['ServerBackendProbe.dll'].kind -ceq 'f' -and $entries['ServerBackendProbe.deps.json'].kind -ceq 'f' -and
        $entries['ServerBackendProbe.runtimeconfig.json'].kind -ceq 'f') 'controller-probe-required'
    $ordered=[string[]]@($entries.Keys);[Array]::Sort($ordered,[StringComparer]::Ordinal)
    $lines=[Text.StringBuilder]::new("fleetory.historical.probe-bundle.v1`n")
    $values=@(foreach($name in $ordered){
        $entry=$entries[$name]
        $null=$lines.Append($entry.kind).Append(':').Append($name).Append("`n").Append($entry.bytes.ToString([Globalization.CultureInfo]::InvariantCulture)).Append("`n").Append($entry.sha256).Append("`n")
        $entry
    })
    return @{schema='fleetory.historical-probe-bundle.v1';sha256=(Get-ImmuDataHash ([Text.Encoding]::UTF8.GetBytes($lines.ToString())));
        entries=$values;files=$files;bytes=$total;runtimeDependenciesAuthenticated=$false;softwareOriginAuthenticated=$false}
}
function Assert-HistoricalProbeContainerBundle($Context,$Store){
    $bundle=$Context.ProbeBundle
    Assert-ImmuData ($bundle.schema -ceq 'fleetory.historical-probe-bundle.v1' -and
        $bundle.entries.Count -gt 0 -and $bundle.entries.Count -le 256) 'controller-container-bundle-model'
    $listing=Invoke-Docker @('exec',$Store.Id,'find','/tool','-mindepth','1','-printf','%y:%P\n')
    Assert-ImmuData ($listing.Stdout.Length -le 65536 -and [string]::IsNullOrWhiteSpace($listing.Stderr)) 'controller-container-bundle-list'
    $actual=[string[]]@($listing.Stdout -split '\r?\n'|Where-Object {$_});[Array]::Sort($actual,[StringComparer]::Ordinal)
    $expected=[string[]]@($bundle.entries|ForEach-Object {$_.kind+':'+$_.path});[Array]::Sort($expected,[StringComparer]::Ordinal)
    Assert-ImmuData (($actual -join "`n") -ceq ($expected -join "`n")) 'controller-container-bundle-set'
    $files=@($bundle.entries|Where-Object {$_.kind -ceq 'f'})
    $arguments=@('exec',$Store.Id,'sha256sum','--')+@($files|ForEach-Object {'/tool/'+$_.path})
    $result=Invoke-Docker $arguments
    $lines=@($result.Stdout -split '\r?\n'|Where-Object {$_})
    Assert-ImmuData ($lines.Count -eq $files.Count -and [string]::IsNullOrWhiteSpace($result.Stderr)) 'controller-container-bundle-count'
    for($n=0;$n -lt $files.Count;$n++){
        Assert-ImmuData ($lines[$n] -ceq ($files[$n].sha256+'  /tool/'+$files[$n].path)) 'controller-container-bundle-hash'
    }
}

# Record the publication once. A later filesystem measurement may refuse this set, never replace it.
function New-RetainedProbePublication([string]$Directory,[string]$ProbeHash){
    $bundle=Get-HistoricalProbeBundle $Directory
    $main=@($bundle.entries|Where-Object path -CEQ 'ServerBackendProbe.dll')
    Assert-ImmuData ($main.Count -eq 1 -and [StringComparer]::Ordinal.Equals($main[0].sha256,$ProbeHash)) 'probe-publication-main'
    $pins=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $pins.Add('Digest',$bundle.sha256)
    $pins.Add('Main',$ProbeHash)
    $pins.Add('Manifest',($bundle|ConvertTo-Json -Compress -Depth 6))
    return [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($pins)
}
function Assert-RetainedProbeDirectory([string]$Directory,$Publication){
    $current=Get-HistoricalProbeBundle $Directory
    Assert-ImmuData ([StringComparer]::Ordinal.Equals($current.sha256,$Publication.Digest)) 'probe-publication-drift'
}
function Assert-RetainedProbeBuild($Archive,$Publication,[string]$Definition){
    Assert-ImmuData ($Publication -is [Collections.ObjectModel.ReadOnlyDictionary[string,string]] -and
        $Archive.ExitCode -eq 0 -and $Archive.StderrBytes.Length -eq 0) 'probe-archive-result'
    $bundle=$Publication.Manifest|ConvertFrom-Json -AsHashtable
    Assert-RetainedProbeArchiveBytes $Archive.StdoutBytes $bundle $Definition
}

function New-RetainedProbeBuild([string]$Root,$Publication,[string]$Definition){
    $archive=Invoke-NativeBytes 'tar' @('--format=ustar','-cf','-','-C',$Root,'Dockerfile','publish') -TimeoutSeconds 60 -OutputLimit 16777216
    Assert-RetainedProbeBuild $archive $Publication $Definition
    return $archive
}

function Assert-RetainedProbeArchiveBytes([byte[]]$Bytes,$Bundle,[string]$Definition){
    Assert-ImmuData ($Bytes.Length -ge 2048 -and $Bytes.Length -le 16777216 -and
        $Bytes.Length % 512 -eq 0 -and $Bundle.entries.Count -gt 0 -and $Bundle.entries.Count -le 256) 'archive-bound'
    $expected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $recipe=[Text.UTF8Encoding]::new($false,$true).GetBytes($Definition)
    $expected.Add('Dockerfile',@{kind='f';bytes=$recipe.Length;sha256=(Get-ImmuDataHash $recipe)})
    $expected.Add('publish/',@{kind='d';bytes=0})
    foreach($item in $Bundle.entries){
        $path='publish/'+$item.path
        if($item.kind -ceq 'd'){$path+='/'}
        Assert-ImmuData ($item.kind -cin @('f','d') -and $path.Length -le 100 -and
            $path -cmatch '\Apublish/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+/?\z' -and
            $path -cnotmatch '/\.{1,2}(?:/|\z)') 'archive-path'
        $expected.Add($path,$item)
    }

    # Latin-1 maps each header byte to one character, including NUL and invalid UTF-8.
    $encoding=[Text.Encoding]::Latin1
    $cursor=0
    $hash=[Security.Cryptography.SHA256]::Create()
    try{
        while($expected.Count){
            Assert-ImmuData ($cursor+1536 -le $Bytes.Length) 'archive-header'
            $header=$encoding.GetString($Bytes,$cursor,512)
            $name=$header.Substring(0,100).TrimEnd([char]0)
            Assert-ImmuData ($expected.ContainsKey($name)) 'archive-name'
            $item=$expected[$name]
            $type=if($item.kind -ceq 'd'){'5'}else{'0'}
            Assert-ImmuData ($header.Substring(156,1) -ceq $type -and $header.Substring(157,100) -cmatch '\A\x00{100}\z') 'archive-type'

            # GNU and Ustar share the first 345 bytes. Exclude prefix, sparse
            # records, extensions, link targets and all other alternate names.
            $magic=$header.Substring(257,8)
            Assert-ImmuData ($magic -cmatch '\A(?:ustar  \x00|ustar\x00[0]{2})\z' -and
                $header.Substring(345) -cmatch '\A\x00{167}\z' -and
                $header.Substring(329,16) -cmatch '\A(?:\x00{8}|0{6}(?:0\x00|\x00 | \x00)){2}\z') 'archive-format'
            foreach($offset in 265,297){
                Assert-ImmuData ($header.Substring($offset,32) -cmatch '\A[^\x00]*\x00*\z') 'archive-owner'
            }
            # Allow ordinary permission bits and octal IDs. Reject special mode
            # bits, binary numbers and data after the numeric terminator.
            Assert-ImmuData ($header.Substring(100,8) -cmatch '\A(?:0{4}[0-7]{3}\x00|0{3}[0-7]{3}(?:\x00 | \x00))\z' -and
                $header.Substring(108,16) -cmatch '\A(?:[0-7]{6}(?:[0-7]\x00|\x00 | \x00)){2}\z' -and
                $header.Substring(124,24) -cmatch '\A(?:[0-7]{11}[\x00 ]){2}\z' -and
                $header.Substring(148,8) -cmatch '\A[0-7]{6}\x00 \z') 'archive-numeric'
            $sum=256
            for($i=0;$i -lt 512;$i++){
                if($i -lt 148 -or $i -gt 155){$sum+=$Bytes[$cursor+$i]}
            }
            Assert-ImmuData ($sum -eq [Convert]::ToInt32($header.Substring(148,6),8)) 'archive-checksum'
            $length=[Convert]::ToInt64($header.Substring(124,11),8)
            $cursor+=512
            Assert-ImmuData ($length -eq $item.bytes -and $length -le $Bytes.Length-$cursor-1024) 'archive-length'
            if($type -ceq '0'){
                $actual=[Convert]::ToHexString($hash.ComputeHash($Bytes,$cursor,[int]$length)).ToLowerInvariant()
                Assert-ImmuData ([StringComparer]::Ordinal.Equals($actual,$item.sha256)) 'archive-hash'
            }
            $cursor+=[int]$length
            while($cursor % 512){
                if($Bytes[$cursor] -ne 0){throw 'Audit data fixture refused: archive-padding'}
                $cursor++
            }
            $null=$expected.Remove($name)
        }
        $remaining=$Bytes.Length-$cursor
        Assert-ImmuData ($remaining -ge 1024 -and ($remaining -eq 1024 -or
            ($remaining -le 10752 -and $Bytes.Length % 10240 -eq 0)) -and
            $encoding.GetString($Bytes,$cursor,$remaining) -cmatch '\A\x00+\z') 'archive-terminator'
    }finally{$hash.Dispose()}
}

function New-RetainedProbeReadback($Bundle,[string]$Identifier,[string]$ArchiveHash){
    Assert-ImmuData ($Identifier -cmatch '^[a-f0-9]{64}\z' -and $Bundle.schema -ceq 'fleetory.historical-probe-bundle.v1' -and
        $Bundle.entries.Count -ge 1 -and $Bundle.entries.Count -le 256 -and $Bundle.files -ge 3 -and $Bundle.files -le 128) 'probe-model'
    $listing=[Collections.Generic.List[string]]::new()
    $listing.Add('d:')
    $arguments=[Collections.Generic.List[string]]::new()
    $frames=[Text.StringBuilder]::new()
    $previous=''
    foreach($entry in $Bundle.entries){
        $path=$entry.path
        Assert-ImmuData ($path -is [string] -and $path -cmatch '^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,7}\z' -and
            -not ($path.Split('/').Contains('..') -or $path.Split('/').Contains('.')) -and [string]::CompareOrdinal($previous,$path) -lt 0) 'probe-path'
        $previous=$path
        if($entry.kind -ceq 'd'){$listing.Add('d:'+$path);continue}
        Assert-ImmuData ($entry.kind -ceq 'f' -and $entry.sha256 -cmatch '^[0-9a-f]{64}\z' -and
            $entry.bytes -ge 0 -and $entry.bytes -le 33554432 -and $path -cmatch '\.(?:dll|json|pdb)\z') 'probe-file'
        $listing.Add('f:1:'+$entry.bytes.ToString([Globalization.CultureInfo]::InvariantCulture)+':'+$path)
        $arguments.Add('/tool/'+$path)
        $null=$frames.Append($entry.sha256).Append('  /tool/').Append($path).Append([char]0)
    }
    $listing.Sort([StringComparer]::Ordinal)
    $inventory=[string]::Join([char]0,$listing.ToArray())+[char]0
    Assert-ImmuData ($inventory.Length -le 65536 -and $frames.Length -le 65536 -and $arguments.Count -eq $Bundle.files) 'probe-maximum'
    $plan=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $list=[string[]]@('exec',$Identifier,'find','/tool','-type','d','-printf','d:%P\0','-o','-printf','%y:%n:%s:%P\0')
    $hash=[string[]](@('exec',$Identifier,'sha256sum','--zero','--')+$arguments.ToArray())
    $plan.Add('Id',$Identifier)
    $plan.Add('Projection',($Bundle.sha256+'|'+$ArchiveHash))
    $plan.Add('ListCommand',[string]::Join([char]0,$list))
    $plan.Add('HashCommand',[string]::Join([char]0,$hash))
    $plan.Add('Inventory',$inventory)
    $plan.Add('Digests',$frames.ToString())
    return [Collections.ObjectModel.ReadOnlyDictionary[string,string]]::new($plan)
}
function Assert-RetainedProbeReadback($Reply,[string]$Expected,[switch]$Inventory){
    Assert-ImmuData ($Reply.ExitCode -is [int] -and $Reply.ExitCode -eq 0 -and
        $Reply.StderrBytes -is [byte[]] -and $Reply.StderrBytes.Length -eq 0 -and
        $Reply.StdoutBytes -is [byte[]] -and $Reply.StdoutBytes.Length -eq $Expected.Length -and
        $Reply.StdoutBytes.Length -gt 0 -and $Reply.StdoutBytes.Length -le 65536 -and $Reply.StdoutBytes[-1] -eq 0) 'probe-response'
    # Latin1 is a 1:1 map for all bytes. Manifest names and digests are ASCII only.
    $actual=[Text.Encoding]::Latin1.GetString($Reply.StdoutBytes)
    if($Inventory){
        $records=$actual.Substring(0,$actual.Length-1).Split([char]0)
        [Array]::Sort($records,[StringComparer]::Ordinal)
        $actual=[string]::Join([char]0,$records)+[char]0
    }
    Assert-ImmuData ([string]::Equals($actual,$Expected,[StringComparison]::Ordinal)) 'probe-mismatch'
}
