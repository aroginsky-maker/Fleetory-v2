param([string]$FixtureRoot,[string]$PythonSha256,[string]$SelectionSha256,[string]$ContextSha256,
      [string]$PythonPath,[string]$BootstrapSha256,[string]$CodeSha256,
      [ValidateSet('intact','replaced')][string]$InventoryCase)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../eng/pilot/PublicBuildSourceTransaction.ps1')
$generated=$PSBoundParameters.Count -gt 0
$pinned=$PSBoundParameters.ContainsKey('PythonPath')
$inventory=$PSBoundParameters.ContainsKey('InventoryCase')
if($inventory -and -not $pinned){throw 'Inventory requires a pinned source'}
if($pinned){
    if($PSBoundParameters.Count -ne (7 + [int]$inventory)){throw 'Incomplete pinned fixture'}
    . (Join-Path $PSScriptRoot 'PinnedPublicBuildSource.Tests.ps1')
    if($inventory){
        Test-PinnedInventorySource $InventoryCase
        return
    }
    $controls=Test-PinnedSourceLaunch
    if($controls -ne 14){throw 'Incomplete source controls'}
    $modes=@('normal','bad-selection','bad-context','controller-after-build')
}elseif($generated){
    if($PSBoundParameters.Count -ne 4 -or (Split-Path -Leaf $FixtureRoot) -cnotlike 'fleetory-public-intake-model-*' -or
        $SelectionSha256 -cnotmatch '^[a-f0-9]{64}\z' -or $ContextSha256 -cnotmatch '^[a-f0-9]{64}\z'){throw 'Invalid generated fixture'}
    $executable=(Get-Command $(if($IsWindows){'python.exe'}else{'python3'}) -CommandType Application -ErrorAction Stop|Select-Object -First 1).Source
    if((Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant() -cne $PythonSha256){throw 'Python fixture image changed'}
    $modes=@('normal','bad-selection','bad-context','source-deadline','controller-at-permit','deadline-at-permit','clock-restart')
}else{
    $executable=[Environment]::ProcessPath
    $expected=[Text.Encoding]::ASCII.GetBytes('generated-public-source-only')
    $ContextSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($expected)).ToLowerInvariant()
    $modes=@('normal','controller-before-capture','controller-after-build','source-after-build','source-deadline','bad-source','source-during-use')
}
$cases=0
foreach($case in $modes){
    $digest=if($case -ceq 'bad-context'){'0'*64}else{$ContextSha256}
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $window=if($case -cin @('source-deadline','deadline-at-permit')){2000}else{10000}
    if($pinned){
        $lease=[Fleetory.Pilot.NativeExecutableLease]::new($PythonPath,$PythonSha256)
        $options=New-PinnedFixtureOptions $lease $clock
        if($case -ceq 'bad-selection'){$options.SelectionSha256='0'*64}
        try{$source=Start-PinnedPublicBuildSource @options}catch{$lease.Dispose();throw}
    }else{
        $start=[Diagnostics.ProcessStartInfo]::new($executable)
        $start.UseShellExecute=$false;$start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
        if($generated){
            $pin=if($case -ceq 'bad-selection'){'0'*64}else{$SelectionSha256}
            $mode=if($case -cin @('source-deadline','clock-restart')){'must-withhold'}elseif($case -ceq 'bad-context'){'normal'}else{'must-permit'}
            $words=@('-I','-S','-B',(Join-Path $PSScriptRoot 'PublicBuildSourceFixture.py'),$FixtureRoot,$mode,$pin)
        }else{
            $mode=if($case -ceq 'bad-source'){'magic'}else{'normal'}
            $words=@('-NoProfile','-File',(Join-Path $PSScriptRoot 'PublicBuildTransportFixture.ps1'),$mode)
        }
        foreach($word in $words){$start.ArgumentList.Add($word)}
        $child=[Diagnostics.Process]::Start($start)
        $source=[Fleetory.Pilot.PublicBuildSourceTransport]::new($child,$clock,(305000+$window))
    }
    $sourceFixture=@{builds=0;removes=0;inspects=0;uses=0;afterBuild=0;originalAge=$clock;alive=($case -cne 'controller-before-capture');image=('sha256:'+('d'*64))}
    $native={param([string[]]$Arguments,[byte[]]$Bytes)
        if($Arguments[0] -ceq 'build'){
            $sourceFixture.builds++
            if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() -cne $ContextSha256){throw 'Unexpected context'}
            if($case -ceq 'clock-restart'){$sourceFixture.originalAge.Restart()}
            if($case -ceq 'controller-after-build'){$sourceFixture.alive=$false}
            if($case -ceq 'source-after-build'){$child.Kill();if(-not $child.WaitForExit(5000)){throw 'Source loss unconfirmed'}}
            if($case -ceq 'source-deadline'){Start-Sleep -Milliseconds 2100}
            return [Tuple[int,byte[],byte[]]]::new(0,[Text.Encoding]::ASCII.GetBytes($sourceFixture.image+"`n"),[byte[]]@())
        }
        if($Arguments[1] -ceq 'rm'){
            $sourceFixture.removes++
            return [Tuple[int,byte[],byte[]]]::new(0,[Text.Encoding]::ASCII.GetBytes('Deleted: '+$sourceFixture.image+"`n"),[byte[]]@())
        }
        $sourceFixture.inspects++
        return [Tuple[int,byte[],byte[]]]::new(1,[byte[]]@(),[Text.Encoding]::ASCII.GetBytes('Error: no such image: '+$sourceFixture.image+"`n"))
    }
    $alive={
        if($sourceFixture.builds -gt 0){
            $sourceFixture.afterBuild++
            if($sourceFixture.afterBuild -eq 2){
                if($case -ceq 'controller-at-permit'){return $false}
                if($case -ceq 'deadline-at-permit'){Start-Sleep -Milliseconds 2100}
            }
        }
        return $sourceFixture.alive
    }
    $use={param($Context,$Client,$SourceAlive)
        $null=[Fleetory.Pilot.PublicBuildImageCustody]::Id($Context,$Client)
        if(-not (& $SourceAlive)){throw 'Composed source/controller callback unavailable before use'}
        $sourceFixture.uses++
        $replay=$false;try{$source.RequestBeforeSdk()}catch{$replay=$true}
        if(-not $replay){throw 'Pre-SDK permit replay accepted'}
        if($case -ceq 'source-during-use'){
            $child.Kill();if(-not $child.WaitForExit(5000)){throw 'Source loss during use unconfirmed'}
            if(& $SourceAlive){throw 'Composed callback accepted dead source during use'}
        }
        return 'generated source consumed'
    }
    $failed=$false
    try{$result=Invoke-PublicBuildSourceTransaction $source $digest $native $alive $use}
    catch{
        if($case -ceq 'normal'){throw}
        $refusal=if($pinned){'Source context request changed'}else{'Source pin refused'}
        if($case -ceq 'bad-context' -and $_.Exception.GetBaseException().Message -cne $refusal){throw}
        $failed=$true
    }finally{if($pinned){$lease.Dispose()}}
    if($generated){
        if($null -eq $source.SourceExitCode){throw 'Unconfirmed child exit'}
        if($case -ceq 'bad-selection'){
            if($source.SourceExitCode -ne 37){throw 'Selection mismatch did not refuse capture'}
        }elseif($case -cne 'bad-context' -and $source.SourceExitCode -ne 0){throw ('Unexpected permit state or peer failure in '+$case)}
        if($case -cin @('controller-at-permit','deadline-at-permit') -and $sourceFixture.afterBuild -ne 2){throw 'Missing final check'}
    }
    if($failed -ne ($case -cne 'normal')){throw 'Unexpected source transaction result'}
    $expectedBuild=if($case -cin @('bad-source','controller-before-capture','bad-selection','bad-context')){0}else{1}
    if($sourceFixture.builds -ne $expectedBuild -or $sourceFixture.removes -ne $expectedBuild -or $sourceFixture.inspects -ne $expectedBuild -or $sourceFixture.uses -ne $(if($case -cin @('normal','source-during-use')){1}else{0})){throw 'Original source/image cleanup counts differ'}
    if($source.IsAlive()){throw 'Source still alive after transaction'}
    $replay=$false;try{$null=Invoke-PublicBuildSourceTransaction $source $digest $native $alive $use}catch{$replay=$true}
    if(-not $replay -or $sourceFixture.builds -ne $expectedBuild){throw 'Source transaction replay reached native backend'}
    $cases++
}
if($pinned){Write-Output "PASS $cases pinned source transactions and $controls launch controls"}
elseif($generated){Write-Output "PASS $cases generated Python to .NET source transactions"}
else{Write-Output "PASS $cases live source/image transaction cases; synthetic backend; no native resources"}
