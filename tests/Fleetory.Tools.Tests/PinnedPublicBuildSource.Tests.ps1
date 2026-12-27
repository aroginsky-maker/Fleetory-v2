# Dot-sourced by PublicBuildSourceTransaction.Tests.ps1 for generated inputs only.
function New-PinnedFixtureOptions($Lease,$Age){
    $entry=Join-Path $PSScriptRoot '../../eng/pilot/public_build/publication_bootstrap.py'
    return @{
        Executable=$Lease;OriginalAge=$Age;DeadlineMilliseconds=315000;ControllerAlive={return $true}
        Bootstrap=[IO.File]::ReadAllBytes($entry);BootstrapSha256=$BootstrapSha256
        CodeFrame=[IO.File]::ReadAllBytes((Join-Path $FixtureRoot 'source-code.json'));CodeSha256=$CodeSha256
        Descriptor=[IO.File]::ReadAllBytes((Join-Path $FixtureRoot 'peer-fixture.json'))
        Directory=$FixtureRoot;SelectionSha256=$SelectionSha256;ContextSha256=$ContextSha256
    }
}

function Assert-PinnedRefusal([scriptblock]$Action,[string]$Reason,[switch]$BeforeDescriptor){
    try{$value=& $Action}
    catch{
        if($_.Exception.GetBaseException().Message -notlike $Reason){throw}
        if($BeforeDescriptor -and $_.Exception.GetBaseException().Data['PublicSourceExitCode'] -ne 37){throw 'Missing refused child exit'}
        return
    }
    if($value -is [IDisposable]){$value.Dispose()}
    throw 'Unexpected pinned source admission'
}

function Test-PinnedSourceLaunch {
    $zero='0'*64
    $pin=[Convert]::FromHexString($ContextSha256)
    Assert-PinnedRefusal {[Fleetory.Pilot.NativeExecutableLease]::new($PythonPath,$zero)} 'Native executable lease refused.'
    $count=1
    foreach($fault in @('bootstrap','frame','clock','controller','descriptor','arguments','environment','directory','copy','lease','before-plan','frozen','challenge')){
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $lease=[Fleetory.Pilot.NativeExecutableLease]::new($PythonPath,$PythonSha256)
        $transport=$null
        try{
            $options=New-PinnedFixtureOptions $lease $clock
            if($fault -cin @('bootstrap','frame','clock','controller','descriptor')){
                $reason='Pinned source launch refused'
                switch($fault){
                    'bootstrap' {$options.Bootstrap[0]=$options.Bootstrap[0] -bxor 1}
                    'frame' {$options.CodeFrame[0]=$options.CodeFrame[0] -bxor 1}
                    'controller' {$options.ControllerAlive={return 1}}
                    'descriptor' {$options.Descriptor=[byte[]]::new(262145)}
                    'clock' {$clock.Stop();$reason='Invalid source-only transport'}
                }
                Assert-PinnedRefusal {Start-PinnedPublicBuildSource @options} $reason
            }else{
                # Only this test harness observes the original object through its trusted start delegate.
                $probe=@{child=$null;active=$true}
                $start=[Action[Diagnostics.Process]]{
                    param($p)
                    $words=$p.StartInfo.ArgumentList
                    $nonce=$words[8]
                    # Restore the parent's request after spawning with a different nonce.
                    # Only the child's actual argv can expose this difference.
                    if($fault -ceq 'challenge'){$words[8]='0'*32}
                    try{$lease.Start($p);$probe.child=$p}finally{$words[8]=$nonce}
                }
                $check=[Action[Diagnostics.Process]]{param($p)[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($p)}
                $open={
                    [Fleetory.Pilot.PublicBuildSourceTransport]::StartPinned(
                        $lease.GetLaunchPath(),$options.Bootstrap,$BootstrapSha256,$options.CodeFrame,$CodeSha256,
                        $SelectionSha256,$ContextSha256,$FixtureRoot,$options.Descriptor,$clock,315000,
                        [Func[bool]]{return $probe.active},$start,$check)
                }
                if($fault -ceq 'challenge'){
                    Assert-PinnedRefusal $open 'Source readiness proof refused' -BeforeDescriptor
                    if($null -eq $probe.child){throw 'Missing challenge process'}
                    $count++
                    continue
                }
                $transport=& $open
                $info=$probe.child.StartInfo
                switch($fault){
                    'arguments' {$info.ArgumentList[3]='-m'}
                    'environment' {$info.Environment['PYTHONPATH']=$FixtureRoot}
                    'directory' {$info.WorkingDirectory=$PSScriptRoot}
                    'lease' {$lease.Dispose()}
                    'before-plan' {$probe.active=$false}
                    'copy' {
                        $copy=[Diagnostics.Process]::GetProcessById($probe.child.Id)
                        try{
                            Assert-PinnedRefusal {[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($copy)} 'Native executable lease refused.'
                            if($probe.child.HasExited){throw 'Copy consumed original launch'}
                        }finally{$copy.Dispose()}
                    }
                    'frozen' {
                        $options.Bootstrap[0]=0;$options.CodeFrame[0]=0;$options.Descriptor[0]=0
                    }
                }
                if($fault -cin @('copy','frozen')){
                    $bytes=$transport.Take($pin)
                    if($bytes.Length -le 0 -or -not $transport.IsAlive()){throw 'Frozen input unavailable'}
                    $info.ArgumentList[6]='0'*64
                    Assert-PinnedRefusal {$transport.RequestBeforeSdk()} 'Pinned source launch refused'
                    $exitCode=0
                }else{
                    $reason=if($fault -ceq 'lease'){'Native executable lease refused.'}else{'Pinned source launch refused'}
                    Assert-PinnedRefusal {$transport.Take($pin)} $reason
                    $exitCode=37
                }
                if($transport.IsAlive()){throw 'Launch refusal was reversible'}
                Assert-PinnedRefusal {$transport.Take($pin)} 'Source frame attempt refused'
                $transport.Dispose()
                if($transport.SourceExitCode -ne $exitCode){throw ('Missing source child exit in '+$fault)}
            }
            $count++
        }finally{
            try{if($null -ne $transport){$transport.Dispose()}}finally{$lease.Dispose()}
        }
    }
    return $count
}


function Test-PinnedInventorySource([string]$InventoryCase){
    if($InventoryCase -cnotin @('intact','replaced')){throw 'Invalid inventory case'}
    $pin=[Convert]::FromHexString($ContextSha256)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $lease=[Fleetory.Pilot.NativeExecutableLease]::new($PythonPath,$PythonSha256)
    try{
        $options=New-PinnedFixtureOptions $lease $clock
        $transport=Start-PinnedPublicBuildSource @options
        try{
            if($InventoryCase -ceq 'intact'){
                $bytes=$transport.Take($pin)
                $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
                if(-not $transport.IsAlive() -or $digest.ToLowerInvariant() -cne $ContextSha256){throw 'Unexpected inventory context'}
                $expectedExit=0
            }else{
                try{
                    $null=$transport.Take($pin)
                    throw 'Replaced package admitted'
                }catch{
                    $cause=$_.Exception.GetBaseException()
                    if($cause -isnot [IO.IOException] -or
                        $cause.Message -cnotin @('Truncated source frame','Source-only peer unavailable')){throw}
                }
                if($transport.IsAlive()){throw 'Refused source is still usable'}
                $expectedExit=37
            }
            Assert-PinnedRefusal {$transport.Take($pin)} 'Source frame attempt refused'
        }finally{$transport.Dispose()}
        if($transport.SourceExitCode -ne $expectedExit){throw 'Unexpected inventory source exit'}
    }finally{$lease.Dispose()}
    return "PASS pinned inventory $InventoryCase exit $($transport.SourceExitCode)"
}
