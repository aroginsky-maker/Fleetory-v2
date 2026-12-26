#requires -Version 7.3
# Called in the focused generated lease test's environment, with an isolated script scope.
param([string]$Exe,[string]$Hash,[string]$Source)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Synthetic bounds include the space, quotes, final NUL and possible escaping.
$limit=[Diagnostics.ProcessStartInfo]::new('x')
$limit.ArgumentList.Add(('"'*16380))
Assert-PilotPurposeCommand $limit
$limit.FileName+='x'
try{
    Assert-PilotPurposeCommand $limit
    throw 'Excessive command accepted.'
}catch{
    if($_.Exception.Message -cne 'Retained purpose command too long.'){throw}
}
$control=[Text.Encoding]::UTF8.GetBytes('{}')
$lease=[Fleetory.Pilot.NativeExecutableLease]::new($exe,$hash)
$script:proofs=[Collections.Generic.List[object]]::new()
$script:fault='none'
$script:refused=0
$assertBound=${function:Assert-PilotPreparationStart}
$script:purposeProofs=[Collections.Generic.List[object]]::new()
function Assert-PilotPreparationStart($Child,$Lease,$Root,$Stage,$BootstrapSha256,$Pipe,$PurposePins,$CatalogPins,$ServicePins){
    $handles=@($Pipe,$Child.StandardOutput.BaseStream,$Child.StandardError.BaseStream) | ForEach-Object {Get-ObservedPipeHandle $_}
    Assert-ImmuData ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $true) 'prepare-open-pipes'
    Assert-ImmuData ([object]::ReferenceEquals($Lease,$script:lease) -and $Child.StartInfo.Environment.Count -eq [int]$IsWindows) 'prepare-live-lease'
    if($Stage -ceq 'original-prepare'){
        $argv=$Child.StartInfo.ArgumentList
        $expected=@('-I','-S','-B','-c',$argv[4],(Join-Path $repo 'eng/pilot/historical/original_four_source_bootstrap.py'))
        foreach($name in Get-RetainedPurposeNames){$expected+=$script:pins[$name]}
        $packed=foreach($name in Get-RetainedDependencyNames){$script:pins[$name]}
        $expected+=($packed -join '')
        Assert-ImmuData ($expected[10] -cmatch '\A[0-9a-f]{2688}\z') 'prepare-dependency-pins'
        $expected+='--prepare'
        Assert-ImmuData ($argv.Count -eq 12 -and $argv[4].Length -gt 0 -and
            [StringComparer]::Ordinal.Equals(($argv -join [char]0),($expected -join [char]0))) 'prepare-purpose-argv'
    }
    if($Stage -ceq 'prepare'){
        $argv=$Child.StartInfo.ArgumentList
        $packed=foreach($name in $script:serviceNames){$script:servicePins[$name]}
        $expected=@('-I','-S','-B','-c',$argv[4],(Join-Path $repo 'eng/pilot/historical/retained_source_bootstrap.py'),
            $script:source,($packed -join ''),'peer','--prepare')
        Assert-ImmuData ($expected[7] -cmatch '\A[0-9a-f]{2688}\z') 'prepare-service-dependency-pins'
        Assert-ImmuData ($argv.Count -eq 10 -and $argv[4].Length -gt 0 -and
            [StringComparer]::Ordinal.Equals(($argv -join [char]0),($expected -join [char]0))) 'prepare-service-argv'
    }
    if($Stage -ceq 'catalog'){
        $argv=$Child.StartInfo.ArgumentList
        $packed=foreach($name in $script:catalogNames){$script:catalogPins[$name]}
        $expected=@('-I','-S','-B','-c',$argv[4],(Join-Path $repo 'eng/pilot/historical/retained_source_bootstrap.py'),
            $script:source,($packed -join ''),'catalog')
        Assert-ImmuData ($expected[7] -cmatch '\A[0-9a-f]{704}\z') 'prepare-catalog-dependency-pins'
        Assert-ImmuData ($argv.Count -eq 9 -and $argv[4].Length -gt 0 -and
            [StringComparer]::Ordinal.Equals(($argv -join [char]0),($expected -join [char]0))) 'prepare-catalog-argv'
    }
    if($script:fault -match '^(catalog|purpose|service)-([0-9]+)$'){
        $index=[int]$Matches[2]
        if($Matches[1] -ceq 'catalog'){$script:catalogProofs.Add($handles);$packedIndex=7}
        elseif($Matches[1] -ceq 'service'){$script:serviceProofs.Add($handles);$packedIndex=7}
        else{$script:purposeProofs.Add($handles);$packedIndex=10}
        $argv[$index]=if($index -eq $packedIndex){$argv[$index].Substring(0,$argv[$index].Length-64)+('0'*64)}else{'unexpected'}
        & $assertBound $Child $Lease $Root $Stage $BootstrapSha256 $Pipe $PurposePins $CatalogPins $ServicePins
        throw 'Changed argument accepted before input.'
    }
    $script:proofs.Add(@{handles=$handles;stage=$Stage;child=$Child})
    switch($script:fault){
        'argument' {$Child.StartInfo.ArgumentList[4]='unexpected'}
        'extra' {$Child.StartInfo.ArgumentList.Add('unexpected')}
        'cwd' {$Child.StartInfo.WorkingDirectory='unexpected'}
        'path' {$Child.StartInfo.FileName='unexpected'}
        'pipe' {$Pipe=$Child.StandardError.BaseStream}
        'digest' {$BootstrapSha256='0'*64}
        'cancel' {$observationCancel.Cancel()}
    }
    & $assertBound $Child $Lease $Root $Stage $BootstrapSha256 $Pipe $PurposePins $CatalogPins $ServicePins
}
function Test-PrepareRefused($Parameters,[string]$Reason,[string]$Fault='none'){
    $prior=$script:proofs.Count
    $script:fault=$Fault
    try{
        $null=Invoke-NativeBytes @Parameters
        throw 'Unexpected successful call.'
    }catch{
        $failure=$_.Exception.GetBaseException()
        if($Fault -ceq 'cancel'){
            if($failure -isnot [OperationCanceledException]){throw}
        }elseif($failure.Message -cne $Reason){throw}
        Assert-ImmuData ($script:proofs.Count -eq ($prior+[int]($Fault -cne 'none'))) 'expected-start-count'
        $script:refused++
    }finally{$script:fault='none'}
}
function Test-PrepareProfile($Options){
    $limit=if($Options.RetainedPreparation -ceq 'catalog'){262144}else{184320}
    foreach($override in @(@{ClassicDockerEnvironment=$true},@{DockerClientEnvironment=$true},@{DirectPython=$true},
        @{ExecutableLease=$null},@{ObserveProcess={throw 'forbidden'}},@{ObserveBeforeInput=$true},@{TimeoutSeconds=21},
        @{OutputLimit=262145},@{Arguments=@('-c','unexpected')},@{InputBytes=[byte[]]::new(0)},
        @{InputBytes=[byte[]]::new($limit+1)})){
        $case=$Options.Clone()
        foreach($key in $override.Keys){$case[$key]=$override[$key]}
        Test-PrepareRefused $case 'Retained preparation profile refused.'
    }
    foreach($root in 'relative',(Join-Path $repo '../unexpected'),$Options.Executable){
        $case=$Options.Clone()
        $case.RetainedRoot=$root
        Test-PrepareRefused $case 'Retained preparation root refused.'
    }
    foreach($item in 'BootstrapSha256','RetainedPreparation'){
        $case=$Options.Clone()
        $case[$item]=if($item -ceq 'BootstrapSha256'){'0'*64}else{'other'}
        Test-PrepareRefused $case 'Retained preparation bootstrap refused.'
    }
    foreach($item in 'extra','cwd','path','pipe'){Test-PrepareRefused $Options 'Retained preparation start refused.' $item}
    Test-PrepareRefused $Options 'Retained preparation command refused.' 'argument'
    Test-PrepareRefused $Options 'Retained preparation bootstrap refused.' 'digest'
    Test-PrepareRefused $Options '' 'cancel'
}
function Test-PreparePins($Options,[string]$Field,[string[]]$Names,$WrongStages){
    $reason='Retained preparation bootstrap refused.'
    foreach($stage in $WrongStages){
        $case=$stage.Clone()
        $case[$Field]=$Options[$Field]
        Test-PrepareRefused $case 'Retained preparation profile refused.'
    }
    $case=$Options.Clone()
    $case.Remove($Field)
    Test-PrepareRefused $case $reason
    foreach($key in $Names){
        foreach($change in 'missing','extra','case','non-string','newline','wrong'){
            $copy=$Options[$Field].Clone()
            $failure=$reason
            switch($change){
                'missing' {$copy.Remove($key)}
                'extra' {$copy['other.py']=$copy[$key]}
                'case' {$copy.Remove($key);$copy[$key.ToUpperInvariant()]=$Options[$Field][$key]}
                'non-string' {$copy[$key]=@($copy[$key])}
                'newline' {$copy[$key]+="`n"}
                'wrong' {
                    $copy[$key]='0'*64
                    if($key -cne 'retained_source_bootstrap.py'){$failure='Audit data fixture refused: service-peer-purpose-source'}
                }
            }
            $case[$Field]=$copy
            Test-PrepareRefused $case $failure
        }
    }
}
function Test-ChangedArguments($Options,[string]$Profile,[int]$Count){
    for($index=0;$index -lt $Count;$index++){
        $script:fault="$Profile-$index"
        try{
            $null=Invoke-NativeBytes @Options
            throw 'Changed preparation argument accepted.'
        }catch{
            if($_.Exception.GetBaseException().Message -cne 'Retained preparation command refused.'){throw}
        }finally{$script:fault='none'}
    }
}
try{
    $catalog=@{Executable=$exe;InputBytes=$control;TimeoutSeconds=20;OutputLimit=262144;ExecutableLease=$lease;
        RetainedPreparation='catalog';BootstrapSha256=$source;RetainedRoot=$repo}
    $prepare=$catalog.Clone()
    $prepare.RetainedPreparation='prepare'
    $purpose=$catalog.Clone()
    $purpose.RetainedPreparation='original-prepare'
    $script:catalogProofs=[Collections.Generic.List[object]]::new()
    $script:catalogNames=@(Get-RetainedCatalogNames)
    $script:catalogPins=@{'retained_source_bootstrap.py'=$source}
    foreach($name in $catalogNames){
        $catalogPins[$name]=(Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/'+$name)) 1048576).sha256
    }
    Assert-ImmuData ($catalogNames.Count -eq 11 -and $catalogPins.Count -eq 12) 'prepare-catalog-pin-count'
    $catalog.CatalogPins=$catalogPins
    $pins=@{}
    foreach($name in Get-RetainedPurposeNames){
        $pins[$name]=(Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/historical/'+$name)) 1048576).sha256
    }
    $script:serviceProofs=[Collections.Generic.List[object]]::new()
    $script:serviceNames=@(Get-RetainedDependencyNames)
    $script:servicePins=@{'retained_source_bootstrap.py'=$source}
    foreach($name in $serviceNames){
        $pins[$name]=(Get-HistoricalInputFileHash (Join-Path $repo ('eng/pilot/'+$name)) 1048576).sha256
        $servicePins[$name]=$pins[$name]
    }
    Assert-ImmuData ($serviceNames.Count -eq 42 -and $servicePins.Count -eq 43) 'prepare-service-pin-count'
    $prepare.ServicePins=$servicePins
    Assert-ImmuData ($pins.Count -eq 46) 'prepare-pin-count'
    $purpose.BootstrapSha256=$pins['original_four_source_bootstrap.py']
    $purpose.PurposePins=$pins
    $ambient=[Environment]::CurrentDirectory
    foreach($case in @($catalog,$prepare,$purpose)){
        $refusal=Invoke-NativeBytes @case
        $expected=if($case.RetainedPreparation -ceq 'catalog'){'Retained public code catalog refused; no contents logged.'}
            elseif($case.RetainedPreparation -ceq 'original-prepare'){'Original four peer refused; no input contents logged.'}
            else{'Retained service peer refused; no input contents logged.'}
        Assert-ImmuData ($refusal.ExitCode -eq 1 -and $refusal.StdoutBytes.Length -eq 0 -and
            $refusal.Stderr.TrimEnd() -ceq $expected) 'generated-request-refused'
        Test-PrepareProfile $case
        Assert-ImmuData ([Environment]::CurrentDirectory -ceq $ambient) 'prepare-ambient-cwd'
    }
    Assert-ImmuData ($script:refused -eq 69) 'original-profile-count'
    Test-PreparePins $purpose 'PurposePins' @('original_four_peer.py','historical/retained_service_use.py') @($catalog,$prepare)
    Assert-ImmuData ($script:refused -eq 84) 'prepare-original-refusals'
    Test-PreparePins $catalog 'CatalogPins' @('retained_source_bootstrap.py',$catalogNames[0]) @($prepare,$purpose)
    Assert-ImmuData ($script:refused -eq 99) 'prepare-catalog-refusals'
    Test-PreparePins $prepare 'ServicePins' @('retained_source_bootstrap.py',$serviceNames[0]) @($catalog,$purpose)
    Test-ChangedArguments $prepare 'service' 10
    Test-ChangedArguments $purpose 'purpose' 12
    Test-ChangedArguments $catalog 'catalog' 9
    $lease.Check()
}finally{
    ${function:Assert-PilotPreparationStart}=$assertBound
    $lease.Dispose()
}
Assert-HistoricalLeaseReleased $lease
foreach($group in $script:proofs){
    Assert-ImmuData ($group.handles.IsClosed -notcontains $false) 'prepare-closed'
}
Assert-ImmuData ($script:proofs.Count -eq 24 -and $script:refused -eq 114) 'prepare-proof-counts'
Assert-ImmuData ($script:purposeProofs.Count -eq 12) 'prepare-purpose-count'
foreach($handles in $script:purposeProofs){
    Assert-ImmuData ($handles.IsClosed -notcontains $false) 'prepare-purpose-closed'
}
Assert-ImmuData ($script:catalogProofs.Count -eq 9) 'prepare-catalog-count'
foreach($handles in $script:catalogProofs){
    Assert-ImmuData ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $false) 'prepare-catalog-closed'
}
Assert-ImmuData ($script:serviceProofs.Count -eq 10) 'prepare-service-count'
foreach($handles in $script:serviceProofs){
    Assert-ImmuData ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $false) 'prepare-service-closed'
}
function Assert-PreparationOrder($Ticket,[string]$Stage){
    $options=@{}
    if($Stage -ceq 'catalog'){$options.CatalogPins=$script:catalogPins}
    try{$null=Invoke-RetainedPreparation $Ticket $Stage $control @options}
    catch{
        if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: service-peer-preparation-order'){throw}
        return
    }
    throw "Unexpected preparation at $Stage."
}
foreach($options in @(@{ServicePins=$servicePins},@{OriginalBootstrap=$purpose.BootstrapSha256;PurposePins=$pins})){
    $ticket=New-RetainedPreparation $exe $hash $source $repo @options
    $failedLease=$ticket.lease
    try{
        Assert-PreparationOrder $ticket 'original-prepare'
        Assert-PreparationOrder $ticket 'prepare'
        $refusal=Invoke-RetainedPreparation $ticket 'catalog' $control -CatalogPins $catalogPins
        Assert-ImmuData ($refusal.ExitCode -eq 1 -and $ticket.stage -ceq 'failed') 'catalog-terminal'
        foreach($phase in 'catalog','prepare','original-prepare'){Assert-PreparationOrder $ticket $phase}
    }finally{Close-RetainedPreparation $ticket}
    Assert-HistoricalLeaseReleased $failedLease
}
# The test control has a valid outer digest but the wrong preparation context.
function Test-PreparationContext($Field,[string]$Substitute){
    $context=New-RetainedPreparation $exe $hash $source $repo -ServicePins $servicePins
    $owned=$context.lease
    $pendingSlot=@{pythonLease=$null;holder=$null}
    $candidate=@{headerSha256=$header.sha256;nonce=$checked.nonce;codePlanSha256=$checked.codePlanSha256}
    try{
        $context.stage='ready'
        $context.headerSha256=$header.sha256
        $context.planSha256=$checked.planSha256
        $context.control=$checked.Clone()
        $context.control[$Field]=$Substitute
        try{
            Move-RetainedPreparedPeer $candidate $pendingSlot $context $repo
            throw 'Mismatched preparation accepted.'
        }catch{
            if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: service-peer-preparation-stage'){throw}
        }
        Assert-ImmuData ($null -eq $pendingSlot.holder -and $null -eq $pendingSlot.pythonLease -and
            [object]::ReferenceEquals($context.lease,$owned)) 'context-transfer-refused'
        $owned.RequireOpen()
    }finally{Close-RetainedPreparation $context}
    Assert-HistoricalLeaseReleased $owned
}
Test-PreparationContext 'root' $pilot
Test-PreparationContext 'nonce' ([Guid]::NewGuid().ToString('D'))
Test-PreparationContext 'codePlanSha256' ('f'*64)

# Reject a wrong parent before registration without leaving a live handle.
$seenOwner=@{}
$measureBirth=${function:Get-HistoricalNativeBirth}
try{
    function Get-HistoricalNativeBirth($Process){
        $seenOwner.handle=$Process.SafeHandle
        return & $measureBirth $Process
    }
    try{
        $null=Register-RetainedServicePeer @{parent=@{pid=-1}} @{} @{} @{} 'normal'
        throw 'Invalid parent accepted.'
    }catch{
        if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: service-peer-header-parent'){throw}
    }
    Assert-ImmuData ($seenOwner.handle.IsClosed) 'invalid-parent-handle-open'
}finally{${function:Get-HistoricalNativeBirth}=$measureBirth}
Write-Output 'PREPARATION CONTEXT PASS 3 context refusals before transfer, rejected parent handle closed.'
Write-Output 'PREPARATION PROFILE PASS 3 invalid controls, 48 profile refusals, 21 interrupted starts, 72 closed pipes, 10 stage refusals.'
Write-Output 'PREPARATION PINS PASS 15 invalid profiles refused before start.'
Write-Output 'PREPARATION ARGUMENTS PASS 12 substitutions refused before input, 36 closed pipes.'
Write-Output 'PREPARATION CATALOG PINS PASS 15 invalid profiles refused before start.'
Write-Output 'PREPARATION CATALOG ARGUMENTS PASS 9 substitutions refused before input, 27 closed pipes.'
Write-Output 'PREPARATION SERVICE PINS PASS 15 invalid profiles refused before start.'
Write-Output 'PREPARATION SERVICE ARGUMENTS PASS 10 substitutions refused before input, 30 closed pipes.'
