#requires -Version 7.3
# Called in the focused generated lease test's environment, with an isolated script scope.
param([string]$Exe,[string]$Hash,[string]$Source)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$control=[Text.Encoding]::UTF8.GetBytes('{}')
$lease=[Fleetory.Pilot.NativeExecutableLease]::new($exe,$hash)
$script:proofs=[Collections.Generic.List[object]]::new()
$script:fault='none'
$script:refused=0
$assertBound=${function:Assert-PilotPreparationStart}
function Assert-PilotPreparationStart($Child,$Lease,$Root,$Stage,$BootstrapSha256,$Pipe){
    $handles=@($Pipe,$Child.StandardOutput.BaseStream,$Child.StandardError.BaseStream) | ForEach-Object {Get-ObservedPipeHandle $_}
    Assert-ImmuData ($handles.Count -eq 3 -and $handles.IsClosed -notcontains $true) 'prepare-open-pipes'
    Assert-ImmuData ([object]::ReferenceEquals($Lease,$script:lease) -and $Child.StartInfo.Environment.Count -eq [int]$IsWindows) 'prepare-live-lease'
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
    & $assertBound $Child $Lease $Root $Stage $BootstrapSha256 $Pipe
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
try{
    $catalog=@{Executable=$exe;InputBytes=$control;TimeoutSeconds=20;OutputLimit=262144;ExecutableLease=$lease;
        RetainedPreparation='catalog';BootstrapSha256=$source;RetainedRoot=$repo}
    $prepare=$catalog.Clone()
    $prepare.RetainedPreparation='prepare'
    $purpose=$catalog.Clone()
    $purpose.RetainedPreparation='original-prepare'
    $purpose.BootstrapSha256=(Get-HistoricalInputFileHash (Join-Path $repo 'eng/pilot/historical/original_four_source_bootstrap.py') 1048576).sha256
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
    $lease.Check()
}finally{
    ${function:Assert-PilotPreparationStart}=$assertBound
    $lease.Dispose()
}
Assert-HistoricalLeaseReleased $lease
foreach($group in $script:proofs){
    Assert-ImmuData ($group.handles.IsClosed -notcontains $false) 'prepare-closed'
}
Assert-ImmuData ($script:proofs.Count -eq 24 -and $script:refused -eq 69) 'prepare-proof-counts'
function Assert-PreparationOrder($Ticket,[string]$Stage){
    try{$null=Invoke-RetainedPreparation $Ticket $Stage $control}
    catch{
        if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: service-peer-preparation-order'){throw}
        return
    }
    throw "Unexpected preparation at $Stage."
}
foreach($options in @(@{},@{OriginalBootstrap=$purpose.BootstrapSha256})){
    $ticket=New-RetainedPreparation $exe $hash $source $repo @options
    $failedLease=$ticket.lease
    try{
        Assert-PreparationOrder $ticket 'original-prepare'
        Assert-PreparationOrder $ticket 'prepare'
        $refusal=Invoke-RetainedPreparation $ticket 'catalog' $control
        Assert-ImmuData ($refusal.ExitCode -eq 1 -and $ticket.stage -ceq 'failed') 'catalog-terminal'
        foreach($phase in 'catalog','prepare','original-prepare'){Assert-PreparationOrder $ticket $phase}
    }finally{Close-RetainedPreparation $ticket}
    Assert-HistoricalLeaseReleased $failedLease
}
# The test control has a valid outer digest but the wrong preparation context.
function Test-PreparationContext($Field,[string]$Substitute){
    $context=New-RetainedPreparation $exe $hash $source $repo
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
