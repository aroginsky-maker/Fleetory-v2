#requires -Version 7.3
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $repo 'eng/pilot/historical/RetainedDataStageHost.ps1')
$script:opens=0;$script:callbacks=0;$checks=0
function Assert-ImmuData($Condition,[string]$Category){if(-not $Condition){throw $Category}}
function Open-RetainedServiceUsePeer {$script:opens++;throw 'unexpected-peer-open'}
function Close-RetainedServiceUsePeer {}
$outside=@(
    (Join-Path $repo '../offline/retained-inputs'),
    (Join-Path $repo 'artifacts/not-a-native-pair/retained-inputs'),
    (Join-Path $repo 'artifacts/native-pair-00000000-0000-0000-0000-000000000000/provider-inputs'),
    (Join-Path $repo 'artifacts/native-pair-00000000-0000-0000-0000-000000000000/../retained-inputs'),
    (Join-Path $repo 'artifacts/native-pair-00000000-0000-0000-0000-000000000000/retained-inputs/extra')
)
foreach($mode in @('normal','exit-on-request','expire-after-restore')){
    foreach($path in $outside){
        try{
            $null=Invoke-RetainedDataStageHost $repo 'unused' $path @{} @{} @{} $null @{ImageClaimed=$false} $null -Mode $mode -GeneratedAfterCapture {$script:callbacks++}
            throw 'outside-callback-accepted'
        }catch{
            if($_.Exception.Message -cne 'retained-host-generated-callback-root'){throw}
        }
        $checks++
    }
}
if($script:opens -ne 0 -or $script:callbacks -ne 0){throw 'boundary-performed-work'}
# Inert doubles exercise the host's late cleanup boundary, with no child or Docker client.
function Test-HostRelease([bool]$ReceiveFault,[bool]$ImageFault,[bool]$PeerFault){
    $state=@{}
    $fixtureImage=@{ImageClaimed=$true}
    $fixturePeer=@{cancel=@{Token='generated'};statusChecks=0;codeFiles=0;codePlanSha256='unused';closed=$true}
    $calls=[Collections.Generic.List[string]]::new()
    $faults=[Collections.Generic.List[Exception]]::new()
    function Enter-RetainedDockerUse {}
    function Open-RetainedServiceUsePeer {return $fixturePeer}
    function Receive-RetainedServicePayload {
        if($ReceiveFault){
            $faults.Add([IO.IOException]::new('Generated capture failure.'))
            throw $faults[-1]
        }
    }
    function Confirm-RetainedServiceUseLive {}
    function Invoke-RetainedPostgresTarget {
        return @{verified=$true;cleanupVerified=$true;nativePgRestores=2;nativeAuditRestored=$false;
            serverStarted=$false;runtimeLoginVerified=$false;admissionLossAfterPgRestoreVerified=$true;
            ownRemovalCalls=1;ownedAuditRemovalCalls=1;configurationSha256='generated'}
    }
    function Complete-RetainedDockerUse {}
    function Test-AuditDataImageClosed($Context){return -not $Context.ImageClaimed}
    function Remove-AuditDataImage($Context){
        if(-not [object]::ReferenceEquals($Context,$fixtureImage)){throw 'image-substituted'}
        $calls.Add('image')
        if($ImageFault){
            $faults.Add([IO.IOException]::new('Generated image failure.'))
            throw $faults[-1]
        }
        $Context.ImageClaimed=$false
    }
    function Close-RetainedServiceUsePeer($Value){
        if(-not [object]::ReferenceEquals($Value,$fixturePeer)){throw 'peer-substituted'}
        $calls.Add('peer')
        if($PeerFault){
            $faults.Add([IO.IOException]::new('Generated peer failure.'))
            throw $faults[-1]
        }
    }
    $commit=@{configurationSha256='generated';imageId='unused';probeSha256='unused'}
    $reports=[Collections.Generic.List[object]]::new()
    $received=$null
    try{
        Invoke-RetainedDataStageHost $repo 'unused' 'unused' @{} $commit @{} $null $fixtureImage $null -Mode exit-on-request |
            ForEach-Object {$reports.Add($_)}
    }catch{$received=$_.Exception}
    $total=[int]$ReceiveFault+[int]$ImageFault+[int]$PeerFault
    if(($calls -join ',') -cne 'image,peer' -or $faults.Count -ne $total){throw 'host-cleanup-order'}
    if($total -eq 0){
        if($null -ne $received -or $reports.Count -ne 1 -or -not $reports[0].verified){throw 'host-cleanup-control'}
        return
    }
    if($reports.Count -ne 0){throw 'host-cleanup-early-receipt'}
    $actual=if($received -is [AggregateException]){$received.InnerExceptions}else{$received}
    if(@($actual).Count -ne $total){throw 'host-cleanup-lost-error'}
    for($i=0;$i -lt $total;$i++){
        if(-not [object]::ReferenceEquals(@($actual)[$i],$faults[$i])){throw 'host-cleanup-error-identity'}
    }
}
foreach($closeFailure in @($false,$true)){
    Test-HostRelease $false $false $closeFailure
    Test-HostRelease $true $false $closeFailure
    Test-HostRelease $true $true $closeFailure
}
Write-Host 'RETAINED HOST CLEANUP PASS 6 cases, exact error order, no early receipt.'
@{schema='fleetory.retained-data-host-callback-boundary.v1';rejected=$checks;peerOpens=0;callbackCalls=0;originalInputsRead=$false;verified=$true}|ConvertTo-Json -Compress
