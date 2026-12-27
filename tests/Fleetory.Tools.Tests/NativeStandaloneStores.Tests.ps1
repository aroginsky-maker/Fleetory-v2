#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../eng/pilot/ProviderRecoveryCredential.ps1')
foreach ($fixture in 'NativeSignerFixture','NativeAuditFixture','NativeJournalFixture','NativeWorkerRuntime','NativeAuditDataFixture','NativeStandaloneStores') {
    . (Join-Path $PSScriptRoot "$fixture.ps1")
}

function Assert-Case([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function Assert-Blocked([scriptblock]$Attempt,[int]$Dispatched=0,[string]$Reason='') {
    $before = $script:mutations.Count
    $refused = $false
    try { $null = & $Attempt } catch {
        if ($_.Exception.GetBaseException().Message -cnotmatch '^(Native signer fixture refused: |Audit (?:image|container) live custody refused|Audit native ID |Ambiguous native create response|Lost (create|removal) reply)'){throw}
        if($Reason -and $_.Exception.GetBaseException().Message -cne "Native signer fixture refused: $Reason"){throw}
        $refused = $true
    }
    Assert-Case ($refused -and $script:mutations.Count -eq ($before+$Dispatched)) 'Unexpected refusal or mutation count'
    $script:refusals++
}

function New-Reply([string]$Text, [int]$ExitCode = 0, [string]$Stderr = '') {
    return @{ExitCode=$ExitCode; Stdout=$Text; Stderr=$Stderr
        StdoutBytes=[Text.Encoding]::UTF8.GetBytes($Text); StderrBytes=[Text.Encoding]::UTF8.GetBytes($Stderr)}
}

function Invoke-Docker([string[]]$Arguments, [byte[]]$InputBytes, [int]$TimeoutSeconds, [switch]$AllowFailure) {
    $command = $Arguments -join ' '
    $lookup = $Arguments[-1]
    if ($Arguments[0] -ceq 'inspect' -or $command.StartsWith('image inspect ')) {
        $script:inspected.Add($lookup)
        if($script:occupied -ceq $lookup){return New-Reply '[{}]'}
        if($script:live.ContainsKey($lookup)){
            $item=$script:live[$lookup]
            return New-Reply (ConvertTo-Json -InputObject @($item) -Depth 8 -Compress)
        }
        foreach($item in $script:live.Values){
            if($item.ContainsKey('Name') -and "/$lookup" -ceq $item.Name){throw 'Name adoption attempted'}
        }
        $kind = if ($Arguments[0] -ceq 'image') { 'image' } else { 'object' }
        return New-Reply "[]`n" 1 "Error: No such $kind`: $lookup`n"
    }
    $script:mutations.Add($command)
    if ($Arguments[0] -ceq 'build') {
        Assert-Case ([Text.Encoding]::UTF8.GetString($InputBytes) -ceq (Get-NativeAuditBuildDefinition $script:session)) 'Unexpected image definition'
        $info = $script:image
    }
    elseif ($Arguments[0] -ceq 'run') { $info = $script:stores[$Arguments[4]] }
    elseif ($Arguments[0] -ceq 'rm' -or $command.StartsWith('image rm ')) {
        $script:live.Remove($lookup)
        if ($script:loseRemoval) { throw 'Lost removal reply' }
        if ($Arguments[0] -ceq 'image') { return New-Reply "Deleted: $lookup`n" }
        return New-Reply "$lookup`n"
    }
    else { throw 'Unexpected Docker operation' }
    $info.Created = [DateTimeOffset]::UtcNow.ToString('o')
    $script:live[$info.Id] = $info
    if ($script:loseCreate) { throw 'Lost create reply' }
    if ($script:malformed) { return New-Reply "$($info.Id)`nextra`n" }
    return New-Reply "$($info.Id)`n"
}

function New-Case {
    $script:mutations = [Collections.Generic.List[string]]::new()
    $script:inspected=[Collections.Generic.List[string]]::new()
    $script:occupied=$null
    $script:live = @{}
    $script:loseCreate = $script:loseRemoval = $script:malformed = $false
    $script:session = [guid]::NewGuid().ToString('D')
    $root = Join-Path ([IO.Path]::GetTempPath()) $session
    $pg = 'sha256:' + ('1' * 64)
    $script:state = New-StandaloneState $session $root $pg ('sha256:' + ('2' * 64)) ('sha256:' + ('3' * 64))
    $script:image = @{
        Id='sha256:' + ('4' * 64); RepoTags=@(); RepoDigests=@()
        Config=@{User='3322:3322'; Labels=@{'fleetory.native-audit.build'=$session}}
        RootFS=@{Type='layers'; Layers=@('sha256:' + ('5' * 64))}
    }
    $script:db = @{
        Id='a' * 64; Name='/fleetory-native-journal-' + $session.Replace('-',''); Image=$pg
        Config=@{Image=$script:nativeJournalImage; Labels=@{'fleetory.native-journal.session'=$session}}
    }
    $script:audit = @{
        Id='b' * 64; Name='/fleetory-native-audit-' + $session.Replace('-',''); Image=$image.Id
        Config=@{Image=$image.Id; Labels=@{'fleetory.native-audit.session'=$session}}
    }
    $script:stores = @{}
    foreach ($store in $db,$audit) { $stores[$store.Name.Substring(1)] = $store }
}

function Start-Case {
    $null = New-StandaloneAuditImage $state
    $null = Start-StandaloneStore $state postgres
    $null = Start-StandaloneStore $state audit
    Assert-Case ($state.ImageId -ceq $image.Id -and $state.Database.Id -ceq $db.Id -and $state.Audit.Id -ceq $audit.Id) 'Wrong receipt identities'
}

$script:refusals=0
New-Case
Start-Case
Assert-Blocked { Remove-StandaloneStore $state postgres }
Assert-Blocked { Remove-StandaloneAuditImage $state }
$null = Remove-StandaloneStore $state audit
$null = Remove-StandaloneStore $state postgres
$null = Remove-StandaloneAuditImage $state
$auditArgs = Get-NativeAuditArguments $session $db.Id
$auditArgs[-3] = $image.Id
$expected = @(
    'build --quiet --network none --pull=false -'
    (Get-NativeJournalArguments $session) -join ' '
    $auditArgs -join ' '
    "rm -f -v $($audit.Id)"
    "rm -f -v $($db.Id)"
    "image rm --no-prune $($image.Id)"
)
Assert-Case ($live.Count -eq 0 -and ($mutations -join "`n") -ceq ($expected -join "`n")) 'Wrong mutation sequence'
Assert-Blocked { Remove-StandaloneAuditImage $state }
foreach($role in 'audit','postgres'){
    Assert-Blocked { Remove-StandaloneStore $state $role }
    Assert-Blocked { Start-StandaloneStore $state $role } -Reason 'standalone-replay'
}

New-Case
$script:loseCreate = $true
Assert-Blocked { New-StandaloneAuditImage $state } 1
Assert-Case ($live.ContainsKey($image.Id)) 'Lost build was never dispatched'
$script:loseCreate = $false
Assert-Blocked { New-StandaloneAuditImage $state }
Assert-Blocked { Remove-StandaloneAuditImage $state }

foreach ($field in 'Image','Name','Id') {
    New-Case
    Start-Case
    $audit[$field] = $db[$field]
    $reason=if($field -ceq 'Id'){'inspection'}else{'audit-ownership'}
    Assert-Blocked { Remove-StandaloneStore $state audit } -Reason $reason
}
New-Case
Start-Case
$image.RepoTags = @('foreign:latest')
$null = Remove-StandaloneStore $state audit
$null = Remove-StandaloneStore $state postgres
Assert-Blocked { Remove-StandaloneAuditImage $state }
New-Case
Start-Case
Assert-Blocked { Remove-StandaloneStore ($state.Clone()) audit }
$state.Audit = $state.Database
Assert-Blocked { Remove-StandaloneStore $state audit }

New-Case
Start-Case
$state.Audit.Id = $db.Id
Assert-Blocked { Remove-StandaloneStore $state audit }

New-Case
$null = New-StandaloneAuditImage $state
$null = Start-StandaloneStore $state postgres
$script:loseCreate = $true
Assert-Blocked { Start-StandaloneStore $state audit } 1
Assert-Case ($live.ContainsKey($audit.Id)) 'Lost create was never dispatched'
$script:loseCreate = $false
Assert-Blocked { Start-StandaloneStore $state audit }
Assert-Blocked { Remove-StandaloneStore $state audit }
Assert-Blocked { Remove-StandaloneStore $state postgres }
Assert-Blocked { Remove-StandaloneAuditImage $state }

New-Case
Start-Case
$script:loseRemoval = $true
Assert-Blocked { Remove-StandaloneStore $state audit } 1
Assert-Case (!$live.ContainsKey($audit.Id)) 'Lost removal was never dispatched'
$script:loseRemoval = $false
Assert-Blocked { Remove-StandaloneStore $state audit }
Assert-Blocked { Remove-StandaloneStore $state postgres }
Assert-Blocked { Remove-StandaloneAuditImage $state }
# An independent untagged build remains releasable after an unresolved database create.
foreach ($failure in 'loseCreate','malformed') {
    New-Case
    New-StandaloneAuditImage $state
    Set-Variable -Name $failure -Scope Script -Value $true
    Assert-Blocked { Start-StandaloneStore $state postgres } 1
    Set-Variable -Name $failure -Scope Script -Value $false
    Assert-Blocked { Start-StandaloneStore $state postgres }
    Assert-Blocked { Remove-StandaloneStore $state postgres }
    Assert-Blocked { Start-StandaloneStore $state audit }
    Remove-StandaloneAuditImage $state
    Assert-Case ($live.Count -eq 1 -and $live.ContainsKey($db.Id)) 'Database custody was invented'
}

New-Case
Start-Case
$state.Audit = $null
Assert-Blocked { Remove-StandaloneStore $state postgres }
Assert-Blocked { Remove-StandaloneAuditImage $state }

New-Case
New-StandaloneAuditImage $state
$image.RepoDigests=@('foreign@sha256:'+('8'*64))
Assert-Blocked { Remove-StandaloneAuditImage $state }
$image.RepoDigests=@()
$script:loseRemoval=$true
Assert-Blocked { Remove-StandaloneAuditImage $state } 1
$script:loseRemoval=$false
Assert-Blocked { Remove-StandaloneAuditImage $state }

New-Case
$script:malformed=$true
Assert-Blocked { New-StandaloneAuditImage $state } 1
$script:malformed=$false
Assert-Blocked { Remove-StandaloneAuditImage $state }
Assert-Blocked { Start-StandaloneStore $state postgres }

# The journal-only owner has no derived image and may never create an audit container.
New-Case
$journal=New-StandaloneState $session $state.Root $state.PgImageId $state.BaseImageId
Start-StandaloneStore $journal postgres
Assert-Blocked { Start-StandaloneStore $journal audit }
Remove-StandaloneStore $journal postgres
Assert-Case ($live.Count -eq 0) 'Journal-only fixture was not removed'
New-Case
$script:occupied=$state.ImageName
Assert-Blocked { New-StandaloneAuditImage $state } -Reason 'name-absence'
New-Case
New-StandaloneAuditImage $state
$script:occupied=$state.Database.Name
Assert-Blocked { Start-StandaloneStore $state postgres } -Reason 'name-absence'
Remove-StandaloneAuditImage $state

New-Case
New-StandaloneAuditImage $state
Start-StandaloneStore $state postgres
$script:occupied=$state.Audit.Name
Assert-Blocked { Start-StandaloneStore $state audit } -Reason 'name-absence'
Remove-StandaloneStore $state postgres
Remove-StandaloneAuditImage $state

New-Case
New-StandaloneAuditImage $state
Start-StandaloneStore $state postgres
$audit.Id=$db.Id
Assert-Blocked { Start-StandaloneStore $state audit } 1 'standalone-parent'
$count=$script:inspected.Count
Assert-Blocked { Remove-StandaloneStore $state audit } -Reason 'standalone-parent'
Assert-Blocked { Remove-StandaloneStore $state postgres } -Reason 'standalone-audit-unresolved'
Assert-Case ($script:inspected.Count -eq $count) 'Parent ID was followed as an audit receipt'
if($script:refusals -ne 49){throw "Unexpected standalone refusal count $script:refusals"}
Write-Host "NATIVE STANDALONE RECEIPTS PASS $script:refusals"
