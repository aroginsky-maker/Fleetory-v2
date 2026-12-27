#requires -Version 7.3

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($helper in '../../eng/pilot/ProviderRecoveryCredential.ps1','../../eng/pilot/ImmuDataRoundtripPolicy.ps1',
    'NativeSignerFixture.ps1','NativeJournalFixture.ps1','NativeAuditFixture.ps1','NativePairFixture.ps1') {
    . (Join-Path $PSScriptRoot $helper)
}

function Assert-NativeJournal($Info, $Id, $Session, $ImageId, $Started, [switch]$CleanupOnly) {
    Assert-Case ($CleanupOnly -and $Info.Id -ceq $Id -and $Info.Image -ceq $ImageId -and
        $Info.Config.Labels['fleetory.native-journal.session'] -ceq $Session) 'unexpected journal metadata'
    $script:checks.Add($Id)
}

function Assert-Case([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "$script:caseName - $Message" }
}

function Assert-Refused([scriptblock]$Action) {
    try { $null = & $Action }
    catch { return }
    throw "$script:caseName - operation accepted"
}

function New-Reply($Text, [int]$ExitCode = 0, [string]$Stderr = '') {
    $bytes = $null
    if ($null -ne $Text) { $bytes = [Text.Encoding]::UTF8.GetBytes($Text) }
    return @{Stdout=$Text; StdoutBytes=[byte[]]$bytes; ExitCode=$ExitCode; Stderr=$Stderr; StderrBytes=[Text.Encoding]::UTF8.GetBytes($Stderr)}
}

function Pair-Ledger($State) {
    foreach ($store in @($State.Sides) + @($State.Audits)) {
        if ($null -ne $store.Id) { $script:ledger.Add($store.Id) }
    }
}

function Invoke-Docker([string[]]$Arguments, [byte[]]$InputBytes, [int]$TimeoutSeconds, [switch]$AllowFailure) {
    $script:calls.Add($Arguments -join ' ')
    switch -CaseSensitive ($Arguments[0]) {
        'build' {
            Assert-Case (($Arguments -join ' ') -ceq 'build --quiet --network none --pull=false -') 'unexpected build dispatch'
            if ($script:throwBuild) { throw 'Simulated lost build reply' }
            return $script:buildReply
        }
        'image' {
            $image = $script:image
            Assert-Case ($Arguments[-1] -ceq $image.Id) 'image lookup was not by full ID'
            if ($Arguments[1] -ceq 'rm') {
                Assert-Case (($Arguments -join ' ') -ceq "image rm --no-prune $($image.Id)") 'unexpected image removal'
                $script:imageRemoved = $true
                return New-Reply "Deleted: $($image.Id)`n"
            }
            Assert-Case ($Arguments[1] -ceq 'inspect') 'unexpected image command'
            if ($script:imageRemoved) { return New-Reply "[]`n" 1 "Error: No such image: $($image.Id)`n" }
            $image.Created = [DateTimeOffset]::UtcNow.ToString('o')
            return New-Reply (ConvertTo-Json -InputObject @($image) -Depth 6 -Compress)
        }
        'run' {
            $name = $Arguments[4]
            $script:live[$name] = $script:containers[$name]
            if ($script:throwRun) { throw 'Simulated lost reply' }
            return $script:reply
        }
        'inspect' {
            $lookup = $Arguments[1]
            foreach ($info in $script:live.Values) {
                if ($lookup -ceq $info.Id -or "/$lookup" -ceq $info.Name) {
                    return New-Reply (ConvertTo-Json -InputObject @($info) -Depth 6 -Compress)
                }
            }
            return New-Reply "[]`n" 1 "Error: No such object: $lookup`n"
        }
        'rm' {
            $id = $Arguments[-1]
            foreach ($name in @($script:live.Keys)) {
                if ($script:live[$name].Id -ceq $id -or $name -ceq $id) { $script:live.Remove($name) }
            }
            if ($script:throwRemove) { throw 'Simulated lost removal reply' }
            if ($script:emptyRemove) { return New-Reply '' }
            return New-Reply "$id`n"
        }
        default { throw 'Unexpected mock command' }
    }
}

function New-Case {
    $script:checks = [Collections.Generic.List[string]]::new()
    $script:ledger = [Collections.Generic.List[string]]::new()
    $script:calls = [Collections.Generic.List[string]]::new()
    $script:containers = @{}
    $script:live = @{}
    $script:throwBuild = $false
    $script:imageRemoved = $false
    $script:throwRun = $false
    $script:throwRemove = $false
    $script:emptyRemove = $false
    $script:state = @{
        Fixture = [guid]::NewGuid().ToString('D')
        ImageClaimed = $false
        ImageId = 'sha256:' + ('e' * 64)
        PgImageId = 'sha256:' + ('f' * 64)
        Stores = [Collections.Generic.List[object]]::new()
        Sides = [Collections.Generic.List[object]]::new()
        Audits = [Collections.Generic.List[object]]::new()
    }
    $script:image = @{
        Id = $state.ImageId
        RepoTags = @()
        RepoDigests = @()
        Config = @{User='3322:3322'; Labels=@{'fleetory.native-pair.build'=$state.Fixture}}
        RootFS = @{Type='layers'; Layers=@('layer')}
    }
    $state.ImageName = 'fleetory-native-pair-' + $state.Fixture.Replace('-','') + ':fixture'
    foreach ($role in 'source','target') {
        $session = [guid]::NewGuid().ToString('D')
        $side = @{
            Id=$null; Session=$session; Role=$role; Started=[DateTimeOffset]::UtcNow
            Name='fleetory-native-journal-' + $session.Replace('-','')
            Audit=$null
        }
        $state.Sides.Add($side)
        $script:containers[$side.Name] = @{
            Id=if ($role -ceq 'source') { 'a' * 64 } else { 'b' * 64 }
            Name='/' + $side.Name
            Created=[DateTimeOffset]::UtcNow.ToString('o')
            Image=$state.PgImageId
            Config=@{
                Image=$script:nativeJournalImage
                Labels=@{ 'fleetory.native-journal.session' = $side.Session }
            }
        }
    }
}

function Start-CaseStore($Store) {
    Invoke-PairContainerCreate $state $Store
}

function Start-ValidStore($Store) {
    $id = $script:containers[$Store.Name].Id
    $ending = if ($Store.Role -ceq 'source') { "`n" } else { "`r`n" }
    $script:reply = New-Reply ($id + $ending)
    Start-CaseStore $Store
    Assert-Case ($Store.Id -ceq $id) 'create did not retain exact ID'
}

foreach ($badReply in 'missing','empty','unterminated','truncated','duplicate','uppercase','prefix','suffix','whitespace','nonhex','failed','stderr','thrown') {
    $script:caseName = "postgres/$badReply"
    New-Case
    $store = $state.Sides[0]
    $id = $script:containers[$store.Name].Id
    $script:reply = switch ($badReply) {
        'missing'      { New-Reply $null }
        'empty'        { New-Reply '' }
        'unterminated' { New-Reply $id }
        'truncated'    { New-Reply $id.Substring(0,63) }
        'duplicate'    { New-Reply "$id`n$id`n" }
        'uppercase'    { New-Reply $id.ToUpperInvariant() }
        'prefix'       { New-Reply "sha256:$id`n" }
        'suffix'       { New-Reply "$id`nwarning`n" }
        'whitespace'   { New-Reply " $id`n" }
        'nonhex'       { New-Reply (('z' * 64) + "`n") }
        'failed'       { New-Reply "$id`n" 1 }
        'stderr'       { New-Reply "$id`n" 0 "warning`n" }
        'thrown'       { $script:throwRun = $true; New-Reply "$id`n" }
    }
    Assert-Refused { Start-CaseStore $store }
    Assert-Case ($script:calls.Count -eq 1 -and $script:calls[0].StartsWith('run ')) 'create was not attempted once'
    Assert-Case ($state.Stores.Count -eq 1 -and [object]::ReferenceEquals($state.Stores[0], $store)) 'attempt omitted from cleanup'
    Assert-Case ($null -eq $store.Id -and $id -cnotin $script:ledger) 'rejected reply recorded ownership'
    Assert-Refused { Start-CaseStore $store }
    Assert-Refused { Remove-PairContainer $state $store postgres }
    Assert-Case ($null -eq $store.Id) 'name lookup assigned an ID'
    $store.Id = $id
    Assert-Refused { Remove-PairContainer $state $store postgres }
    Assert-Case ($script:live.ContainsKey($store.Name) -and $script:calls.Count -eq 1) 'unauthorized cleanup reached Docker'
}

$script:caseName = 'postgres/source and target'
New-Case
$source, $target = $state.Sides
Start-ValidStore $source
Start-ValidStore $target
$sourceId = $source.Id
$targetId = $target.Id
Assert-Case ($state.Stores.Count -eq 2 -and [object]::ReferenceEquals($state.Stores[0], $source) -and
    [object]::ReferenceEquals($state.Stores[1], $target)) 'original objects missing from cleanup list'
$script:calls.Clear()
$copied = $source.Clone()
Assert-Refused { Remove-PairContainer $state $copied postgres }
$foreign = $state.Clone()
Assert-Refused { Remove-PairContainer $foreign $source postgres }
$source.Id = $targetId
Assert-Refused { Remove-PairContainer $state $source postgres }
$source.Id = $sourceId
Assert-Case ($script:calls.Count -eq 0) 'foreign, copied or substituted identity reached Docker'
$script:caseName = 'postgres/paired cleanup'
New-Case
$source, $target = $state.Sides
Start-ValidStore $source
Start-ValidStore $target
foreach ($store in $target, $source) {
    $id = $store.Id
    $script:calls.Clear()
    Remove-PairContainer $state $store postgres
    $expected = @("inspect $id", "rm -f -v $id", "inspect $id")
    Assert-Case (($script:calls -join '|') -ceq ($expected -join '|')) 'unexpected removal sequence'
    Assert-Case ($id -cin $script:checks -and -not $script:live.ContainsKey($store.Name)) 'ownership or removal unverified'
    $script:calls.Clear()
    Assert-Refused { Remove-PairContainer $state $store postgres }
    Assert-Case ($script:calls.Count -eq 0) 'completed receipt replay reached Docker'
}
Assert-Case ($script:live.Count -eq 0) 'paired cleanup incomplete'

foreach ($failure in 'thrown','empty') {
    $script:caseName = "postgres/$failure removal reply"
    New-Case
    $store = $state.Sides[0]
    Start-ValidStore $store
    $script:throwRemove = $failure -ceq 'thrown'
    $script:emptyRemove = $failure -ceq 'empty'
    $script:calls.Clear()
    Assert-Refused { Remove-PairContainer $state $store postgres }
    Assert-Case ($script:calls -ccontains "rm -f -v $($store.Id)") 'removal never attempted'
    $script:calls.Clear()
    Assert-Refused { Remove-PairContainer $state $store postgres }
    Assert-Case ($script:calls.Count -eq 0) 'lost removal reply permitted retry'
}


function Start-Image {
    $null = Invoke-AuditDataImageOperation $state 'Build' @('build','--quiet','--network','none','--pull=false','-') ([byte[]](1,2))
}

function Start-ValidImage {
    $state.ImageId = $null
    $script:buildReply = New-Reply "$($script:image.Id)`n"
    Start-Image
    Read-AuditDataImage $state -PairSource
}

foreach ($bad in 'lost','truncated','duplicate','failed','no-terminator') {
    $script:caseName = "image/$bad"
    New-Case
    $state.ImageId = $null
    $id = $script:image.Id
    $script:buildReply = switch ($bad) {
        'lost' { $script:throwBuild = $true; New-Reply "$id`n" }
        'truncated' { New-Reply ($id.Substring(0,70) + "`n") }
        'duplicate' { New-Reply "$id`n$id`n" }
        'failed' { New-Reply "$id`n" 1 }
        'no-terminator' { New-Reply $id }
    }
    Assert-Refused { Start-Image }
    Assert-Case ($state.ImageClaimed -and $null -eq $state.ImageId) 'unknown build accepted'
    Assert-Refused { Start-Image }
    Assert-Refused { Remove-AuditDataImage $state -PairSource }
    $state.ImageId = $id
    Assert-Refused { Remove-AuditDataImage $state -PairSource }
    Assert-Case ($script:calls.Count -eq 1 -and $script:calls[0].StartsWith('build ')) 'unknown build adopted'
}

$script:caseName = 'image/reference drift'
New-Case
Start-ValidImage
$script:calls.Clear()
Assert-Refused { Remove-AuditDataImage $state.Clone() -PairSource }
Assert-Case ($script:calls.Count -eq 0) 'copied image context reached Docker'
$script:image.RepoTags = @('foreign:fixture')
Assert-Refused { Remove-AuditDataImage $state -PairSource }
Assert-Case (-not $script:imageRemoved) 'foreign reference removed'
$script:image.RepoTags = @()
$script:image.Config.Labels['fleetory.native-pair.build'] = 'foreign'
Assert-Refused { Remove-AuditDataImage $state -PairSource }
Assert-Case (-not $script:imageRemoved) 'foreign owner removed'

function New-AuditIntent($Side) {
    $session = [guid]::NewGuid().ToString('D')
    $audit = @{Id=$null; Session=$session; Role='audit'; Side=$Side; Started=[DateTimeOffset]::UtcNow
        Name='fleetory-native-audit-' + $session.Replace('-',''); Image=(Get-NativeAuditImageName $session)}
    $Side.Audit = $audit
    $state.Audits.Add($audit)
    $script:containers[$audit.Name] = @{
        Id='c' * 64; Image=$state.ImageId; Name='/' + $audit.Name; Created=[DateTimeOffset]::UtcNow.ToString('o')
        Config=@{Image=$state.ImageId; Labels=@{'fleetory.native-audit.session'=$session}}
    }
    return $audit
}

foreach ($loss in 'lost','truncated','none') {
    $script:caseName = "audit/$loss"
    New-Case
    Start-ValidImage
    $source, $target = $state.Sides
    Start-ValidStore $source
    Start-ValidStore $target
    $audit = New-AuditIntent $target
    $script:calls.Clear()
    $id = $script:containers[$audit.Name].Id
    $script:throwRun = $loss -ceq 'lost'
    $script:reply = New-Reply $(if ($loss -ceq 'truncated') { $id.Substring(0,63) } else { "$id`n" })
    if ($loss -ceq 'none') {
        Invoke-PairContainerCreate $state $audit
        Assert-Case ($script:calls[0].Contains(" $($state.ImageId) -c ")) 'child started by tag'
        Assert-Refused { Remove-PairContainer $state $target postgres }
        Remove-PairAudit $state $audit
        $failures = @(Remove-PairStores $state)
        Assert-Case ($failures.Count -eq 0 -and $script:live.Count -eq 0) 'could not close pair'
        $removed = @($script:calls | Where-Object { $_.StartsWith('rm ') })
        $order = @($id, $target.Id, $source.Id) | ForEach-Object { "rm -f -v $_" }
        Assert-Case (($removed -join '|') -ceq ($order -join '|')) 'cleanup order or duplicate removal'
        Remove-AuditDataImage $state -PairSource
        Assert-Case ($script:imageRemoved -and (Test-AuditDataImageClosed $state)) 'unverified image removal'
    } else {
        Assert-Refused { Invoke-PairContainerCreate $state $audit }
        Assert-Case ($script:calls.Count -eq 1 -and $script:live.ContainsKey($audit.Name)) 'missing creation attempt'
        Assert-Refused { Remove-PairAudit $state $audit }
        $audit.Id = $id
        Assert-Refused { Remove-PairAudit $state $audit }
        $failures = @(Remove-PairStores $state)
        Assert-Case ($failures.Count -eq 2 -and $script:live.Count -eq 2 -and
            $script:live.ContainsKey($audit.Name) -and $script:live.ContainsKey($target.Name)) 'unknown dependency accepted'
        Assert-Case ($script:calls.Count -eq 4 -and $script:calls[2] -ceq "rm -f -v $($source.Id)") 'unexpected fallback lookup'
    }
}
$script:caseName = 'postgres/report omission'
New-Case
$source, $target = $state.Sides
Start-ValidStore $source
Start-ValidStore $target
$state.Sides.RemoveAt(1)
Assert-Refused { $state.Stores.RemoveAt(1) }
$failures = @(Remove-PairStores $state)
Assert-Case ($failures.Count -gt 0 -and $script:live.Count -eq 0) 'report drift was ignored or lost a live claim'

Write-Output 'PASS NativePairReceipts 13 create refusals, 5 build refusals, 2 unknown child outcomes, ordered cleanup and replay'
