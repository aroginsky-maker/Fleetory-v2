#requires -Version 7.3
Set-StrictMode -Version Latest
$pilot=Join-Path $PSScriptRoot '../../eng/pilot'
. (Join-Path $PSScriptRoot 'RetainedDispatchFixture.ps1')
$script:refusals=0
$ErrorActionPreference = 'Stop'
. (Join-Path $pilot 'ImmuDataRoundtripPolicy.ps1')
. (Join-Path $pilot 'historical/RetainedNativeClient.ps1')

function New-Fixture {
    $peer = New-DispatchPeer
    $clock = @{ IsRunning = $true; Elapsed = [timespan]::Zero }
    $ticket = New-RetainedCoordinatorTicket $peer $clock $peer.flow
    $commitment = [byte[]]@(1, 2, 3)
    $peer.projection = Get-ImmuDataHash $commitment
    $peer.lease = @{ IsRunning = $true }
    Set-RetainedCoordinatorTicket $ticket $peer $clock $commitment
    $peer.workRequests = 1
    $peer.workAdmitted = $true
    return @{ Peer = $peer; Clock = $clock; Ticket = $ticket; Commitment = $commitment }
}

function Confirm-Step($case, $at, [bool]$observer = $false, [string]$reply = '') {
    Confirm-RetainedCoordinatorTicket $case.Ticket $case.Peer $case.Clock $at $observer $reply
}

function Invoke-Status($case, [bool]$observer = $false) {
    Confirm-Step $case before $observer
    $case.Peer.workStatusRequests++
    $case.Peer.workStatusChecks++
    Confirm-Step $case after $observer ('alive:' + $case.Peer.projection)
}

function Assert-Refused($case, [string]$reason, [scriptblock]$action) {
    $expected = 'Audit data fixture refused: observed-client-ticket-' + $reason
    try {
        & $action
        throw "Expected refusal $expected"
    } catch {
        if ($_.Exception.Message -cne $expected) { throw }
    }
    Assert-ImmuData ($case.Ticket.state -ceq 'spent') 'ticket-test-spent'
    $script:refusals++
}

$case = New-Fixture
$case.Clock.Elapsed = [timespan]::FromTicks([timespan]::TicksPerSecond * 75 - 1)
Invoke-Status $case
Invoke-Status $case
Confirm-Step $case dispatch
Invoke-Status $case $true
Assert-ImmuData ($case.Ticket.replies -eq 3 -and $case.Ticket.checks -eq 0 -and
    $case.Ticket.dispatches -eq 1 -and $case.Ticket.state -ceq 'ready') 'ticket-test-observer'
Invoke-Status $case
Invoke-Status $case
Confirm-Step $case dispatch
Assert-ImmuData ($case.Ticket.dispatches -eq 2) 'ticket-test-second-dispatch'

$drifts = @(
    @{ Reason = 'peer'; Change = { $case.Peer = $case.Peer.Clone() } }
    @{ Reason = 'peer'; Change = { $case.Peer.flow = 'FLOW-A' } }
    @{ Reason = 'peer'; Change = { $case.Clock = $case.Clock.Clone() } }
    @{ Reason = 'handle'; Change = { $case.Peer.holder = $case.Peer.holder.Clone() } }
    @{ Reason = 'handle'; Change = { $case.Peer.input = [object]::new() } }
    @{ Reason = 'handle'; Change = { $case.Peer.output = [object]::new() } }
    @{ Reason = 'handle'; Change = { $case.Peer.cancel = $case.Peer.cancel.Clone() } }
    @{ Reason = 'liveness'; Change = { $case.Clock.IsRunning = $false } }
    @{ Reason = 'liveness'; Change = { $case.Clock.Elapsed = [timespan]::FromSeconds(75) } }
    @{ Reason = 'liveness'; Change = { $case.Peer.holder.HasExited = $true } }
    @{ Reason = 'liveness'; Change = { $case.Peer.cancel.IsCancellationRequested = $true } }
    @{ Reason = 'liveness'; Change = { $case.Peer.allocationRequests = 2 } }
    @{ Reason = 'liveness'; Change = { $case.Peer.expiredLiveCleanup = $true } }
    @{ Reason = 'admission'; Change = { $case.Peer.lease = $case.Peer.lease.Clone() } }
    @{ Reason = 'admission'; Change = { $case.Peer.lease.IsRunning = $false } }
    @{ Reason = 'admission'; Change = { $case.Peer.projection = $case.Peer.projection.ToUpperInvariant() } }
    @{ Reason = 'admission'; Change = { $case.Peer.workAdmitted = $false } }
    @{ Reason = 'admission'; Change = { $case.Peer.workRequests = 2 } }
    @{ Reason = 'liveness'; Change = { $case.Peer.expiredLiveCleanup = 0 } }
    @{ Reason = 'counters'; Change = { $case.Peer.workStatusRequests = '2' } }
    @{ Reason = 'counters'; Change = { $case.Peer.workAdmitted = 1 } }
    @{ Reason = 'counters'; Change = { $case.Peer.workStatusChecks = [long]2 } }
    @{ Reason = 'counters'; Change = { $case.Peer.workRequests = $true } }
    @{ Reason = 'sequence'; Change = { $case.Peer.workStatusRequests++ } }
    @{ Reason = 'sequence'; Change = { $case.Peer.workStatusChecks-- } }
)
foreach ($drift in $drifts) {
    $case = New-Fixture
    Invoke-Status $case
    Invoke-Status $case
    & $drift.Change
    Assert-Refused $case $drift.Reason { Confirm-Step $case dispatch }
}

$case = New-Fixture
Assert-Refused $case window { Confirm-Step $case before $true }
$case = New-Fixture
Invoke-Status $case
Assert-Refused $case pair { Confirm-Step $case dispatch }
$case = New-Fixture
Invoke-Status $case
Invoke-Status $case
Assert-Refused $case window { Confirm-Step $case before }
$case = New-Fixture
Invoke-Status $case
Invoke-Status $case
Confirm-Step $case dispatch
Invoke-Status $case $true
Invoke-Status $case
Assert-Refused $case window { Confirm-Step $case before $true }
$case = New-Fixture
Confirm-Step $case before
Assert-Refused $case state { Confirm-Step $case before }

foreach ($fault in 'reply', 'observer', 'counter') {
    $case = New-Fixture
    Confirm-Step $case before
    $case.Peer.workStatusRequests++
    $case.Peer.workStatusChecks++
    $reply = 'alive:' + $case.Peer.projection
    $reason = 'response'
    if ($fault -eq 'reply') { $reply = $reply.ToUpperInvariant() }
    if ($fault -eq 'counter') {
        $case.Peer.workStatusChecks--
        $reason = 'sequence'
    }
    Assert-Refused $case $reason { Confirm-Step $case after ($fault -eq 'observer') $reply }
    $case.Peer.workStatusChecks = 1
    Assert-Refused $case response { Confirm-Step $case after $false ('alive:' + $case.Peer.projection) }
}

$case = New-Fixture
Invoke-Status $case
Invoke-Status $case
Confirm-Step $case dispatch
Assert-Refused $case pair { Confirm-Step $case dispatch }
$case = New-Fixture
Invoke-Status $case
$case.Peer.workStatusRequests++
$case.Peer.workStatusChecks++
Assert-Refused $case response { Confirm-Step $case after $false ('alive:' + $case.Peer.projection) }

$case = New-Fixture
$case.Peer.workAdmitted = $false
$case.Peer.workRequests = 0
Assert-Refused $case projection { Set-RetainedCoordinatorTicket $case.Ticket $case.Peer $case.Clock $case.Commitment }

$case = New-Fixture
for ($pair = 0; $pair -lt 128; $pair++) {
    Invoke-Status $case
    Invoke-Status $case
    Confirm-Step $case dispatch
}
Assert-ImmuData ($case.Ticket.replies -eq 256 -and $case.Ticket.dispatches -eq 128) 'ticket-test-limit'
Assert-Refused $case window { Confirm-Step $case before $true }
Assert-ImmuData ($script:refusals -eq 40) 'ticket-refusal-count'
Write-Output 'RETAINED COORDINATOR TICKET PASS: 40 refusals, 256 status limit.'
