# Load only the named definitions, without running provider or target setup.
function Get-ProbeFunction([string]$File, [string]$Name) {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $pilot $File), [ref]$tokens, [ref]$errors)
    $definitions = @($ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $Name
    }, $true))
    if ($errors.Count -ne 0 -or $definitions.Count -ne 1) { throw "Cannot load $Name from $File" }
    # Keep the parameter list and the original file's PSScriptRoot.
    $fragment = [Management.Automation.Language.Parser]::ParseInput(
        $definitions[0].Extent.Text, (Join-Path $pilot $File), [ref]$tokens, [ref]$errors)
    if ($errors.Count -ne 0) { throw "Cannot parse $Name from $File" }
    return $fragment.GetScriptBlock()
}

function Assert-HistoricalLeaseReleased($Lease) {
    try { $Lease.RequireOpen() } catch {
        if ($_.Exception.GetBaseException().Message -cne 'Native executable lease refused.') { throw }
        return
    }
    throw 'Historical executable lease remained open.'
}
function Assert-HistoricalOpenRefused([scriptblock]$Open,[string]$Expected) {
    $candidate = $null
    try { $candidate = & $Open } catch {
        if ($_.Exception.GetBaseException().Message -cne $Expected) { throw }
        return
    } finally {
        if ($null -ne $candidate) { Close-HistoricalRecoveryCoordinator $candidate }
    }
    throw "Expected historical owner refusal for $Expected"
}
function Test-HistoricalRejectedReady([scriptblock]$Open,[string]$Expected) {
    # Receive the real ready frame, then refuse it at the last point before admission.
    $receiveFrame = ${function:Read-IndependentFrame}
    $seen = @{}
    function Read-IndependentFrame($Stream, $Token, $Maximum) {
        $reply = & $receiveFrame $Stream $Token $Maximum
        Assert-ImmuData ($reply -ceq ('ready:'+$plan.nonce)) 'probe-owner-ready'
        $seen.view = [Diagnostics.Process]::GetProcessById($peer.holder.Id)
        $null = $seen.view.Handle
        $seen.lease = $peer.ownerLease
        $seen.pipes = @($peer.input, $peer.output, $peer.errorInput) | ForEach-Object { Get-ObservedPipeHandle $_ }
        return 'unexpected-ready'
    }
    try {
        Assert-HistoricalOpenRefused $Open ('Audit data fixture refused: '+$Expected)
        Assert-ImmuData ($seen.view.HasExited -and $seen.pipes.Count -eq 3 -and $seen.pipes.IsClosed -notcontains $false -and
            $script:ClosingRecoveryOwners.Count -eq 0) 'probe-rejected-owner-closed'
        Assert-HistoricalLeaseReleased $seen.lease
    } finally {
        if ($seen.ContainsKey('view')) { $seen.view.Dispose() }
    }
}
