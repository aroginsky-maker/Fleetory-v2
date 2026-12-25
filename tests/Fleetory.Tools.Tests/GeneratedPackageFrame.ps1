#requires -Version 7.3
param([switch]$Batch)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $sources = @(
        Join-Path $PSScriptRoot '../../eng/pilot/package_review/GeneratedCrlExtensions.cs'
        Join-Path $PSScriptRoot 'GeneratedPackageFrame.cs'
    )
    $null = Add-Type -Path $sources -WarningAction Stop
    $source = [Console]::OpenStandardInput()
    try {
        $response = [Fleetory.Pilot.Tests.GeneratedPackageFrame]::Read($source, $Batch.IsPresent)
    } catch [System.Management.Automation.MethodInvocationException] {
        $cause = $_.Exception.InnerException
        if ($null -ne $cause -and $cause.GetType() -eq [FormatException] -and
            [StringComparer]::Ordinal.Equals($cause.Message, 'Synthetic frame refused') -and $null -eq $cause.InnerException) {
            exit 41
        }
        throw
    } finally {
        $source.Dispose()
    }

    $output = [Console]::OpenStandardOutput()
    $output.Write($response, 0, $response.Length)
    $output.Flush()
} catch {
    exit 43
}
