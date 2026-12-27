#requires -Version 7.3
# All data is generated here. This test accepts no external file or network input.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$reader = Join-Path $PSScriptRoot '../../eng/pilot/package_review/GeneratedCrlExtensions.cs'
$cases = Join-Path $PSScriptRoot 'GeneratedCrlCases.cs'
Add-Type -Path @($reader, $cases)
$counts = [Fleetory.Pilot.Tests.GeneratedCrlCases]::Run()
if (($counts -join ',') -cne '73,6,40,32') { throw 'Incomplete DER cases.' }

$prefix = 'https://crl.example.org/'
$sets = [Collections.Generic.List[object]]::new()
function Add-GeneratedSet([string[]]$Addresses) {
    $sets.Add([Fleetory.Pilot.Tests.GeneratedCrlCases]::RoundTrip($Addresses))
}

# Valid examples include the maximum length, segment count and URI count.
Add-GeneratedSet ($prefix+'path/line.crl')
Add-GeneratedSet @('http://crl.example.org/other.crl', ($prefix+'path/line.crl'))
Add-GeneratedSet ($prefix+'v3/1_09-kit.CA.crl')
Add-GeneratedSet ($prefix+(('a'*126+'/')*3)+('b'*103)+'.crl')
Add-GeneratedSet ($prefix+('ok/'*15)+'v.crl')
Add-GeneratedSet @(7..0 | ForEach-Object { $prefix+$_+'.crl' })
$invalid = @(
    'https://not-reviewed.example.org/a.crl', 'http://label@crl.example.org/a.crl',
    'https://crl.example.org:443/a.crl', 'HTTP://crl.example.org/a.crl',
    'https://CRL.example.org/a.crl', 'ftp://crl.example.org/a.crl', 'crl.example.org/a.crl'
)
$paths = @(
    'a.crl?v=1', 'a.crl#fragment', 'one/%61.crl', 'one/../test.crl', 'one/./test.crl',
    'one//test.crl', 'a.bak', 'a.CRL', 'a./test.crl', '/test.crl', 'a\test.crl',
    (('a'*124)+'.crl'), (('v/'*16)+'a.crl'), '.crl', 'v+1.crl'
)
foreach ($address in $invalid + @($paths | ForEach-Object { $prefix+$_ })) {
    Add-GeneratedSet @(($prefix+'ok.crl'), $address)
}
if ($sets.Count -ne 28) { throw 'Incomplete address cases.' }
[Console]::Out.Write((@{counts=$counts; sets=$sets} | ConvertTo-Json -Depth 4 -Compress))
