#requires -Version 7.3
. (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'eng/pilot/PilotNativeProcess.ps1')

# Resolve the fixture's python3 symlink once before the owner measures it.
function Resolve-FixturePython([string]$Python){
    $file=[IO.FileInfo]::new((Get-Command $Python -CommandType Application -ErrorAction Stop).Source)
    $target=$file.ResolveLinkTarget($true)
    if($null -ne $target){return $target.FullName}
    return $file.FullName
}
