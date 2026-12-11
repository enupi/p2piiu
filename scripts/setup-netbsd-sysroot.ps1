#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads and extracts the NetBSD 11.1 evbppc sysroot into .sysroot/netbsd-11.1-evbppc.
#>
param(
    [switch]$CleanDownloads
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Script = Join-Path $PSScriptRoot "setup-netbsd-sysroot.py"

$ArgsList = @($Script)
if ($CleanDownloads) {
    $ArgsList += "--clean-downloads"
}

& python @ArgsList
if ($LASTEXITCODE -ne 0) {
    throw "Failed to setup NetBSD sysroot (exit code $LASTEXITCODE)"
}
