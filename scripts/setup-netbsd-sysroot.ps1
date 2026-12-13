#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads and extracts a NetBSD evbppc sysroot into .sysroot/netbsd-<Version>-evbppc.
    Defaults to NetBSD 10.0 for forward compatibility across NetBSD 10.x and 11.x.
#>
param(
    [string]$Version = "10.0",
    [switch]$CleanDownloads
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Script = Join-Path $PSScriptRoot "setup-netbsd-sysroot.py"

$ArgsList = @($Script, "--version", $Version)
if ($CleanDownloads) {
    $ArgsList += "--clean-downloads"
}

& python @ArgsList
if ($LASTEXITCODE -ne 0) {
    throw "Failed to setup NetBSD sysroot (exit code $LASTEXITCODE)"
}
