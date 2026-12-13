#Requires -Version 5.1
<#
.SYNOPSIS
    Runs pre-build quality checks (fmt + clippy) and cross-builds p2piiu
    for Wii U NetBSD (powerpc-unknown-netbsd, 32-bit Big-Endian PowerPC).
#>
param(
    [switch]$Release,
    [string]$NetBsdVersion = "",
    [switch]$SkipChecks
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Find-PowerPcClang {
    $Candidates = @(
        "C:\msys64\clang64\bin",
        "C:\msys64\ucrt64\bin",
        "C:\msys64\mingw64\bin",
        "C:\Program Files\LLVM\bin"
    )
    $PathClang = Get-Command clang -ErrorAction SilentlyContinue
    if ($PathClang) {
        $Candidates += (Split-Path -Parent $PathClang.Source)
    }

    foreach ($BinDir in ($Candidates | Select-Object -Unique)) {
        $ClangExe = Join-Path $BinDir "clang.exe"
        $LlvmArExe = Join-Path $BinDir "llvm-ar.exe"
        if ((Test-Path $ClangExe) -and (Test-Path $LlvmArExe)) {
            $Targets = & $ClangExe --print-targets 2>&1 | Out-String
            if ($Targets -match "\bppc32\b") {
                return @{
                    BinDir = $BinDir
                    Clang  = $ClangExe
                    LlvmAr = $LlvmArExe
                }
            }
        }
    }

    throw "No clang with PowerPC (ppc32) target found. Install MSYS2 'mingw-w64-clang-x86_64-clang' and 'mingw-w64-clang-x86_64-lld'."
}

try {
    if ([string]::IsNullOrWhiteSpace($NetBsdVersion)) {
        if (Test-Path (Join-Path $RepoRoot ".sysroot\netbsd-10.0-evbppc\usr\lib\libc.so")) {
            $NetBsdVersion = "10.0"
        } elseif (Test-Path (Join-Path $RepoRoot ".sysroot\netbsd-11.1-evbppc\usr\lib\libc.so")) {
            $NetBsdVersion = "11.1"
        } else {
            $NetBsdVersion = "10.0"
        }
    }

    $SysrootWin = Join-Path $RepoRoot ".sysroot\netbsd-$NetBsdVersion-evbppc"
    if (-not (Test-Path (Join-Path $SysrootWin "usr\lib\libc.so"))) {
        throw "NetBSD $NetBsdVersion sysroot not found at '$SysrootWin'. Run 'powershell -ExecutionPolicy Bypass -File scripts\setup-netbsd-sysroot.ps1 -Version $NetBsdVersion' first."
    }
    $Sysroot = (Resolve-Path $SysrootWin).Path -replace '\\', '/'
    Write-Host "==> Using NetBSD $NetBsdVersion evbppc sysroot: $Sysroot" -ForegroundColor DarkGray

    $Toolchain = Find-PowerPcClang
    $LlvmBin = $Toolchain.BinDir
    $ClangPosix = $Toolchain.Clang -replace '\\', '/'
    $LlvmArPosix = $Toolchain.LlvmAr -replace '\\', '/'
    Write-Host "==> Using PowerPC-capable Clang: $ClangPosix" -ForegroundColor DarkGray

    # Prepend selected LLVM bin so clang resolves its matching ld.lld and DLLs
    $env:PATH = "$LlvmBin;$env:PATH"

    if (-not $SkipChecks) {
        Write-Host "==> [1/3] Formatting check (cargo fmt --check)" -ForegroundColor Cyan
        & cargo fmt --check
        if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }

        Write-Host "==> [2/3] Lint check (cargo clippy --all-targets -- -D warnings)" -ForegroundColor Cyan
        & cargo clippy --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
    }

    $ProfileLabel = if ($Release) { "release" } else { "dev" }
    Write-Host "==> [3/3] Cross-building for powerpc-unknown-netbsd ($ProfileLabel profile, NetBSD $NetBsdVersion ABI)" -ForegroundColor Cyan

    # C compiler flags for crates with C code (ring 0.17)
    $env:CC_powerpc_unknown_netbsd = $ClangPosix
    $env:AR_powerpc_unknown_netbsd = $LlvmArPosix
    $env:CFLAGS_powerpc_unknown_netbsd = "--target=powerpc-unknown-netbsd --sysroot=$Sysroot"

    # Linker and rustc flags for Tier 3 powerpc-unknown-netbsd:
    # - `-C relocation-model=static`: builds non-PIE ELF32 executable compatible with
    #   NetBSD crt0.o's `_SDA_BASE_` relocation under ld.lld.
    # - `-Wl,-m,elf32ppc`: overrides Clang NetBSD driver's `-m elf32ppc_nbsd` for ld.lld.
    $RustFlags = @(
        "-C", "panic=abort",
        "-C", "relocation-model=static",
        "-C", "link-arg=--target=powerpc-unknown-netbsd",
        "-C", "link-arg=--sysroot=$Sysroot",
        "-C", "link-arg=-fuse-ld=lld",
        "-C", "link-arg=-Wl,-m",
        "-C", "link-arg=-Wl,elf32ppc",
        "-C", "link-arg=-Wl,-rpath-link=$Sysroot/lib"
    )
    if ($Release) {
        $CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
        $RustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }
        $RustFlags += @(
            "--remap-path-prefix=$RepoRoot=.",
            "--remap-path-prefix=$CargoHome=/cargo",
            "--remap-path-prefix=$RustupHome=/rustup",
            "--remap-path-prefix=$($env:USERPROFILE)=/home/builder"
        )
    }

    $env:CARGO_TARGET_POWERPC_UNKNOWN_NETBSD_LINKER = $ClangPosix
    $env:CARGO_TARGET_POWERPC_UNKNOWN_NETBSD_RUSTFLAGS = $RustFlags -join " "

    $CargoArgs = @("+nightly", "build", "--target", "powerpc-unknown-netbsd", "-Z", "build-std=std,panic_abort")
    if ($Release) {
        $CargoArgs += "--release"
    }
    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) { throw "Cross-build failed with exit code $LASTEXITCODE" }

    $OutSubdir = if ($Release) { "release" } else { "debug" }
    $OutBin = Join-Path $RepoRoot "target\powerpc-unknown-netbsd\$OutSubdir\p2piiu"
    if (Test-Path $OutBin) {
        $Info = Get-Item $OutBin
        Write-Host ""
        Write-Host "[OK] Built Wii U NetBSD $NetBsdVersion-compatible binary ($ProfileLabel):" -ForegroundColor Green
        Write-Host "     Path: $($Info.FullName)"
        Write-Host "     Size: $([math]::Round($Info.Length / 1MB, 2)) MB ($($Info.Length) bytes)"
    }
}
finally {
    Pop-Location
}
