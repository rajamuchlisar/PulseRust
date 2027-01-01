# PulseRust v2.0 local Windows x64 build & verification helper (x86_64-pc-windows-gnu host)
# Production MSVC release builds use default Cargo features (`bundled-sqlite`) on x86_64-pc-windows-msvc.
#
# Root-cause safeguard (RCA-2027-01-02):
# On x86_64-pc-windows-gnu, rustc compiles multiple `#[link(kind = "raw-dylib")]` crates using
# `dlltool -t <unique-prefix>`. LLVM's `llvm-dlltool` ignores `-t`, causing GNU `ld` to merge/drop
# colliding `kernel32.dll` import descriptors and trigger 0xc0000005 / BEX64 DEP crashes inside
# `build_script_build.exe` (and any multi-crate raw-dylib binary). This script enforces genuine
# GNU Binutils `dlltool.exe` from rustc's self-contained toolchain and rejects LLVM dlltool.
param(
  [switch]$Release,
  [switch]$TestOnly,
  [switch]$VerboseBuild
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

# Locate llvm-mingw bin directory dynamically (no hardcoded user path)
$mingw = $env:LLVM_MINGW_BIN
if (-not $mingw -or -not (Test-Path $mingw)) {
  $cand = Get-ChildItem -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\Programs\llvm-mingw\*\bin" |
    Sort-Object Name -Descending | Select-Object -First 1
  if ($cand) { $mingw = $cand.FullName }
}
if (-not $mingw -or -not (Test-Path (Join-Path $mingw "clang.exe"))) {
  throw "llvm-mingw bin directory not found. Set LLVM_MINGW_BIN or install Visual Studio C++ Build Tools (x86_64-pc-windows-msvc)."
}

$sysroot = (& "$env:USERPROFILE\.cargo\bin\rustc.exe" --print sysroot).Trim()
$selfContained = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
$gnuDlltoolSrc = Join-Path $selfContained "dlltool.exe"
if (-not (Test-Path $gnuDlltoolSrc)) {
  throw "GNU self-contained dlltool.exe not found at $gnuDlltoolSrc"
}

$tools = Join-Path $root "src-tauri\target\gnu-tools"
$libDir = Join-Path $root "src-tauri\target\winsqlite3-lib"

# Sanitize PATH: strip any llvm-dlltool or llvm-mingw directory so rustc never picks up llvm-dlltool
$cleanPathParts = ($env:PATH -split ';') | Where-Object {
  $_ -and ($_ -notmatch 'llvm-dlltool') -and ($_ -notmatch 'llvm-mingw')
}
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + ($cleanPathParts -join ';')

# Provision genuine GNU Binutils dlltool.exe + clang/llvm-ar/windres shims
if (-not (Test-Path (Join-Path $tools "dlltool.exe")) -or -not (Test-Path (Join-Path $tools "as.exe"))) {
  New-Item -ItemType Directory -Force -Path $tools | Out-Null
  Copy-Item $gnuDlltoolSrc (Join-Path $tools "dlltool.exe") -Force
  Copy-Item (Join-Path $selfContained "libwinpthread-1.dll") (Join-Path $tools "libwinpthread-1.dll") -Force

  $asSrc = Join-Path $tools "as_shim.rs"
  Set-Content $asSrc @"
use std::process::{Command, exit};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--64" && a != "--32").collect();
    let status = Command::new(r"$mingw\clang.exe")
        .arg("--target=x86_64-w64-mingw32")
        .arg("-c")
        .arg("-x")
        .arg("assembler")
        .args(&args)
        .status()
        .expect("run clang");
    exit(status.code().unwrap_or(1));
}
"@
  rustc $asSrc -o (Join-Path $tools "as.exe")

  $windresSrc = Join-Path $tools "windres_shim.rs"
  Set-Content $windresSrc @"
use std::process::{Command, exit};
fn main() {
    let status = Command::new(r"$mingw\x86_64-w64-mingw32-windres.exe")
        .args(std::env::args().skip(1))
        .status()
        .expect("run windres");
    exit(status.code().unwrap_or(1));
}
"@
  rustc $windresSrc -o (Join-Path $tools "windres.exe")

  $arSrc = Join-Path $tools "ar_shim.rs"
  Set-Content $arSrc @"
use std::process::{Command, exit};
fn main() {
    let status = Command::new(r"$mingw\llvm-ar.exe")
        .args(std::env::args().skip(1))
        .status()
        .expect("run ar");
    exit(status.code().unwrap_or(1));
}
"@
  rustc $arSrc -o (Join-Path $tools "ar.exe")
}

$env:PATH = "$env:USERPROFILE\.cargo\bin;$tools;" + ($cleanPathParts -join ';')

# Fail-fast verification: ensure resolved dlltool is GNU Binutils, NEVER llvm-dlltool
$resolvedDlltool = (Get-Command dlltool.exe -ErrorAction Stop).Source
$dtVersion = (& $resolvedDlltool --version 2>&1 | Out-String)
if ($dtVersion -notmatch 'GNU Binutils') {
  throw "Unsafe dlltool detected at $resolvedDlltool (not GNU Binutils). Refusing build to prevent raw-dylib IAT corruption (0xc0000005)."
}
Write-Host "Verified GNU dlltool: $resolvedDlltool"

# Generate winsqlite3.dll import library if missing
if (-not (Test-Path (Join-Path $libDir "libsqlite3.a"))) {
  New-Item -ItemType Directory -Force -Path $libDir | Out-Null
  $raw = & "$mingw\llvm-objdump.exe" -p "C:\Windows\System32\winsqlite3.dll"
  $exports = $raw | Select-String "\b(sqlite3_[A-Za-z0-9_]+)\b" | ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique
  $defLines = @("LIBRARY winsqlite3.dll", "EXPORTS") + $exports
  Set-Content -Path (Join-Path $libDir "sqlite3.def") -Value $defLines -Encoding Ascii
  & $resolvedDlltool -m i386:x86-64 -d (Join-Path $libDir "sqlite3.def") -l (Join-Path $libDir "libsqlite3.dll.a")
  Copy-Item (Join-Path $libDir "libsqlite3.dll.a") (Join-Path $libDir "libsqlite3.a") -Force
  Copy-Item (Join-Path $libDir "libsqlite3.dll.a") (Join-Path $libDir "sqlite3.lib") -Force
}

$env:SQLITE3_LIB_DIR = $libDir
$env:SQLITE3_INCLUDE_DIR = $libDir

$cargoVerbosity = @()
if ($VerboseBuild) { $cargoVerbosity = @("-vv") }

Push-Location $root
try {
  if (Test-Path (Join-Path $root "scripts\validate_spec.mjs")) {
    node scripts/validate_spec.mjs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
  npm.cmd run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm.cmd test
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  cargo test --manifest-path src-tauri/Cargo.toml --no-default-features --features system-winsqlite3 @cargoVerbosity
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  if (-not $TestOnly) {
    if ($Release) {
      cargo build --manifest-path src-tauri/Cargo.toml --release --no-default-features --features system-winsqlite3,custom-protocol --bin PulseRust @cargoVerbosity
    } else {
      cargo build --manifest-path src-tauri/Cargo.toml --no-default-features --features system-winsqlite3,custom-protocol --bin PulseRust @cargoVerbosity
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
} finally {
  Pop-Location
}
