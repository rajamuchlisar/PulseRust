# PulseRust

Portable, local-first Windows x64 desktop application for bounded hardware observability, timed SQLite recording, Windows Event Log historical investigation, and offline incident analysis.

Built with **Rust**, **Tauri 2**, **React 19**, **TypeScript**, **Vite**, and **SQLite**.

## Features

- **Portable & Standard-User Safe:** Native Windows title bar, single portable executable, no Windows service, no system tray persistence, no autostart entries, and no kernel driver installation.
- **Four Explicit Operating Modes:**
  - **Live (RAM-only):** Real-time hardware sampling held strictly in bounded memory with zero disk persistence.
  - **Timed Recording:** Bounded duration (`60s` to `86,400s`, default `1800s`) recorded to per-session SQLite WAL databases with quota enforcement (`256 MiB/dataset`, `2 GiB` total budget, `1 GiB` free-space floor).
  - **Historical Investigation:** Bounded Windows Event Log (`wevtapi`) scan and crash-dump metadata inventory (`Minidump`, `MEMORY.DMP`, `LiveKernelReports`, `WER`) with deterministic incident grouping (including unexpected shutdown `6008`/`41` and dump-absence uncertainty).
  - **Offline Analysis:** Read-only querying, charts, timelines, redacted/raw SHA-256 ZIP exports, direct external volume offload, and sandboxed archive import.
- **Zero Idle Acquisition:** No hardware, Event Log, or crash-dump reads occur on startup, while idle, or during offline analysis.

## Prerequisites

- **OS:** Windows 10/11 x64
- **Runtime:** Microsoft Edge WebView2 Runtime (Evergreen)
- **Build Toolchain:**
  - Node.js 22+ and npm
  - Rust stable (`x86_64-pc-windows-msvc` with Visual Studio C++ Build Tools for default `bundled-sqlite` builds)

## Build & Test

```powershell
# Install frontend dependencies
npm ci

# Typecheck & build frontend bundle
npm run build

# Run frontend & contract parity unit tests
npm test

# Run Rust unit, fault, and Windows API smoke tests
cargo test --manifest-path src-tauri/Cargo.toml

# Build standalone portable Windows x64 executable
cargo build --manifest-path src-tauri/Cargo.toml --release --bin PulseRust
```

The compiled portable binary is located at `src-tauri/target/release/PulseRust.exe`.

### Local GNU Toolchain Build (Optional)

On Windows hosts using `stable-x86_64-pc-windows-gnu` without MSVC Build Tools, use the included preflight build script (which enforces genuine GNU Binutils `dlltool.exe` from `rustc` sysroot, strips incompatible `llvm-dlltool` from `PATH` to prevent multi-crate `raw-dylib` IAT corruption / `0xc0000005` crashes in build scripts, and links against Windows `winsqlite3.dll`):

```powershell
# Debug build + all frontend and Rust tests
powershell -ExecutionPolicy Bypass -File scripts/build_windows_local.ps1

# Optimized portable release build
powershell -ExecutionPolicy Bypass -File scripts/build_windows_local.ps1 -Release
```

## Security & Privacy

- Offline-first with strict WebView CSP (`connect-src 'none'`) and minimal Tauri capabilities.
- Redacted exports by default; raw exports and deletions require explicit confirmation tokens.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting.
