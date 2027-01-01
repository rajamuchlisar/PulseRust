# PulseRust Security & Vulnerability Disclosure Policy (SEC-022)

- **Risk Owner:** Security module owner (`security`)
- **Supported Release:** PulseRust v2.0 (Windows x64 portable desktop)

## Reporting a Vulnerability
Please report suspected security vulnerabilities privately to the repository security contact before public disclosure. Include:
- PulseRust version and architecture (from Settings -> About)
- Windows OS build and WebView2 runtime version
- Reproduction steps and impacted component (IPC guard, archive sandbox, path safety, SQLite, Win32 collector)
- Redacted diagnostic log only (do **not** attach raw crash dumps, unredacted EVTX files, or personal data)

## Triage & Remediation Targets
*(Project operational targets — not measured SLA claims until release operations begin.)*
- **Critical severity:** Initial triage target within 24 hours; coordinated patch and security advisory.
- **High severity:** Initial triage target within 3 business days; coordinated patch and advisory.
- **Medium/Low severity:** Scheduled in next maintenance release with changelog notice.

## Security Boundaries
PulseRust v2.0 is a local-first, standard-user portable Windows application:
- No background service, system tray, autostart, scheduled tasks, or third-party kernel drivers.
- No external IPC server, network telemetry, or automatic updater.
- Updates are manual offline replacements verified by SHA-256 checksum and Authenticode signature before execution.
