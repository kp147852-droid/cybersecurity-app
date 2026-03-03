# RedShield Cyber Command

A local-first cybersecurity scanner app for macOS/Linux/Windows that performs host checks, malware scanning, and guided remediation.

## Important scope note
No single local tool can detect **all** vulnerabilities. This app provides a practical baseline scanner with actionable mitigations and safe automatic fixes for selected checks.

## Features
- Polished desktop GUI (Tkinter) with severity-highlighted findings
- CLI mode for terminal use and automation
- Findings grouped by severity (`critical`, `high`, `medium`, `low`, `info`)
- Mitigation suggestions with platform-aware commands
- JSON export for reports
- Malware/virus signature scan support (ClamAV `clamscan`)
- Auto-fix engine for safe remediations
  - `fw_001`: Host firewall enable
  - `upd_001`: Automatic update checks (macOS)
  - `mac_001`: Gatekeeper enable (macOS)

## Checks included
- Host firewall status
- Disk encryption status
- Automatic update posture
- SSH hardening (`PermitRootLogin`, `PasswordAuthentication`)
- Risky exposed ports (FTP/Telnet/SMB/RDP/VNC)
- Open non-loopback port inventory
- World-writable files in `/etc` (Unix-like systems)
- World-writable persistence/startup paths
- Antimalware engine availability
- macOS runtime protections (Gatekeeper, SIP)
- Malware signature scan (`clamscan`) over selected path

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 main.py
```

If GUI is unavailable, run CLI mode:

```bash
python3 main.py --cli
```

Scan a specific directory for malware signatures:

```bash
python3 main.py --cli --malware-path "$HOME/Downloads"
```

CLI auto-fix first fixable failing check:

```bash
python3 main.py --cli --auto-fix
```

CLI auto-fix all safe fixable failing checks:

```bash
python3 main.py --cli --auto-fix-all
```

Export JSON report:

```bash
python3 main.py --cli --json report.json
```

## Malware engine setup (macOS)

```bash
brew install clamav
freshclam
```

## Notes on automatic remediation
- Some remediations require administrator privileges.
- If a fix cannot run due to permissions, the app reports the exact manual command.
- High-impact changes (like disabling arbitrary services or editing privileged configs) are intentionally not auto-applied by default.

## Project layout
- `main.py`: app entrypoint (GUI or CLI)
- `cyber_scanner/checks.py`: vulnerability posture + malware checks
- `cyber_scanner/fixes.py`: automatic remediation handlers
- `cyber_scanner/models.py`: finding models
- `cyber_scanner/scanner.py`: scan orchestration

## Disclaimer
Use this scanner as a baseline hardening assistant, not a full replacement for enterprise vulnerability management, EDR, patch orchestration, and penetration testing.
