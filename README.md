# Local Cybersecurity Scanner

A local-first cybersecurity scanner app for macOS/Linux/Windows that performs host checks, malware scanning, and mitigation guidance.

## Important scope note
No single local tool can detect **all** vulnerabilities. This app provides a practical security baseline scanner and malware-signature check you can run immediately.

## Features
- GUI app (Tkinter) for one-click scans
- CLI mode for terminal use and automation
- Findings grouped by severity (`critical`, `high`, `medium`, `low`, `info`)
- Mitigation suggestions with platform-aware commands
- JSON export for reports
- Malware/virus signature scan support (ClamAV `clamscan`)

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

Export JSON report:

```bash
python3 main.py --cli --json report.json
```

## Malware engine setup (macOS)

```bash
brew install clamav
freshclam
```

## Project layout
- `main.py`: app entrypoint (GUI or CLI)
- `cyber_scanner/checks.py`: vulnerability posture + malware checks
- `cyber_scanner/models.py`: finding models
- `cyber_scanner/scanner.py`: scan orchestration

## Disclaimer
Use this scanner as a baseline hardening assistant, not a full replacement for enterprise vulnerability management, EDR, patch orchestration, and penetration testing.
