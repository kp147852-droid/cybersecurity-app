from __future__ import annotations

import platform
import re
import shutil
import socket
import stat
from pathlib import Path

from cyber_scanner.models import Finding, Severity
from cyber_scanner.utils import run_command


def run_all_checks(malware_scan_path: str | None = None) -> list[Finding]:
    checks = [
        check_firewall_status,
        check_disk_encryption,
        check_automatic_updates,
        check_ssh_hardening,
        check_exposed_risky_ports,
        check_open_ports_inventory,
        check_world_writable_etc,
        check_persistence_path_permissions,
        check_antimalware_engine_available,
        check_macos_runtime_protections,
    ]
    findings: list[Finding] = []
    for check in checks:
        findings.extend(check())
    findings.extend(check_malware_scan(malware_scan_path))
    return findings


def current_os() -> str:
    return platform.system().lower()


def check_firewall_status() -> list[Finding]:
    os_name = current_os()
    if os_name == "darwin":
        result = run_command(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        enabled = "enabled" in result.stdout.lower()
        return [
            Finding(
                check_id="fw_001",
                title="Host firewall is enabled",
                severity=Severity.HIGH,
                passed=enabled,
                description="Local firewall should be active to reduce unsolicited inbound attack surface.",
                mitigation="Enable macOS firewall: System Settings -> Network -> Firewall -> On.",
                evidence=result.stdout or result.stderr,
            )
        ]

    if os_name == "linux":
        ufw = run_command(["ufw", "status"])
        firewalld = run_command(["firewall-cmd", "--state"])
        nft = run_command(["nft", "list", "ruleset"])
        enabled = "status: active" in ufw.stdout.lower() or firewalld.ok or (nft.ok and bool(nft.stdout))
        evidence = " | ".join(filter(None, [ufw.stdout or ufw.stderr, firewalld.stdout or firewalld.stderr, nft.stdout[:120]]))
        return [
            Finding(
                check_id="fw_001",
                title="Host firewall is enabled",
                severity=Severity.HIGH,
                passed=enabled,
                description="Host-level firewall should be active to reduce exposed network services.",
                mitigation="Enable a firewall (example: sudo ufw enable or configure nftables/firewalld).",
                evidence=evidence,
            )
        ]

    if os_name == "windows":
        result = run_command(["netsh", "advfirewall", "show", "allprofiles"])
        states = re.findall(r"State\s+([A-Z]+)", result.stdout, flags=re.IGNORECASE)
        enabled = bool(states) and all(state.lower() == "on" for state in states)
        return [
            Finding(
                check_id="fw_001",
                title="Host firewall is enabled",
                severity=Severity.HIGH,
                passed=enabled,
                description="Windows Defender Firewall should be enabled for all profiles.",
                mitigation="Enable all firewall profiles: Control Panel -> Windows Defender Firewall.",
                evidence=result.stdout or result.stderr,
            )
        ]

    return [
        Finding(
            check_id="fw_001",
            title="Host firewall is enabled",
            severity=Severity.INFO,
            passed=False,
            description="Unsupported platform for firewall check.",
            mitigation="Manually verify firewall policy on this operating system.",
            evidence=os_name,
        )
    ]


def check_disk_encryption() -> list[Finding]:
    os_name = current_os()
    if os_name == "darwin":
        result = run_command(["fdesetup", "status"])
        stdout_l = result.stdout.lower()
        stderr_l = result.stderr.lower()
        enabled = "filevault is on" in stdout_l
        unknown = (not result.ok and "unknown volume or device specifier" in stderr_l) or (not result.stdout and not result.stderr)
        severity = Severity.INFO if unknown else Severity.HIGH
        passed = True if unknown else enabled
        description = (
            "Unable to reliably determine FileVault status in this execution environment."
            if unknown
            else "Disk encryption protects data at rest in case of device loss/theft."
        )
        mitigation = (
            "Run locally with sufficient privileges or verify in System Settings -> Privacy & Security -> FileVault."
            if unknown
            else "Enable FileVault: System Settings -> Privacy & Security -> FileVault."
        )
        return [
            Finding(
                check_id="enc_001",
                title="Full-disk encryption is enabled",
                severity=severity,
                passed=passed,
                description=description,
                mitigation=mitigation,
                evidence=result.stdout or result.stderr,
            )
        ]

    if os_name == "linux":
        crypttab = Path("/etc/crypttab")
        mapper = run_command(["ls", "/dev/mapper"])
        enabled = (crypttab.exists() and crypttab.read_text(errors="ignore").strip() != "") or mapper.ok
        return [
            Finding(
                check_id="enc_001",
                title="Full-disk encryption is enabled",
                severity=Severity.HIGH,
                passed=enabled,
                description="Linux systems should use LUKS or equivalent encryption for sensitive endpoints.",
                mitigation="Use LUKS/dm-crypt during install or re-encrypt disks with enterprise controls.",
                evidence=("/etc/crypttab present" if crypttab.exists() else "no /etc/crypttab") + f" | ls /dev/mapper: {mapper.stdout or mapper.stderr}",
            )
        ]

    if os_name == "windows":
        result = run_command(["manage-bde", "-status"])
        enabled = "Percentage Encrypted: 100%" in result.stdout and "Protection Status:    Protection On" in result.stdout
        return [
            Finding(
                check_id="enc_001",
                title="Full-disk encryption is enabled",
                severity=Severity.HIGH,
                passed=enabled,
                description="BitLocker should be enabled for endpoint protection and compliance.",
                mitigation="Enable BitLocker from Control Panel or via group policy.",
                evidence=result.stdout or result.stderr,
            )
        ]

    return []


def check_automatic_updates() -> list[Finding]:
    os_name = current_os()
    if os_name == "darwin":
        update_cmd = run_command(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"])
        enabled = update_cmd.stdout.strip() == "1"
        evidence = update_cmd.stdout or update_cmd.stderr
        if not enabled:
            fallback = run_command(["softwareupdate", "--schedule"])
            fallback_out = (fallback.stdout or fallback.stderr).lower()
            if "on" in fallback_out:
                enabled = True
            if fallback.stdout or fallback.stderr:
                evidence = f"{evidence} | {fallback.stdout or fallback.stderr}".strip(" |")
        return [
            Finding(
                check_id="upd_001",
                title="Automatic OS update checks are enabled",
                severity=Severity.MEDIUM,
                passed=enabled,
                description="Frequent update checks reduce window of exposure to known CVEs.",
                mitigation="Enable automatic updates in System Settings -> General -> Software Update.",
                evidence=evidence,
            )
        ]

    if os_name == "linux":
        apt_auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
        dnf_auto = Path("/etc/dnf/automatic.conf")
        enabled = False
        evidence = []
        if apt_auto.exists():
            txt = apt_auto.read_text(errors="ignore")
            enabled = 'APT::Periodic::Update-Package-Lists "1"' in txt
            evidence.append("APT auto-upgrades config found")
        if dnf_auto.exists():
            txt = dnf_auto.read_text(errors="ignore")
            enabled = enabled or "apply_updates = yes" in txt.lower()
            evidence.append("DNF automatic config found")
        if not evidence:
            evidence.append("No known auto-update config file found")
        return [
            Finding(
                check_id="upd_001",
                title="Automatic update checks are enabled",
                severity=Severity.MEDIUM,
                passed=enabled,
                description="Automated updates or update checks reduce time-to-patch.",
                mitigation="Configure unattended-upgrades (APT) or dnf-automatic and enforce patch cadence.",
                evidence=" | ".join(evidence),
            )
        ]

    if os_name == "windows":
        result = run_command(["reg", "query", r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "/v", "NoAutoUpdate"])
        disabled = "0x1" in result.stdout
        return [
            Finding(
                check_id="upd_001",
                title="Automatic updates are enabled",
                severity=Severity.MEDIUM,
                passed=not disabled,
                description="Windows automatic updates should remain enabled for security patches.",
                mitigation="Enable automatic updates in Windows Update settings or via GPO.",
                evidence=result.stdout or result.stderr,
            )
        ]

    return []


def _parse_sshd_config(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(errors="ignore").splitlines()
    except OSError:
        return values

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            key = parts[0].lower()
            values[key] = parts[1].lower()
    return values


def check_ssh_hardening() -> list[Finding]:
    if current_os() == "windows":
        return []

    sshd_path = Path("/etc/ssh/sshd_config")
    if not sshd_path.exists():
        return [
            Finding(
                check_id="ssh_001",
                title="SSH hardening baseline",
                severity=Severity.INFO,
                passed=True,
                description="No sshd_config detected; OpenSSH server may not be installed.",
                mitigation="If SSH server is installed later, enforce hardened sshd settings.",
                evidence="/etc/ssh/sshd_config not found",
            )
        ]

    cfg = _parse_sshd_config(sshd_path)
    root_login_ok = cfg.get("permitrootlogin", "prohibit-password") in {"no", "prohibit-password"}
    password_auth_ok = cfg.get("passwordauthentication", "yes") == "no"

    findings = [
        Finding(
            check_id="ssh_001",
            title="SSH root login is restricted",
            severity=Severity.HIGH,
            passed=root_login_ok,
            description="Direct root SSH login increases brute-force and credential abuse risk.",
            mitigation="Set `PermitRootLogin no` in /etc/ssh/sshd_config and restart sshd.",
            evidence=f"PermitRootLogin={cfg.get('permitrootlogin', 'not-set')}",
        ),
        Finding(
            check_id="ssh_002",
            title="SSH password authentication is disabled",
            severity=Severity.MEDIUM,
            passed=password_auth_ok,
            description="Password-based SSH auth is weaker than key-based auth and MFA-backed access.",
            mitigation="Set `PasswordAuthentication no`, use SSH keys, and restart sshd.",
            evidence=f"PasswordAuthentication={cfg.get('passwordauthentication', 'not-set')}",
        ),
    ]
    return findings


def _get_listening_ports() -> list[tuple[str, int]]:
    listeners: list[tuple[str, int]] = []
    cmd = run_command(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if cmd.ok and cmd.stdout:
        for line in cmd.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            addr = parts[8]
            if ":" not in addr:
                continue
            host, _, port_s = addr.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                continue
            listeners.append((host.strip("[]"), port))
        return sorted(set(listeners), key=lambda t: (t[1], t[0]))

    netstat = run_command(["netstat", "-an"])
    if netstat.ok and netstat.stdout:
        for line in netstat.stdout.splitlines():
            if "LISTEN" not in line.upper():
                continue
            tokens = line.split()
            if not tokens:
                continue
            endpoint = tokens[-2] if len(tokens) >= 2 else ""
            if ":" not in endpoint:
                continue
            host, _, port_s = endpoint.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                continue
            listeners.append((host.strip("[]"), port))
    return sorted(set(listeners), key=lambda t: (t[1], t[0]))


def _is_exposed_address(address: str) -> bool:
    address = address.strip()
    if address in {"127.0.0.1", "::1", "localhost"}:
        return False
    if address.startswith("127."):
        return False
    if address in {"*", "0.0.0.0", "::", "[::]"}:
        return True
    try:
        parsed = socket.gethostbyname(address)
        return not parsed.startswith("127.")
    except OSError:
        return True


def check_exposed_risky_ports() -> list[Finding]:
    risky_ports = {
        21: "FTP",
        23: "Telnet",
        445: "SMB",
        3389: "RDP",
        5900: "VNC",
    }
    listeners = _get_listening_ports()

    exposed = [(addr, port) for addr, port in listeners if port in risky_ports and _is_exposed_address(addr)]
    evidence = ", ".join([f"{addr}:{port}({risky_ports[port]})" for addr, port in exposed])

    return [
        Finding(
            check_id="net_001",
            title="No risky management ports are exposed broadly",
            severity=Severity.CRITICAL,
            passed=len(exposed) == 0,
            description="Legacy/admin services on public or wildcard interfaces are common lateral movement vectors.",
            mitigation="Disable unused services or bind them to localhost/VPN-only interfaces with firewall ACLs.",
            evidence=evidence or "No risky exposed listener found",
        )
    ]


def check_open_ports_inventory() -> list[Finding]:
    listeners = _get_listening_ports()
    exposed = [f"{addr}:{port}" for addr, port in listeners if _is_exposed_address(addr)]
    total = len(listeners)
    exposed_count = len(exposed)
    capped = exposed[:25]

    if exposed_count == 0:
        return [
            Finding(
                check_id="net_002",
                title="Open port inventory reviewed",
                severity=Severity.INFO,
                passed=True,
                description="No non-loopback listening TCP ports detected.",
                mitigation="Continue to review listening services after installing new software.",
                evidence=f"Total listeners: {total}",
            )
        ]

    return [
        Finding(
            check_id="net_002",
            title="Open port inventory reviewed",
            severity=Severity.MEDIUM,
            passed=False,
            description="Open non-loopback ports increase attack surface and should be intentionally exposed only.",
            mitigation="Validate each exposed port, remove unnecessary services, and restrict access using firewall rules.",
            evidence=f"Total listeners: {total}; Exposed listeners: {exposed_count}; Sample: {', '.join(capped)}",
        )
    ]


def check_world_writable_etc() -> list[Finding]:
    if current_os() == "windows":
        return []

    root = Path("/etc")
    if not root.exists():
        return []

    matches: list[str] = []
    max_collect = 20
    try:
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            try:
                mode = path.stat().st_mode
            except OSError:
                continue
            if bool(mode & stat.S_IWOTH):
                matches.append(str(path))
                if len(matches) >= max_collect:
                    break
    except OSError:
        pass

    return [
        Finding(
            check_id="perm_001",
            title="Critical system config files are not world-writable",
            severity=Severity.HIGH,
            passed=len(matches) == 0,
            description="World-writable files under /etc may allow local privilege escalation or persistence.",
            mitigation="Remove world-write bits (`chmod o-w <file>`) and restore secure ownership/permissions.",
            evidence=", ".join(matches) if matches else "No world-writable /etc files detected",
        )
    ]


def check_persistence_path_permissions() -> list[Finding]:
    os_name = current_os()
    if os_name == "windows":
        return []

    home = Path.home()
    critical_dirs: list[Path] = []
    if os_name == "darwin":
        critical_dirs = [
            Path("/Library/LaunchDaemons"),
            Path("/Library/LaunchAgents"),
            home / "Library/LaunchAgents",
        ]
    elif os_name == "linux":
        critical_dirs = [
            Path("/etc/cron.d"),
            Path("/etc/cron.daily"),
            Path("/etc/systemd/system"),
        ]

    writable: list[str] = []
    for path in critical_dirs:
        if not path.exists():
            continue
        try:
            if bool(path.stat().st_mode & stat.S_IWOTH):
                writable.append(str(path))
        except OSError:
            continue

    return [
        Finding(
            check_id="perm_002",
            title="Startup/persistence paths are not world-writable",
            severity=Severity.HIGH,
            passed=len(writable) == 0,
            description="World-writable startup paths can be abused for persistence and privilege escalation.",
            mitigation="Remove world-write permissions from startup paths and verify root/admin ownership.",
            evidence=", ".join(writable) if writable else "No world-writable startup directories detected",
        )
    ]


def check_antimalware_engine_available() -> list[Finding]:
    os_name = current_os()

    if os_name == "windows":
        status = run_command([
            "powershell",
            "-Command",
            "(Get-MpComputerStatus).AntivirusEnabled",
        ])
        enabled = "true" in status.stdout.lower()
        return [
            Finding(
                check_id="av_001",
                title="Antimalware engine is available",
                severity=Severity.HIGH,
                passed=enabled,
                description="An active endpoint antimalware engine is required for malware detection and blocking.",
                mitigation="Enable Microsoft Defender Antivirus or install an enterprise endpoint protection agent.",
                evidence=status.stdout or status.stderr,
            )
        ]

    has_clam = shutil.which("clamscan") is not None
    return [
        Finding(
            check_id="av_001",
            title="Malware scan engine is available",
            severity=Severity.MEDIUM,
            passed=has_clam,
            description="A local malware engine is needed to perform signature-based malware/virus scans.",
            mitigation="Install ClamAV (`brew install clamav` on macOS, package manager on Linux) and keep signatures updated.",
            evidence="clamscan found" if has_clam else "clamscan not found",
        )
    ]


def check_macos_runtime_protections() -> list[Finding]:
    if current_os() != "darwin":
        return []

    findings: list[Finding] = []

    gatekeeper = run_command(["spctl", "--status"])
    gk_enabled = "assessments enabled" in gatekeeper.stdout.lower()
    findings.append(
        Finding(
            check_id="mac_001",
            title="Gatekeeper app assessment is enabled",
            severity=Severity.MEDIUM,
            passed=gk_enabled,
            description="Gatekeeper helps block execution of untrusted applications.",
            mitigation="Enable Gatekeeper in Privacy & Security settings (Allow apps from App Store and identified developers).",
            evidence=gatekeeper.stdout or gatekeeper.stderr,
        )
    )

    sip = run_command(["csrutil", "status"])
    sip_enabled = "enabled" in sip.stdout.lower()
    findings.append(
        Finding(
            check_id="mac_002",
            title="System Integrity Protection (SIP) is enabled",
            severity=Severity.HIGH,
            passed=sip_enabled,
            description="SIP restricts modification of protected macOS system paths and runtime behavior.",
            mitigation="Re-enable SIP from Recovery OS if it was disabled intentionally for testing.",
            evidence=sip.stdout or sip.stderr,
        )
    )

    return findings


def _default_malware_scan_target() -> Path:
    home = Path.home()
    preferred = [home / "Downloads", home / "Desktop", home]
    for path in preferred:
        if path.exists():
            return path
    return Path(".")


def check_malware_scan(scan_path: str | None = None) -> list[Finding]:
    if shutil.which("clamscan") is None:
        return [
            Finding(
                check_id="mal_001",
                title="Malware signature scan completed",
                severity=Severity.MEDIUM,
                passed=False,
                description="Malware/virus scan could not run because no local scanner engine is installed.",
                mitigation="Install ClamAV and run: `freshclam` then re-run this scanner.",
                evidence="clamscan executable not found",
            )
        ]

    target = Path(scan_path).expanduser() if scan_path else _default_malware_scan_target()
    if not target.exists():
        return [
            Finding(
                check_id="mal_001",
                title="Malware signature scan completed",
                severity=Severity.MEDIUM,
                passed=False,
                description="Configured malware scan path does not exist.",
                mitigation="Provide an existing directory path with `--malware-path` or GUI path field.",
                evidence=str(target),
            )
        ]

    result = run_command(["clamscan", "-r", "--infected", "--no-summary", str(target)], timeout=180)
    infected = [line for line in result.stdout.splitlines() if line.strip().endswith("FOUND")]

    if result.code == 0 and not infected:
        return [
            Finding(
                check_id="mal_001",
                title="Malware signature scan completed",
                severity=Severity.INFO,
                passed=True,
                description="No malware signatures were detected in the scanned path.",
                mitigation="Keep signatures updated with `freshclam` and run scans regularly.",
                evidence=f"Path: {target}",
            )
        ]

    if result.code == 1 or infected:
        samples = "; ".join(infected[:10])
        return [
            Finding(
                check_id="mal_001",
                title="Malware signature scan completed",
                severity=Severity.CRITICAL,
                passed=False,
                description="Malware signatures were detected.",
                mitigation="Immediately isolate the host from network, quarantine/delete detected files, and run incident response triage.",
                evidence=f"Path: {target}; Detections: {samples or 'infected files reported'}",
            )
        ]

    return [
        Finding(
            check_id="mal_001",
            title="Malware signature scan completed",
            severity=Severity.MEDIUM,
            passed=False,
            description="Malware scan failed or timed out before completion.",
            mitigation="Run `clamscan` manually with elevated privileges and verify scanner signatures are current.",
            evidence=result.stderr or result.stdout or f"Exit code {result.code}",
        )
    ]
