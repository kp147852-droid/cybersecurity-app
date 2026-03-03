from __future__ import annotations

from dataclasses import dataclass

from cyber_scanner.checks import check_automatic_updates, check_firewall_status, check_macos_runtime_protections, current_os
from cyber_scanner.models import Finding
from cyber_scanner.utils import run_command


@dataclass(slots=True)
class FixResult:
    check_id: str
    title: str
    attempted: bool
    success: bool
    message: str
    command: str = ""


def is_fixable(check_id: str) -> bool:
    return check_id in {"fw_001", "upd_001", "mac_001"}


def apply_fix(finding: Finding) -> FixResult:
    handlers = {
        "fw_001": _fix_firewall,
        "upd_001": _fix_updates,
        "mac_001": _fix_gatekeeper,
    }
    handler = handlers.get(finding.check_id)
    if handler is None:
        return FixResult(
            check_id=finding.check_id,
            title=finding.title,
            attempted=False,
            success=False,
            message="No safe automatic fix is implemented for this check yet.",
        )

    return handler(finding)


def _permission_guidance(command: list[str], stderr: str) -> str:
    stderr_l = stderr.lower()
    cmd_display = " ".join(command)
    if any(s in stderr_l for s in ["not privileged", "operation not permitted", "permission denied", "must be root"]):
        return f"Admin permissions required. Run manually: sudo {cmd_display}"
    return f"Fix command failed. Run manually: {cmd_display}"


def _fix_firewall(finding: Finding) -> FixResult:
    os_name = current_os()
    if os_name == "darwin":
        command = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"]
        result = run_command(command)
        verify = check_firewall_status()[0]
        if verify.passed:
            return FixResult(finding.check_id, finding.title, True, True, "Firewall enabled.", " ".join(command))
        return FixResult(
            finding.check_id,
            finding.title,
            True,
            False,
            _permission_guidance(command, result.stderr or verify.evidence),
            " ".join(command),
        )

    if os_name == "linux":
        command = ["ufw", "--force", "enable"]
        result = run_command(command)
        verify = check_firewall_status()[0]
        if verify.passed:
            return FixResult(finding.check_id, finding.title, True, True, "Firewall enabled.", " ".join(command))
        return FixResult(
            finding.check_id,
            finding.title,
            True,
            False,
            _permission_guidance(command, result.stderr or verify.evidence),
            " ".join(command),
        )

    if os_name == "windows":
        command = ["netsh", "advfirewall", "set", "allprofiles", "state", "on"]
        result = run_command(command)
        verify = check_firewall_status()[0]
        if verify.passed:
            return FixResult(finding.check_id, finding.title, True, True, "Firewall enabled.", " ".join(command))
        return FixResult(
            finding.check_id,
            finding.title,
            True,
            False,
            _permission_guidance(command, result.stderr or verify.evidence),
            " ".join(command),
        )

    return FixResult(finding.check_id, finding.title, False, False, "Unsupported operating system.")


def _fix_updates(finding: Finding) -> FixResult:
    os_name = current_os()
    if os_name == "darwin":
        command = ["softwareupdate", "--schedule", "on"]
        result = run_command(command)
        verify = check_automatic_updates()[0]
        if verify.passed:
            return FixResult(finding.check_id, finding.title, True, True, "Automatic updates enabled.", " ".join(command))
        return FixResult(
            finding.check_id,
            finding.title,
            True,
            False,
            _permission_guidance(command, result.stderr or verify.evidence),
            " ".join(command),
        )

    return FixResult(
        finding.check_id,
        finding.title,
        False,
        False,
        "Automatic update remediation is not automated for this OS in-app.",
    )


def _fix_gatekeeper(finding: Finding) -> FixResult:
    if current_os() != "darwin":
        return FixResult(finding.check_id, finding.title, False, False, "Gatekeeper check is macOS-specific.")

    command = ["spctl", "--master-enable"]
    result = run_command(command)
    checks = check_macos_runtime_protections()
    gatekeeper_finding = next((item for item in checks if item.check_id == "mac_001"), None)
    if gatekeeper_finding and gatekeeper_finding.passed:
        return FixResult(finding.check_id, finding.title, True, True, "Gatekeeper enabled.", " ".join(command))

    evidence = result.stderr or (gatekeeper_finding.evidence if gatekeeper_finding else "unknown")
    return FixResult(
        finding.check_id,
        finding.title,
        True,
        False,
        _permission_guidance(command, evidence),
        " ".join(command),
    )
