from __future__ import annotations

import platform
import socket

from cyber_scanner.checks import run_all_checks
from cyber_scanner.models import ScanReport


def run_scan(malware_scan_path: str | None = None) -> ScanReport:
    findings = run_all_checks(malware_scan_path=malware_scan_path)
    return ScanReport.create(
        hostname=socket.gethostname(),
        os_name=f"{platform.system()} {platform.release()}",
        findings=findings,
    )
