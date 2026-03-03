from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(slots=True)
class Finding:
    check_id: str
    title: str
    severity: Severity
    passed: bool
    description: str
    mitigation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class ScanReport:
    scanned_at_utc: str
    hostname: str
    os_name: str
    findings: list[Finding]

    @classmethod
    def create(cls, hostname: str, os_name: str, findings: list[Finding]) -> "ScanReport":
        return cls(
            scanned_at_utc=datetime.now(timezone.utc).isoformat(),
            hostname=hostname,
            os_name=os_name,
            findings=findings,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_at_utc": self.scanned_at_utc,
            "hostname": self.hostname,
            "os_name": self.os_name,
            "summary": self.summary(),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def summary(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            if not finding.passed:
                counts[finding.severity.value] += 1
        counts["total_issues"] = sum(counts.values())
        return counts
