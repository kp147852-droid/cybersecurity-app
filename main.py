from __future__ import annotations

import argparse
import json
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from cyber_scanner.models import ScanReport
from cyber_scanner.scanner import run_scan


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _sorted_findings(report: ScanReport):
    return sorted(report.findings, key=lambda f: (f.passed, SEVERITY_ORDER.get(f.severity.value, 99), f.title))


def run_cli(json_path: str | None, malware_path: str | None) -> int:
    report = run_scan(malware_scan_path=malware_path)
    summary = report.summary()

    print(f"Scan time (UTC): {report.scanned_at_utc}")
    print(f"Host: {report.hostname}")
    print(f"OS: {report.os_name}")
    if malware_path:
        print(f"Malware path: {malware_path}")
    print("Summary:")
    for k, v in summary.items():
        print(f"  {k}: {v}")

    print("\nFindings:")
    for finding in _sorted_findings(report):
        status = "PASS" if finding.passed else "FAIL"
        print(f"[{status}] {finding.severity.value.upper()} {finding.title}")
        if not finding.passed:
            print(f"  Description: {finding.description}")
            print(f"  Evidence: {finding.evidence}")
            print(f"  Mitigation: {finding.mitigation}")

    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2)
        print(f"\nJSON report written to {json_path}")

    return 0 if summary["total_issues"] == 0 else 2


class ScannerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Local Cybersecurity Scanner")
        self.geometry("1060x700")

        top = ttk.Frame(self, padding=12)
        top.pack(fill=tk.X)

        self.scan_button = ttk.Button(top, text="Run Scan", command=self.run_scan_clicked)
        self.scan_button.pack(side=tk.LEFT)

        self.malware_path_var = tk.StringVar(value=str(self.default_malware_path()))
        path_label = ttk.Label(top, text="Malware scan path:")
        path_label.pack(side=tk.LEFT, padx=(12, 6))
        self.path_entry = ttk.Entry(top, width=48, textvariable=self.malware_path_var)
        self.path_entry.pack(side=tk.LEFT)

        self.summary_var = tk.StringVar(value="No scan run yet.")
        summary_label = ttk.Label(self, textvariable=self.summary_var, padding=(12, 0, 12, 8))
        summary_label.pack(fill=tk.X)

        mid = ttk.Frame(self, padding=(12, 0, 12, 12))
        mid.pack(fill=tk.BOTH, expand=True)

        columns = ("status", "severity", "title")
        self.tree = ttk.Treeview(mid, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("status", text="Status")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("title", text="Check")
        self.tree.column("status", width=90, anchor=tk.CENTER)
        self.tree.column("severity", width=100, anchor=tk.CENTER)
        self.tree.column("title", width=620, anchor=tk.W)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        scrollbar = ttk.Scrollbar(mid, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        bottom = ttk.LabelFrame(self, text="Details", padding=12)
        bottom.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        self.detail_text = tk.Text(bottom, wrap=tk.WORD, height=12)
        self.detail_text.pack(fill=tk.BOTH, expand=True)
        self.detail_text.configure(state=tk.DISABLED)

        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self._current_report: ScanReport | None = None

    @staticmethod
    def default_malware_path() -> Path:
        home = Path.home()
        for path in [home / "Downloads", home / "Desktop", home]:
            if path.exists():
                return path
        return Path(".")

    def run_scan_clicked(self):
        self.scan_button.configure(state=tk.DISABLED)
        self.update_idletasks()
        try:
            malware_path = self.malware_path_var.get().strip() or None
            report = run_scan(malware_scan_path=malware_path)
            self._current_report = report
            self.populate(report)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Scan Error", f"Scan failed: {exc}")
        finally:
            self.scan_button.configure(state=tk.NORMAL)

    def populate(self, report: ScanReport):
        self.tree.delete(*self.tree.get_children())
        summary = report.summary()
        self.summary_var.set(
            f"{report.hostname} | {report.os_name} | "
            f"Issues: {summary['total_issues']} "
            f"(critical={summary['critical']}, high={summary['high']}, medium={summary['medium']})"
        )

        for idx, finding in enumerate(_sorted_findings(report)):
            item_id = f"f{idx}"
            status = "PASS" if finding.passed else "FAIL"
            self.tree.insert(
                "",
                tk.END,
                iid=item_id,
                values=(status, finding.severity.value.upper(), finding.title),
            )

        if self.tree.get_children():
            self.tree.selection_set(self.tree.get_children()[0])
            self.on_select(None)

    def on_select(self, _event):
        if not self._current_report:
            return
        selected = self.tree.selection()
        if not selected:
            return
        idx = int(selected[0][1:])
        finding = _sorted_findings(self._current_report)[idx]

        lines = [
            f"Check: {finding.title}",
            f"Severity: {finding.severity.value.upper()}",
            f"Status: {'PASS' if finding.passed else 'FAIL'}",
            "",
            f"Description: {finding.description}",
            f"Evidence: {finding.evidence or 'n/a'}",
            f"Mitigation: {finding.mitigation}",
        ]

        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, "\n".join(lines))
        self.detail_text.configure(state=tk.DISABLED)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local cybersecurity posture scanner")
    parser.add_argument("--cli", action="store_true", help="Run in CLI mode instead of GUI")
    parser.add_argument("--json", help="Optional path to write JSON scan report")
    parser.add_argument("--malware-path", help="Directory to recursively scan for malware signatures")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.cli:
        return run_cli(args.json, args.malware_path)

    try:
        app = ScannerApp()
    except tk.TclError:
        print("GUI unavailable on this environment. Re-run with --cli", file=sys.stderr)
        return 1

    if args.malware_path:
        app.malware_path_var.set(args.malware_path)

    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
