from __future__ import annotations

import argparse
import json
import sys
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path
from tkinter import messagebox, ttk

from cyber_scanner.fixes import apply_fix, is_fixable
from cyber_scanner.models import Finding, ScanReport
from cyber_scanner.scanner import run_scan


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _sorted_findings(report: ScanReport) -> list[Finding]:
    return sorted(report.findings, key=lambda f: (f.passed, SEVERITY_ORDER.get(f.severity.value, 99), f.title))


def _print_report(report: ScanReport, malware_path: str | None) -> None:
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
        fix_flag = " [AUTO-FIX]" if (not finding.passed and is_fixable(finding.check_id)) else ""
        print(f"[{status}] {finding.severity.value.upper()} {finding.title}{fix_flag}")
        if not finding.passed:
            print(f"  Description: {finding.description}")
            print(f"  Evidence: {finding.evidence}")
            print(f"  Mitigation: {finding.mitigation}")


def run_cli(json_path: str | None, malware_path: str | None, auto_fix: bool, auto_fix_all: bool) -> int:
    report = run_scan(malware_scan_path=malware_path)

    if auto_fix or auto_fix_all:
        candidates = [f for f in _sorted_findings(report) if not f.passed and is_fixable(f.check_id)]
        if auto_fix and candidates:
            candidates = [candidates[0]]

        if not candidates:
            print("No fixable failing checks found.")
        else:
            print("Applying automatic fixes:\n")
            for finding in candidates:
                result = apply_fix(finding)
                status = "SUCCESS" if result.success else "FAILED"
                print(f"[{status}] {finding.title}: {result.message}")
                if result.command:
                    print(f"  Command: {result.command}")
            print("\nRe-running scan after remediation...\n")
            report = run_scan(malware_scan_path=malware_path)

    _print_report(report, malware_path)

    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2)
        print(f"\nJSON report written to {json_path}")

    summary = report.summary()
    return 0 if summary["total_issues"] == 0 else 2


class ScannerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("RedShield Cyber Command")
        self.geometry("1160x760")
        self.configure(bg="#fff5f5")

        self._setup_styles()

        header = tk.Frame(self, bg="#b8001f", padx=18, pady=14)
        header.pack(fill=tk.X)

        brand_row = tk.Frame(header, bg="#b8001f")
        brand_row.pack(fill=tk.X)
        self._draw_logo(brand_row)

        brand_text = tk.Frame(brand_row, bg="#b8001f")
        brand_text.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(10, 0))

        tk.Label(
            brand_text,
            text="RedShield Cyber Command",
            font=(self._ui_font, 18, "bold"),
            fg="#ffffff",
            bg="#b8001f",
        ).pack(anchor="w")

        tk.Label(
            brand_text,
            text="Local Security Intelligence, Malware Detection, and Auto Remediation",
            font=(self._ui_font, 10),
            fg="#ffe5ea",
            bg="#b8001f",
        ).pack(anchor="w", pady=(2, 0))

        controls = ttk.Frame(self, padding=12, style="Card.TFrame")
        controls.pack(fill=tk.X, padx=12, pady=(12, 8))

        self.scan_button = ttk.Button(controls, text="Run Scan", command=self.run_scan_clicked, style="Accent.TButton")
        self.scan_button.grid(row=0, column=0, padx=(0, 8), sticky="w")

        self.fix_selected_button = ttk.Button(controls, text="Auto Fix Selected", command=self.fix_selected_clicked)
        self.fix_selected_button.grid(row=0, column=1, padx=(0, 8), sticky="w")

        self.fix_all_button = ttk.Button(controls, text="Auto Fix All Safe", command=self.fix_all_clicked)
        self.fix_all_button.grid(row=0, column=2, padx=(0, 20), sticky="w")

        self.malware_path_var = tk.StringVar(value=str(self.default_malware_path()))
        ttk.Label(controls, text="Malware scan path:").grid(row=0, column=3, padx=(0, 6), sticky="e")
        self.path_entry = ttk.Entry(controls, width=52, textvariable=self.malware_path_var)
        self.path_entry.grid(row=0, column=4, sticky="we")
        controls.columnconfigure(4, weight=1)

        self.summary_var = tk.StringVar(value="No scan run yet.")
        summary = ttk.Label(self, textvariable=self.summary_var, padding=(14, 2), style="Summary.TLabel")
        summary.pack(fill=tk.X)

        mid = ttk.Frame(self, padding=(12, 8, 12, 12), style="Card.TFrame")
        mid.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 10))

        columns = ("status", "severity", "fix", "title")
        self.tree = ttk.Treeview(mid, columns=columns, show="headings", selectmode="browse", height=14)
        self.tree.heading("status", text="Status")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("fix", text="Auto Fix")
        self.tree.heading("title", text="Check")
        self.tree.column("status", width=90, anchor=tk.CENTER)
        self.tree.column("severity", width=100, anchor=tk.CENTER)
        self.tree.column("fix", width=95, anchor=tk.CENTER)
        self.tree.column("title", width=690, anchor=tk.W)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.tree.tag_configure("critical", background="#ffd9df", foreground="#5a0b16")
        self.tree.tag_configure("high", background="#ffe5e9", foreground="#6f1220")
        self.tree.tag_configure("medium", background="#fff2f4", foreground="#7f1d1d")
        self.tree.tag_configure("pass", background="#ffffff", foreground="#0f172a")

        scrollbar = ttk.Scrollbar(mid, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        bottom = ttk.LabelFrame(self, text="Details", padding=12, style="Card.TLabelframe")
        bottom.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        self.detail_text = tk.Text(
            bottom,
            wrap=tk.WORD,
            height=12,
            bg="#fffafb",
            fg="#3f0d16",
            insertbackground="#3f0d16",
            highlightthickness=0,
            relief=tk.FLAT,
            font=(self._ui_font, 11),
        )
        self.detail_text.pack(fill=tk.BOTH, expand=True)
        self.detail_text.configure(state=tk.DISABLED)

        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self._current_report: ScanReport | None = None
        self._sorted_cache: list[Finding] = []

    def _draw_logo(self, parent: tk.Widget) -> None:
        logo = tk.Canvas(parent, width=62, height=62, bg="#b8001f", highlightthickness=0)
        logo.pack(side=tk.LEFT)

        # Shield base
        logo.create_polygon(31, 4, 55, 14, 52, 36, 31, 57, 10, 36, 7, 14, fill="#ffffff", outline="#ffffff")
        # Circuit accents
        logo.create_line(31, 12, 31, 34, fill="#b8001f", width=3)
        logo.create_line(20, 22, 42, 22, fill="#b8001f", width=3)
        logo.create_oval(27, 31, 35, 39, fill="#b8001f", outline="#b8001f")
        logo.create_oval(16, 18, 24, 26, fill="#b8001f", outline="#b8001f")
        logo.create_oval(38, 18, 46, 26, fill="#b8001f", outline="#b8001f")

    def _setup_styles(self) -> None:
        families = set(tkfont.families())
        preferred = ["Avenir Next", "SF Pro Text", "Segoe UI", "Helvetica"]
        self._ui_font = next((name for name in preferred if name in families), "TkDefaultFont")

        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background="#fff5f5")
        style.configure("Card.TFrame", background="#ffffff")
        style.configure("TLabel", background="#fff5f5", foreground="#6b1020", font=(self._ui_font, 10))
        style.configure("Summary.TLabel", background="#fff5f5", foreground="#8f2034", font=(self._ui_font, 10, "bold"))

        style.configure("TButton", font=(self._ui_font, 10), padding=6)
        style.configure("Accent.TButton", background="#c1121f", foreground="#ffffff")
        style.map("Accent.TButton", background=[("active", "#9b0d18")])

        style.configure(
            "Treeview",
            background="#ffffff",
            fieldbackground="#ffffff",
            foreground="#0f172a",
            font=(self._ui_font, 10),
            rowheight=28,
        )
        style.configure("Treeview.Heading", background="#b8001f", foreground="#ffffff", font=(self._ui_font, 10, "bold"))
        style.map("Treeview", background=[("selected", "#f8b4bf")], foreground=[("selected", "#4a0d18")])

        style.configure("Card.TLabelframe", background="#ffffff", foreground="#6b1020")
        style.configure("Card.TLabelframe.Label", background="#ffffff", foreground="#6b1020", font=(self._ui_font, 10, "bold"))

    @staticmethod
    def default_malware_path() -> Path:
        home = Path.home()
        for path in [home / "Downloads", home / "Desktop", home]:
            if path.exists():
                return path
        return Path(".")

    def _selected_finding(self) -> Finding | None:
        if not self._current_report:
            return None
        selected = self.tree.selection()
        if not selected:
            return None
        idx = int(selected[0][1:])
        if idx < 0 or idx >= len(self._sorted_cache):
            return None
        return self._sorted_cache[idx]

    def run_scan_clicked(self) -> None:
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

    def fix_selected_clicked(self) -> None:
        finding = self._selected_finding()
        if finding is None:
            messagebox.showinfo("Auto Fix", "Select a finding first.")
            return
        if finding.passed:
            messagebox.showinfo("Auto Fix", "Selected finding already passes.")
            return
        if not is_fixable(finding.check_id):
            messagebox.showinfo("Auto Fix", "No safe automatic fix is implemented for this finding yet.")
            return

        result = apply_fix(finding)
        status = "Success" if result.success else "Failed"
        messagebox.showinfo("Auto Fix Result", f"{status}: {result.message}")
        self.run_scan_clicked()

    def fix_all_clicked(self) -> None:
        if not self._current_report:
            messagebox.showinfo("Auto Fix", "Run a scan first.")
            return

        candidates = [f for f in self._sorted_cache if (not f.passed and is_fixable(f.check_id))]
        if not candidates:
            messagebox.showinfo("Auto Fix", "No fixable failing checks found.")
            return

        confirm = messagebox.askyesno(
            "Auto Fix All Safe",
            f"Apply automatic fixes for {len(candidates)} check(s)?",
        )
        if not confirm:
            return

        messages: list[str] = []
        for finding in candidates:
            result = apply_fix(finding)
            prefix = "OK" if result.success else "FAIL"
            messages.append(f"{prefix} {finding.title}: {result.message}")

        messagebox.showinfo("Auto Fix Summary", "\n".join(messages[:10]))
        self.run_scan_clicked()

    def populate(self, report: ScanReport) -> None:
        self.tree.delete(*self.tree.get_children())
        summary = report.summary()
        self.summary_var.set(
            f"{report.hostname} | {report.os_name} | "
            f"Issues: {summary['total_issues']} "
            f"(critical={summary['critical']}, high={summary['high']}, medium={summary['medium']})"
        )

        self._sorted_cache = _sorted_findings(report)
        for idx, finding in enumerate(self._sorted_cache):
            item_id = f"f{idx}"
            status = "PASS" if finding.passed else "FAIL"
            fixable = "Yes" if (not finding.passed and is_fixable(finding.check_id)) else "No"

            tag = "pass"
            if not finding.passed:
                if finding.severity.value == "critical":
                    tag = "critical"
                elif finding.severity.value == "high":
                    tag = "high"
                else:
                    tag = "medium"

            self.tree.insert(
                "",
                tk.END,
                iid=item_id,
                values=(status, finding.severity.value.upper(), fixable, finding.title),
                tags=(tag,),
            )

        if self.tree.get_children():
            self.tree.selection_set(self.tree.get_children()[0])
            self.on_select(None)

    def on_select(self, _event) -> None:
        finding = self._selected_finding()
        if finding is None:
            return

        lines = [
            f"Check: {finding.title}",
            f"Severity: {finding.severity.value.upper()}",
            f"Status: {'PASS' if finding.passed else 'FAIL'}",
            f"Auto Fix Available: {'Yes' if is_fixable(finding.check_id) and not finding.passed else 'No'}",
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
    parser.add_argument("--auto-fix", action="store_true", help="Attempt auto-fix on first fixable failing check (CLI)")
    parser.add_argument("--auto-fix-all", action="store_true", help="Attempt auto-fix on all fixable failing checks (CLI)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.cli:
        return run_cli(args.json, args.malware_path, args.auto_fix, args.auto_fix_all)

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
