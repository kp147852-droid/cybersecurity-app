from __future__ import annotations

import subprocess
from dataclasses import dataclass


@dataclass(slots=True)
class CommandResult:
    ok: bool
    code: int
    stdout: str
    stderr: str


def run_command(command: list[str], timeout: int = 10) -> CommandResult:
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            ok=proc.returncode == 0,
            code=proc.returncode,
            stdout=(proc.stdout or "").strip(),
            stderr=(proc.stderr or "").strip(),
        )
    except FileNotFoundError:
        return CommandResult(ok=False, code=127, stdout="", stderr="command not found")
    except subprocess.TimeoutExpired:
        return CommandResult(ok=False, code=124, stdout="", stderr="command timed out")
