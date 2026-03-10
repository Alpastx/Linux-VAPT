from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

from linvapt.utils.logger import get_logger

log = get_logger(__name__)


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    returncode: int

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def output(self) -> str:
        """Combined stdout + stderr for convenience."""
        return (self.stdout + "\n" + self.stderr).strip()


def run(
    cmd: list[str] | str,
    timeout: int = 120,
    shell: bool = False,
    input: str | None = None,
) -> CommandResult:
    """
    Run a shell command and return a CommandResult.
    Never raises on non-zero exit — callers decide what to do.
    """
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=shell,
            input=input,
        )
        return CommandResult(
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            returncode=proc.returncode,
        )
    except subprocess.TimeoutExpired:
        log.warning(f"Command timed out after {timeout}s: {cmd}")
        return CommandResult(stdout="", stderr=f"TIMEOUT after {timeout}s", returncode=-1)
    except FileNotFoundError as e:
        return CommandResult(stdout="", stderr=str(e), returncode=127)
    except Exception as e:
        log.error(f"Unexpected error running {cmd}: {e}")
        return CommandResult(stdout="", stderr=str(e), returncode=-2)


def tool_available(name: str) -> bool:
    """Check whether a system binary is on PATH."""
    return shutil.which(name) is not None


def require_tool(name: str) -> bool:
    """Log a clear warning if a required tool is missing. Returns availability."""
    if not tool_available(name):
        log.warning(f"[yellow]Tool not found:[/yellow] [bold]{name}[/bold] — skipping this scanner.")
        return False
    return True
