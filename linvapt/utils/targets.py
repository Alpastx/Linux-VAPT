"""
Targets file parser for remote scanning mode.

File format (targets.txt):
  # Comments are ignored
  # Blank lines are ignored
  # Format: username@host:password   (port is optional: username@host:password:port)

Examples:
  root@192.168.1.10:toor
  admin@10.0.0.5:S3cur3P@ss
  root@172.28.0.10:toor:2222      # custom SSH port
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from linvapt.utils.logger import get_logger

log = get_logger(__name__)

# Matches: user@host:password  OR  user@host:password:port
_TARGET_RE = re.compile(
    r"^(?P<username>[^@\s]+)@(?P<host>[^:\s]+):(?P<password>[^:\n]+?)(?::(?P<port>\d+))?$"
)


@dataclass(frozen=True)
class TargetSpec:
    username: str
    host: str
    password: str
    port: int = 22

    def __str__(self) -> str:
        return f"{self.username}@{self.host}:{self.port}"


def parse_targets_file(path: str | Path) -> list[TargetSpec]:
    """
    Parse a targets file and return a list of TargetSpec objects.
    Raises FileNotFoundError if the file does not exist.
    Invalid lines are logged as warnings and skipped.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Targets file not found: {path}")

    targets: list[TargetSpec] = []
    content = p.read_text(errors="replace")

    for lineno, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        match = _TARGET_RE.match(line)
        if not match:
            log.warning(
                f"targets.txt:{lineno}: unrecognised format '{line}' — "
                f"expected 'username@host:password' (optionally :port at end)"
            )
            continue

        spec = TargetSpec(
            username=match.group("username"),
            host=match.group("host"),
            password=match.group("password"),
            port=int(match.group("port") or 22),
        )
        targets.append(spec)
        log.debug(f"Loaded target: {spec}")

    if not targets:
        raise ValueError(f"No valid targets found in {path}")

    log.info(f"Loaded {len(targets)} target(s) from {path}")
    return targets
