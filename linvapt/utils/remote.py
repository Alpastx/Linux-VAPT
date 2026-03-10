"""
Executor abstraction for local and SSH-based remote scanning.

LocalExecutor  — runs commands via subprocess, reads files from the local filesystem.
RemoteExecutor — SSHes into a target via paramiko, runs commands and reads files remotely.

All scanner modules use self.executor instead of calling run()/Path directly,
which makes them work unchanged in both local and remote modes.
"""
from __future__ import annotations

import fnmatch
import io
import os
import stat
from pathlib import Path
from typing import Protocol, runtime_checkable

from linvapt.utils.logger import get_logger
from linvapt.utils.shell import CommandResult, run as local_run

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Executor Protocol
# ---------------------------------------------------------------------------
@runtime_checkable
class Executor(Protocol):
    """Interface that all executors must implement."""

    def run_cmd(self, cmd: str, timeout: int = 120) -> CommandResult:
        """Run a shell command string and return a CommandResult."""
        ...

    def read_file(self, path: str) -> str | None:
        """Read a text file. Returns None if not found or permission denied."""
        ...

    def file_exists(self, path: str) -> bool:
        """Return True if the path exists on the target."""
        ...

    def file_stat(self, path: str) -> dict | None:
        """Return a dict with 'mode', 'size', 'uid', 'gid' or None if not found."""
        ...

    def tool_available(self, name: str) -> bool:
        """Return True if a binary is available on PATH."""
        ...

    def glob_files(self, directory: str, pattern: str = "*") -> list[str]:
        """List files in a directory matching a shell glob pattern."""
        ...

    def list_dir(self, path: str) -> list[str]:
        """List entries in a directory. Returns empty list on error."""
        ...

    def close(self) -> None:
        """Release any resources (SSH connections, etc.)."""
        ...

    @property
    def target_host(self) -> str:
        """Human-readable target identifier (hostname or 'localhost')."""
        ...


# ---------------------------------------------------------------------------
# LocalExecutor
# ---------------------------------------------------------------------------
class LocalExecutor:
    """Executor that runs everything on the local machine."""

    @property
    def target_host(self) -> str:
        return "localhost"

    def run_cmd(self, cmd: str, timeout: int = 120) -> CommandResult:
        return local_run(cmd, timeout=timeout, shell=True)

    def read_file(self, path: str) -> str | None:
        p = Path(path)
        try:
            return p.read_text(errors="replace")
        except (OSError, PermissionError):
            return None

    def file_exists(self, path: str) -> bool:
        return Path(path).exists()

    def file_stat(self, path: str) -> dict | None:
        p = Path(path)
        try:
            s = p.stat()
            return {
                "mode": s.st_mode & 0o7777,
                "size": s.st_size,
                "uid": s.st_uid,
                "gid": s.st_gid,
            }
        except OSError:
            return None

    def tool_available(self, name: str) -> bool:
        import shutil
        return shutil.which(name) is not None

    def glob_files(self, directory: str, pattern: str = "*") -> list[str]:
        try:
            return [
                str(p) for p in Path(directory).iterdir()
                if fnmatch.fnmatch(p.name, pattern) and p.is_file()
            ]
        except OSError:
            return []

    def list_dir(self, path: str) -> list[str]:
        try:
            return [str(p) for p in Path(path).iterdir()]
        except OSError:
            return []

    def close(self) -> None:
        pass  # nothing to close


# ---------------------------------------------------------------------------
# RemoteExecutor
# ---------------------------------------------------------------------------
class RemoteExecutor:
    """
    Executor that connects to a remote host via SSH (paramiko).
    Commands are run via exec_command(); files are read via SFTP.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 22,
        connect_timeout: int = 15,
    ) -> None:
        self._host = host
        self._username = username
        self._password = password
        self._port = port
        self._ssh = None
        self._sftp = None
        self._connect(connect_timeout)

    def _connect(self, timeout: int) -> None:
        try:
            import paramiko
        except ImportError:
            raise ImportError(
                "paramiko is required for remote scanning. "
                "Install it with: pip install paramiko"
            )

        self._ssh = paramiko.SSHClient()
        self._ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        log.info(f"Connecting to {self._username}@{self._host}:{self._port} via SSH...")
        self._ssh.connect(
            hostname=self._host,
            port=self._port,
            username=self._username,
            password=self._password,
            timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=timeout,
        )
        self._sftp = self._ssh.open_sftp()
        log.info(f"SSH connected to {self._host}")

    @property
    def target_host(self) -> str:
        return self._host

    def run_cmd(self, cmd: str, timeout: int = 120) -> CommandResult:
        try:
            stdin, stdout, stderr = self._ssh.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            rc = stdout.channel.recv_exit_status()
            return CommandResult(stdout=out, stderr=err, returncode=rc)
        except Exception as e:
            log.warning(f"SSH exec_command failed on {self._host}: {e}")
            return CommandResult(stdout="", stderr=str(e), returncode=-1)

    def read_file(self, path: str) -> str | None:
        try:
            with self._sftp.open(path, "r") as f:
                return f.read().decode(errors="replace")
        except (IOError, OSError):
            return None

    def file_exists(self, path: str) -> bool:
        try:
            self._sftp.stat(path)
            return True
        except (IOError, OSError):
            return False

    def file_stat(self, path: str) -> dict | None:
        try:
            s = self._sftp.stat(path)
            return {
                "mode": s.st_mode & 0o7777 if s.st_mode else 0,
                "size": s.st_size or 0,
                "uid": s.st_uid or 0,
                "gid": s.st_gid or 0,
            }
        except (IOError, OSError):
            return None

    def tool_available(self, name: str) -> bool:
        result = self.run_cmd(f"which {name}", timeout=10)
        return result.ok and result.stdout.strip() != ""

    def glob_files(self, directory: str, pattern: str = "*") -> list[str]:
        try:
            entries = self._sftp.listdir(directory)
            return [
                f"{directory.rstrip('/')}/{e}"
                for e in entries
                if fnmatch.fnmatch(e, pattern)
            ]
        except (IOError, OSError):
            return []

    def list_dir(self, path: str) -> list[str]:
        try:
            entries = self._sftp.listdir(path)
            return [f"{path.rstrip('/')}/{e}" for e in entries]
        except (IOError, OSError):
            return []

    def close(self) -> None:
        try:
            if self._sftp:
                self._sftp.close()
            if self._ssh:
                self._ssh.close()
        except Exception:
            pass
        log.debug(f"SSH connection to {self._host} closed.")


# ---------------------------------------------------------------------------
# Factory helper
# ---------------------------------------------------------------------------
def make_executor(
    host: str | None = None,
    username: str | None = None,
    password: str | None = None,
    port: int = 22,
) -> LocalExecutor | RemoteExecutor:
    """Return a LocalExecutor if no host given, otherwise a RemoteExecutor."""
    if host is None:
        return LocalExecutor()
    return RemoteExecutor(host=host, username=username or "root",
                          password=password or "", port=port)
