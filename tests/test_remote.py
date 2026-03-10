"""
Tests for:
  - linvapt.utils.targets  (parse_targets_file)
  - linvapt.utils.remote   (LocalExecutor, RemoteExecutor)
  - linvapt.engine         (remote mode loop via ScanEngine.run(targets=...))
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from linvapt.utils.targets import TargetSpec, parse_targets_file
from linvapt.utils.remote import LocalExecutor, RemoteExecutor
from linvapt.utils.shell import CommandResult


# ============================================================================
# Helpers
# ============================================================================

def _make_config():
    from linvapt.config import load_config
    return load_config(None)


def _write_targets(content: str) -> Path:
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write(content)
    f.flush()
    return Path(f.name)


# ============================================================================
# targets.py
# ============================================================================

class TestParseTargetsFile:
    def test_basic_entry(self):
        p = _write_targets("root@192.168.1.10:toor\n")
        targets = parse_targets_file(p)
        assert len(targets) == 1
        t = targets[0]
        assert t.username == "root"
        assert t.host == "192.168.1.10"
        assert t.password == "toor"
        assert t.port == 22

    def test_custom_port(self):
        p = _write_targets("admin@10.0.0.5:P@ssw0rd:2222\n")
        targets = parse_targets_file(p)
        assert targets[0].port == 2222

    def test_multiple_targets(self):
        p = _write_targets(
            "root@192.168.1.10:toor\n"
            "admin@192.168.1.11:admin123\n"
            "user@10.0.0.5:pass:2222\n"
        )
        targets = parse_targets_file(p)
        assert len(targets) == 3
        assert targets[1].username == "admin"
        assert targets[2].port == 2222

    def test_comments_and_blanks_ignored(self):
        p = _write_targets(
            "# This is a comment\n"
            "\n"
            "root@192.168.1.10:toor\n"
            "\n"
            "# Another comment\n"
            "admin@10.0.0.1:pass\n"
        )
        targets = parse_targets_file(p)
        assert len(targets) == 2

    def test_invalid_line_skipped_with_warning(self, caplog):
        import logging
        p = _write_targets(
            "root@192.168.1.10:toor\n"
            "this-is-not-valid\n"
            "admin@10.0.0.1:pass\n"
        )
        with caplog.at_level(logging.WARNING):
            targets = parse_targets_file(p)
        assert len(targets) == 2
        assert any("unrecognised format" in r.message for r in caplog.records)

    def test_file_not_found_raises(self):
        with pytest.raises(FileNotFoundError):
            parse_targets_file("/nonexistent/targets.txt")

    def test_empty_file_raises_value_error(self):
        p = _write_targets("# only comments\n\n")
        with pytest.raises(ValueError, match="No valid targets"):
            parse_targets_file(p)

    def test_target_spec_str(self):
        spec = TargetSpec(username="root", host="10.0.0.1", password="pw", port=22)
        assert str(spec) == "root@10.0.0.1:22"

    def test_target_spec_frozen(self):
        spec = TargetSpec(username="root", host="10.0.0.1", password="pw")
        with pytest.raises(Exception):  # frozen dataclass
            spec.host = "other"


# ============================================================================
# LocalExecutor
# ============================================================================

class TestLocalExecutor:
    def test_target_host_is_localhost(self):
        ex = LocalExecutor()
        assert ex.target_host == "localhost"

    def test_run_cmd_echo(self):
        ex = LocalExecutor()
        result = ex.run_cmd("echo hello", timeout=5)
        assert result.ok
        assert "hello" in result.stdout

    def test_run_cmd_failure(self):
        ex = LocalExecutor()
        result = ex.run_cmd("false", timeout=5)
        assert not result.ok
        assert result.returncode != 0

    def test_read_file_existing(self, tmp_path):
        f = tmp_path / "test.txt"
        f.write_text("hello world")
        ex = LocalExecutor()
        content = ex.read_file(str(f))
        assert content == "hello world"

    def test_read_file_missing(self):
        ex = LocalExecutor()
        assert ex.read_file("/nonexistent/file.txt") is None

    def test_file_exists_true(self, tmp_path):
        f = tmp_path / "exists.txt"
        f.write_text("x")
        ex = LocalExecutor()
        assert ex.file_exists(str(f)) is True

    def test_file_exists_false(self):
        ex = LocalExecutor()
        assert ex.file_exists("/nonexistent/path") is False

    def test_file_stat(self, tmp_path):
        f = tmp_path / "stat.txt"
        f.write_text("content")
        ex = LocalExecutor()
        stat = ex.file_stat(str(f))
        assert stat is not None
        assert "mode" in stat
        assert stat["size"] == 7

    def test_file_stat_missing(self):
        ex = LocalExecutor()
        assert ex.file_stat("/nonexistent") is None

    def test_tool_available_true(self):
        ex = LocalExecutor()
        assert ex.tool_available("sh") is True

    def test_tool_available_false(self):
        ex = LocalExecutor()
        assert ex.tool_available("definitely_not_a_real_tool_xyz123") is False

    def test_glob_files(self, tmp_path):
        (tmp_path / "a.txt").write_text("a")
        (tmp_path / "b.txt").write_text("b")
        (tmp_path / "c.log").write_text("c")
        ex = LocalExecutor()
        txt_files = ex.glob_files(str(tmp_path), "*.txt")
        assert len(txt_files) == 2
        assert all(f.endswith(".txt") for f in txt_files)

    def test_list_dir(self, tmp_path):
        (tmp_path / "x").write_text("x")
        (tmp_path / "y").write_text("y")
        ex = LocalExecutor()
        entries = ex.list_dir(str(tmp_path))
        assert len(entries) == 2

    def test_close_is_noop(self):
        ex = LocalExecutor()
        ex.close()  # must not raise


# ============================================================================
# RemoteExecutor (mocked paramiko)
# ============================================================================

def _mock_paramiko(mocker, stdout_text="", stderr_text="", rc=0):
    """Return a RemoteExecutor with fully mocked paramiko internals."""
    mock_paramiko_module = MagicMock()

    # SSHClient
    mock_ssh = MagicMock()
    mock_paramiko_module.SSHClient.return_value = mock_ssh
    mock_paramiko_module.AutoAddPolicy.return_value = MagicMock()

    # Channel / exec_command
    mock_chan = MagicMock()
    mock_chan.recv_exit_status.return_value = rc
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = stdout_text.encode()
    mock_stdout.channel = mock_chan
    mock_stderr_obj = MagicMock()
    mock_stderr_obj.read.return_value = stderr_text.encode()
    mock_stdin = MagicMock()
    mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr_obj)

    # SFTP
    mock_sftp = MagicMock()
    mock_ssh.open_sftp.return_value = mock_sftp

    mocker.patch("linvapt.utils.remote.RemoteExecutor._connect", lambda self, t: (
        setattr(self, "_ssh", mock_ssh) or
        setattr(self, "_sftp", mock_sftp)
    ))

    executor = RemoteExecutor.__new__(RemoteExecutor)
    executor._host = "192.168.1.10"
    executor._username = "root"
    executor._password = "toor"
    executor._port = 22
    executor._ssh = mock_ssh
    executor._sftp = mock_sftp

    return executor, mock_ssh, mock_sftp


class TestRemoteExecutor:
    def test_target_host(self, mocker):
        ex, _, _ = _mock_paramiko(mocker)
        assert ex.target_host == "192.168.1.10"

    def test_run_cmd_success(self, mocker):
        ex, mock_ssh, _ = _mock_paramiko(mocker, stdout_text="output line\n", rc=0)
        result = ex.run_cmd("echo hello", timeout=10)
        assert result.ok
        assert "output line" in result.stdout

    def test_run_cmd_failure(self, mocker):
        ex, mock_ssh, _ = _mock_paramiko(mocker, stdout_text="", stderr_text="error", rc=1)
        result = ex.run_cmd("false", timeout=10)
        assert not result.ok
        assert result.returncode == 1

    def test_run_cmd_exception_returns_error_result(self, mocker):
        ex, mock_ssh, _ = _mock_paramiko(mocker)
        mock_ssh.exec_command.side_effect = Exception("connection dropped")
        result = ex.run_cmd("ls", timeout=5)
        assert result.returncode == -1
        assert "connection dropped" in result.stderr

    def test_read_file_success(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_file = MagicMock()
        mock_file.read.return_value = b"file content"
        mock_sftp.open.return_value.__enter__ = lambda s: mock_file
        mock_sftp.open.return_value.__exit__ = MagicMock(return_value=False)
        # Simple mock: just mock the open call directly
        mock_sftp.open.return_value.read.return_value = b"file content"
        # Patch __enter__ correctly
        mock_ctx = MagicMock()
        mock_ctx.__enter__ = lambda s: mock_ctx
        mock_ctx.__exit__ = MagicMock(return_value=False)
        mock_ctx.read.return_value = b"file content"
        mock_sftp.open.return_value = mock_ctx
        content = ex.read_file("/etc/passwd")
        assert content == "file content"

    def test_read_file_not_found(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.open.side_effect = IOError("No such file")
        assert ex.read_file("/nonexistent") is None

    def test_file_exists_true(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.stat.return_value = MagicMock()
        assert ex.file_exists("/etc/passwd") is True

    def test_file_exists_false(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.stat.side_effect = IOError("not found")
        assert ex.file_exists("/nonexistent") is False

    def test_file_stat(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_stat = MagicMock()
        mock_stat.st_mode = 0o100644
        mock_stat.st_size = 1024
        mock_stat.st_uid = 0
        mock_stat.st_gid = 0
        mock_sftp.stat.return_value = mock_stat
        result = ex.file_stat("/etc/passwd")
        assert result is not None
        assert result["size"] == 1024

    def test_file_stat_not_found(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.stat.side_effect = IOError("not found")
        assert ex.file_stat("/nonexistent") is None

    def test_tool_available_true(self, mocker):
        ex, mock_ssh, _ = _mock_paramiko(mocker, stdout_text="/usr/bin/nmap\n", rc=0)
        assert ex.tool_available("nmap") is True

    def test_tool_available_false(self, mocker):
        ex, mock_ssh, _ = _mock_paramiko(mocker, stdout_text="", rc=1)
        assert ex.tool_available("nonexistent_tool") is False

    def test_glob_files(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.listdir.return_value = ["a.txt", "b.txt", "c.log"]
        result = ex.glob_files("/etc/cron.d", "*.txt")
        assert len(result) == 2
        assert all(r.endswith(".txt") for r in result)

    def test_glob_files_ioerror(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.listdir.side_effect = IOError("not found")
        assert ex.glob_files("/nonexistent", "*") == []

    def test_list_dir(self, mocker):
        ex, _, mock_sftp = _mock_paramiko(mocker)
        mock_sftp.listdir.return_value = ["file1", "file2"]
        result = ex.list_dir("/home")
        assert len(result) == 2

    def test_close(self, mocker):
        ex, mock_ssh, mock_sftp = _mock_paramiko(mocker)
        ex.close()
        mock_sftp.close.assert_called_once()
        mock_ssh.close.assert_called_once()

    def test_missing_paramiko_raises_import_error(self):
        import builtins
        real_import = builtins.__import__
        def fake_import(name, *args, **kwargs):
            if name == "paramiko":
                raise ImportError("No module named 'paramiko'")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=fake_import):
            ex = RemoteExecutor.__new__(RemoteExecutor)
            ex._host = "localhost"
            with pytest.raises(ImportError, match="paramiko"):
                ex._connect(10)


# ============================================================================
# ScanEngine remote mode
# ============================================================================

class TestScanEngineRemoteMode:
    def _make_target_specs(self):
        return [
            TargetSpec(username="root", host="192.168.1.10", password="toor", port=22),
            TargetSpec(username="admin", host="192.168.1.11", password="pass", port=22),
        ]

    def test_remote_scan_produces_findings_tagged_with_host(self, mocker):
        from linvapt.engine import ScanEngine
        from linvapt.finding import Finding
        from linvapt.severity import Severity

        config = _make_config()

        # Mock RemoteExecutor construction (engine imports it from linvapt.utils.remote)
        mock_executor = MagicMock()
        mock_executor.target_host = "192.168.1.10"
        mock_executor.close = MagicMock()
        mocker.patch(
            "linvapt.utils.remote.RemoteExecutor",
            return_value=mock_executor,
        )

        # Patch _build_registry to return a single mock scanner
        mock_scanner = MagicMock()
        mock_scanner.name = "MockScanner"
        mock_scanner.run.return_value = [
            Finding(
                title="Test finding",
                description="A test",
                severity=Severity.HIGH,
                category="Test",
                remediation="Fix it",
                evidence="evidence here",
            )
        ]
        mocker.patch(
            "linvapt.engine._build_registry",
            return_value={"mock": mock_scanner},
        )

        engine = ScanEngine(config)
        targets = [TargetSpec(username="root", host="192.168.1.10", password="toor")]
        result = engine.run(modules=["mock"], show_progress=False, targets=targets)

        assert len(result.findings) == 1
        assert any("host:192.168.1.10" in t for t in result.findings[0].tags)
        assert "192.168.1.10" in result.target_summaries

    def test_remote_scan_ssh_failure_continues_to_next_target(self, mocker):
        from linvapt.engine import ScanEngine

        config = _make_config()

        mock_executor = MagicMock()
        mock_executor.target_host = "192.168.1.11"
        mock_executor.close = MagicMock()

        call_count = {"n": 0}
        def side_effect(*args, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise ConnectionRefusedError("Connection refused")
            return mock_executor

        mocker.patch("linvapt.utils.remote.RemoteExecutor", side_effect=side_effect)

        mock_scanner = MagicMock()
        mock_scanner.name = "MockScanner"
        mock_scanner.run.return_value = []
        mocker.patch("linvapt.engine._build_registry", return_value={"mock": mock_scanner})

        engine = ScanEngine(config)
        targets = [
            TargetSpec(username="root", host="192.168.1.10", password="fail"),
            TargetSpec(username="root", host="192.168.1.11", password="pass"),
        ]
        result = engine.run(modules=["mock"], show_progress=False, targets=targets)

        # First target failed, second succeeded → only second host in summaries
        assert "192.168.1.11" in result.target_summaries
        assert len(result.failed_modules) == 1
        assert "ssh:192.168.1.10" in result.failed_modules[0][0]

    def test_remote_scan_merges_findings_from_multiple_hosts(self, mocker):
        from linvapt.engine import ScanEngine
        from linvapt.finding import Finding
        from linvapt.severity import Severity

        config = _make_config()

        hosts_seen = []

        def make_executor(*args, **kwargs):
            host = kwargs.get("host", args[0] if args else "unknown")
            m = MagicMock()
            m.target_host = host
            m.close = MagicMock()
            hosts_seen.append(host)
            return m

        mocker.patch("linvapt.utils.remote.RemoteExecutor", side_effect=make_executor)

        def make_registry(config, executor=None):
            scanner = MagicMock()
            scanner.name = "MockScanner"
            host = getattr(executor, "target_host", "?") if executor else "local"
            scanner.run.return_value = [
                Finding(
                    title=f"Finding on {host}",
                    description="desc",
                    severity=Severity.MEDIUM,
                    category="Test",
                    remediation="fix",
                    evidence="ev",
                )
            ]
            return {"mock": scanner}

        mocker.patch("linvapt.engine._build_registry", side_effect=make_registry)

        engine = ScanEngine(config)
        targets = [
            TargetSpec(username="root", host="10.0.0.1", password="p1"),
            TargetSpec(username="root", host="10.0.0.2", password="p2"),
        ]
        result = engine.run(modules=["mock"], show_progress=False, targets=targets)

        assert len(result.findings) == 2
        assert "10.0.0.1" in result.target_summaries
        assert "10.0.0.2" in result.target_summaries
