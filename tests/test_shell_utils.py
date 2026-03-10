"""Tests for shell utility helpers."""
import pytest
from linvapt.utils.shell import CommandResult, run, tool_available


class TestCommandResult:
    def test_ok_on_zero_exit(self):
        r = CommandResult(stdout="hello", stderr="", returncode=0)
        assert r.ok is True

    def test_not_ok_on_nonzero_exit(self):
        r = CommandResult(stdout="", stderr="error", returncode=1)
        assert r.ok is False

    def test_output_combines_stdout_stderr(self):
        r = CommandResult(stdout="out", stderr="err", returncode=0)
        assert "out" in r.output
        assert "err" in r.output


class TestRun:
    def test_simple_command(self):
        result = run(["echo", "hello"])
        assert result.ok
        assert "hello" in result.stdout

    def test_command_not_found(self):
        result = run(["this_binary_does_not_exist_xyz"])
        assert result.returncode == 127
        assert result.ok is False

    def test_timeout(self):
        result = run(["sleep", "10"], timeout=1)
        assert result.returncode == -1
        assert "TIMEOUT" in result.stderr

    def test_nonzero_exit_does_not_raise(self):
        result = run(["false"])  # exits with code 1
        assert result.returncode == 1
        assert result.ok is False


class TestToolAvailable:
    def test_echo_available(self):
        assert tool_available("echo") is True

    def test_nonexistent_not_available(self):
        assert tool_available("linvapt_fake_binary_xyz") is False
