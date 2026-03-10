# Development Guide

This guide explains how to extend LinVAPT, run the test suite, and contribute new scanner modules.

---

## Project Structure

```
Linux-VAPT/
├── linvapt/                  # Main Python package
│   ├── cli.py                # Click CLI entry point
│   ├── engine.py             # ScanEngine orchestrator
│   ├── config.py             # Config loading (dataclasses + YAML)
│   ├── finding.py            # Finding dataclass
│   ├── severity.py           # Severity IntEnum
│   ├── scanner/
│   │   ├── base.py           # BaseScanner abstract class
│   │   ├── port_scan.py
│   │   ├── firewall.py
│   │   ├── lynis_scan.py
│   │   ├── openscap.py
│   │   ├── user_activity.py
│   │   ├── web_scan.py
│   │   ├── ssl_scan.py
│   │   ├── privesc.py
│   │   ├── file_exposure.py
│   │   └── anomaly.py
│   ├── report/
│   │   ├── console.py        # Rich console output
│   │   ├── generator.py      # JSON/CSV/TXT file reports
│   │   └── templates/
│   │       └── report.txt.j2
│   ├── scheduler/
│   │   └── cron.py
│   └── utils/
│       ├── logger.py         # Rich logging setup
│       ├── shell.py          # CommandResult, local run()
│       ├── remote.py         # Executor protocol + implementations
│       └── targets.py        # targets.txt parser
├── tests/                    # pytest test suite
├── docs/                     # Markdown documentation (this folder)
├── scripts/
│   ├── install_tools.sh      # Native RHEL setup
│   ├── setup_vulnerable.sh   # Vulnerable target setup
│   └── entrypoint_target.sh  # Target container startup
├── config.yaml               # Default configuration
├── pyproject.toml            # Python project definition
├── Dockerfile                # Scanner container image
├── Dockerfile.target         # Vulnerable target image
├── docker-compose.yml        # Orchestration
└── targets.example.txt       # Example targets file
```

---

## Setting Up a Development Environment

```bash
# Clone / extract the project
cd /path/to/Linux-VAPT

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Verify
linvapt --version
pytest tests/ -v
```

---

## Running Tests

```bash
# Run full test suite
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=linvapt --cov-report=term-missing

# Run specific test file
pytest tests/test_finding.py -v

# Run a specific test
pytest tests/test_remote.py::TestRemoteExecutor::test_run_cmd -v
```

The test suite uses `pytest-mock` to mock external tools, SSH connections, and filesystem operations. No real scanning tools need to be installed to run the tests.

---

## Adding a New Scanner Module

### Step 1: Create the module file

```python
# linvapt/scanner/my_scanner.py
from __future__ import annotations

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)


class MyScanner(BaseScanner):
    name = "My Custom Scanner"
    category = "My Category"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # Use self.executor for ALL system access
        # This ensures the scanner works in both local and remote mode

        # Run a command
        result = self.executor.run_cmd("some-tool --check", timeout=30)

        # Check for a tool
        if not self.executor.tool_available("some-tool"):
            log.warning("Tool not found: some-tool — skipping MyScanner.")
            return []

        # Read a file
        content = self.executor.read_file("/etc/some/config")
        if content:
            if "dangerous_setting = true" in content:
                findings.append(Finding(
                    title="Dangerous setting enabled",
                    description="The file /etc/some/config has 'dangerous_setting = true'.",
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation="Set 'dangerous_setting = false' in /etc/some/config.",
                    evidence="/etc/some/config: dangerous_setting = true",
                    tags=["configuration", "my-scanner"],
                ))

        return findings
```

### Step 2: Register in the engine

Open `linvapt/engine.py` and add to `_build_registry()`:

```python
from linvapt.scanner.my_scanner import MyScanner

return {
    # ... existing modules ...
    "my_scanner": MyScanner(config, **kwargs),
}
```

### Step 3: Add to configuration

Open `config.yaml` and `linvapt/config.py`:

In `config.yaml`:
```yaml
scan:
  modules:
    my_scanner: true
```

In `linvapt/config.py`, add to `ModulesConfig`:
```python
@dataclass
class ModulesConfig:
    # ... existing fields ...
    my_scanner: bool = True
```

### Step 4: Write tests

```python
# tests/test_my_scanner.py
from unittest.mock import MagicMock
from linvapt.scanner.my_scanner import MyScanner
from linvapt.utils.shell import CommandResult


def _mock_config():
    from linvapt.config import load_config
    return load_config(None)


def test_my_scanner_detects_issue(mocker):
    config = _mock_config()
    scanner = MyScanner(config)

    mock_executor = MagicMock()
    mock_executor.tool_available.return_value = True
    mock_executor.run_cmd.return_value = CommandResult(
        stdout="ok", stderr="", returncode=0
    )
    mock_executor.read_file.return_value = "dangerous_setting = true"
    scanner.executor = mock_executor

    findings = scanner.run()
    assert any("Dangerous setting" in f.title for f in findings)


def test_my_scanner_skips_when_tool_missing(mocker):
    config = _mock_config()
    scanner = MyScanner(config)

    mock_executor = MagicMock()
    mock_executor.tool_available.return_value = False
    scanner.executor = mock_executor

    findings = scanner.run()
    assert findings == []
```

---

## Executor API Quick Reference

When writing scanners, use these methods:

```python
# Run a shell command (string, not list)
result = self.executor.run_cmd("nmap -sV -p 80 localhost", timeout=60)
result.stdout    # stdout string
result.stderr    # stderr string
result.ok        # True if returncode == 0
result.output    # "stdout\n---\nstderr" combined

# Read a file (returns None if not found)
content = self.executor.read_file("/etc/shadow")

# Check if file/directory exists
if self.executor.file_exists("/etc/ssh/sshd_config"):
    ...

# Get file metadata
stat = self.executor.file_stat("/etc/shadow")
# stat = {"mode": 0o644, "size": 1024, "uid": 0, "gid": 0}

# Check if a binary is available on PATH
if self.executor.tool_available("nmap"):
    ...

# List files matching a pattern in a directory
files = self.executor.glob_files("/etc/cron.d", "*.conf")

# List all entries in a directory
entries = self.executor.list_dir("/home")
```

---

## Coding Conventions

- **Never call `subprocess` directly** — use `self.executor.run_cmd()`
- **Never use `pathlib.Path`** — use `self.executor.read_file()` etc.
- **Never `raise` in `run()`** — catch exceptions and return a diagnostic Finding or `[]`
- **Always check for tools** before running them
- **Keep `run()` idempotent** — it should produce the same findings on the same system
- **Tag findings** with relevant keywords for filtering
- **Use `Severity.CRITICAL` sparingly** — only for immediate risk of compromise

---

## Release Checklist

1. Update version in `pyproject.toml`
2. Run full test suite: `pytest tests/ -v`
3. Build Docker image: `docker compose build scanner`
4. Test inside Docker: `docker compose run --rm scanner linvapt scan --list-modules`
5. Update `docs/` if new modules or options were added
6. Tag the release in git
