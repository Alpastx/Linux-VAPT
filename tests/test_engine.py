"""Tests for ScanEngine orchestration."""
from unittest.mock import MagicMock, patch

import pytest

from linvapt.config import load_config
from linvapt.engine import ScanEngine, ScanResult
from linvapt.finding import Finding
from linvapt.severity import Severity


def make_config(tmp_path):
    import textwrap
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(textwrap.dedent("""
        scan:
          modules:
            port_scan: true
            firewall: false
            lynis: false
            openscap: false
            user_activity: false
            web_scan: false
            ssl_scan: false
            privesc: false
            file_exposure: false
            anomaly: false
        report:
          output_dir: "{reports}"
    """).format(reports=str(tmp_path / "reports")))
    return load_config(cfg_file)


class TestScanResult:
    def test_counts_by_severity(self):
        result = ScanResult()
        result.findings = [
            Finding("A", "d", Severity.CRITICAL, "Cat", "rem"),
            Finding("B", "d", Severity.HIGH, "Cat", "rem"),
            Finding("C", "d", Severity.HIGH, "Cat", "rem"),
            Finding("D", "d", Severity.LOW, "Cat", "rem"),
        ]
        counts = result.counts_by_severity()
        assert counts["CRITICAL"] == 1
        assert counts["HIGH"] == 2
        assert counts["LOW"] == 1
        assert counts["MEDIUM"] == 0

    def test_sorted_findings_highest_first(self):
        result = ScanResult()
        result.findings = [
            Finding("Low", "d", Severity.LOW, "Cat", "rem"),
            Finding("Critical", "d", Severity.CRITICAL, "Cat", "rem"),
            Finding("Medium", "d", Severity.MEDIUM, "Cat", "rem"),
        ]
        sorted_f = result.sorted_findings()
        assert sorted_f[0].severity == Severity.CRITICAL
        assert sorted_f[-1].severity == Severity.LOW


class TestScanEngine:
    def test_available_modules(self, tmp_path):
        cfg = make_config(tmp_path)
        engine = ScanEngine(cfg)
        modules = engine.available_modules()
        assert "port_scan" in modules
        assert "privesc" in modules
        assert "anomaly" in modules

    def test_invalid_module_raises(self, tmp_path):
        cfg = make_config(tmp_path)
        engine = ScanEngine(cfg)
        with pytest.raises(ValueError, match="Unknown module"):
            engine.run(modules=["nonexistent_module"])

    def test_scanner_exception_is_caught(self, tmp_path):
        """A scanner that crashes should not bring down the whole engine."""
        cfg = make_config(tmp_path)
        engine = ScanEngine(cfg)

        # Inject a failing scanner
        failing_scanner = MagicMock()
        failing_scanner.name = "FakeScanner"
        failing_scanner.run.side_effect = RuntimeError("Simulated crash")
        engine._registry["port_scan"] = failing_scanner

        result = engine.run(modules=["port_scan"], show_progress=False)
        assert len(result.failed_modules) == 1
        assert result.failed_modules[0][0] == "port_scan"
        assert "RuntimeError" in result.failed_modules[0][1]

    def test_scanner_findings_collected(self, tmp_path):
        """Findings from a scanner are correctly collected."""
        cfg = make_config(tmp_path)
        engine = ScanEngine(cfg)

        mock_scanner = MagicMock()
        mock_scanner.name = "MockScanner"
        mock_scanner.run.return_value = [
            Finding("Finding 1", "desc", Severity.HIGH, "Test", "rem"),
            Finding("Finding 2", "desc", Severity.LOW, "Test", "rem"),
        ]
        engine._registry["port_scan"] = mock_scanner

        result = engine.run(modules=["port_scan"], show_progress=False)
        assert len(result.findings) == 2
        assert result.modules_run == ["port_scan"]
