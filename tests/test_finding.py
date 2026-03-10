"""Tests for Finding dataclass and Severity enum."""
import pytest
from linvapt.finding import Finding
from linvapt.severity import Severity


class TestSeverity:
    def test_ordering(self):
        assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL

    def test_from_string_valid(self):
        assert Severity.from_string("critical") == Severity.CRITICAL
        assert Severity.from_string("HIGH") == Severity.HIGH
        assert Severity.from_string("Medium") == Severity.MEDIUM
        assert Severity.from_string("low") == Severity.LOW

    def test_from_string_invalid(self):
        with pytest.raises(ValueError):
            Severity.from_string("unknown")

    def test_label(self):
        assert Severity.CRITICAL.label() == "CRITICAL"
        assert Severity.LOW.label() == "LOW"

    def test_color_returns_string(self):
        for sev in Severity:
            assert isinstance(sev.color(), str)


class TestFinding:
    def make_finding(self, severity=Severity.MEDIUM):
        return Finding(
            title="Test Finding",
            description="A test description",
            severity=severity,
            category="Test",
            remediation="Do something",
            evidence="evidence text",
            tags=["test", "unit"],
        )

    def test_to_dict_keys(self):
        f = self.make_finding()
        d = f.to_dict()
        assert "id" in d
        assert "severity" in d
        assert d["severity"] == "MEDIUM"
        assert d["category"] == "Test"

    def test_to_csv_row(self):
        f = self.make_finding()
        row = f.to_csv_row()
        assert row["severity"] == "MEDIUM"
        assert "test|unit" == row["tags"]

    def test_sorting_highest_severity_first(self):
        findings = [
            self.make_finding(Severity.LOW),
            self.make_finding(Severity.CRITICAL),
            self.make_finding(Severity.MEDIUM),
            self.make_finding(Severity.HIGH),
        ]
        sorted_findings = sorted(findings)
        severities = [f.severity for f in sorted_findings]
        assert severities == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]

    def test_finding_id_auto_generated(self):
        f1 = self.make_finding()
        f2 = self.make_finding()
        assert f1.finding_id != f2.finding_id

    def test_timestamp_is_utc(self):
        from datetime import timezone
        f = self.make_finding()
        assert f.timestamp.tzinfo == timezone.utc
