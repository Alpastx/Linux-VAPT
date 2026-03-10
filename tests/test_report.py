"""Tests for report generation (JSON, CSV, TXT)."""
import csv
import json
from pathlib import Path

import pytest

from linvapt.engine import ScanResult
from linvapt.finding import Finding
from linvapt.report.generator import ReportGenerator
from linvapt.severity import Severity


def make_result() -> ScanResult:
    result = ScanResult()
    result.modules_run = ["port_scan", "firewall"]
    result.findings = [
        Finding("Critical Issue", "desc", Severity.CRITICAL, "Network", "fix it",
                evidence="evidence text", tags=["network"]),
        Finding("Low Issue", "desc", Severity.LOW, "Files", "review",
                evidence="", tags=[]),
    ]
    result.finish()
    return result


class TestReportGenerator:
    def test_json_report(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        written = gen.save(result, config_target="127.0.0.1")
        assert len(written) == 1
        json_file = written[0]
        assert json_file.suffix == ".json"

        with open(json_file) as f:
            data = json.load(f)

        assert data["total_findings"] == 2
        assert data["target"] == "127.0.0.1"
        assert data["counts"]["CRITICAL"] == 1
        assert data["counts"]["LOW"] == 1
        assert len(data["findings"]) == 2

    def test_csv_report(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["csv"])
        result = make_result()
        written = gen.save(result)
        assert len(written) == 1
        csv_file = written[0]
        assert csv_file.suffix == ".csv"

        with open(csv_file) as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 2
        # highest severity first
        assert rows[0]["severity"] == "CRITICAL"
        assert rows[1]["severity"] == "LOW"

    def test_txt_report(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["txt"])
        result = make_result()
        written = gen.save(result)
        assert len(written) == 1
        txt_file = written[0]
        content = txt_file.read_text()
        assert "LinVAPT" in content
        assert "Critical Issue" in content

    def test_multiple_formats(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json", "csv", "txt"])
        result = make_result()
        written = gen.save(result)
        assert len(written) == 3
        extensions = {p.suffix for p in written}
        assert {".json", ".csv", ".txt"} == extensions
        # All files should be inside the same scan folder
        assert len({p.parent for p in written}) == 1

    def test_folder_named_with_timestamp_and_target(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        written = gen.save(result, config_target="192.168.1.10")
        folder = written[0].parent
        assert "192.168.1.10" in folder.name
        assert folder.parent == tmp_path

    def test_local_target_slug(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        written = gen.save(result, config_target="localhost")
        folder = written[0].parent
        assert "local" in folder.name

    def test_list_reports(self, tmp_path):
        import time
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        gen.save(result)
        time.sleep(1.1)  # ensure different second → different folder name
        gen.save(result)
        reports = gen.list_reports()
        # Each save creates a subfolder
        assert len(reports) == 2
        assert all(p.is_dir() for p in reports)

    def test_export_from_json_to_csv(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        written = gen.save(result)
        json_path = written[0]

        csv_path = gen.export_from_json(json_path, "csv")
        assert csv_path.suffix == ".csv"
        assert csv_path.exists()

    def test_export_from_folder_to_html(self, tmp_path):
        gen = ReportGenerator(tmp_path, ["json"])
        result = make_result()
        written = gen.save(result)
        folder = written[0].parent

        html_path = gen.export_from_json(folder, "html")
        assert html_path.suffix == ".html"
        assert html_path.exists()
        content = html_path.read_text()
        assert "LinVAPT" in content
        assert "Critical Issue" in content
