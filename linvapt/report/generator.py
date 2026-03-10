from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from linvapt.engine import ScanResult
from linvapt.finding import Finding
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

TEMPLATES_DIR = Path(__file__).parent / "templates"


def _target_slug(target: str) -> str:
    """
    Turn a scan target into a safe folder name component.

    Examples:
      "127.0.0.1"  → "127.0.0.1"
      "localhost"  → "local"
      ""           → "local"
      "10.0.0.5"   → "10.0.0.5"
    """
    t = (target or "").strip().lower()
    if not t or t in ("localhost", "127.0.0.1", "::1"):
        return "local"
    # Replace characters not safe in directory names
    t = re.sub(r"[^\w.\-]", "_", t)
    return t


class ReportGenerator:
    """
    Generates scan reports in multiple formats (JSON, CSV, TXT, HTML).

    Each scan is saved into its own timestamped folder:
        <output_dir>/<YYYY-MM-DD_HHMMSS>_<target>/
            report.json
            report.csv
            report.txt
            report.html
    """

    def __init__(self, output_dir: str | Path, formats: list[str]) -> None:
        self.output_dir = Path(output_dir)
        self.formats = [f.lower().strip() for f in formats]
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def save(self, result: ScanResult, config_target: str = "localhost") -> list[Path]:
        """
        Save all configured report formats for `result`.
        Creates a new folder: <output_dir>/<timestamp>_<target>/
        Returns a list of written file paths.
        """
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
        slug = _target_slug(config_target)
        folder_name = f"{timestamp}_{slug}"
        scan_dir = self.output_dir / folder_name
        scan_dir.mkdir(parents=True, exist_ok=True)

        payload = self._build_payload(result, config_target)
        written: list[Path] = []

        for fmt in self.formats:
            path: Path | None = None
            if fmt == "json":
                path = self._write_json(payload, scan_dir)
            elif fmt == "csv":
                path = self._write_csv(result.sorted_findings(), scan_dir)
            elif fmt == "txt":
                path = self._write_txt(payload, scan_dir)
            elif fmt == "html":
                path = self._write_html(payload, scan_dir)
            else:
                log.warning(f"Unknown report format '{fmt}' — skipping.")
                continue
            if path:
                written.append(path)
                log.info(f"Report saved: {path}")

        log.info(f"Reports folder: {scan_dir}")
        return written

    # ------------------------------------------------------------------
    # Build shared data payload
    # ------------------------------------------------------------------
    def _build_payload(self, result: ScanResult, target: str) -> dict:
        findings_by_category: dict[str, list[Finding]] = defaultdict(list)
        for f in result.sorted_findings():
            findings_by_category[f.category].append(f)

        return {
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "duration": f"{result.duration_seconds:.1f}",
            "total_findings": len(result.findings),
            "counts": result.counts_by_severity(),
            "modules_run": result.modules_run,
            "failed_modules": [m for m, _ in result.failed_modules],
            "skipped_modules": result.skipped_modules,
            "target_summaries": result.target_summaries,
            "findings": [f.to_dict() for f in result.sorted_findings()],
            "findings_by_category": {
                cat: [f.to_dict() for f in flist]
                for cat, flist in sorted(findings_by_category.items())
            },
        }

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------
    def _write_json(self, payload: dict, scan_dir: Path) -> Path:
        path = scan_dir / "report.json"
        with open(path, "w") as f:
            json.dump(payload, f, indent=2, default=str)
        return path

    # ------------------------------------------------------------------
    # CSV
    # ------------------------------------------------------------------
    def _write_csv(self, findings: list[Finding], scan_dir: Path) -> Path:
        path = scan_dir / "report.csv"
        fieldnames = ["id", "timestamp", "severity", "category", "title",
                      "description", "remediation", "tags"]
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in findings:
                writer.writerow(finding.to_csv_row())
        return path

    # ------------------------------------------------------------------
    # TXT (Jinja2)
    # ------------------------------------------------------------------
    def _write_txt(self, payload: dict, scan_dir: Path) -> Path:
        path = scan_dir / "report.txt"
        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=False)
        try:
            template = env.get_template("report.txt.j2")
            content = template.render(**payload)
        except Exception as e:
            log.warning(f"TXT template render failed: {e} — using plain fallback.")
            content = self._plain_text_fallback(payload)
        path.write_text(content)
        return path

    # ------------------------------------------------------------------
    # HTML (Jinja2)
    # ------------------------------------------------------------------
    def _write_html(self, payload: dict, scan_dir: Path) -> Path:
        path = scan_dir / "report.html"
        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
        env.filters["tojson"] = lambda v: json.dumps(v)

        try:
            template = env.get_template("report.html.j2")

            # Convert finding dicts to SimpleNamespace-like objects so template
            # can use f.title, f.severity etc. (Jinja2 dot-access on dicts works fine)
            ctx = dict(payload)
            content = template.render(**ctx)
        except Exception as e:
            log.error(f"HTML template render failed: {e}")
            raise

        path.write_text(content, encoding="utf-8")
        return path

    def _plain_text_fallback(self, payload: dict) -> str:
        lines = [
            "=" * 72,
            "LinVAPT — Linux Security Scanner for VAPT",
            f"Report: {payload['scan_time']}  Target: {payload['target']}  Duration: {payload['duration']}s",
            "=" * 72,
            f"\nTotal Findings: {payload['total_findings']}",
        ]
        for sev, count in payload["counts"].items():
            if count:
                lines.append(f"  {sev}: {count}")
        lines.append("\n" + "-" * 72)
        for f in payload["findings"]:
            lines.append(f"[{f['severity']}] {f['title']}")
            lines.append(f"  {f['description']}")
            lines.append(f"  FIX: {f['remediation']}")
            lines.append("")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Report listing / loading
    # ------------------------------------------------------------------
    def list_reports(self) -> list[Path]:
        """
        Return scan folders sorted newest-first.
        A scan folder is any subdirectory that contains report.json.
        """
        folders = [
            p.parent for p in sorted(
                self.output_dir.glob("*/report.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        ]
        # Also include legacy flat scan_*.json files
        flat = sorted(
            [p for p in self.output_dir.glob("scan_*.json")
             if p.parent == self.output_dir],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return folders + flat

    def load_json_report(self, path: Path) -> dict:
        """Load a JSON report. Accepts both folder paths and direct .json paths."""
        if path.is_dir():
            path = path / "report.json"
        with open(path) as f:
            return json.load(f)

    def export_from_json(self, json_path: Path, fmt: str) -> Path:
        """Re-export an existing JSON report to a different format."""
        if json_path.is_dir():
            json_path = json_path / "report.json"
        payload = self.load_json_report(json_path)
        scan_dir = json_path.parent

        if fmt == "csv":
            findings = [_dict_to_finding(d) for d in payload.get("findings", [])]
            return self._write_csv(findings, scan_dir)
        elif fmt == "txt":
            return self._write_txt(payload, scan_dir)
        elif fmt == "html":
            return self._write_html(payload, scan_dir)
        else:
            raise ValueError(f"Unsupported export format: {fmt}")

    def regenerate_html(self, scan_dir_or_json: Path) -> Path:
        """Convenience: regenerate the HTML report from a saved JSON."""
        return self.export_from_json(Path(scan_dir_or_json), "html")


def _dict_to_finding(d: dict) -> Finding:
    """Reconstruct a Finding from a JSON dict."""
    return Finding(
        title=d.get("title", ""),
        description=d.get("description", ""),
        severity=Severity.from_string(d.get("severity", "LOW")),
        category=d.get("category", ""),
        remediation=d.get("remediation", ""),
        evidence=d.get("evidence", ""),
        tags=d.get("tags", []),
        finding_id=d.get("id", ""),
    )
