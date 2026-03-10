from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

SCAP_PROFILE_SEARCH_PATHS = [
    "/usr/share/xml/scap/ssg/content",
    "/usr/share/scap-security-guide",
]
SCAP_DATASTREAM_PATTERN = re.compile(r"ssg-rhel\d+-ds(?:-\d+\.\d+)?\.xml")

XCCDF_SEVERITY_MAP = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "unknown": Severity.LOW,
}


class OpenSCAPScanner(BaseScanner):
    name = "OpenSCAP Compliance Scanner"
    category = "Compliance"

    def run(self) -> list[Finding]:
        if not self.executor.tool_available("oscap"):
            log.warning("Tool not found: oscap — skipping OpenSCAPScanner.")
            return []

        datastream = self._find_datastream()
        if not datastream:
            return [Finding(
                title="OpenSCAP: SCAP Security Guide data stream not found",
                description="oscap is installed but no RHEL SCAP data stream was found.",
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Install scap-security-guide: `dnf install scap-security-guide`",
                evidence=f"Searched: {SCAP_PROFILE_SEARCH_PATHS}",
                tags=["openscap", "configuration"],
            )]

        profile = self._select_profile(datastream)
        log.info(f"[bold]OpenSCAPScanner[/bold]: evaluating profile '{profile}'")

        result_xml_path = "/tmp/linvapt-oscap-results.xml"
        result = self.executor.run_cmd(
            f"oscap xccdf eval --profile {profile} --results {result_xml_path} "
            f"--severity medium {datastream}",
            timeout=self.config.scanner_timeout,
        )

        if result.returncode not in (0, 2):
            log.warning(f"oscap exited with {result.returncode}: {result.stderr[:300]}")
            return [Finding(
                title="OpenSCAP evaluation failed",
                description=f"oscap returned exit code {result.returncode}",
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Check oscap output manually.",
                evidence=result.output[:500],
                tags=["openscap"],
            )]

        xml_content = self.executor.read_file(result_xml_path)
        if not xml_content:
            return []
        return self._parse_results_xml(xml_content)

    def _find_datastream(self) -> str | None:
        for base in SCAP_PROFILE_SEARCH_PATHS:
            files = self.executor.glob_files(base, "ssg-rhel*-ds*.xml")
            if files:
                return sorted(files, reverse=True)[0]
        return None

    def _select_profile(self, datastream: str) -> str:
        result = self.executor.run_cmd(f"oscap info --profiles {datastream}", timeout=30)
        lines = result.stdout.splitlines()
        profile_ids = [l.split(":")[0].strip() for l in lines if ":" in l]
        preferences = ["cis_l1", "cis", "stig", "pci-dss"]
        for pref in preferences:
            for pid in profile_ids:
                if pref in pid.lower():
                    return pid
        return profile_ids[0] if profile_ids else "xccdf_org.ssgproject.content_profile_cis"

    def _parse_results_xml(self, xml_content: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            root = ET.fromstring(xml_content)
        except Exception as e:
            log.warning(f"Failed to parse oscap results XML: {e}")
            return []

        ns = {"xccdf": "http://checklists.nist.gov/xccdf/1.2"}
        for rule_result in root.findall(".//xccdf:rule-result", ns):
            result_el = rule_result.find("xccdf:result", ns)
            if result_el is None or result_el.text not in ("fail", "error"):
                continue
            rule_id = rule_result.get("idref", "unknown")
            severity_str = rule_result.get("severity", "medium")
            severity = XCCDF_SEVERITY_MAP.get(severity_str.lower(), Severity.MEDIUM)
            title = rule_id.split(".")[-1].replace("_", " ").title()
            idents = [i.text for i in rule_result.findall("xccdf:ident", ns) if i.text]
            cve_refs = [i for i in idents if i.startswith("CVE-")]
            description = f"Rule '{rule_id}' failed OpenSCAP evaluation."
            if cve_refs:
                description += f"\nCVEs: {', '.join(cve_refs)}"
                severity = max(severity, Severity.HIGH)
            findings.append(Finding(
                title=f"OpenSCAP rule failed: {title}",
                description=description,
                severity=severity,
                category=self.category,
                remediation="Apply the remediation from the SCAP rule.",
                evidence=f"rule-id: {rule_id}\nidents: {', '.join(idents)}",
                tags=["openscap", "compliance"] + cve_refs[:3],
            ))
        return findings
