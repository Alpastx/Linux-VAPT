from __future__ import annotations

import re

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

LYNIS_LOG_PATH = "/var/log/lynis.log"
LYNIS_REPORT_PATH = "/var/log/lynis-report.dat"

WARN_PATTERNS: list[tuple[re.Pattern, Severity]] = [
    (re.compile(r"rootkit", re.I), Severity.CRITICAL),
    (re.compile(r"backdoor", re.I), Severity.CRITICAL),
    (re.compile(r"exploit", re.I), Severity.CRITICAL),
    (re.compile(r"password.*hash.*weak|weak.*password", re.I), Severity.HIGH),
    (re.compile(r"no.*firewall|firewall.*disabled", re.I), Severity.HIGH),
    (re.compile(r"unpatched|outdated|insecure version", re.I), Severity.HIGH),
    (re.compile(r"suid.*root|setuid", re.I), Severity.HIGH),
    (re.compile(r"world.writable|world-writable", re.I), Severity.MEDIUM),
    (re.compile(r"ssh.*root.*login|permitrootlogin.*yes", re.I), Severity.HIGH),
    (re.compile(r"ssl.*expired|certificate.*expired", re.I), Severity.HIGH),
    (re.compile(r"audit.*daemon|auditd", re.I), Severity.MEDIUM),
    (re.compile(r"logging|syslog", re.I), Severity.LOW),
]


class LynisScanner(BaseScanner):
    name = "Lynis System Audit"
    category = "System Audit"

    def run(self) -> list[Finding]:
        if not self.executor.tool_available("lynis"):
            log.warning("Tool not found: lynis — skipping LynisScanner.")
            return []

        log.info("[bold]LynisScanner[/bold]: running Lynis system audit (this may take a minute)...")

        result = self.executor.run_cmd(
            "lynis audit system --quick --no-colors --quiet",
            timeout=self.config.scanner_timeout,
        )

        findings: list[Finding] = []

        report_content = self.executor.read_file(LYNIS_REPORT_PATH)
        if report_content:
            findings.extend(self._parse_report_dat(report_content))
        else:
            log_content = self.executor.read_file(LYNIS_LOG_PATH)
            if log_content:
                findings.extend(self._parse_lynis_log(log_content))
            else:
                findings.extend(self._parse_stdout(result.stdout))

        score_finding = self._extract_hardening_index(result.stdout + result.stderr)
        if score_finding:
            findings.append(score_finding)

        return findings

    def _parse_report_dat(self, content: str) -> list[Finding]:
        findings: list[Finding] = []
        warnings = re.findall(r"^warning\[\]=(.*)", content, re.MULTILINE)
        suggestions = re.findall(r"^suggestion\[\]=(.*)", content, re.MULTILINE)
        for w in warnings:
            findings.append(Finding(
                title=f"Lynis Warning: {w[:80]}",
                description=w,
                severity=self._classify(w),
                category=self.category,
                remediation="Review Lynis documentation for this warning and apply the suggested fix.",
                evidence=f"lynis-report.dat warning: {w}",
                tags=["lynis", "warning"],
            ))
        for s in suggestions[:20]:
            findings.append(Finding(
                title=f"Lynis Suggestion: {s[:80]}",
                description=s,
                severity=Severity.LOW,
                category=self.category,
                remediation="Apply this hardening suggestion from Lynis.",
                evidence=f"lynis-report.dat suggestion: {s}",
                tags=["lynis", "suggestion"],
            ))
        return findings

    def _parse_lynis_log(self, content: str) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in content.splitlines():
            if "WARNING" in line or "SUGGESTION" in line:
                clean = re.sub(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ", "", line)
                if clean in seen:
                    continue
                seen.add(clean)
                severity = Severity.HIGH if "WARNING" in line else Severity.LOW
                for pattern, sev in WARN_PATTERNS:
                    if pattern.search(line):
                        severity = sev
                        break
                findings.append(Finding(
                    title=f"Lynis: {clean[:80]}",
                    description=clean,
                    severity=severity,
                    category=self.category,
                    remediation="Refer to Lynis documentation and apply the recommended hardening measure.",
                    evidence=line,
                    tags=["lynis"],
                ))
        return findings

    def _parse_stdout(self, stdout: str) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in stdout.splitlines():
            if any(kw in line for kw in ("Warning", "Suggestion", "[ warning ]", "[ suggestion ]")):
                if line not in seen:
                    seen.add(line)
                    findings.append(Finding(
                        title=f"Lynis: {line.strip()[:80]}",
                        description=line.strip(),
                        severity=self._classify(line),
                        category=self.category,
                        remediation="Review this Lynis finding and apply the recommended hardening.",
                        evidence=line,
                        tags=["lynis"],
                    ))
        return findings

    def _extract_hardening_index(self, output: str) -> Finding | None:
        match = re.search(r"Hardening index\s*[:\|]\s*(\d+)", output)
        if not match:
            return None
        score = int(match.group(1))
        if score >= 70:
            return None
        severity = Severity.CRITICAL if score < 40 else Severity.HIGH if score < 55 else Severity.MEDIUM
        return Finding(
            title=f"Low Lynis hardening index: {score}/100",
            description=f"The system scored {score}/100 on the Lynis hardening index.",
            severity=severity,
            category=self.category,
            remediation="Run `lynis audit system` and address all warnings and suggestions.",
            evidence=f"Lynis hardening index: {score}",
            tags=["lynis", "hardening-index"],
        )

    def _classify(self, text: str) -> Severity:
        for pattern, severity in WARN_PATTERNS:
            if pattern.search(text):
                return severity
        return Severity.MEDIUM
