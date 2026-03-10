from __future__ import annotations

import json
import os
import tempfile

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

TESTSSL_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.LOW,
    "OK": None,
    "NOT OK": Severity.MEDIUM,
}

CRITICAL_IDS = {
    "POODLE_SSL", "BEAST", "CRIME_TLS", "RC4", "SWEET32", "LOGJAM",
    "DROWN", "TICKETBLEED", "ROBOT", "HEARTBLEED", "CCS", "RENEGOTIATION",
}
HIGH_IDS = {"cert_chain_of_trust", "cert_expiration_status", "FREAK", "SSLv2", "SSLv3"}

REMEDIATIONS: dict[str, str] = {
    "HEARTBLEED": "Update OpenSSL immediately.",
    "SSLv2": "Disable SSLv2 in your TLS configuration.",
    "SSLv3": "Disable SSLv3 (POODLE attack). Use TLS 1.2 or 1.3 only.",
    "RC4": "Disable RC4 ciphers. They are cryptographically broken.",
    "POODLE_SSL": "Disable SSLv3. Apply POODLE mitigations.",
    "BEAST": "Disable TLS 1.0 or enable mitigations. Use TLS 1.2+.",
    "CRIME_TLS": "Disable TLS compression.",
    "DROWN": "Disable SSLv2 on all servers sharing private keys.",
    "FREAK": "Disable EXPORT cipher suites.",
    "LOGJAM": "Use 2048-bit+ DH parameters. Disable EXPORT/DHE_EXPORT.",
    "SWEET32": "Disable 3DES/Blowfish. Use AES-256.",
    "cert_expiration_status": "Renew the TLS certificate before expiry.",
    "cert_chain_of_trust": "Install the full certificate chain from a trusted CA.",
}


class SSLScanner(BaseScanner):
    name = "SSL/TLS Scanner (testssl.sh)"
    category = "SSL/TLS"

    def run(self) -> list[Finding]:
        testssl_bin = None
        for name in ("testssl.sh", "testssl"):
            if self.executor.tool_available(name):
                testssl_bin = name
                break
        if not testssl_bin:
            log.warning("Tool not found: testssl.sh — skipping SSLScanner.")
            return []

        target = self.config.ssl.target
        log.info(f"[bold]SSLScanner[/bold]: scanning {target}")

        # Write JSON to a remote-accessible temp path
        json_output = "/tmp/linvapt-testssl-results.json"

        self.executor.run_cmd(
            f"{testssl_bin} --jsonfile {json_output} --quiet --warnings off --color 0 {target}",
            timeout=self.config.scanner_timeout,
        )

        json_content = self.executor.read_file(json_output)
        if not json_content:
            return []

        try:
            data = json.loads(json_content)
        except json.JSONDecodeError as e:
            log.warning(f"SSLScanner: failed to parse JSON: {e}")
            return []

        return self._parse_json_data(data, target)

    def _parse_json_data(self, data: dict | list, target: str) -> list[Finding]:
        findings: list[Finding] = []
        results = data if isinstance(data, list) else data.get("scanResult", [data])

        for entry in results:
            findings_raw = entry if isinstance(entry, list) else entry.get("findings", [])
            for item in findings_raw:
                finding_id = item.get("id", "")
                severity_str = item.get("severity", "INFO").upper()
                finding_text = item.get("finding", "")
                cve = item.get("cve", "")

                if severity_str == "OK":
                    continue
                severity = TESTSSL_SEVERITY_MAP.get(severity_str, Severity.LOW)
                if severity is None:
                    continue

                if finding_id in CRITICAL_IDS:
                    severity = Severity.CRITICAL
                elif finding_id in HIGH_IDS:
                    severity = max(severity, Severity.HIGH)

                description = f"ID: {finding_id}\n{finding_text}"
                if cve:
                    description += f"\nCVEs: {cve}"
                    severity = max(severity, Severity.HIGH)

                findings.append(Finding(
                    title=f"SSL/TLS Issue: {finding_id.replace('_', ' ')}",
                    description=description,
                    severity=severity,
                    category=self.category,
                    remediation=REMEDIATIONS.get(finding_id,
                        "Refer to testssl.sh documentation and disable the insecure feature."),
                    evidence=f"testssl.sh against {target}: {finding_id} = {finding_text[:200]}",
                    tags=["ssl", "tls", finding_id.lower()],
                ))

        return findings
