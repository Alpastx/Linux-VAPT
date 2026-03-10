from __future__ import annotations

import time

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

ZAP_RISK_MAP = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.LOW,
    "Critical": Severity.CRITICAL,
}


class WebScanner(BaseScanner):
    name = "Web Application Scanner (OWASP ZAP)"
    category = "Web Security"

    def run(self) -> list[Finding]:
        try:
            from zapv2 import ZAPv2
        except ImportError:
            log.warning("python-owasp-zap-v2.4 not installed — skipping WebScanner.")
            return []

        cfg = self.config.web
        target = cfg.target_url
        api_key = cfg.zap_api_key
        zap_address = cfg.zap_address

        log.info(f"[bold]WebScanner[/bold]: connecting to ZAP at {zap_address}")
        zap = ZAPv2(apikey=api_key, proxies={"http": zap_address, "https": zap_address})

        try:
            version = zap.core.version
            log.info(f"ZAP version: {version}")
        except Exception as e:
            return [Finding(
                title="OWASP ZAP unreachable",
                description=f"Could not connect to ZAP at {zap_address}: {e}",
                severity=Severity.MEDIUM,
                category=self.category,
                remediation=f"Start ZAP: `zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.key={api_key}`",
                evidence=str(e),
                tags=["zap", "configuration"],
            )]

        findings: list[Finding] = []

        try:
            scan_id = zap.spider.scan(target, apikey=api_key)
            while int(zap.spider.status(scan_id)) < 100:
                time.sleep(2)
        except Exception as e:
            log.warning(f"ZAP spider failed: {e}")

        try:
            scan_id = zap.ascan.scan(target, apikey=api_key)
            timeout = self.config.scanner_timeout
            elapsed = 0
            while int(zap.ascan.status(scan_id)) < 100 and elapsed < timeout:
                time.sleep(5)
                elapsed += 5
        except Exception as e:
            log.warning(f"ZAP active scan failed: {e}")

        try:
            alerts = zap.core.alerts(baseurl=target)
            seen: set[str] = set()
            for alert in alerts:
                key = f"{alert.get('pluginId', '')}:{alert.get('url', '')}"
                if key in seen:
                    continue
                seen.add(key)
                risk = alert.get("risk", "Informational")
                severity = ZAP_RISK_MAP.get(risk, Severity.LOW)
                findings.append(Finding(
                    title=f"[ZAP] {alert.get('name', 'Unknown alert')}",
                    description=f"URL: {alert.get('url', target)}\n{alert.get('description', '')}",
                    severity=severity,
                    category=self.category,
                    remediation=alert.get("solution", "Refer to OWASP ZAP documentation."),
                    evidence=f"URL: {alert.get('url', '')}\nEvidence: {alert.get('evidence', '')}",
                    tags=["zap", "web", risk.lower()],
                ))
        except Exception as e:
            log.warning(f"Failed to retrieve ZAP alerts: {e}")

        log.info(f"WebScanner: {len(findings)} alerts found.")
        return findings
