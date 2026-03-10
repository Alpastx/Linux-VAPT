from __future__ import annotations

import re

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)


class FirewallScanner(BaseScanner):
    name = "Firewall Scanner"
    category = "Firewall"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        log.info("[bold]FirewallScanner[/bold]: checking firewall configuration")

        has_firewalld = self.executor.tool_available("firewall-cmd")
        has_iptables = self.executor.tool_available("iptables")

        if has_firewalld:
            findings.extend(self._check_firewalld())
        elif has_iptables:
            findings.extend(self._check_iptables())
        else:
            findings.append(Finding(
                title="No firewall management tool detected",
                description="Neither firewalld nor iptables was found. The system may have no firewall.",
                severity=Severity.CRITICAL,
                category=self.category,
                remediation="Install and configure firewalld: `dnf install firewalld && systemctl enable --now firewalld`",
                evidence="which firewall-cmd: not found; which iptables: not found",
                tags=["firewall", "configuration"],
            ))

        findings.extend(self._check_firewall_service_status())
        return findings

    def _check_firewalld(self) -> list[Finding]:
        findings: list[Finding] = []
        state = self.executor.run_cmd("firewall-cmd --state")
        if state.stdout.strip().lower() != "running":
            findings.append(Finding(
                title="firewalld is not running",
                description=f"firewalld state: {state.stdout.strip() or state.stderr.strip()}",
                severity=Severity.CRITICAL,
                category=self.category,
                remediation="Start and enable firewalld: `systemctl enable --now firewalld`",
                evidence=state.output,
                tags=["firewall", "service"],
            ))
            return findings

        zones = self.executor.run_cmd("firewall-cmd --list-all-zones")
        findings.extend(self._analyse_zones(zones.stdout))

        default_zone = self.executor.run_cmd("firewall-cmd --get-default-zone")
        zone_name = default_zone.stdout.strip()
        if zone_name in ("trusted",):
            findings.append(Finding(
                title=f"Default firewalld zone is '{zone_name}' — allows all traffic",
                description=f"The default zone '{zone_name}' permits all inbound connections without restriction.",
                severity=Severity.HIGH,
                category=self.category,
                remediation="Change the default zone: `firewall-cmd --set-default-zone=public --permanent && firewall-cmd --reload`",
                evidence=f"firewall-cmd --get-default-zone: {zone_name}",
                tags=["firewall", "zone"],
            ))
        return findings

    def _analyse_zones(self, zones_output: str) -> list[Finding]:
        findings: list[Finding] = []
        current_zone = None
        zone_services: dict[str, list[str]] = {}

        for line in zones_output.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith(" ") and not stripped.startswith("\t"):
                current_zone = stripped.split()[0]
                zone_services[current_zone] = []
            elif current_zone and stripped.startswith("services:"):
                svcs = stripped[len("services:"):].strip().split()
                zone_services[current_zone] = svcs

        risky_services = {"telnet", "ftp", "tftp", "rsh", "rlogin", "vnc-server",
                          "nfs", "rpc-bind", "samba", "mysql", "redis"}
        for zone, services in zone_services.items():
            exposed = [s for s in services if s in risky_services]
            if exposed:
                findings.append(Finding(
                    title=f"Risky services exposed in firewalld zone '{zone}'",
                    description=f"Zone '{zone}' exposes: {', '.join(exposed)}",
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation=f"Remove risky services: `firewall-cmd --zone={zone} --remove-service=<service> --permanent && firewall-cmd --reload`",
                    evidence=f"firewall-cmd --list-all-zones (zone={zone}): {' '.join(services)}",
                    tags=["firewall", "zone", zone],
                ))
        return findings

    def _check_iptables(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd("iptables -L -n -v")
        if not result.ok:
            findings.append(Finding(
                title="Could not read iptables rules",
                description=f"iptables -L failed: {result.stderr[:200]}",
                severity=Severity.HIGH,
                category=self.category,
                remediation="Ensure you are running as root and iptables is properly installed.",
                evidence=result.stderr,
                tags=["firewall", "iptables"],
            ))
            return findings

        output = result.stdout
        if re.search(r"Chain INPUT.*policy ACCEPT", output):
            findings.append(Finding(
                title="iptables INPUT chain has default ACCEPT policy",
                description="No default-deny rule is set on the INPUT chain. All unmatched traffic is accepted.",
                severity=Severity.HIGH,
                category=self.category,
                remediation="Set a default-deny: `iptables -P INPUT DROP` and allow only required traffic explicitly.",
                evidence="iptables -L -n | grep 'Chain INPUT'",
                tags=["firewall", "iptables", "default-policy"],
            ))
        if re.search(r"Chain FORWARD.*policy ACCEPT", output):
            findings.append(Finding(
                title="iptables FORWARD chain has default ACCEPT policy",
                description="All forwarded traffic is accepted.",
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Set `iptables -P FORWARD DROP` unless this host is intentionally a router.",
                evidence="iptables -L -n | grep 'Chain FORWARD'",
                tags=["firewall", "iptables", "forward"],
            ))
        permissive = re.findall(r"ACCEPT\s+\w+\s+--\s+0\.0\.0\.0/0\s+0\.0\.0\.0/0.*", output)
        if len(permissive) > 5:
            findings.append(Finding(
                title="Many permissive iptables ACCEPT rules detected",
                description=f"{len(permissive)} rules accept traffic from any source to any destination.",
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Review iptables rules and remove overly permissive ACCEPT entries.",
                evidence="\n".join(permissive[:10]),
                tags=["firewall", "iptables", "permissive"],
            ))
        return findings

    def _check_firewall_service_status(self) -> list[Finding]:
        findings: list[Finding] = []
        if not self.executor.tool_available("systemctl"):
            return findings
        result = self.executor.run_cmd("systemctl is-enabled firewalld")
        if result.stdout.strip() not in ("enabled", "static"):
            findings.append(Finding(
                title="firewalld is not enabled at boot",
                description=f"systemctl is-enabled firewalld: {result.stdout.strip() or 'unknown'}",
                severity=Severity.HIGH,
                category=self.category,
                remediation="Enable firewalld to start at boot: `systemctl enable firewalld`",
                evidence=result.output,
                tags=["firewall", "systemd"],
            ))
        return findings
