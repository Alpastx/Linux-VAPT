from __future__ import annotations

import xml.etree.ElementTree as ET

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

RISKY_PORTS: dict[int, tuple[str, Severity, str]] = {
    21:   ("FTP open — unencrypted file transfer", Severity.HIGH,
           "Disable FTP or replace with SFTP/SCP. If needed, restrict to known IPs via firewall."),
    23:   ("Telnet open — unencrypted remote shell", Severity.CRITICAL,
           "Disable telnet immediately. Use SSH for remote access."),
    25:   ("SMTP open — mail relay potential", Severity.MEDIUM,
           "Restrict SMTP to authorised mail servers. Enable authentication and TLS."),
    53:   ("DNS open — potential DNS amplification", Severity.MEDIUM,
           "Restrict recursive DNS to internal networks. Rate-limit queries."),
    69:   ("TFTP open — unauthenticated file transfer", Severity.HIGH,
           "Disable TFTP unless required. It provides no authentication."),
    110:  ("POP3 open — unencrypted mail retrieval", Severity.MEDIUM,
           "Disable POP3 or enforce POP3S (port 995). Use IMAPS instead."),
    111:  ("RPCBind/portmapper open", Severity.MEDIUM,
           "Block port 111 at firewall unless NFS/RPC services are required."),
    139:  ("NetBIOS open — legacy Windows networking", Severity.HIGH,
           "Block NetBIOS ports at firewall. Disable Samba if not required."),
    443:  ("HTTPS open", Severity.LOW,
           "Ensure TLS certificate is valid and up to date. Scan with testssl.sh."),
    445:  ("SMB/CIFS open — common ransomware vector", Severity.HIGH,
           "Block SMB at firewall unless actively used. Patch EternalBlue (MS17-010)."),
    512:  ("rexec open — r-services deprecated", Severity.CRITICAL,
           "Disable r-services (rexec, rsh, rlogin) immediately."),
    513:  ("rlogin open — r-services deprecated", Severity.CRITICAL,
           "Disable r-services (rexec, rsh, rlogin) immediately."),
    514:  ("rsh open — r-services deprecated", Severity.CRITICAL,
           "Disable r-services (rexec, rsh, rlogin) immediately."),
    1433: ("MSSQL open — database exposed to network", Severity.HIGH,
           "Restrict MSSQL to localhost or trusted application servers only."),
    1521: ("Oracle DB open — database exposed to network", Severity.HIGH,
           "Restrict Oracle listener to localhost or trusted application servers only."),
    2049: ("NFS open — network file share", Severity.MEDIUM,
           "Restrict NFS exports to specific trusted hosts via /etc/exports."),
    3306: ("MySQL/MariaDB open — database exposed to network", Severity.HIGH,
           "Bind MySQL to 127.0.0.1 unless remote access is required."),
    3389: ("RDP open — remote desktop", Severity.HIGH,
           "Restrict RDP to VPN or trusted IPs. Enable NLA. Monitor for brute-force."),
    4444: ("Metasploit default listener port open", Severity.CRITICAL,
           "Investigate immediately — this is a common backdoor/reverse-shell port."),
    5432: ("PostgreSQL open — database exposed to network", Severity.HIGH,
           "Bind PostgreSQL to 127.0.0.1 unless remote access is required."),
    5900: ("VNC open — remote desktop (often unencrypted)", Severity.HIGH,
           "Disable VNC or tunnel via SSH. Enforce strong VNC password."),
    6379: ("Redis open — often unauthenticated by default", Severity.CRITICAL,
           "Bind Redis to 127.0.0.1. Enable requirepass authentication."),
    8080: ("HTTP alternate port open", Severity.LOW,
           "Verify service identity. Consider redirecting to HTTPS."),
    8443: ("HTTPS alternate port open", Severity.LOW,
           "Ensure TLS is properly configured."),
    9200: ("Elasticsearch HTTP open — often unauthenticated", Severity.CRITICAL,
           "Enable Elasticsearch security (X-Pack). Bind to 127.0.0.1."),
    27017: ("MongoDB open — often unauthenticated by default", Severity.CRITICAL,
            "Enable MongoDB authentication. Bind to 127.0.0.1."),
}


class PortScanner(BaseScanner):
    name = "Port Scanner"
    category = "Network"

    def run(self) -> list[Finding]:
        if not self.executor.tool_available("nmap"):
            log.warning("Tool not found: nmap — skipping PortScanner.")
            return []

        target = self.config.target
        intensity = self.config.nmap_intensity
        timeout = self.config.scanner_timeout

        log.info(f"[bold]PortScanner[/bold]: scanning {target} (intensity T{intensity})")

        result = self.executor.run_cmd(
            f"nmap -T{intensity} -sV --open -oX - {target}",
            timeout=timeout,
        )

        findings: list[Finding] = []
        findings.extend(self._parse_xml(result.stdout, target))

        if not findings:
            log.info("PortScanner: no open ports detected or nmap produced no output.")

        return findings

    def _parse_xml(self, xml_output: str, target: str) -> list[Finding]:
        if not xml_output.strip():
            return []
        try:
            root = ET.fromstring(xml_output)
        except Exception as e:
            log.warning(f"Failed to parse nmap XML: {e}")
            return self._fallback_findings(target)

        findings: list[Finding] = []
        open_ports: list[tuple[int, str, str]] = []

        for host in root.findall("host"):
            for port_el in host.findall(".//port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                portid = int(port_el.get("portid", 0))
                proto = port_el.get("protocol", "tcp")
                service_el = port_el.find("service")
                service = service_el.get("name", "unknown") if service_el is not None else "unknown"
                product = service_el.get("product", "") if service_el is not None else ""
                version = service_el.get("version", "") if service_el is not None else ""
                service_str = service
                if product:
                    service_str += f" ({product} {version})".rstrip()
                open_ports.append((portid, proto, service_str))

                if portid in RISKY_PORTS:
                    desc, severity, remediation = RISKY_PORTS[portid]
                    findings.append(Finding(
                        title=f"Risky port open: {portid}/{proto} ({service})",
                        description=f"{desc}\nService detected: {service_str}",
                        severity=severity,
                        category=self.category,
                        remediation=remediation,
                        evidence=f"nmap: {target}:{portid}/{proto} OPEN — {service_str}",
                        tags=["network", "open-port", service],
                    ))

        if open_ports:
            port_list = ", ".join(f"{p}/{pr} ({s})" for p, pr, s in open_ports)
            findings.append(Finding(
                title=f"Open ports discovered on {target}",
                description=f"{len(open_ports)} open port(s) found: {port_list}",
                severity=Severity.LOW,
                category=self.category,
                remediation="Review all open ports and close any that are not required for legitimate services.",
                evidence=f"nmap scan of {target}:\n" + "\n".join(
                    f"  {p}/{pr}: {s}" for p, pr, s in open_ports
                ),
                tags=["network", "inventory"],
            ))

        return findings

    def _fallback_findings(self, target: str) -> list[Finding]:
        return [Finding(
            title="Port scan completed — XML parse failed",
            description="nmap ran but its XML output could not be parsed. Review raw output manually.",
            severity=Severity.LOW,
            category=self.category,
            remediation="Run `nmap -sV --open <target>` manually and review results.",
            evidence="nmap XML parse error",
            tags=["network"],
        )]
