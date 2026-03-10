from __future__ import annotations

import re

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

ODD_HOURS = set(range(23, 24)) | set(range(0, 6))


class AnomalyDetector(BaseScanner):
    name = "Anomaly Detector"
    category = "Anomaly Detection"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        log.info("[bold]AnomalyDetector[/bold]: analysing system for anomalies")

        findings.extend(self._check_login_anomalies())
        findings.extend(self._check_resource_usage())
        findings.extend(self._check_network_activity())
        findings.extend(self._check_suspicious_processes())
        findings.extend(self._check_cron_anomalies())
        findings.extend(self._check_tmp_executables())

        return findings

    def _check_login_anomalies(self) -> list[Finding]:
        findings: list[Finding] = []
        last_result = self.executor.run_cmd("last -n 200 -F", timeout=15)
        remote_root_logins: list[str] = []
        odd_hour_logins: list[str] = []

        for line in last_result.stdout.splitlines():
            if not line or "wtmp begins" in line or "reboot" in line:
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            user = parts[0]
            tty = parts[1]
            host = parts[2] if len(parts) > 2 else ""
            time_match = re.search(r"(\d{2}:\d{2}:\d{2})", line)
            hour = -1
            if time_match:
                try:
                    hour = int(time_match.group(1).split(":")[0])
                except ValueError:
                    pass

            if user == "root":
                if tty not in ("tty1", "tty2", "tty3", "console") and \
                   host and host not in ("localhost", "127.0.0.1", "::1"):
                    remote_root_logins.append(line)
                if hour in ODD_HOURS:
                    odd_hour_logins.append(line)

        if remote_root_logins:
            findings.append(Finding(
                title=f"Remote root logins detected ({len(remote_root_logins)} sessions)",
                description="\n".join(remote_root_logins[:5]),
                severity=Severity.CRITICAL,
                category=self.category,
                remediation="Set `PermitRootLogin no` in /etc/ssh/sshd_config.",
                evidence="\n".join(remote_root_logins[:10]),
                tags=["login", "root", "remote-access"],
            ))
        if odd_hour_logins:
            findings.append(Finding(
                title=f"Root logins at unusual hours ({len(odd_hour_logins)} events)",
                description="\n".join(odd_hour_logins[:5]),
                severity=Severity.HIGH,
                category=self.category,
                remediation="Investigate these sessions. Consider PAM time restrictions.",
                evidence="\n".join(odd_hour_logins[:10]),
                tags=["login", "root", "odd-hours"],
            ))

        lastb = self.executor.run_cmd("lastb -n 50", timeout=15)
        root_fails = [l for l in lastb.stdout.splitlines() if l.startswith("root")]
        if len(root_fails) >= 5:
            findings.append(Finding(
                title=f"Multiple failed root login attempts ({len(root_fails)})",
                description="\n".join(root_fails[:5]),
                severity=Severity.HIGH,
                category=self.category,
                remediation="Block root SSH login. Enable fail2ban.",
                evidence="\n".join(root_fails[:10]),
                tags=["login", "root", "brute-force"],
            ))
        return findings

    def _check_resource_usage(self) -> list[Finding]:
        findings: list[Finding] = []
        cpu_threshold = self.config.anomaly.cpu_threshold
        mem_threshold = self.config.anomaly.mem_threshold
        whitelist = set(self.config.anomaly.process_whitelist)

        # Get CPU stats from ps (works locally and remotely)
        result = self.executor.run_cmd(
            "ps aux --no-header --sort=-%cpu 2>/dev/null | head -20", timeout=15
        )
        high_cpu: list[str] = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 11:
                continue
            try:
                cpu = float(parts[2])
                mem = float(parts[3])
                name = parts[10].split("/")[-1]
                if cpu > cpu_threshold and name not in whitelist:
                    high_cpu.append(f"{name} CPU={cpu:.1f}%")
            except (ValueError, IndexError):
                continue

        if high_cpu:
            findings.append(Finding(
                title=f"High CPU usage processes (>{cpu_threshold}%)",
                description="\n".join(high_cpu[:10]),
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Investigate high-CPU processes. May indicate cryptomining or malware.",
                evidence="\n".join(high_cpu[:10]),
                tags=["resource", "cpu", "anomaly"],
            ))

        # Free memory check
        mem_result = self.executor.run_cmd("free -m 2>/dev/null | grep Mem", timeout=10)
        for line in mem_result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    total = int(parts[1])
                    used = int(parts[2])
                    pct = (used / total * 100) if total > 0 else 0
                    if pct > 90:
                        findings.append(Finding(
                            title=f"System memory critically high: {pct:.1f}% used",
                            description=f"RAM: {used}MB / {total}MB ({pct:.1f}%)",
                            severity=Severity.HIGH,
                            category=self.category,
                            remediation="Identify high-memory processes. Check for memory leaks or malware.",
                            evidence=line,
                            tags=["resource", "memory"],
                        ))
                except (ValueError, IndexError):
                    pass

        return findings

    def _check_network_activity(self) -> list[Finding]:
        findings: list[Finding] = []
        allowed_ports = set(self.config.anomaly.allowed_outbound_ports)

        result = self.executor.run_cmd("ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null", timeout=15)

        suspicious_conns: list[str] = []
        for line in result.stdout.splitlines():
            if "ESTABLISHED" not in line:
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            peer = parts[4] if len(parts) > 4 else ""
            if not peer or peer in ("*", "0.0.0.0:*", "[::]:*"):
                continue
            port_match = re.search(r":(\d+)$", peer)
            if not port_match:
                continue
            port = int(port_match.group(1))
            addr = peer[: peer.rfind(":")]
            if addr in ("127.0.0.1", "::1", "0.0.0.0"):
                continue
            if port not in allowed_ports:
                suspicious_conns.append(line.strip())

        if suspicious_conns:
            findings.append(Finding(
                title=f"Unexpected outbound connections ({len(suspicious_conns)})",
                description=f"Connections to non-standard ports {sorted(allowed_ports)}:\n" +
                            "\n".join(suspicious_conns[:10]),
                severity=Severity.HIGH,
                category=self.category,
                remediation="Investigate each connection. May indicate C2 or exfiltration.",
                evidence="\n".join(suspicious_conns[:10]),
                tags=["network", "outbound", "anomaly"],
            ))
        return findings

    def _check_suspicious_processes(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd("ps aux 2>/dev/null", timeout=15)

        SUSPICIOUS_PATTERNS = [
            (re.compile(r"\b(miner|xmrig|minerd|cpuminer|t-rex|nbminer)\b", re.I),
             "Cryptominer process", Severity.CRITICAL),
            (re.compile(r"\b(nc|ncat)\s.*-e\s*/bin/(bash|sh)", re.I),
             "Netcat reverse shell", Severity.CRITICAL),
            (re.compile(r"python.*-c.*import\s+socket.*connect", re.I),
             "Python reverse shell", Severity.CRITICAL),
            (re.compile(r"\b(socat|mkfifo)\b.*(/dev/tcp|/bin/sh)", re.I),
             "Suspicious socat/FIFO shell", Severity.CRITICAL),
        ]

        for line in result.stdout.splitlines()[1:]:
            for pattern, desc, severity in SUSPICIOUS_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        title=f"Suspicious process: {desc}",
                        description=f"{desc}:\n{line.strip()}",
                        severity=severity,
                        category=self.category,
                        remediation="Investigate and terminate if malicious.",
                        evidence=line.strip(),
                        tags=["process", "malware", "anomaly"],
                    ))
                    break
        return findings

    def _check_cron_anomalies(self) -> list[Finding]:
        findings: list[Finding] = []
        SUSPICIOUS_CRON = [
            re.compile(r"curl.+\|.*(bash|sh)", re.I),
            re.compile(r"wget.+\|.*(bash|sh)", re.I),
            re.compile(r"base64\s+-d.*\|", re.I),
            re.compile(r"(nc|ncat).*-e", re.I),
            re.compile(r"/tmp/\S+\.(sh|py|pl|rb)", re.I),
        ]
        cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly"]
        for cron_dir in cron_dirs:
            for cron_file in self.executor.list_dir(cron_dir):
                content = self.executor.read_file(cron_file)
                if not content:
                    continue
                for lineno, line in enumerate(content.splitlines(), 1):
                    if line.strip().startswith("#"):
                        continue
                    for pattern in SUSPICIOUS_CRON:
                        if pattern.search(line):
                            findings.append(Finding(
                                title=f"Suspicious cron job in {cron_file}:{lineno}",
                                description=f"Cron job: {line.strip()}",
                                severity=Severity.CRITICAL,
                                category=self.category,
                                remediation="Investigate and remove the suspicious cron job.",
                                evidence=f"{cron_file}:{lineno}: {line.strip()}",
                                tags=["cron", "malware", "persistence"],
                            ))
                            break
        return findings

    def _check_tmp_executables(self) -> list[Finding]:
        findings: list[Finding] = []
        for tmp_dir in ["/tmp", "/var/tmp", "/dev/shm"]:
            result = self.executor.run_cmd(
                f"find {tmp_dir} -type f -perm -0111 -not -name '*.so' 2>/dev/null",
                timeout=30,
            )
            execs = [l.strip() for l in result.stdout.splitlines() if l.strip()]
            if execs:
                findings.append(Finding(
                    title=f"Executable files in {tmp_dir} ({len(execs)})",
                    description="\n".join(execs[:10]),
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation=f"Investigate executables in {tmp_dir}. Mount /tmp with noexec.",
                    evidence="\n".join(execs[:10]),
                    tags=["tmp", "executable", "malware"],
                ))
        return findings
