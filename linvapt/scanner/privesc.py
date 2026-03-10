from __future__ import annotations

import os
import re
import stat

from linvapt.finding import Finding
from linvapt.scanner.base import BaseScanner
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

GTFOBINS_SUID: set[str] = {
    "bash", "sh", "dash", "zsh", "fish",
    "python", "python2", "python3",
    "perl", "ruby", "lua", "php",
    "node", "nodejs",
    "vim", "vi", "nano", "emacs",
    "find", "xargs",
    "awk", "gawk", "nawk",
    "sed", "tee", "dd",
    "cp", "mv", "chmod", "chown",
    "env", "nice", "taskset",
    "nmap", "strace", "ltrace", "gdb",
    "ftp", "tftp",
    "less", "more", "man",
    "apt", "apt-get", "yum", "dnf", "pip", "pip3",
    "wget", "curl",
    "nc", "ncat", "netcat", "socat",
    "zip", "unzip", "tar",
    "rsync", "docker",
    "mysql", "psql", "sqlite3",
    "crontab", "su", "sudo", "pkexec", "at", "scp",
    "git", "svn", "make", "gcc",
    "openssl", "base64", "xxd",
}

SYSTEM_PATH_DIRS = {"/usr/bin", "/usr/sbin", "/bin", "/sbin",
                    "/usr/local/bin", "/usr/local/sbin"}


class PrivEscScanner(BaseScanner):
    name = "Privilege Escalation Scanner"
    category = "Privilege Escalation"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        log.info("[bold]PrivEscScanner[/bold]: checking for privilege escalation vectors")

        findings.extend(self._check_suid_sgid())
        findings.extend(self._check_sudoers())
        findings.extend(self._check_path_hijack())
        findings.extend(self._check_world_writable())
        findings.extend(self._check_writable_cron())
        findings.extend(self._check_capabilities())

        return findings

    def _check_suid_sgid(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd(
            "find / -perm -4000 -o -perm -2000 -not -path '/proc/*' "
            "-not -path '/sys/*' -type f -print 2>/dev/null",
            timeout=120,
        )

        suid_bins: list[str] = []
        for line in result.stdout.splitlines():
            p = line.strip()
            if not p:
                continue
            stat_info = self.executor.file_stat(p)
            if stat_info and (stat_info["mode"] & 0o4000):
                suid_bins.append(p)

        dangerous_suid: list[str] = []
        for path in suid_bins:
            name = path.split("/")[-1].lower()
            if name in GTFOBINS_SUID:
                dangerous_suid.append(path)
                is_shell = name in {"bash", "sh", "python", "python3", "perl", "ruby"}
                findings.append(Finding(
                    title=f"Dangerous SUID binary: {path}",
                    description=f"'{path}' has the SUID bit and is in GTFOBins — can escalate to root.",
                    severity=Severity.CRITICAL if is_shell else Severity.HIGH,
                    category=self.category,
                    remediation=f"Remove SUID bit: `chmod u-s {path}`",
                    evidence=f"find / -perm -4000: {path} (SUID, GTFOBins)",
                    tags=["suid", "gtfobins", "privesc"],
                ))

        non_dangerous = [p for p in suid_bins if p not in dangerous_suid]
        if non_dangerous:
            findings.append(Finding(
                title=f"{len(non_dangerous)} SUID binaries found (review recommended)",
                description="SUID binaries beyond known-dangerous ones:\n" +
                            "\n".join(non_dangerous[:20]),
                severity=Severity.LOW,
                category=self.category,
                remediation="Review each SUID binary. Remove bit where not required.",
                evidence="\n".join(non_dangerous[:20]),
                tags=["suid", "inventory"],
            ))
        return findings

    def _check_sudoers(self) -> list[Finding]:
        findings: list[Finding] = []
        sudoers_files = ["/etc/sudoers"]
        sudoers_d_entries = self.executor.list_dir("/etc/sudoers.d")
        sudoers_files.extend(sudoers_d_entries)

        for sf in sudoers_files:
            content = self.executor.read_file(sf)
            if not content:
                continue
            for lineno, line in enumerate(content.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") or not stripped:
                    continue

                if re.search(r"ALL\s*=\s*\(ALL.*\)\s*NOPASSWD:\s*ALL", stripped):
                    findings.append(Finding(
                        title=f"NOPASSWD ALL sudo rule in {sf}:{lineno}",
                        description=f"Full unrestricted passwordless sudo: `{stripped}`",
                        severity=Severity.CRITICAL,
                        category=self.category,
                        remediation="Remove NOPASSWD:ALL and replace with specific command rules.",
                        evidence=f"{sf}:{lineno}: {stripped}",
                        tags=["sudo", "nopasswd", "privesc"],
                    ))
                elif re.search(r"ALL\s*=\s*\(ALL\)\s*ALL", stripped) and not stripped.startswith("%"):
                    findings.append(Finding(
                        title=f"Unrestricted ALL sudo rule for user in {sf}:{lineno}",
                        description=f"User has unrestricted sudo: `{stripped}`",
                        severity=Severity.HIGH,
                        category=self.category,
                        remediation="Restrict sudo to specific commands.",
                        evidence=f"{sf}:{lineno}: {stripped}",
                        tags=["sudo", "unrestricted", "privesc"],
                    ))
                elif re.search(r"=.*\*", stripped) and "NOPASSWD" in stripped:
                    findings.append(Finding(
                        title=f"Wildcard in NOPASSWD sudo rule in {sf}:{lineno}",
                        description=f"Wildcard sudo rule: `{stripped}`",
                        severity=Severity.HIGH,
                        category=self.category,
                        remediation="Avoid wildcards in sudo rules.",
                        evidence=f"{sf}:{lineno}: {stripped}",
                        tags=["sudo", "wildcard", "privesc"],
                    ))

        return findings

    def _check_path_hijack(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd("echo $PATH", timeout=10)
        path_str = result.stdout.strip()
        path_dirs = path_str.split(":")

        writable_before_system: list[str] = []
        reached_system = False
        for d in path_dirs:
            if d in SYSTEM_PATH_DIRS:
                reached_system = True
            if not reached_system and d and d not in SYSTEM_PATH_DIRS:
                # Check if directory is writable
                check = self.executor.run_cmd(f"test -w {d} && echo writable", timeout=5)
                if "writable" in check.stdout:
                    writable_before_system.append(d)

        if writable_before_system:
            findings.append(Finding(
                title="PATH hijacking risk: writable directories before system dirs",
                description=f"Writable dirs before system dirs in $PATH:\n" +
                            "\n".join(writable_before_system),
                severity=Severity.HIGH,
                category=self.category,
                remediation="Remove writable directories from $PATH that appear before /usr/bin, /bin.",
                evidence=f"PATH={path_str}\nWritable before system: {writable_before_system}",
                tags=["path-hijack", "privesc"],
            ))

        if "." in path_dirs or "" in path_dirs:
            findings.append(Finding(
                title="Current directory '.' present in $PATH",
                description="Having '.' or empty entry in $PATH allows command hijacking.",
                severity=Severity.HIGH,
                category=self.category,
                remediation="Remove '.' from $PATH in ~/.bashrc, ~/.profile, and /etc/profile.",
                evidence=f"PATH={path_str}",
                tags=["path-hijack", "privesc"],
            ))
        return findings

    def _check_world_writable(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd(
            "find /etc /usr/bin /usr/sbin /bin /sbin -perm -0002 -type f "
            "-not -path '/proc/*' 2>/dev/null",
            timeout=60,
        )
        ww_files = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        if ww_files:
            findings.append(Finding(
                title=f"World-writable files in system directories ({len(ww_files)} found)",
                description="\n".join(ww_files[:20]),
                severity=Severity.HIGH,
                category=self.category,
                remediation="Remove world-write permission: `chmod o-w <file>`",
                evidence="\n".join(ww_files[:20]),
                tags=["world-writable", "privesc"],
            ))

        dir_result = self.executor.run_cmd(
            "find /tmp /var/tmp /dev/shm -perm -0002 -not -perm -1000 -type d 2>/dev/null",
            timeout=30,
        )
        ww_dirs = [l.strip() for l in dir_result.stdout.splitlines() if l.strip()]
        if ww_dirs:
            findings.append(Finding(
                title=f"World-writable directories without sticky bit ({len(ww_dirs)} found)",
                description="\n".join(ww_dirs[:10]),
                severity=Severity.MEDIUM,
                category=self.category,
                remediation="Set the sticky bit: `chmod +t <dir>`",
                evidence="\n".join(ww_dirs[:10]),
                tags=["world-writable", "sticky-bit"],
            ))
        return findings

    def _check_writable_cron(self) -> list[Finding]:
        findings: list[Finding] = []
        for cp in ["/etc/crontab", "/etc/cron.hourly", "/etc/cron.daily",
                   "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron"]:
            check = self.executor.run_cmd(f"test -w {cp} && echo writable", timeout=5)
            if "writable" in check.stdout:
                findings.append(Finding(
                    title=f"Writable cron path: {cp}",
                    description=f"'{cp}' is writable, allowing cron job injection.",
                    severity=Severity.HIGH,
                    category=self.category,
                    remediation=f"Restrict permissions: `chmod 700 {cp}`",
                    evidence=f"{cp} is writable",
                    tags=["cron", "privesc"],
                ))
        return findings

    def _check_capabilities(self) -> list[Finding]:
        findings: list[Finding] = []
        result = self.executor.run_cmd("getcap -r / 2>/dev/null", timeout=60)
        if not result.stdout.strip():
            return findings
        dangerous_caps = {"cap_setuid", "cap_net_raw", "cap_sys_admin",
                          "cap_dac_override", "cap_chown", "cap_sys_ptrace"}
        for line in result.stdout.splitlines():
            for cap in dangerous_caps:
                if cap in line.lower():
                    parts = line.strip().split(" ", 1)
                    binary = parts[0] if parts else line
                    capabilities = parts[1] if len(parts) > 1 else ""
                    findings.append(Finding(
                        title=f"Dangerous Linux capability: {binary}",
                        description=f"'{binary}' has capability '{capabilities}'.",
                        severity=Severity.HIGH,
                        category=self.category,
                        remediation=f"Remove capability: `setcap -r {binary}`",
                        evidence=line,
                        tags=["capabilities", "privesc"],
                    ))
                    break
        return findings
