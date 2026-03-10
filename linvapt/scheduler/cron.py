from __future__ import annotations

import shutil
import sys
from pathlib import Path

from linvapt.config import ScanConfig
from linvapt.utils.logger import get_logger

log = get_logger(__name__)

LINVAPT_COMMENT = "linvapt-scheduled-scan"


class CronScheduler:
    """
    Manages LinVAPT cron jobs using python-crontab.
    Falls back to a manual /etc/cron.d file if python-crontab is unavailable.
    """

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self._command = self._resolve_command()

    def _resolve_command(self) -> str:
        cfg_cmd = self.config.scheduler.command
        log_file = self.config.scheduler.log_file

        # Ensure the log directory exists
        log_dir = Path(log_file).parent
        log_dir.mkdir(parents=True, exist_ok=True)

        return f"{cfg_cmd} >> {log_file} 2>&1"

    def _get_cron(self):
        """Return a CronTab instance for the current user."""
        try:
            from crontab import CronTab
            return CronTab(user=True)
        except ImportError:
            return None

    def schedule_daily(self) -> None:
        """Schedule a daily scan at midnight."""
        self._add_job("0 0 * * *", "daily")

    def schedule_weekly(self) -> None:
        """Schedule a weekly scan on Sunday at midnight."""
        self._add_job("0 0 * * 0", "weekly")

    def schedule_monthly(self) -> None:
        """Schedule a monthly scan on the 1st at midnight."""
        self._add_job("0 0 1 * *", "monthly")

    def _add_job(self, schedule: str, label: str) -> None:
        cron = self._get_cron()
        if cron is None:
            self._fallback_write(schedule, label)
            return

        # Remove any existing jobs with same label to avoid duplicates
        cron.remove_all(comment=f"{LINVAPT_COMMENT}-{label}")
        job = cron.new(command=self._command, comment=f"{LINVAPT_COMMENT}-{label}")
        job.setall(schedule)
        cron.write()
        log.info(f"Cron job added: [{schedule}] {self._command}")

    def remove_all(self) -> int:
        """Remove all LinVAPT cron jobs. Returns count removed."""
        cron = self._get_cron()
        if cron is None:
            return self._fallback_remove()

        before = len(list(cron))
        cron.remove_all(comment=lambda c: c.startswith(LINVAPT_COMMENT))
        cron.write()
        after = len(list(cron))
        removed = before - after
        log.info(f"Removed {removed} LinVAPT cron job(s).")
        return removed

    def list_jobs(self) -> list[str]:
        """Return a list of LinVAPT cron job strings."""
        cron = self._get_cron()
        if cron is None:
            return self._fallback_list()

        return [
            str(job)
            for job in cron
            if job.comment.startswith(LINVAPT_COMMENT)
        ]

    # ------------------------------------------------------------------
    # Fallback: write to /etc/cron.d/linvapt when python-crontab missing
    # ------------------------------------------------------------------
    CRON_D_PATH = Path("/etc/cron.d/linvapt")

    def _fallback_write(self, schedule: str, label: str) -> None:
        log.warning("python-crontab not installed — writing to /etc/cron.d/linvapt")
        entry = f"# {LINVAPT_COMMENT}-{label}\n{schedule} root {self._command}\n"
        try:
            existing = self.CRON_D_PATH.read_text() if self.CRON_D_PATH.exists() else ""
            if self._command not in existing:
                with open(self.CRON_D_PATH, "a") as f:
                    f.write(entry)
        except PermissionError:
            log.error("Cannot write to /etc/cron.d/linvapt — run as root or install python-crontab.")

    def _fallback_remove(self) -> int:
        if not self.CRON_D_PATH.exists():
            return 0
        try:
            self.CRON_D_PATH.unlink()
            return 1
        except PermissionError:
            log.error("Cannot remove /etc/cron.d/linvapt — run as root.")
            return 0

    def _fallback_list(self) -> list[str]:
        if not self.CRON_D_PATH.exists():
            return []
        try:
            return [
                l for l in self.CRON_D_PATH.read_text().splitlines()
                if l and not l.startswith("#")
            ]
        except OSError:
            return []
