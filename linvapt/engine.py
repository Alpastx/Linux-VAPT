from __future__ import annotations

import signal
import time
import traceback
from contextlib import contextmanager
from typing import Iterator

from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from linvapt.config import ScanConfig
from linvapt.finding import Finding
from linvapt.severity import Severity
from linvapt.utils.logger import get_logger

log = get_logger(__name__)


def _build_registry(config: ScanConfig, executor=None) -> dict:
    """Lazily import and instantiate scanner modules with the given executor."""
    from linvapt.scanner.anomaly import AnomalyDetector
    from linvapt.scanner.file_exposure import FileExposureScanner
    from linvapt.scanner.firewall import FirewallScanner
    from linvapt.scanner.lynis_scan import LynisScanner
    from linvapt.scanner.openscap import OpenSCAPScanner
    from linvapt.scanner.port_scan import PortScanner
    from linvapt.scanner.privesc import PrivEscScanner
    from linvapt.scanner.ssl_scan import SSLScanner
    from linvapt.scanner.user_activity import UserActivityScanner
    from linvapt.scanner.web_scan import WebScanner

    kwargs = {"executor": executor} if executor is not None else {}
    return {
        "port_scan": PortScanner(config, **kwargs),
        "firewall": FirewallScanner(config, **kwargs),
        "lynis": LynisScanner(config, **kwargs),
        "openscap": OpenSCAPScanner(config, **kwargs),
        "user_activity": UserActivityScanner(config, **kwargs),
        "web_scan": WebScanner(config, **kwargs),
        "ssl_scan": SSLScanner(config, **kwargs),
        "privesc": PrivEscScanner(config, **kwargs),
        "file_exposure": FileExposureScanner(config, **kwargs),
        "anomaly": AnomalyDetector(config, **kwargs),
    }


@contextmanager
def _timeout_context(seconds: int) -> Iterator[None]:
    def _handler(signum: int, frame: object) -> None:
        raise TimeoutError(f"Scanner timed out after {seconds}s")

    old_handler = signal.signal(signal.SIGALRM, _handler)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


class ScanResult:
    """Container for a completed scan's findings and metadata."""

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.skipped_modules: list[str] = []
        self.failed_modules: list[tuple[str, str]] = []
        self.start_time: float = time.time()
        self.end_time: float | None = None
        self.modules_run: list[str] = []
        # For remote scans: per-target summaries { host: {counts} }
        self.target_summaries: dict[str, dict[str, int]] = {}

    def finish(self) -> None:
        self.end_time = time.time()

    @property
    def duration_seconds(self) -> float:
        end = self.end_time or time.time()
        return end - self.start_time

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.label(): 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.label()] += 1
        return dict(reversed(list(counts.items())))

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings)


class ScanEngine:
    """
    Orchestrates scanner modules for both local and remote scans.

    Local scan (default):
        engine.run(modules=[...])

    Remote scan (one or more SSH targets):
        engine.run(modules=[...], targets=[TargetSpec(...), ...])
    """

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        # Local registry (used for local scans and --list-modules)
        self._registry = _build_registry(config)

    def available_modules(self) -> list[str]:
        return list(self._registry.keys())

    def run(
        self,
        modules: list[str] | None = None,
        show_progress: bool = True,
        targets: list | None = None,
    ) -> ScanResult:
        """
        Run scanners. If `targets` is given (list of TargetSpec), run against
        each remote host via SSH. Otherwise, run locally.
        """
        if modules is None:
            modules = self.config.enabled_modules()
        else:
            unknown = [m for m in modules if m not in self._registry]
            if unknown:
                raise ValueError(
                    f"Unknown module(s): {unknown}. "
                    f"Available: {list(self._registry.keys())}"
                )

        if targets:
            return self._run_remote(modules, targets, show_progress)
        else:
            return self._run_local(modules, show_progress)

    # ------------------------------------------------------------------
    # Local scan
    # ------------------------------------------------------------------
    def _run_local(self, modules: list[str], show_progress: bool) -> ScanResult:
        result = ScanResult()
        log.info(f"Local scan: {len(modules)} module(s)")
        self._execute_modules(modules, self._registry, result, show_progress)
        result.finish()
        self._log_summary(result)
        return result

    # ------------------------------------------------------------------
    # Remote scan (loops over SSH targets)
    # ------------------------------------------------------------------
    def _run_remote(self, modules: list[str], targets: list, show_progress: bool) -> ScanResult:
        merged = ScanResult()
        merged.modules_run = modules  # report what was requested

        for target_spec in targets:
            log.info(
                f"[bold cyan]Remote scan → {target_spec.username}@{target_spec.host}:{target_spec.port}[/bold cyan]"
            )
            try:
                from linvapt.utils.remote import RemoteExecutor
                executor = RemoteExecutor(
                    host=target_spec.host,
                    username=target_spec.username,
                    password=target_spec.password,
                    port=target_spec.port,
                )
            except Exception as e:
                log.error(f"SSH connection to {target_spec.host} failed: {e}")
                merged.failed_modules.append((f"ssh:{target_spec.host}", str(e)))
                continue

            try:
                registry = _build_registry(self.config, executor=executor)
                target_result = ScanResult()
                self._execute_modules(modules, registry, target_result, show_progress)
                target_result.finish()

                # Tag every finding with the target host, then merge
                for finding in target_result.findings:
                    finding.tags = [f"host:{target_spec.host}"] + finding.tags
                    finding.evidence = f"[{target_spec.host}] {finding.evidence}"

                merged.findings.extend(target_result.findings)
                merged.failed_modules.extend(target_result.failed_modules)
                merged.skipped_modules.extend(target_result.skipped_modules)
                merged.target_summaries[target_spec.host] = target_result.counts_by_severity()

                log.info(
                    f"[green]✓[/green] {target_spec.host}: "
                    f"{len(target_result.findings)} finding(s) in {target_result.duration_seconds:.1f}s"
                )
            finally:
                executor.close()

        merged.finish()
        self._log_summary(merged)
        return merged

    # ------------------------------------------------------------------
    # Shared module execution loop
    # ------------------------------------------------------------------
    def _execute_modules(
        self,
        modules: list[str],
        registry: dict,
        result: ScanResult,
        show_progress: bool,
    ) -> None:
        timeout = self.config.scanner_timeout

        if show_progress:
            progress = Progress(
                SpinnerColumn(),
                TextColumn("[bold blue]{task.description}"),
                TimeElapsedColumn(),
                transient=False,
            )
            ctx = progress
        else:
            from contextlib import nullcontext
            ctx = nullcontext()
            progress = None

        with ctx:
            for module_name in modules:
                scanner = registry.get(module_name)
                if scanner is None:
                    log.warning(f"Module '{module_name}' not found — skipping.")
                    result.skipped_modules.append(module_name)
                    continue

                task_id = None
                if progress:
                    task_id = progress.add_task(
                        f"[{module_name}] {scanner.name}...", total=None
                    )

                log.info(f"Running: [bold]{scanner.name}[/bold]")
                module_start = time.time()

                try:
                    with _timeout_context(timeout):
                        findings = scanner.run()
                    result.findings.extend(findings)
                    result.modules_run.append(module_name)
                    elapsed = time.time() - module_start
                    log.info(
                        f"[green]✓[/green] {scanner.name}: "
                        f"{len(findings)} finding(s) in {elapsed:.1f}s"
                    )
                except TimeoutError:
                    elapsed = time.time() - module_start
                    msg = f"timed out after {elapsed:.0f}s"
                    log.warning(f"[yellow]⚠[/yellow] {scanner.name}: {msg}")
                    result.failed_modules.append((module_name, msg))
                except Exception as e:
                    tb = traceback.format_exc()
                    msg = f"{type(e).__name__}: {e}"
                    log.error(f"[red]✗[/red] {scanner.name}: {msg}")
                    log.debug(tb)
                    result.failed_modules.append((module_name, msg))
                finally:
                    if progress and task_id is not None:
                        progress.update(task_id, completed=1, total=1)

    def _log_summary(self, result: ScanResult) -> None:
        log.info(
            f"Scan complete: {len(result.findings)} findings | "
            f"{len(result.modules_run)} modules ran | "
            f"{len(result.failed_modules)} failed | "
            f"{result.duration_seconds:.1f}s"
        )
        if result.target_summaries:
            for host, counts in result.target_summaries.items():
                c_str = " | ".join(f"{k}:{v}" for k, v in counts.items() if v > 0)
                log.info(f"  {host}: {c_str or 'no findings'}")
