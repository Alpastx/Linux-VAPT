from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from linvapt.config import load_config
from linvapt.severity import Severity
from linvapt.utils.logger import set_global_level

console = Console()


# ---------------------------------------------------------------------------
# Root CLI group
# ---------------------------------------------------------------------------
@click.group()
@click.option("--config", "-c", "config_path", default=None,
              help="Path to config.yaml (default: ./config.yaml)")
@click.option("--verbose", "-v", is_flag=True, default=False,
              help="Enable verbose/debug output")
@click.version_option("1.0.0", prog_name="linvapt")
@click.pass_context
def cli(ctx: click.Context, config_path: str | None, verbose: bool) -> None:
    """LinVAPT — Linux Security Scanner for VAPT

    \b
    A modular security scanning tool for RHEL / Rocky Linux.
    Detects vulnerabilities, misconfigurations, and security risks.

    \b
    Examples:
      linvapt scan --all                          # local scan
      linvapt scan --all --remote targets.txt     # remote scan via SSH
      linvapt scan --module port_scan --module firewall
      linvapt scan --all --format json,txt
      linvapt report --list
      linvapt schedule --daily
    """
    ctx.ensure_object(dict)
    set_global_level(verbose)
    cfg = load_config(config_path)
    ctx.obj["config"] = cfg
    ctx.obj["verbose"] = verbose


# ---------------------------------------------------------------------------
# scan subcommand
# ---------------------------------------------------------------------------
@cli.command("scan")
@click.option("--all", "run_all", is_flag=True, default=False,
              help="Run all enabled scanner modules from config.yaml")
@click.option("--module", "-m", "modules", multiple=True,
              help="Run specific module(s). Repeatable.")
@click.option("--target", "-t", default=None,
              help="Override scan target IP/hostname (local mode only)")
@click.option("--remote", "-r", "remote_file", default=None,
              type=click.Path(),
              help="Path to targets.txt for SSH-based remote scanning. "
                   "Format per line: username@host:password  or  username@host:password:port")
@click.option("--format", "-f", "formats", default=None,
              help="Report formats: json,txt,csv,html (comma-separated).")
@click.option("--output-dir", "-o", default=None,
              help="Directory to save reports")
@click.option("--no-report", is_flag=True, default=False,
              help="Print to console only; do not save report files")
@click.option("--min-severity", default=None,
              type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"], case_sensitive=False),
              help="Minimum severity to display (default: LOW)")
@click.option("--list-modules", is_flag=True, default=False,
              help="List available scanner modules and exit")
@click.pass_context
def scan_cmd(
    ctx: click.Context,
    run_all: bool,
    modules: tuple[str, ...],
    target: str | None,
    remote_file: str | None,
    formats: str | None,
    output_dir: str | None,
    no_report: bool,
    min_severity: str | None,
    list_modules: bool,
) -> None:
    """Run security scans against the local system or remote hosts via SSH.

    \b
    Local scan:
      linvapt scan --all
      linvapt scan --module privesc --module user_activity

    \b
    Remote scan (SSH):
      linvapt scan --all --remote targets.txt
      linvapt scan --module port_scan --remote targets.txt --format json
    """
    from linvapt.engine import ScanEngine
    from linvapt.report.console import display_report
    from linvapt.report.generator import ReportGenerator

    cfg = ctx.obj["config"]

    # List modules and exit
    if list_modules:
        engine = ScanEngine(cfg)
        console.print("\n[bold]Available scanner modules:[/bold]")
        for mod in engine.available_modules():
            enabled = getattr(cfg.modules, mod, True)
            status = "[green]enabled[/green]" if enabled else "[dim]disabled[/dim]"
            console.print(f"  [cyan]{mod:<20}[/cyan] {status}")
        console.print()
        return

    if not run_all and not modules:
        console.print("[yellow]⚠ Specify --all or --module <name>.[/yellow]")
        console.print("  Run [cyan]linvapt scan --list-modules[/cyan] to see available modules.")
        sys.exit(1)

    # Apply overrides
    if target:
        cfg.target = target
    if output_dir:
        cfg.report.output_dir = output_dir
    if formats:
        cfg.report.formats = [f.strip() for f in formats.split(",")]

    selected_modules: list[str] | None = list(modules) if modules else None
    engine = ScanEngine(cfg)

    # Parse remote targets if --remote is given
    remote_targets = None
    if remote_file:
        from linvapt.utils.targets import parse_targets_file
        try:
            remote_targets = parse_targets_file(remote_file)
            console.print(
                f"[bold cyan]Remote mode:[/bold cyan] scanning {len(remote_targets)} target(s) "
                f"from [dim]{remote_file}[/dim]"
            )
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[red]Error loading targets file:[/red] {e}")
            sys.exit(1)

    try:
        result = engine.run(
            modules=selected_modules,
            show_progress=True,
            targets=remote_targets,
        )
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    # Console output
    min_sev = Severity.from_string(min_severity) if min_severity else Severity.LOW

    # Show per-target summaries for remote scans
    if result.target_summaries:
        _print_target_summaries(result)

    display_report(result, min_severity=min_sev)

    # File reports
    if not no_report:
        gen = ReportGenerator(cfg.report.output_dir, cfg.report.formats)
        written = gen.save(result, config_target=cfg.target)
        if written:
            console.print("[bold]Reports saved:[/bold]")
            for p in written:
                console.print(f"  [dim]{p}[/dim]")
            console.print()

    # Exit non-zero if critical findings
    has_critical = any(f.severity == Severity.CRITICAL for f in result.findings)
    if has_critical:
        sys.exit(2)


def _print_target_summaries(result) -> None:
    from rich import box
    table = Table(
        title="[bold]Per-Target Summary[/bold]",
        box=box.ROUNDED,
        border_style="bright_black",
    )
    table.add_column("Host", style="cyan")
    table.add_column("CRITICAL", style="bold red", justify="right")
    table.add_column("HIGH", style="red", justify="right")
    table.add_column("MEDIUM", style="yellow", justify="right")
    table.add_column("LOW", style="bright_blue", justify="right")
    table.add_column("Total", justify="right")

    for host, counts in result.target_summaries.items():
        c = counts.get("CRITICAL", 0)
        h = counts.get("HIGH", 0)
        m = counts.get("MEDIUM", 0)
        lo = counts.get("LOW", 0)
        table.add_row(host, str(c), str(h), str(m), str(lo), str(c + h + m + lo))

    console.print()
    console.print(table)
    console.print()


# ---------------------------------------------------------------------------
# report subcommand
# ---------------------------------------------------------------------------
@cli.command("report")
@click.option("--list", "list_reports", is_flag=True, default=False,
              help="List all saved scan report folders")
@click.option("--show", "show_file", default=None, type=click.Path(),
              help="Display a saved report in the console (folder or .json path)")
@click.option("--export", "export_file", default=None, type=click.Path(),
              help="Re-export a saved report to another format (folder or .json path)")
@click.option("--html", "gen_html", default=None, type=click.Path(),
              help="Generate (or regenerate) an HTML report from a scan folder")
@click.option("--format", "-f", "fmt", default="html",
              type=click.Choice(["txt", "csv", "html"], case_sensitive=False),
              help="Target format for --export (default: html)")
@click.pass_context
def report_cmd(
    ctx: click.Context,
    list_reports: bool,
    show_file: str | None,
    export_file: str | None,
    gen_html: str | None,
    fmt: str,
) -> None:
    """View, export, or generate HTML reports from saved scans.

    \b
    Examples:
      linvapt report --list
      linvapt report --html reports/2026-03-11_143000_local/
      linvapt report --export reports/2026-03-11_143000_local/ --format csv
      linvapt report --show reports/2026-03-11_143000_local/
    """
    from linvapt.report.generator import ReportGenerator

    cfg = ctx.obj["config"]
    gen = ReportGenerator(cfg.report.output_dir, cfg.report.formats)

    if list_reports:
        reports = gen.list_reports()
        if not reports:
            console.print("[dim]No saved reports found.[/dim]")
            return
        from rich import box
        from datetime import datetime
        table = Table(
            title="Saved Scan Reports",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
        )
        table.add_column("Folder / File", style="cyan")
        table.add_column("Formats", style="dim")
        table.add_column("Findings", justify="right")
        table.add_column("Modified")

        for r in reports:
            if r.is_dir():
                exts = [p.suffix[1:] for p in r.iterdir() if p.suffix in (".json",".csv",".txt",".html")]
                n_findings = "—"
                try:
                    import json
                    data = json.loads((r / "report.json").read_text())
                    n_findings = str(data.get("total_findings", "—"))
                except Exception:
                    pass
                mtime = datetime.fromtimestamp(r.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                table.add_row(str(r), " ".join(sorted(exts)), n_findings, mtime)
            else:
                stat = r.stat()
                mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
                table.add_row(str(r), "json", "—", mtime)

        console.print(table)
        console.print(
            "\n[dim]Tip:[/dim] Run [cyan]linvapt report --html <folder>[/cyan] "
            "to generate an HTML report."
        )
        return

    if gen_html:
        p = Path(gen_html)
        try:
            out = gen.export_from_json(p, "html")
            console.print(f"[green]✓ HTML report generated:[/green] {out}")
            console.print(f"  Open with: [cyan]xdg-open {out}[/cyan]")
        except Exception as e:
            console.print(f"[red]HTML generation failed:[/red] {e}")
            sys.exit(1)
        return

    if show_file:
        from linvapt.engine import ScanResult
        from linvapt.report.console import display_report
        from linvapt.report.generator import _dict_to_finding

        try:
            data = gen.load_json_report(Path(show_file))
        except Exception as e:
            console.print(f"[red]Failed to load report:[/red] {e}")
            sys.exit(1)

        result = ScanResult()
        result.findings = [_dict_to_finding(f) for f in data.get("findings", [])]
        result.modules_run = data.get("modules_run", [])
        display_report(result)
        return

    if export_file:
        try:
            output = gen.export_from_json(Path(export_file), fmt)
            console.print(f"[green]Exported:[/green] {output}")
        except Exception as e:
            console.print(f"[red]Export failed:[/red] {e}")
            sys.exit(1)
        return

    console.print("[yellow]⚠ Specify --list, --html FOLDER, --show FOLDER, or --export FOLDER.[/yellow]")
    console.print("  Run [cyan]linvapt report --help[/cyan] for usage.")


# ---------------------------------------------------------------------------
# schedule subcommand
# ---------------------------------------------------------------------------
@cli.command("schedule")
@click.option("--daily", is_flag=True, default=False,
              help="Schedule a daily scan at midnight")
@click.option("--weekly", is_flag=True, default=False,
              help="Schedule a weekly scan (Sunday midnight)")
@click.option("--monthly", is_flag=True, default=False,
              help="Schedule a monthly scan (1st of month midnight)")
@click.option("--remove", is_flag=True, default=False,
              help="Remove all LinVAPT cron jobs")
@click.option("--list", "list_jobs", is_flag=True, default=False,
              help="List current LinVAPT cron jobs")
@click.pass_context
def schedule_cmd(
    ctx: click.Context,
    daily: bool,
    weekly: bool,
    monthly: bool,
    remove: bool,
    list_jobs: bool,
) -> None:
    """Manage automated scan scheduling via cron."""
    from linvapt.scheduler.cron import CronScheduler

    cfg = ctx.obj["config"]
    scheduler = CronScheduler(cfg)

    if list_jobs:
        jobs = scheduler.list_jobs()
        if not jobs:
            console.print("[dim]No LinVAPT cron jobs found.[/dim]")
        else:
            console.print("[bold]LinVAPT cron jobs:[/bold]")
            for j in jobs:
                console.print(f"  [cyan]{j}[/cyan]")
        return

    if remove:
        removed = scheduler.remove_all()
        console.print(f"[green]Removed {removed} LinVAPT cron job(s).[/green]")
        return

    if daily:
        scheduler.schedule_daily()
        console.print("[green]✓ Daily scan scheduled at midnight.[/green]")
    if weekly:
        scheduler.schedule_weekly()
        console.print("[green]✓ Weekly scan scheduled (Sunday midnight).[/green]")
    if monthly:
        scheduler.schedule_monthly()
        console.print("[green]✓ Monthly scan scheduled (1st of month, midnight).[/green]")

    if not any([daily, weekly, monthly, remove, list_jobs]):
        console.print("[yellow]⚠ Specify a schedule option.[/yellow]")
        console.print("  Run [cyan]linvapt schedule --help[/cyan] for usage.")


if __name__ == "__main__":
    cli()
