from __future__ import annotations

from collections import defaultdict

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from linvapt.engine import ScanResult
from linvapt.finding import Finding
from linvapt.severity import Severity

console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "bright_blue",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
}


def print_banner() -> None:
    banner = Text()
    banner.append("  LinVAPT", style="bold cyan")
    banner.append(" — Linux Security Scanner for VAPT\n", style="dim")
    banner.append("  Red Hat / Rocky Linux Security Assessment Tool\n", style="dim")
    console.print(Panel(banner, border_style="cyan", padding=(0, 2)))


def print_summary(result: ScanResult) -> None:
    counts = result.counts_by_severity()
    total = sum(counts.values())

    table = Table(
        title="[bold]Scan Summary[/bold]",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold white",
        border_style="bright_black",
        expand=False,
    )
    table.add_column("Severity", style="bold", min_width=10)
    table.add_column("Count", justify="right", min_width=6)
    table.add_column("Bar", min_width=30)

    for sev_name, count in counts.items():
        sev = Severity[sev_name]
        color = SEVERITY_COLORS[sev]
        icon = SEVERITY_ICONS[sev]
        bar = "█" * min(count, 40)
        table.add_row(
            f"{icon} [{color}]{sev_name}[/{color}]",
            f"[{color}]{count}[/{color}]",
            f"[{color}]{bar}[/{color}]",
        )

    table.add_section()
    table.add_row("[bold]TOTAL[/bold]", f"[bold]{total}[/bold]", "")

    # Modules summary
    modules_line = f"[dim]Modules run:[/dim] {', '.join(result.modules_run) or 'none'}"
    if result.failed_modules:
        failed_names = [m for m, _ in result.failed_modules]
        modules_line += f"\n[dim]Failed:[/dim] [red]{', '.join(failed_names)}[/red]"
    if result.skipped_modules:
        modules_line += f"\n[dim]Skipped:[/dim] [yellow]{', '.join(result.skipped_modules)}[/yellow]"

    duration = f"[dim]Duration:[/dim] {result.duration_seconds:.1f}s"

    console.print()
    console.print(table)
    console.print(f"\n{modules_line}")
    console.print(duration)
    console.print()


def print_findings(result: ScanResult, min_severity: Severity = Severity.LOW) -> None:
    findings = [f for f in result.sorted_findings() if f.severity >= min_severity]

    if not findings:
        console.print("[green]✓ No findings at or above the minimum severity threshold.[/green]")
        return

    # Group by category
    by_category: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_category[f.category].append(f)

    for category, cat_findings in sorted(by_category.items()):
        console.print(f"\n[bold white on dark_blue]  {category}  [/bold white on dark_blue]")

        for f in cat_findings:
            color = SEVERITY_COLORS[f.severity]
            icon = SEVERITY_ICONS[f.severity]
            severity_tag = f"[{color}][{f.severity.label()}][/{color}]"

            # Title line
            console.print(
                f"\n  {icon} {severity_tag} [bold]{f.title}[/bold]",
            )

            # Description
            for line in f.description.strip().splitlines():
                console.print(f"     [dim]{line}[/dim]")

            # Remediation
            console.print(f"     [green]↳ Remediation:[/green] {f.remediation}")

            # Evidence (collapsed if long)
            if f.evidence:
                evidence_lines = f.evidence.strip().splitlines()
                if len(evidence_lines) > 3:
                    preview = "\n".join(evidence_lines[:3]) + f"\n     ... ({len(evidence_lines) - 3} more lines)"
                else:
                    preview = f.evidence.strip()
                console.print(f"     [dim]Evidence: {preview}[/dim]")

            # Tags
            if f.tags:
                tags_str = " ".join(f"[dim cyan]#{t}[/dim cyan]" for t in f.tags)
                console.print(f"     {tags_str}")

    console.print()


def print_no_findings() -> None:
    console.print(Panel(
        "[bold green]✓ No security issues detected.[/bold green]",
        border_style="green",
    ))


def display_report(result: ScanResult, min_severity: Severity = Severity.LOW) -> None:
    """Full console report: banner → summary → findings."""
    print_banner()
    print_summary(result)
    print_findings(result, min_severity)
