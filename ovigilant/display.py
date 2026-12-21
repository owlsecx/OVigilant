#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║    ██████╗ ██╗   ██╗██╗ ██████╗ ██╗██╗      █████╗ ███╗   ██╗████████╗    ║
║   ██╔═══██╗██║   ██║██║██╔════╝ ██║██║     ██╔══██╗████╗  ██║╚══██╔══╝    ║
║   ██║   ██║██║   ██║██║██║  ███╗██║██║     ███████║██╔██╗ ██║   ██║       ║
║   ██║   ██║╚██╗ ██╔╝██║██║   ██║██║██║     ██╔══██║██║╚██╗██║   ██║       ║
║   ╚██████╔╝ ╚████╔╝ ██║╚██████╔╝██║███████╗██║  ██║██║ ╚████║   ██║       ║
║    ╚═════╝   ╚═══╝  ╚═╝ ╚═════╝ ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝       ║
║                                                                              ║
║              Advanced System Monitoring & Security Audit Tool                ║
║                         Version 1.0  |  Debian Linux                        ║
║                    Developed for OS Integration Suite                        ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from .deps import Console, List, Panel, RICH_AVAILABLE, Table, Theme, box, contextmanager
from .constants import CODENAME, VERSION
from .enums import SeverityLevel
from .models import Finding, ScanResult
from .ui import C

# ─── Display Engine ──────────────────────────────────────────────────────────
class DisplayEngine:
    """Unified display — uses Rich if available, falls back to ANSI."""

    def __init__(self, no_color: bool = False):
        self.no_color = no_color
        if RICH_AVAILABLE and not no_color:
            custom_theme = Theme({
                "info":     "bold cyan",
                "warning":  "bold yellow",
                "error":    "bold red",
                "success":  "bold green",
                "critical": "bold white on red",
                "header":   "bold blue",
                "dim":      "dim white",
            })
            self.console = Console(theme=custom_theme, highlight=True)
            self.use_rich = True
        else:
            self.console = None
            self.use_rich = False

    def print_banner(self):
        banner = f"""
{C.CYAN}{C.BOLD}╔══════════════════════════════════════════════════════════════════════════════╗
║    ██████╗ ██╗   ██╗██╗ ██████╗ ██╗██╗      █████╗ ███╗   ██╗████████╗    ║
║   ██╔═══██╗██║   ██║██║██╔════╝ ██║██║     ██╔══██╗████╗  ██║╚══██╔══╝    ║
║   ██║   ██║██║   ██║██║██║  ███╗██║██║     ███████║██╔██╗ ██║   ██║       ║
║   ██║   ██║╚██╗ ██╔╝██║██║   ██║██║██║     ██╔══██║██║╚██╗██║   ██║       ║
║   ╚██████╔╝ ╚████╔╝ ██║╚██████╔╝██║███████╗██║  ██║██║ ╚████║   ██║       ║
║    ╚═════╝   ╚═══╝  ╚═╝ ╚═════╝ ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝       ║
╠══════════════════════════════════════════════════════════════════════════════╣
║{C.RESET}{C.WHITE}          Advanced System Monitoring & Security Audit Tool                   {C.CYAN}{C.BOLD}║
║{C.RESET}{C.YELLOW}                  v{VERSION} "{CODENAME}"  ·  Debian Linux OS Suite                   {C.CYAN}{C.BOLD}║
╚══════════════════════════════════════════════════════════════════════════════╝{C.RESET}"""
        if self.use_rich:
            self.console.print(banner)
        else:
            print(banner)

    def _severity_color(self, sev: SeverityLevel) -> str:
        return {
            SeverityLevel.INFO:     C.CYAN,
            SeverityLevel.LOW:      C.GREEN,
            SeverityLevel.MEDIUM:   C.YELLOW,
            SeverityLevel.HIGH:     C.RED,
            SeverityLevel.CRITICAL: C.BG_RED + C.WHITE,
        }.get(sev, C.WHITE)

    def _rich_severity_style(self, sev: SeverityLevel) -> str:
        return {
            SeverityLevel.INFO:     "bold cyan",
            SeverityLevel.LOW:      "bold green",
            SeverityLevel.MEDIUM:   "bold yellow",
            SeverityLevel.HIGH:     "bold red",
            SeverityLevel.CRITICAL: "bold white on red",
        }.get(sev, "white")

    def section(self, title: str):
        if self.use_rich:
            self.console.rule(f"[bold blue]  {title}  ", style="blue")
        else:
            print(f"\n{C.BLUE}{C.BOLD}{'─'*6} {title} {'─'*(60-len(title))}{C.RESET}")

    def success(self, msg: str):
        if self.use_rich:
            self.console.print(f"[success]✔ {msg}[/success]")
        else:
            print(f"{C.GREEN}✔ {msg}{C.RESET}")

    def info(self, msg: str):
        if self.use_rich:
            self.console.print(f"[info]ℹ {msg}[/info]")
        else:
            print(f"{C.CYAN}ℹ {msg}{C.RESET}")

    def warn(self, msg: str):
        if self.use_rich:
            self.console.print(f"[warning]⚠ {msg}[/warning]")
        else:
            print(f"{C.YELLOW}⚠ {msg}{C.RESET}")

    def error(self, msg: str):
        if self.use_rich:
            self.console.print(f"[error]✘ {msg}[/error]")
        else:
            print(f"{C.RED}✘ {msg}{C.RESET}")

    def finding(self, f: Finding):
        col = self._severity_color(f.severity)
        if self.use_rich:
            sty = self._rich_severity_style(f.severity)
            panel = Panel(
                f"[dim]{f.description}[/dim]\n\n"
                + (f"[yellow]Evidence:[/yellow] {f.evidence}\n" if f.evidence else "")
                + (f"[green]Suggestion:[/green] {f.suggestion}" if f.suggestion else ""),
                title=f"[{sty}][{f.severity.value}][/{sty}] {f.title}",
                subtitle=f"[dim]{f.module} · {f.timestamp[:19]}[/dim]",
                border_style=sty,
            )
            self.console.print(panel)
        else:
            print(f"\n{col}[{f.severity.value}] {f.title}{C.RESET}")
            print(f"  {C.DIM}Module: {f.module} | {f.timestamp[:19]}{C.RESET}")
            print(f"  {f.description}")
            if f.evidence:
                print(f"  {C.YELLOW}Evidence:{C.RESET} {f.evidence}")
            if f.suggestion:
                print(f"  {C.GREEN}Suggestion:{C.RESET} {f.suggestion}")

    def findings_table(self, findings: List[Finding]):
        if not findings:
            self.success("No findings to display.")
            return
        if self.use_rich:
            table = Table(
                title="Scan Findings",
                box=box.ROUNDED,
                show_lines=True,
                header_style="bold blue",
            )
            table.add_column("#",          style="dim",     width=4)
            table.add_column("Severity",   width=10)
            table.add_column("Module",     style="cyan",    width=12)
            table.add_column("Title",      style="bold",    width=30)
            table.add_column("Description",                 width=40)
            for i, f in enumerate(findings, 1):
                sty = self._rich_severity_style(f.severity)
                table.add_row(
                    str(i),
                    f"[{sty}]{f.severity.value}[/{sty}]",
                    f.module,
                    f.title,
                    f.description[:80] + ("…" if len(f.description) > 80 else ""),
                )
            self.console.print(table)
        else:
            w = [4, 10, 12, 30, 40]
            header = f"{'#':<{w[0]}} {'SEV':<{w[1]}} {'MODULE':<{w[2]}} {'TITLE':<{w[3]}} {'DESCRIPTION'}"
            print(f"\n{C.BOLD}{header}{C.RESET}")
            print("─" * 100)
            for i, f in enumerate(findings, 1):
                col = self._severity_color(f.severity)
                desc = f.description[:40] + ("…" if len(f.description) > 40 else "")
                print(f"{str(i):<{w[0]}} {col}{f.severity.value:<{w[1]}}{C.RESET} {f.module:<{w[2]}} {f.title:<{w[3]}} {desc}")

    def summary_panel(self, result: ScanResult):
        counts = result.summary()
        if self.use_rich:
            table = Table(box=box.SIMPLE, show_header=False)
            table.add_column("Metric", style="bold")
            table.add_column("Value",  style="cyan")
            table.add_row("Scan ID",   result.scan_id)
            table.add_row("Host",      result.hostname)
            table.add_row("Duration",  f"{result.duration:.2f}s")
            table.add_row("Modules",   ", ".join(result.modules))
            table.add_row("Findings",  str(len(result.findings)))
            for sev, count in counts.items():
                sty = self._rich_severity_style(SeverityLevel(sev))
                table.add_row(sev, f"[{sty}]{count}[/{sty}]")
            self.console.print(Panel(table, title="[bold blue]Scan Summary", border_style="blue"))
        else:
            print(f"\n{C.BOLD}{C.BLUE}═══ Scan Summary ═══{C.RESET}")
            print(f"  Scan ID  : {result.scan_id}")
            print(f"  Host     : {result.hostname}")
            print(f"  Duration : {result.duration:.2f}s")
            print(f"  Modules  : {', '.join(result.modules)}")
            print(f"  Findings : {len(result.findings)}")
            for sev, count in counts.items():
                col = self._severity_color(SeverityLevel(sev))
                print(f"  {col}{sev:<12}{C.RESET}: {count}")

    def kv(self, key: str, value: str):
        if self.use_rich:
            self.console.print(f"  [bold]{key}:[/bold] [cyan]{value}[/cyan]")
        else:
            print(f"  {C.BOLD}{key}:{C.RESET} {C.CYAN}{value}{C.RESET}")

    def spinner(self, text: str):
        if self.use_rich:
            return self.console.status(f"[cyan]{text}[/cyan]", spinner="dots")
        else:
            @contextmanager
            def _dummy():
                print(f"{C.CYAN}⟳ {text}…{C.RESET}")
                yield
            return _dummy()
