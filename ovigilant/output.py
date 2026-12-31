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
║                         Version 2.0.0  |  Debian Linux                      ║
║                    Developed for OS Integration Suite                        ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from .deps import Optional, Panel, Path, RICH_AVAILABLE, Tuple, csv, json, os
from .compare import comparison_lines
from .constants import AUTHOR, VERSION, WEBSITE
from .display import DisplayEngine
from .enums import LEVELS, OutputFormat
from .helpers import is_root
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .models import ScanResult
from .ui import C

# ─── Output Manager ──────────────────────────────────────────────────────────
class OutputManager:
    """Handles saving scan results to user-chosen formats and paths."""

    def __init__(self, display: DisplayEngine):
        self.display = display

    def prompt_output_choice(self, scan_id: str) -> Tuple[Optional[str], Optional[OutputFormat]]:
        if RICH_AVAILABLE and not self.display.no_color:
            self.display.console.print(
                Panel(
                    "[bold white]Where would you like to save the scan results?[/bold white]\n\n"
                    "  [cyan]1)[/cyan] Custom path & format  (you choose everything)\n"
                    "  [cyan]2)[/cyan] Current directory     (auto-named)\n"
                    "  [cyan]3)[/cyan] Home directory        (auto-named)\n"
                    "  [cyan]4)[/cyan] /var/log/ovigilant/   (system log dir)\n"
                    "  [cyan]5)[/cyan] Skip — do not save",
                    title="[bold blue]💾 Save Results",
                    border_style="blue",
                )
            )
        else:
            print(f"\n{C.BOLD}{C.BLUE}💾 Save Results{C.RESET}")
            print("  1) Custom path & format")
            print("  2) Current directory (auto-named)")
            print("  3) Home directory    (auto-named)")
            print("  4) /var/log/ovigilant/ (system log dir)")
            print("  5) Skip — do not save")

        choice = input("\nEnter choice [1-5]: ").strip()

        def pick_format() -> OutputFormat:
            if RICH_AVAILABLE and not self.display.no_color:
                self.display.console.print(
                    "\n[bold]Select output format:[/bold]\n"
                    "  [cyan]1)[/cyan] JSON  (structured, machine-readable)\n"
                    "  [cyan]2)[/cyan] HTML  (rich visual report)\n"
                    "  [cyan]3)[/cyan] CSV   (spreadsheet-friendly)\n"
                    "  [cyan]4)[/cyan] XML   (enterprise/SIEM compatible)\n"
                    "  [cyan]5)[/cyan] TEXT  (plain human-readable)"
                )
            else:
                print("\nSelect output format:")
                print("  1) JSON   2) HTML   3) CSV   4) XML   5) TEXT")
            fmt_map = {
                "1": OutputFormat.JSON, "2": OutputFormat.HTML,
                "3": OutputFormat.CSV,  "4": OutputFormat.XML,
                "5": OutputFormat.TEXT,
            }
            f = input("Format [1-5, default=1]: ").strip() or "1"
            return fmt_map.get(f, OutputFormat.JSON)

        def auto_filename(directory: str, fmt: OutputFormat) -> str:
            name = f"ovigilant_{scan_id}.{fmt.value}"
            return os.path.join(directory, name)

        if choice == "1":
            fmt  = pick_format()
            path = os.path.expanduser(input(f"Enter full file path (e.g. /home/user/report.{fmt.value}): ").strip())
            if not path:
                self.display.warn("No path entered. Results will not be saved.")
                return None, None
            return path, fmt
        elif choice == "2":
            fmt  = pick_format()
            return auto_filename(os.getcwd(), fmt), fmt
        elif choice == "3":
            fmt  = pick_format()
            return auto_filename(str(Path.home()), fmt), fmt
        elif choice == "4":
            fmt     = pick_format()
            log_dir = "/var/log/ovigilant"
            if not os.access("/var/log", os.W_OK) and not is_root():
                self.display.warn("/var/log requires root. Falling back to ~/ovigilant_logs/")
                log_dir = str(Path.home() / "ovigilant_logs")
            return auto_filename(log_dir, fmt), fmt
        else:
            self.display.info("Results will not be saved to disk.")
            return None, None

    def save(self, result: ScanResult, path: str, fmt: OutputFormat) -> bool:
        """False if it could not be written."""
        writers = {
            OutputFormat.JSON: self._save_json,
            OutputFormat.HTML: self._save_html,
            OutputFormat.CSV:  self._save_csv,
            OutputFormat.XML:  self._save_xml,
            OutputFormat.TEXT: self._save_text,
        }
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            writers[fmt](result, path)
        except OSError as e:
            self.display.error(f"Results not saved: {e}")
            return False
        self.display.success(f"Results saved → {path}")
        return True

    def _save_json(self, result: ScanResult, path: str):
        with open(path, "w", encoding="utf-8", errors="replace") as fp:
            json.dump(result.to_dict(), fp, indent=2, ensure_ascii=False)

    def _save_csv(self, result: ScanResult, path: str):
        with open(path, "w", newline="", encoding="utf-8", errors="replace") as fp:
            writer = csv.DictWriter(fp, fieldnames=[
                "timestamp","module","severity","title","description","evidence","suggestion"
            ])
            writer.writeheader()
            for f in result.findings:
                writer.writerow({
                    "timestamp":   f.timestamp,    "module":      f.module,
                    "severity":    f.severity.value,"title":       f.title,
                    "description": f.description,  "evidence":    f.evidence,
                    "suggestion":  f.suggestion,
                })

    def _save_xml(self, result: ScanResult, path: str):
        def esc(s):
            # XML allows no control characters, however they are written
            s = "".join(c if c in "\t\n" or " " <= c < "\ud800" or c > "\udfff" and c not in "\ufffe\uffff" else "?" for c in s)
            return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<scan id="{esc(result.scan_id)}" host="{esc(result.hostname)}"'
            f' start="{esc(result.start_time)}" duration="{result.duration:.2f}">',
            "  <findings>",
        ]
        for f in result.findings:
            lines += [
                f'    <finding severity="{esc(f.severity.value)}" module="{esc(f.module)}">',
                f'      <title>{esc(f.title)}</title>',
                f'      <description>{esc(f.description)}</description>',
                f'      <evidence>{esc(f.evidence)}</evidence>',
                f'      <suggestion>{esc(f.suggestion)}</suggestion>',
                f'      <timestamp>{esc(f.timestamp)}</timestamp>',
                "    </finding>",
            ]
        lines += ["  </findings>"] + [f"  <not_checked>{esc(x)}</not_checked>" for x in result.not_checked]
        lines += [f'  <accepted reason="{esc(a["reason"])}" severity="{a["severity"]}" module="{a["module"]}">{esc(a["title"])}</accepted>' for a in result.accepted] + ["</scan>"]
        with open(path, "w", encoding="utf-8", errors="replace") as fp:
            fp.write("\n".join(lines))

    def _save_text(self, result: ScanResult, path: str):
        counts = result.summary()
        with open(path, "w", encoding="utf-8", errors="replace") as fp:
            fp.write(f"OVigilant v{VERSION} — Scan Report\n{'='*72}\n")
            fp.write(f"Scan ID  : {result.scan_id}\n")
            fp.write(f"Host     : {result.hostname}\n")
            fp.write(f"Duration : {result.duration:.2f}s\n")
            fp.write(f"Modules  : {', '.join(result.modules)}\n")
            fp.write(f"Findings : {len(result.findings)}\n")
            for sev, cnt in counts.items():
                fp.write(f"  {sev:<12}: {cnt}\n")
            for line in result.not_checked:
                fp.write(f"Not checked: {line}\n")
            for a in result.accepted:
                fp.write(f"Accepted: [{a['severity']}] {a['title']} ({a['reason']})\n")
            if result.comparison:
                fp.write("\nCompared with the scan of " + result.comparison["old"] + "\n" + "\n".join(comparison_lines(result.comparison)) + "\n")
            fp.write("\n" + "─"*72 + "\n\n")
            for i, f in enumerate(result.findings, 1):
                fp.write(f"[{i}] [{f.severity.value}] {f.title}\n")
                fp.write(f"    Module     : {f.module}\n")
                fp.write(f"    Timestamp  : {f.timestamp}\n")
                fp.write(f"    Description: {f.description}\n")
                if f.evidence:   fp.write(f"    Evidence   : {f.evidence}\n")
                if f.suggestion: fp.write(f"    Suggestion : {f.suggestion}\n")
                fp.write("\n")

    def _save_html(self, result: ScanResult, path: str):
        """Self-contained page; every text is escaped."""
        order = {name: n for n, name in enumerate(reversed(LEVELS))}
        body  = html_tiles([(sev, n, "") for sev, n in reversed(list(result.summary().items()))] + [("Accepted", len(result.accepted), "")])
        if result.not_checked:
            body += "<h2>Not checked</h2>" + html_table(["What"], [[x] for x in result.not_checked])
        if result.comparison:
            body += f"<h2>Compared with the scan of {html_text(result.comparison['old'][:19])}</h2>" + html_table(["Difference"], [[x] for x in comparison_lines(result.comparison)])
        body += "<h2>Findings</h2>" + html_search("Filter by module, title or evidence…") + html_table(
            ["Severity", "Module", "Finding", "Description", "Evidence", "Suggestion"],
            [[(html_chip(f.severity.value, f.severity.value.lower()), ""), f.module, f.title, f.description, (f"<pre>{html_text(f.evidence)}</pre>" if f.evidence else "", ""), f.suggestion]
             for f in sorted(result.findings, key=lambda f: order[f.severity.value])], True)
        if result.accepted:
            body += "<h2>Accepted</h2>" + html_table(["Severity", "Module", "Finding", "Reason"], [[a["severity"], a["module"], a["title"], a["reason"]] for a in result.accepted])
        page = html_page("OVigilant", VERSION, f"{AUTHOR} · {WEBSITE}", "System audit",
                         [("Host", result.hostname), ("Time", result.start_time[:19].replace("T", " ")), ("Duration", f"{result.duration:.1f} s"), ("Modules", ", ".join(result.modules))], body)
        with open(path, "w", encoding="utf-8", errors="replace") as fp:
            fp.write(page)

def html_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
