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

from .deps import Optional, Panel, Path, RICH_AVAILABLE, Tuple, csv, json, os
from .constants import CODENAME, GITHUB, VERSION
from .display import DisplayEngine
from .enums import OutputFormat
from .helpers import is_root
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

        try:
            choice = input("\nEnter choice [1-5]: ").strip()
        except EOFError:
            print()
            choice = "5"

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
            try:
                f = input("Format [1-5, default=1]: ").strip() or "1"
            except EOFError:
                print()
                f = "1"
            return fmt_map.get(f, OutputFormat.JSON)

        def auto_filename(directory: str, fmt: OutputFormat) -> str:
            os.makedirs(directory, exist_ok=True)
            name = f"ovigilant_{scan_id}.{fmt.value}"
            return os.path.join(directory, name)

        if choice == "1":
            fmt  = pick_format()
            try:
                path = input(f"Enter full file path (e.g. /home/user/report.{fmt.value}): ").strip()
            except EOFError:
                print()
                path = ""
            if not path:
                self.display.warn("No path entered. Results will not be saved.")
                return None, None
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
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

    def save(self, result: ScanResult, path: str, fmt: OutputFormat):
        try:
            {
                OutputFormat.JSON: self._save_json,
                OutputFormat.HTML: self._save_html,
                OutputFormat.CSV:  self._save_csv,
                OutputFormat.XML:  self._save_xml,
                OutputFormat.TEXT: self._save_text,
            }[fmt](result, path)
            self.display.success(f"Results saved → {path}")
        except PermissionError:
            self.display.error(f"Permission denied: {path}")
        except Exception as e:
            self.display.error(f"Failed to save results: {e}")

    def _save_json(self, result: ScanResult, path: str):
        data = {
            "scan_id":  result.scan_id,  "hostname": result.hostname,
            "start":    result.start_time,"end":      result.end_time,
            "duration": result.duration,  "modules":  result.modules,
            "summary":  result.summary(), "stats":    result.stats,
            "findings": [f.to_dict() for f in result.findings],
        }
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(data, fp, indent=2, ensure_ascii=False)

    def _save_csv(self, result: ScanResult, path: str):
        with open(path, "w", newline="", encoding="utf-8") as fp:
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
        lines += ["  </findings>", "</scan>"]
        with open(path, "w", encoding="utf-8") as fp:
            fp.write("\n".join(lines))

    def _save_text(self, result: ScanResult, path: str):
        counts = result.summary()
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(f"OVigilant v{VERSION} — Scan Report\n{'='*72}\n")
            fp.write(f"Scan ID  : {result.scan_id}\n")
            fp.write(f"Host     : {result.hostname}\n")
            fp.write(f"Duration : {result.duration:.2f}s\n")
            fp.write(f"Modules  : {', '.join(result.modules)}\n")
            fp.write(f"Findings : {len(result.findings)}\n")
            for sev, cnt in counts.items():
                fp.write(f"  {sev:<12}: {cnt}\n")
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
        counts  = result.summary()
        sev_clr = {
            "INFO":"#17a2b8","LOW":"#28a745",
            "MEDIUM":"#ffc107","HIGH":"#dc3545","CRITICAL":"#6f42c1",
        }
        rows = ""
        for i, f in enumerate(result.findings, 1):
            clr   = sev_clr.get(f.severity.value, "#999")
            rows += (
                f"<tr><td>{i}</td>"
                f'<td><span class="badge" style="background:{clr}">{f.severity.value}</span></td>'
                f"<td>{f.module}</td>"
                f"<td><strong>{f.title}</strong><br><small>{f.description}</small></td>"
                f"<td>{f.evidence}</td><td>{f.suggestion}</td>"
                f"<td><small>{f.timestamp[:19]}</small></td></tr>"
            )
        stat_cards = "".join(
            f'<div class="stat-card" style="border-left:4px solid {sev_clr.get(sev,"#999")}">'
            f'<div class="stat-num" style="color:{sev_clr.get(sev,"#999")}">{cnt}</div>'
            f'<div class="stat-lbl">{sev}</div></div>'
            for sev, cnt in counts.items()
        )
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OVigilant Report — {result.scan_id}</title>
<style>
  :root{{--bg:#0d1117;--surface:#161b22;--border:#30363d;--text:#e6edf3;--dim:#8b949e}}
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);padding:2rem}}
  h1{{font-size:1.8rem;color:#58a6ff;margin-bottom:.25rem}}
  h2{{font-size:1.1rem;color:var(--dim);margin-bottom:1.5rem;font-weight:400}}
  .meta{{display:flex;flex-wrap:wrap;gap:1rem;margin-bottom:2rem}}
  .meta-item{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:.6rem 1.2rem}}
  .meta-item span{{display:block;font-size:.75rem;color:var(--dim)}}
  .stats{{display:flex;flex-wrap:wrap;gap:1rem;margin-bottom:2rem}}
  .stat-card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem 1.4rem;min-width:110px}}
  .stat-num{{font-size:2rem;font-weight:700}}
  .stat-lbl{{font-size:.8rem;color:var(--dim);text-transform:uppercase;letter-spacing:.05em}}
  table{{width:100%;border-collapse:collapse;background:var(--surface);border-radius:10px;overflow:hidden}}
  th{{background:#21262d;padding:.7rem 1rem;text-align:left;font-size:.85rem;color:var(--dim);text-transform:uppercase}}
  td{{padding:.7rem 1rem;border-top:1px solid var(--border);font-size:.9rem;vertical-align:top}}
  tr:hover td{{background:#1c2128}}
  .badge{{display:inline-block;padding:.2rem .6rem;border-radius:4px;font-size:.75rem;font-weight:700;color:#fff}}
  footer{{margin-top:2rem;color:var(--dim);font-size:.8rem;text-align:center}}
</style>
</head>
<body>
<h1>🛡 OVigilant Security Report</h1>
<h2>v{VERSION} "{CODENAME}" — {result.hostname} — {result.start_time[:10]}</h2>
<div class="meta">
  <div class="meta-item"><span>Scan ID</span><strong>{result.scan_id}</strong></div>
  <div class="meta-item"><span>Hostname</span><strong>{result.hostname}</strong></div>
  <div class="meta-item"><span>Duration</span><strong>{result.duration:.2f}s</strong></div>
  <div class="meta-item"><span>Modules</span><strong>{', '.join(result.modules)}</strong></div>
  <div class="meta-item"><span>Total Findings</span><strong>{len(result.findings)}</strong></div>
</div>
<div class="stats">{stat_cards}</div>
<table>
<thead><tr><th>#</th><th>Severity</th><th>Module</th><th>Finding</th>
<th>Evidence</th><th>Suggestion</th><th>Time</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<footer>Generated by OVigilant v{VERSION} on {result.end_time[:19]} · {GITHUB}</footer>
</body></html>"""
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(html)
