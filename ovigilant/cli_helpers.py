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

from .deps import PSUTIL_AVAILABLE, Panel, RICH_AVAILABLE, Table, box, logging, platform, sys
from .constants import AUTHOR, BUILD_DATE, CODENAME, GITHUB, LICENSE, VERSION
from .display import DisplayEngine
from .enums import OutputFormat, SeverityLevel
from .modules_network import NetworkModule
from .modules_system import SystemModule
from .registry import MODULE_MAP
from .ui import C

# ─── CLI Helpers ──────────────────────────────────────────────────────────────
def cmd_sysinfo(display: DisplayEngine, logger: logging.Logger):
    display.section("System Information")
    for k, v in SystemModule(logger).get_info().items():
        display.kv(k, v)
    display.section("Network Information")
    for k, v in NetworkModule(logger).get_info().items():
        display.kv(k, v)

def print_module_list(display: DisplayEngine):
    display.section("Available Scan Modules")
    descriptions = {
        "system":    "OS info, memory, disk, CPU, kernel, package updates",
        "network":   "Interfaces, routes, DNS, IP forwarding, ARP table",
        "ports":     "Listening ports and dangerous service exposure",
        "users":     "UID-0 accounts, empty passwords, sudo config, shells",
        "processes": "Top CPU/RAM consumers, zombies, suspicious processes",
        "services":  "Failed and enabled systemd services",
        "files":     "SUID/SGID bits, world-writable files, /tmp executables",
        "logs":      "Auth failures, kernel errors, syslog anomalies",
        "firewall":  "UFW, iptables, nftables configuration",
        "cron":      "User crontabs, system cron directories",
        "security":  "SELinux/AppArmor, ASLR, SSH config, core dumps, umask",
    }
    if RICH_AVAILABLE and not display.no_color:
        table = Table(box=box.ROUNDED, header_style="bold blue", show_lines=True)
        table.add_column("Module",      style="bold cyan", width=14)
        table.add_column("Description", style="white")
        for name, desc in descriptions.items():
            table.add_row(name, desc)
        display.console.print(table)
    else:
        print(f"\n{'Module':<16} Description\n{'─'*72}")
        for name, desc in descriptions.items():
            print(f"{C.CYAN}{name:<16}{C.RESET} {desc}")

def print_version(display: DisplayEngine):
    info = (
        f"OVigilant v{VERSION} \"{CODENAME}\"\n"
        f"Author   : {AUTHOR}\n"
        f"Build    : {BUILD_DATE}\n"
        f"License  : {LICENSE}\n"
        f"Homepage : {GITHUB}\n"
        f"Python   : {sys.version.split()[0]}\n"
        f"Platform : {platform.platform()}\n"
        f"Rich     : {'installed' if RICH_AVAILABLE else 'not installed'}\n"
        f"psutil   : {'installed' if PSUTIL_AVAILABLE else 'not installed'}"
    )
    if RICH_AVAILABLE and not display.no_color:
        display.console.print(Panel(info, title="[bold blue]Version", border_style="blue"))
    else:
        print(f"\n{info}")

def print_help(display: DisplayEngine):
    mods = ", ".join(MODULE_MAP.keys())
    fmts = ", ".join(f.value for f in OutputFormat)
    sevs = ", ".join(s.value for s in SeverityLevel)
    help_text = f"""
{C.CYAN}{C.BOLD}OVigilant v{VERSION} "{CODENAME}"{C.RESET}
{C.DIM}Advanced System Monitoring & Security Audit Tool for Debian Linux{C.RESET}

{C.BOLD}USAGE:{C.RESET}
  ovigilant [OPTIONS] COMMAND [ARGS]

{C.BOLD}COMMANDS:{C.RESET}
  {C.GREEN}scan{C.RESET}           Run security audit modules against the system
  {C.GREEN}sysinfo{C.RESET}        Display quick system & network information
  {C.GREEN}list-modules{C.RESET}   List all available scan modules with descriptions
  {C.GREEN}version{C.RESET}        Show version and dependency information
  {C.GREEN}help{C.RESET}           Show this help screen

{C.BOLD}SCAN OPTIONS:{C.RESET}
  {C.CYAN}-m, --modules{C.RESET}  MODULE [MODULE ...]
                 One or more modules to run (default: all)
  {C.CYAN}-s, --severity{C.RESET} LEVEL
                 Filter output to only show this severity level
  {C.CYAN}-o, --output{C.RESET}   PATH
                 Auto-save results to PATH (skips interactive prompt)
  {C.CYAN}-f, --format{C.RESET}   FORMAT
                 Output format when -o is used (default: json)
  {C.CYAN}    --no-save{C.RESET}  Skip the save-results prompt entirely

{C.BOLD}GLOBAL FLAGS:{C.RESET}
  {C.CYAN}-v, --verbose{C.RESET}    Enable verbose/debug logging
  {C.CYAN}    --no-color{C.RESET}   Disable colour output (plain text mode)
  {C.CYAN}    --log-file{C.RESET}   FILE   Write log output to FILE
  {C.CYAN}-h, --help{C.RESET}       Show this help screen

{C.BOLD}MODULES:{C.RESET}
  {mods}
  all  (runs every module above)

{C.BOLD}OUTPUT FORMATS:{C.RESET}
  {fmts}

{C.BOLD}SEVERITY LEVELS:{C.RESET} (lowest → highest)
  {sevs}

{C.BOLD}EXAMPLES:{C.RESET}
  {C.CYAN}# Full scan, interactive save prompt{C.RESET}
  sudo ovigilant scan

  {C.CYAN}# Scan network and firewall only{C.RESET}
  sudo ovigilant scan -m network firewall

  {C.CYAN}# Scan and auto-save as HTML report{C.RESET}
  sudo ovigilant scan -o /tmp/report.html -f html

  {C.CYAN}# Show only HIGH and CRITICAL findings{C.RESET}
  sudo ovigilant scan -s HIGH

  {C.CYAN}# Quick system information dump{C.RESET}
  ovigilant sysinfo

  {C.CYAN}# Verbose scan with persistent log{C.RESET}
  sudo ovigilant -v --log-file /var/log/ovigilant.log scan

  {C.CYAN}# List all modules{C.RESET}
  ovigilant list-modules

{C.DIM}Tip: Install Rich & psutil for a richer experience:{C.RESET}
  pip install rich psutil

{C.DIM}OVigilant {VERSION} · {GITHUB} · {LICENSE}{C.RESET}
"""
    if RICH_AVAILABLE and not display.no_color:
        display.console.print(help_text)
    else:
        print(help_text)
