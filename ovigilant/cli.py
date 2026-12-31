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

from .deps import argparse, logging, os, tempfile
from .constants import VERSION
from .display import DisplayEngine
from .enums import LEVELS, OutputFormat
from .models import ScanResult
from .modules_firewall import iptables_filters_input, nftables_filters_input
from .modules_ports import PortsModule
from .modules_security import sshd_settings
from .output import OutputManager
from .registry import MODULE_MAP

# ─── Argument Parser ──────────────────────────────────────────────────────────

def run_self_test() -> int:
    """Gives the checks input with a known answer; asks nothing of this system."""
    display = DisplayEngine(no_color=False)
    display.print_banner()
    print("  OVigilant Self-Test  (samples with a known answer)")
    print()
    results = []

    def check(name, good):
        results.append(bool(good))
        print(f"  [{'+' if good else 'X'}]  {name}")

    ports = PortsModule(logging.getLogger("ovigilant-selftest"))
    ports.judge("tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:*\ntcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:*\nudp UNCONN 0 0 [::]:53 [::]:*")
    levels = {f.key: f.severity.value for f in ports.findings}
    check("an open telnet port is HIGH", levels.get("Port tcp 23") == "HIGH")
    check("a port only for this machine is INFO", levels.get("Port tcp 631") == "INFO")
    check("UDP and IPv6 are read", levels.get("Port udp 53") == "MEDIUM")
    check("iptables that accepts all does not filter", not iptables_filters_input("-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n"))
    check("iptables with a drop rule in a chain filters", iptables_filters_input("-P INPUT ACCEPT\n-A INPUT -j F\n-A F -p tcp -j DROP\n"))
    check("nftables with policy drop filters", nftables_filters_input("table inet f {\n chain in {\n  type filter hook input priority 0; policy drop;\n }\n}"))
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "sshd_config")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#PermitRootLogin no\nPermitRootLogin yes\nPermitRootLogin no\nMatch User x\nX11Forwarding yes\n")
        used = sshd_settings(path)
        check("sshd: the first value counts, Match blocks do not", used == {"permitrootlogin": "yes"})
        result = ScanResult("test", "<host>", "2026-01-01T00:00:00", findings=ports.findings)
        page   = os.path.join(folder, "r.html")
        OutputManager(display)._save_html(result, page)
        with open(page, encoding="utf-8") as fh:
            text = fh.read()
        check("the HTML report escapes text", "&lt;host&gt;" in text and "<host>" not in text)
    print()
    if all(results):
        print(f"  [+]  all {len(results)} checks passed")
        return 0
    print(f"  [X]  {results.count(False)} of {len(results)} checks failed")
    return 1

def _level(text: str) -> str:
    if text.upper() not in LEVELS:
        raise argparse.ArgumentTypeError(f"{text} is none of {', '.join(LEVELS)}")
    return text.upper()

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="OVigilant",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # scan
    scan_p = sub.add_parser("scan", add_help=False)
    scan_p.add_argument("-m","--modules", nargs="+",
                        choices=list(MODULE_MAP.keys())+["all"],
                        default=["all"], metavar="MODULE")
    scan_p.add_argument("-s","--severity",
                        type=_level, default="INFO", metavar="LEVEL")
    scan_p.add_argument("-o","--output",  metavar="PATH")
    scan_p.add_argument("-f","--format",
                        choices=[f.value for f in OutputFormat],
                        default=None, metavar="FORMAT")
    scan_p.add_argument("--no-save",  action="store_true")
    scan_p.add_argument("--baseline", metavar="FILE")
    scan_p.add_argument("--accept",   metavar="FILE")
    cmp_p = sub.add_parser("compare", add_help=False)
    cmp_p.add_argument("old", metavar="OLD.json")
    cmp_p.add_argument("new", metavar="NEW.json")

    sub.add_parser("sysinfo",      add_help=False)
    sub.add_parser("list-modules", add_help=False)
    sub.add_parser("version",      add_help=False)
    sub.add_parser("help",         add_help=False)

    parser.add_argument("-v","--verbose",  action="store_true")
    parser.add_argument("--no-color",      action="store_true")
    parser.add_argument("--log-file",      metavar="FILE")
    parser.add_argument("-h","--help",     action="store_true")
    parser.add_argument("--version",       action="version", version=f"OVigilant {VERSION}")
    parser.add_argument("--self-test", dest="self_test", action="store_true",
                        help="Try the checks on samples with a known answer")

    for p in sub.choices.values():
        p.add_argument("-v","--verbose",  action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--no-color",      action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--log-file",      metavar="FILE",      default=argparse.SUPPRESS)
        p.add_argument("-h","--help",     action="store_true", default=argparse.SUPPRESS)
    return parser
