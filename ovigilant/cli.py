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

from .deps import argparse
from .constants import VERSION
from .display import DisplayEngine
from .enums import OutputFormat, SeverityLevel
from .modules_system import SystemModule
from .registry import MODULE_MAP

# ─── Argument Parser ──────────────────────────────────────────────────────────

def run_self_test() -> int:
    """Offline sandboxed self-test — module registry only, no privileged scans."""
    display = DisplayEngine(no_color=False)
    display.print_banner()
    print("  OVigilant Self-Test  (offline / sandboxed)")
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [+]  {name}")
        else:
            failed += 1
            print(f"  [X]  {name}")

    check("MODULE_MAP non-empty", len(MODULE_MAP) >= 5)
    check("system module registered", "system" in MODULE_MAP)
    check("network module registered", "network" in MODULE_MAP)
    check("VERSION set", bool(VERSION))
    # Instantiate one module without running privileged probes
    try:
        import logging
        lg = logging.getLogger("ovigilant-selftest")
        mod = SystemModule(lg)
        check("SystemModule instantiates", mod is not None)
    except Exception as e:
        check(f"SystemModule instantiates ({e})", False)
    print()
    if failed == 0:
        print(f"  [+]  ALL {passed} CHECKS PASSED — auditor healthy.")
        return 0
    print(f"  [X]  {failed} FAILED, {passed} passed.")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ovigilant",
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
                        choices=[s.value for s in SeverityLevel],
                        default=None, metavar="LEVEL")
    scan_p.add_argument("-o","--output",  metavar="PATH")
    scan_p.add_argument("-f","--format",
                        choices=[f.value for f in OutputFormat],
                        default="json", metavar="FORMAT")
    scan_p.add_argument("--no-save",  action="store_true")

    sub.add_parser("sysinfo",      add_help=False)
    sub.add_parser("list-modules", add_help=False)
    sub.add_parser("version",      add_help=False)
    sub.add_parser("help",         add_help=False)

    parser.add_argument("-v","--verbose",  action="store_true")
    parser.add_argument("--no-color",      action="store_true")
    parser.add_argument("--log-file",      metavar="FILE")
    parser.add_argument("-h","--help",     action="store_true")
    parser.add_argument("--self-test", dest="self_test", action="store_true",
                        help="Offline sandboxed self-test")

    return parser
