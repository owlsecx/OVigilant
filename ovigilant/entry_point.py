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

from .deps import sys
from .cli import build_parser, run_self_test
from .cli_helpers import cmd_sysinfo, print_help, print_module_list, print_version
from .display import DisplayEngine
from .engine import Scanner
from .enums import OutputFormat
from .helpers import is_root
from .logger import setup_logger
from .output import OutputManager

# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    parser  = build_parser()
    args, _ = parser.parse_known_args()

    if getattr(args, 'self_test', False):
        raise SystemExit(run_self_test())

    display = DisplayEngine(no_color=getattr(args, "no_color", False))
    display.print_banner()

    if getattr(args, "help", False) or not args.command or args.command == "help":
        print_help(display)
        sys.exit(0)

    logger = setup_logger(
        verbose=getattr(args, "verbose", False),
        log_file=getattr(args, "log_file", None),
    )

    if args.command == "version":
        print_version(display)

    elif args.command == "list-modules":
        print_module_list(display)

    elif args.command == "sysinfo":
        cmd_sysinfo(display, logger)

    elif args.command == "scan":
        scanner = Scanner(
            modules=args.modules,
            display=display,
            logger=logger,
            severity_filter=args.severity,
        )
        display.info(f"Starting scan — modules: {', '.join(args.modules)}")
        if not is_root():
            display.warn("Not running as root. Some checks may be limited.")

        result = scanner.run()

        display.section("Findings Summary")
        display.findings_table(result.findings)
        display.summary_panel(result)

        if not args.no_save:
            out_mgr = OutputManager(display)
            if args.output:
                out_mgr.save(result, args.output, OutputFormat(args.format))
            else:
                path, fmt = out_mgr.prompt_output_choice(result.scan_id)
                if path and fmt:
                    out_mgr.save(result, path, fmt)

    else:
        display.error(f"Unknown command: '{args.command}'")
        print_help(display)
        sys.exit(1)
