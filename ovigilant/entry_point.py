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

from .deps import logging, os, sys
from .cli import build_parser, run_self_test
from .cli_helpers import cmd_sysinfo, print_help, print_module_list, print_version
from .compare import compare_reports, comparison_lines, load_accepted, read_report
from .display import DisplayEngine
from .engine import Scanner
from .enums import LEVELS, OutputFormat
from .helpers import is_root
from .interrupt import single_interrupt
from .logger import setup_logger
from .output import OutputManager

# ─── Main ──
def main():
    single_interrupt()
    try:
        sys.exit(_main())
    except EOFError:
        print("\n\n  Not saved.\n")
    except KeyboardInterrupt:
        print("\n\n  Interrupted.\n", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "OVigilant sysinfo | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

def _main() -> int:
    parser = build_parser()
    args   = parser.parse_args()
    if args.self_test:
        return run_self_test()

    display = DisplayEngine(no_color=args.no_color)
    if args.command == "compare":
        try:
            lines = comparison_lines(compare_reports(read_report(args.old), read_report(args.new)))
        except (OSError, ValueError) as e:
            display.error(f"Not compared: {e}")
            return 1
        display.lines("Differences", lines)
        return 0

    display.print_banner()
    if args.help or not args.command or args.command == "help":
        print_help(display)
        return 0
    try:
        logger = setup_logger(verbose=args.verbose, log_file=args.log_file)
    except OSError as e:
        display.error(f"--log-file: {e}")
        return 1

    if args.command == "version":
        print_version(display)
    elif args.command == "list-modules":
        print_module_list(display)
    elif args.command == "sysinfo":
        cmd_sysinfo(display, logger)
    else:
        return _scan(args, display, logger)
    return 0

def _scan(args, display: DisplayEngine, logger: logging.Logger) -> int:
    ending = os.path.splitext(args.output or "")[1].lower().lstrip(".")
    fmt    = args.format or {"txt": "text", "htm": "html"}.get(ending, ending)
    fmt    = OutputFormat(fmt if fmt in [f.value for f in OutputFormat] else "json")
    try:
        accepted = load_accepted(args.accept) if args.accept else []
        baseline = read_report(args.baseline) if args.baseline else None
    except (OSError, ValueError) as e:
        display.error(f"{args.accept if not args.baseline else 'accepted list or baseline'}: {e}")
        return 1

    display.info(f"Starting scan — modules: {', '.join(args.modules)}")
    if not is_root():
        display.warn("Not running as root: what needs root is listed as not checked.")
    logger.info("scan started: %s", ", ".join(args.modules))
    result = Scanner(modules=args.modules, display=display, logger=logger, accepted=accepted).run()
    if baseline:
        result.comparison = compare_reports(baseline, result.to_dict())
    logger.info("scan finished: %s", result.summary())

    # the filter is for the screen; a saved report holds everything
    shown = [f for f in result.findings if LEVELS.index(f.severity.value) >= LEVELS.index(args.severity)]
    for f in shown:
        display.finding(f)
    display.section("Findings Summary")
    display.findings_table(shown)
    if len(shown) < len(result.findings):
        display.info(f"{len(result.findings) - len(shown)} finding(s) below {args.severity} not shown")
    if result.not_checked:
        display.lines("Not checked", result.not_checked)
    if result.accepted:
        display.lines("Accepted", [f"[{a['severity']}] {a['module']}: {a['title']} — {a['reason']}" for a in result.accepted])
    if result.comparison:
        display.lines(f"Compared with the scan of {result.comparison['old'][:19]}", comparison_lines(result.comparison))
    display.summary_panel(result)

    if args.output:
        return 0 if OutputManager(display).save(result, os.path.expanduser(args.output), fmt) else 1
    if args.no_save or not sys.stdin.isatty():
        return 0
    out_mgr = OutputManager(display)
    path, chosen = out_mgr.prompt_output_choice(result.scan_id)
    if path and chosen:
        return 0 if out_mgr.save(result, path, chosen) else 1
    return 0
