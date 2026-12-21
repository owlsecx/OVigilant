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

from .deps import List, Optional, datetime, logging
from .display import DisplayEngine
from .enums import SeverityLevel
from .helpers import generate_scan_id, get_hostname
from .models import ScanResult
from .registry import MODULE_MAP

# ─── Scanner Engine ───────────────────────────────────────────────────────────
class Scanner:
    def __init__(self, modules: List[str], display: DisplayEngine,
                 logger: logging.Logger, severity_filter: Optional[str] = None):
        self.modules         = modules
        self.display         = display
        self.logger          = logger
        self.severity_filter = SeverityLevel(severity_filter) if severity_filter else None

    def run(self) -> ScanResult:
        scan_id    = generate_scan_id()
        start_time = datetime.datetime.now().isoformat()
        result     = ScanResult(scan_id=scan_id, hostname=get_hostname(),
                                start_time=start_time, modules=self.modules)
        mods_to_run = list(MODULE_MAP.keys()) if "all" in self.modules else self.modules

        for mod_name in mods_to_run:
            cls = MODULE_MAP.get(mod_name)
            if not cls:
                self.display.warn(f"Unknown module: {mod_name}"); continue
            self.display.section(f"Module: {mod_name.upper()}")
            with self.display.spinner(f"Scanning {mod_name}…"):
                try:   findings = cls(self.logger).run()
                except Exception as e:
                    self.logger.exception(f"Module {mod_name} error: {e}"); findings = []
            for f in findings:
                if self.severity_filter is None or f.severity == self.severity_filter:
                    result.findings.append(f)
                    self.display.finding(f)

        end_time       = datetime.datetime.now().isoformat()
        result.end_time  = end_time
        result.duration  = (datetime.datetime.fromisoformat(end_time)
                            - datetime.datetime.fromisoformat(start_time)).total_seconds()
        return result
