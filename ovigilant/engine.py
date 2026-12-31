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

from .deps import Dict, List, Optional, datetime, logging
from .display import DisplayEngine
from .compare import apply_accepted
from .helpers import generate_scan_id, get_hostname
from .models import ScanResult
from .registry import MODULE_MAP

# ─── Scanner Engine ───────────────────────────────────────────────────────────
class Scanner:
    def __init__(self, modules: List[str], display: DisplayEngine,
                 logger: logging.Logger, accepted: Optional[List[Dict[str, str]]] = None):
        self.modules         = modules
        self.display         = display
        self.logger          = logger
        self.accepted        = accepted or []

    def run(self) -> ScanResult:
        scan_id    = generate_scan_id()
        start_time = datetime.datetime.now().isoformat()
        mods_to_run = list(MODULE_MAP) if "all" in self.modules else list(dict.fromkeys(self.modules))
        result     = ScanResult(scan_id=scan_id, hostname=get_hostname(),
                                start_time=start_time, modules=mods_to_run)

        for mod_name in mods_to_run:
            cls = MODULE_MAP[mod_name]
            self.display.section(f"Module: {mod_name.upper()}")
            module = cls(self.logger)
            with self.display.spinner(f"Scanning {mod_name}…"):
                try:   findings = module.run()
                except Exception as e:          # one broken check must not hide the other modules
                    self.logger.debug("module %s", mod_name, exc_info=True)
                    findings = module.findings
                    module.not_checked.append(f"{mod_name}: stopped by an error ({type(e).__name__}: {e})")
            result.findings += findings
            result.not_checked += module.not_checked
        if self.accepted:
            apply_accepted(result, self.accepted)
        end_time       = datetime.datetime.now().isoformat()
        result.end_time  = end_time
        result.duration  = (datetime.datetime.fromisoformat(end_time)
                            - datetime.datetime.fromisoformat(start_time)).total_seconds()
        return result
