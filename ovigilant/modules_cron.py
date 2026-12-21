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

from .deps import List, Path
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Cron Module ───────────────────────────────────────────────────────────────
class CronModule(BaseModule):
    NAME = "cron"

    def run(self) -> List[Finding]:
        self._check_crontabs(); self._check_cron_dirs()
        return self.findings

    def _check_crontabs(self):
        out, _, _ = run_cmd("crontab -l 2>/dev/null")
        if out and "no crontab" not in out.lower():
            self._add(SeverityLevel.INFO, "User crontab entries", "", evidence=out)
        out2, _, _ = run_cmd("cat /etc/crontab 2>/dev/null")
        if out2:
            self._add(SeverityLevel.INFO, "System crontab (/etc/crontab)", "", evidence=out2)

    def _check_cron_dirs(self):
        for d in ("/etc/cron.d","/etc/cron.daily","/etc/cron.weekly","/etc/cron.monthly"):
            if Path(d).is_dir():
                files = list(Path(d).iterdir())
                if files:
                    self._add(SeverityLevel.INFO, f"{len(files)} script(s) in {d}", "",
                              evidence="\n".join(f.name for f in files))
