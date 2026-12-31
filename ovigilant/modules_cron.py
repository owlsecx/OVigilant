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

from .deps import List, Path
from .enums import SeverityLevel
from .helpers import read_text, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Cron Module ──
class CronModule(BaseModule):
    NAME = "cron"

    def run(self) -> List[Finding]:
        self._check_crontabs(); self._check_cron_dirs()
        return self.findings

    def _check_crontabs(self):
        out, _, rc = run_cmd(["crontab", "-l"])
        if rc == 0 and out:
            self._add(SeverityLevel.INFO, "Own crontab entries", "", evidence=out, listing=True)
        folder = Path("/var/spool/cron/crontabs")
        try:
            users = {f.name: read_text(str(f)) for f in sorted(folder.iterdir())} if folder.is_dir() else {}
        except PermissionError:
            self._skip("crontabs of other users", "needs root"); users = {}
        for user, text in users.items():
            jobs = [line for line in (text or "").splitlines() if line.strip() and not line.lstrip().startswith("#")]
            self._add(SeverityLevel.INFO, f"Crontab of {user}: {len(jobs)} line(s)", "", evidence="\n".join(jobs), key=f"Crontab of {user}", listing=True)
        text = read_text("/etc/crontab")
        if text:
            self._add(SeverityLevel.INFO, "System crontab (/etc/crontab)", "", listing=True,
                      evidence="\n".join(line for line in text.splitlines() if line.strip() and not line.startswith("#")))

    def _check_cron_dirs(self):
        for name in ("cron.d", "cron.hourly", "cron.daily", "cron.weekly", "cron.monthly", "cron.yearly"):
            d = Path("/etc") / name
            try:
                files = sorted(f.name for f in d.iterdir() if f.name != ".placeholder")
            except FileNotFoundError:
                continue
            except OSError as e:
                self._skip(str(d), e.strerror or ""); continue
            if files:
                self._add(SeverityLevel.INFO, f"{len(files)} file(s) in {d}", "", evidence="\n".join(files), key=f"Files in {d}", listing=True)
