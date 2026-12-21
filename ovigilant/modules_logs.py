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

# ── Logs Module ───────────────────────────────────────────────────────────────
class LogsModule(BaseModule):
    NAME = "logs"

    def run(self) -> List[Finding]:
        self._check_auth_failures(); self._check_kernel_errors(); self._check_syslog()
        return self.findings

    def _check_auth_failures(self):
        for log in ("/var/log/auth.log", "/var/log/secure"):
            if Path(log).exists():
                out, _, _ = run_cmd(f"grep -c 'Failed password' {log} 2>/dev/null || echo 0")
                try: count = int(out.strip())
                except ValueError: count = 0
                sev = (SeverityLevel.HIGH   if count > 100 else
                       SeverityLevel.MEDIUM if count > 10  else SeverityLevel.LOW)
                self._add(sev, f"{count} failed SSH login attempt(s)",
                          f"Auth failures in {log}.",
                          suggestion="Install fail2ban: apt-get install fail2ban")
                break

    def _check_kernel_errors(self):
        out, _, _ = run_cmd("dmesg --level=err,crit,alert,emerg 2>/dev/null | tail -20")
        if out:
            self._add(SeverityLevel.MEDIUM, "Kernel error messages detected", "",
                      evidence=out[:600], suggestion="Review: dmesg | less")
        else:
            self._add(SeverityLevel.INFO, "No critical kernel messages", "Kernel log is clean.")

    def _check_syslog(self):
        for log in ("/var/log/syslog", "/var/log/messages"):
            if Path(log).exists():
                out, _, _ = run_cmd(f"grep -iE 'error|critical|alert' {log} 2>/dev/null | tail -10")
                if out:
                    self._add(SeverityLevel.LOW, f"Errors in {log}", "", evidence=out[:400])
                break
