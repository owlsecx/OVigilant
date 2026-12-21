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

from .deps import List
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Services Module ───────────────────────────────────────────────────────────
class ServicesModule(BaseModule):
    NAME = "services"

    def run(self) -> List[Finding]:
        self._check_failed_services(); self._check_enabled_services()
        return self.findings

    def _check_failed_services(self):
        out, _, rc = run_cmd("systemctl --failed --no-legend 2>/dev/null")
        if rc != 0: return
        failed = [l.split()[0] for l in out.splitlines() if l.strip()]
        if failed:
            self._add(SeverityLevel.HIGH, f"{len(failed)} failed systemd service(s)", "",
                      evidence="\n".join(failed),
                      suggestion="Inspect: journalctl -xe -u <service>")
        else:
            self._add(SeverityLevel.INFO, "All services running", "No failed systemd units.")

    def _check_enabled_services(self):
        out, _, _ = run_cmd(
            "systemctl list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print $1}'"
        )
        if out:
            self._add(SeverityLevel.INFO, f"{len(out.splitlines())} enabled service(s)",
                      "Services set to start at boot:", evidence=out[:800])
