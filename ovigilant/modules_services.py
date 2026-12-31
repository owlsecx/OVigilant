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

from .deps import List
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Services Module ──
class ServicesModule(BaseModule):
    NAME = "services"

    def run(self) -> List[Finding]:
        self._check_failed_services(); self._check_enabled_services()
        return self.findings

    def _check_failed_services(self):
        out, err, rc = run_cmd(["systemctl", "list-units", "--failed", "--no-legend", "--plain", "--no-pager"])
        if rc != 0:
            self._skip("services", err.splitlines()[0] if err else "systemctl failed"); return
        failed = [l.split()[0] for l in out.splitlines() if l.strip()]
        if failed:
            self._add(SeverityLevel.HIGH, f"{len(failed)} failed systemd unit(s)", "",
                      evidence="\n".join(failed), listing=True,
                      suggestion="Inspect: systemctl status <unit>", key="Failed units")
        else:
            self._add(SeverityLevel.INFO, "No failed systemd units", "", key="Failed units")

    def _check_enabled_services(self):
        out, _, rc = run_cmd(["systemctl", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"])
        names = sorted(l.split()[0] for l in out.splitlines() if l.strip())
        if rc == 0 and names:
            self._add(SeverityLevel.INFO, f"{len(names)} enabled unit(s)",
                      "Set to start at boot:", evidence="\n".join(names), key="Enabled units", listing=True)
