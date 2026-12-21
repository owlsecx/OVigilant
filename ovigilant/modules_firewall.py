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

# ── Firewall Module ───────────────────────────────────────────────────────────
class FirewallModule(BaseModule):
    NAME = "firewall"

    def run(self) -> List[Finding]:
        self._check_ufw(); self._check_iptables(); self._check_nftables()
        return self.findings

    def _check_ufw(self):
        out, _, rc = run_cmd("ufw status 2>/dev/null")
        if rc == 0:
            if "inactive" in out.lower():
                self._add(SeverityLevel.HIGH, "UFW firewall is inactive",
                          "UFW is installed but not enabled.",
                          suggestion="Enable: ufw enable && ufw default deny incoming")
            else:
                self._add(SeverityLevel.INFO, "UFW is active", "", evidence=out[:300])

    def _check_iptables(self):
        out, _, rc = run_cmd("iptables -L -n --line-numbers 2>/dev/null | head -30")
        if rc == 0:
            if "policy ACCEPT" in out:
                self._add(SeverityLevel.MEDIUM, "iptables default ACCEPT policy",
                          "No filtering applied — all traffic passes.",
                          suggestion="Harden: iptables -P INPUT DROP")
            else:
                self._add(SeverityLevel.INFO, "iptables rules active", "", evidence=out[:400])

    def _check_nftables(self):
        out, _, rc = run_cmd("nft list ruleset 2>/dev/null | head -20")
        if rc == 0 and out:
            self._add(SeverityLevel.INFO, "nftables ruleset present", "", evidence=out[:300])
