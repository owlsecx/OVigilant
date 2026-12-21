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
from .helpers import is_root, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Users Module ──────────────────────────────────────────────────────────────
class UsersModule(BaseModule):
    NAME = "users"

    def run(self) -> List[Finding]:
        self._check_root_uid(); self._check_sudoers()
        self._check_empty_passwords(); self._check_uid_zero()
        self._check_login_history(); self._check_weak_shells()
        return self.findings

    def _check_root_uid(self):
        if is_root():
            self._add(SeverityLevel.MEDIUM, "Running as root",
                      "OVigilant is executing with root privileges.",
                      suggestion="Run as non-root user where possible.")

    def _check_sudoers(self):
        out, _, _ = run_cmd("getent group sudo wheel 2>/dev/null")
        if out:
            self._add(SeverityLevel.INFO, "Sudo group members", "", evidence=out)
        out2, _, _ = run_cmd("grep -v '^#' /etc/sudoers 2>/dev/null | grep NOPASSWD")
        if out2:
            self._add(SeverityLevel.HIGH, "NOPASSWD sudo entries found",
                      "Some commands/users allow passwordless sudo.", evidence=out2,
                      suggestion="Remove NOPASSWD from /etc/sudoers unless strictly required.")

    def _check_empty_passwords(self):
        out, _, _ = run_cmd("awk -F: '($2==\"\" || $2==\"!\"){print $1}' /etc/shadow 2>/dev/null")
        if out:
            self._add(SeverityLevel.CRITICAL, "Accounts with no/disabled password",
                      "", evidence=out, suggestion="Set or lock: passwd <user> or passwd -l <user>")

    def _check_uid_zero(self):
        out, _, _ = run_cmd("awk -F: '$3==0{print $1}' /etc/passwd 2>/dev/null")
        non_root = [a for a in out.splitlines() if a and a != "root"]
        if non_root:
            self._add(SeverityLevel.CRITICAL, "Non-root UID-0 account(s)",
                      "These accounts have superuser privileges.", evidence=", ".join(non_root),
                      suggestion="Investigate and remediate immediately.")
        else:
            self._add(SeverityLevel.INFO, "UID 0 check passed", "Only root has UID 0.")

    def _check_login_history(self):
        out, _, _ = run_cmd("last -n 20 2>/dev/null | head -25")
        if out:
            self._add(SeverityLevel.INFO, "Recent login history (last 20)", "", evidence=out)

    def _check_weak_shells(self):
        out, _, _ = run_cmd("awk -F: '$7!~/nologin|false/{print $1,$7}' /etc/passwd 2>/dev/null")
        if out:
            self._add(SeverityLevel.INFO, "Accounts with interactive shells", "", evidence=out)
