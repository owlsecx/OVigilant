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

from .deps import List, glob, re
from .enums import SeverityLevel
from .helpers import is_root, read_text, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Users Module ──
class UsersModule(BaseModule):
    NAME = "users"

    def run(self) -> List[Finding]:
        if not is_root():
            self._skip("sudo rules and passwords", "needs root")
        self._check_sudoers(); self._check_empty_passwords(); self._check_uid_zero()
        self._check_login_history(); self._check_weak_shells()
        return self.findings

    @staticmethod
    def _table(path: str) -> List[List[str]]:
        return [line.split(":") for line in (read_text(path) or "").splitlines() if ":" in line and not line.startswith("#")]

    def _check_sudoers(self):
        groups = [f"{g[0]}: {g[3]}" for g in self._table("/etc/group") if g[0] in ("sudo", "wheel", "admin") and len(g) > 3 and g[3]]
        if groups:
            self._add(SeverityLevel.INFO, "Sudo group members", "", evidence="\n".join(groups), listing=True)
        rules = []
        # sudo skips names with a dot or a ~ in sudoers.d
        for path in ["/etc/sudoers"] + sorted(p for p in glob.glob("/etc/sudoers.d/*") if "." not in p.rsplit("/", 1)[1] and not p.endswith("~")):
            text = re.sub(r"\\\n\s*", " ", read_text(path) or "")
            rules += [f"{path}: {line.strip()}" for line in text.splitlines()
                      if re.search(r"\bNOPASSWD\s*:|!\s*authenticate\b", line) and not re.match(r"\s*#(?!\d+\s)", line)]
        if rules:
            self._add(SeverityLevel.HIGH, "NOPASSWD sudo entries found",
                      "Some commands/users allow passwordless sudo.", evidence="\n".join(rules), listing=True,
                      suggestion="Remove NOPASSWD from the sudo rules unless strictly required.")

    def _check_empty_passwords(self):
        shadow = self._table("/etc/shadow")
        # "!" and "*" mean locked, only nothing at all means no password
        empty = [e[0] for e in shadow if len(e) > 1 and e[1] == ""]
        if empty:
            self._add(SeverityLevel.CRITICAL, "Accounts without a password",
                      "They can log in without one.", evidence="\n".join(empty), suggestion="Set or lock: passwd <user> or passwd -l <user>", listing=True)
        elif shadow:
            self._add(SeverityLevel.INFO, "No account without a password", "", key="Accounts without a password")

    def _check_uid_zero(self):
        non_root = [e[0] for e in self._table("/etc/passwd") if len(e) > 2 and e[2].isdigit() and int(e[2]) == 0 and e[0] != "root"]
        if non_root:
            self._add(SeverityLevel.CRITICAL, "Non-root UID-0 account(s)",
                      "These accounts have superuser privileges.", evidence=", ".join(non_root),
                      suggestion="Investigate and remediate immediately.", key="UID 0")
        else:
            self._add(SeverityLevel.INFO, "UID 0 check passed", "Only root has UID 0.", key="UID 0")

    def _check_login_history(self):
        out, _, rc = run_cmd(["last", "-n", "20"])
        if rc == 0 and out:
            self._add(SeverityLevel.INFO, "Recent login history (last 20)", "", evidence=out)

    def _check_weak_shells(self):
        users = [f"{e[0]} {e[6]}" for e in self._table("/etc/passwd") if len(e) > 6 and e[6].rsplit("/", 1)[-1] not in ("nologin", "false", "sync", "halt", "shutdown")]
        if users:
            self._add(SeverityLevel.INFO, "Accounts with interactive shells", "", evidence="\n".join(users), listing=True)
