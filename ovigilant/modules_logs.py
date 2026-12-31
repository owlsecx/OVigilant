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

from .deps import List, re
from .enums import SeverityLevel
from .helpers import read_text, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Logs Module ──
class LogsModule(BaseModule):
    NAME = "logs"

    def run(self) -> List[Finding]:
        self._check_auth_failures(); self._check_kernel_errors(); self._check_syslog()
        return self.findings

    def _check_auth_failures(self):
        lines, source = None, ""
        for log in ("/var/log/auth.log", "/var/log/secure"):
            text = read_text(log)
            if text is not None:
                lines, source = text.splitlines(), log
                break
        if lines is None:                       # systems that keep only the journal
            out, err, rc = run_cmd(["journalctl", "-q", "--no-pager", "-o", "short", "-t", "sshd", "-t", "sshd-session"])
            if rc != 0:
                self._skip("failed logins", "no readable auth.log and no journal"); return
            lines, source = out.splitlines(), "the journal"
        failed = [line for line in lines if re.search(r"sshd(?:-session)?\[\d+\]: Failed (?:password|publickey|keyboard)", line)]
        hosts: dict = {}
        for line in failed:
            m = re.search(r" from (\S+)", line)
            if m:
                hosts[m.group(1)] = hosts.get(m.group(1), 0) + 1
        count = len(failed)
        sev = (SeverityLevel.HIGH   if count > 100 else
               SeverityLevel.MEDIUM if count > 10  else
               SeverityLevel.LOW    if count       else SeverityLevel.INFO)
        self._add(sev, f"{count} failed SSH login attempt(s)", f"Counted in {source}.",
                  evidence="\n".join(f"{n:>6}  {h}" for h, n in sorted(hosts.items(), key=lambda x: -x[1])),
                  suggestion="Install fail2ban: apt-get install fail2ban" if count > 10 else "", key="Failed SSH logins")

    def _check_kernel_errors(self):
        out, err, rc = run_cmd(["dmesg", "--level=err,crit,alert,emerg"])
        if rc != 0:
            self._skip("kernel messages", "needs root" if "permitted" in err else err); return
        if out:
            lines = out.splitlines()
            serious = [x for x in lines if re.search(r"I/O error|Hardware Error|Out of memory|general protection|kernel BUG|Oops|segfault", x)]
            self._add(SeverityLevel.MEDIUM if serious else SeverityLevel.LOW, f"{len(lines)} kernel error message(s)",
                      "Among them disk, memory or crash messages." if serious else "Drivers write such messages on many healthy systems too.",
                      evidence=out, suggestion="Review: dmesg | less", key="Kernel messages")
        else:
            self._add(SeverityLevel.INFO, "No critical kernel messages", "", key="Kernel messages")

    def _check_syslog(self):
        for log in ("/var/log/syslog", "/var/log/messages"):
            text = read_text(log)
            if text is not None:
                hits = [x for x in text.splitlines() if re.search(r"\b(?:error|critical|alert)\b", x, re.I)]
                if hits:
                    self._add(SeverityLevel.LOW, f"{len(hits)} line(s) with errors in {log}", "The last 50 are listed.", evidence="\n".join(hits[-50:]), key="Errors in the system log")
                return
        out, _, rc = run_cmd(["journalctl", "-q", "--no-pager", "-b", "-p", "crit", "-n", "50"])
        if rc != 0:
            self._skip("system log", "no readable syslog and no journal")
        elif out:
            self._add(SeverityLevel.LOW, "Critical messages in the journal", "Since the last start; at most 50 are listed.", evidence=out, key="Errors in the system log")
