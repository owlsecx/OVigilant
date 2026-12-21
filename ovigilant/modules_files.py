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

# ── Files Module ──────────────────────────────────────────────────────────────
class FilesModule(BaseModule):
    NAME = "files"

    def run(self) -> List[Finding]:
        self._check_suid_sgid(); self._check_world_writable()
        self._check_tmp(); self._check_passwd_shadow_perms()
        return self.findings

    def _check_suid_sgid(self):
        out, _, _ = run_cmd(
            "find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -ls 2>/dev/null | head -30"
        )
        count = len(out.splitlines()) if out else 0
        sev   = SeverityLevel.MEDIUM if count > 20 else SeverityLevel.INFO
        self._add(sev, f"{count} SUID/SGID file(s) found",
                  "SUID/SGID files can be abused for privilege escalation.",
                  evidence=(out[:800]+"…") if len(out)>800 else out,
                  suggestion="Review each file; remove unnecessary SUID: chmod -s <file>")

    def _check_world_writable(self):
        out, _, _ = run_cmd(
            "find / -xdev -type f -perm -0002 -not -path '/proc/*' -ls 2>/dev/null | head -20"
        )
        if out:
            self._add(SeverityLevel.MEDIUM, "World-writable files found",
                      "Any user can write to these files.", evidence=out[:600],
                      suggestion="Fix: chmod o-w <file>")

    def _check_tmp(self):
        out, _, _ = run_cmd("ls -la /tmp 2>/dev/null | head -20")
        execs = [l for l in out.splitlines() if "-rwx" in l or "-rws" in l]
        if execs:
            self._add(SeverityLevel.MEDIUM, "Executable files in /tmp",
                      "Executables in /tmp may indicate malicious activity.",
                      evidence="\n".join(execs),
                      suggestion="Mount /tmp with noexec in /etc/fstab")
        else:
            self._add(SeverityLevel.INFO, "/tmp is clean", "No suspicious executables in /tmp.")

    def _check_passwd_shadow_perms(self):
        for f, exp in [("/etc/passwd","644"), ("/etc/shadow","640")]:
            out, _, _ = run_cmd(f"stat -c '%a' {f} 2>/dev/null")
            if out:
                if out.strip() != exp:
                    self._add(SeverityLevel.HIGH, f"Insecure permissions on {f}",
                              f"Permissions {out.strip()} (expected {exp}).",
                              suggestion=f"Fix: chmod {exp} {f}")
                else:
                    self._add(SeverityLevel.INFO, f"{f} permissions OK", f"Permissions: {out.strip()}")
