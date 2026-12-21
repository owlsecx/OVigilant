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

from .deps import List, Path, re
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Security Module ───────────────────────────────────────────────────────────
class SecurityModule(BaseModule):
    NAME = "security"

    def run(self) -> List[Finding]:
        self._check_selinux_apparmor(); self._check_core_dumps()
        self._check_aslr(); self._check_ssh_config(); self._check_umask()
        return self.findings

    def _check_selinux_apparmor(self):
        out, _, rc = run_cmd("getenforce 2>/dev/null")
        if rc == 0:
            if "Enforcing" in out:
                self._add(SeverityLevel.INFO, "SELinux enforcing", "")
            else:
                self._add(SeverityLevel.MEDIUM, f"SELinux in {out.strip()} mode", "",
                          suggestion="Enable enforcing: setenforce 1")
            return
        out2, _, rc2 = run_cmd("apparmor_status 2>/dev/null | head -5")
        if rc2 == 0 and out2:
            self._add(SeverityLevel.INFO, "AppArmor active", "", evidence=out2)
        else:
            self._add(SeverityLevel.MEDIUM, "No MAC framework (SELinux/AppArmor)", "",
                      suggestion="Enable AppArmor: apt-get install apparmor && systemctl enable apparmor")

    def _check_core_dumps(self):
        out, _, _ = run_cmd("ulimit -c 2>/dev/null")
        if out.strip() != "0":
            self._add(SeverityLevel.LOW, "Core dumps enabled",
                      "Core dumps may expose sensitive memory.",
                      suggestion="Disable: echo '* hard core 0' >> /etc/security/limits.conf")

    def _check_aslr(self):
        out, _, _ = run_cmd("cat /proc/sys/kernel/randomize_va_space 2>/dev/null")
        val = out.strip()
        if val == "2":
            self._add(SeverityLevel.INFO, "ASLR fully enabled (2)", "")
        elif val == "1":
            self._add(SeverityLevel.LOW, "ASLR partially enabled (1)", "",
                      suggestion="Enable full ASLR: sysctl -w kernel.randomize_va_space=2")
        else:
            self._add(SeverityLevel.HIGH, "ASLR disabled (0)",
                      "Memory attacks are significantly easier.",
                      suggestion="Enable: sysctl -w kernel.randomize_va_space=2")

    def _check_ssh_config(self):
        cfg = Path("/etc/ssh/sshd_config")
        if not cfg.exists(): return
        content = cfg.read_text(errors="replace")
        checks = [
            ("PermitRootLogin",       "yes", SeverityLevel.HIGH,
             "Root SSH login is permitted.",
             "Set: PermitRootLogin no"),
            ("PasswordAuthentication","yes", SeverityLevel.MEDIUM,
             "Password auth enabled (prefer key-based).",
             "Set: PasswordAuthentication no"),
            ("X11Forwarding",         "yes", SeverityLevel.LOW,
             "X11 forwarding increases attack surface.",
             "Set: X11Forwarding no"),
        ]
        for directive, bad, sev, desc, sugg in checks:
            if re.search(rf"^\s*{directive}\s+{bad}", content, re.IGNORECASE | re.MULTILINE):
                self._add(sev, f"SSH: {directive} = '{bad}'", desc, suggestion=sugg)
            elif re.search(rf"^\s*{directive}\s+", content, re.IGNORECASE | re.MULTILINE):
                self._add(SeverityLevel.INFO, f"SSH: {directive} is set", "")

    def _check_umask(self):
        out, _, _ = run_cmd("umask 2>/dev/null")
        if out.strip() == "000":
            self._add(SeverityLevel.HIGH, "Insecure umask (000)",
                      "All new files will be world-readable/writable.",
                      suggestion="Set umask 027 in /etc/profile")
        else:
            self._add(SeverityLevel.INFO, f"umask: {out.strip()}", "")
