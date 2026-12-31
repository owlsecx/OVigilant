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

from .deps import Dict, List, glob, os, re, resource
from .enums import SeverityLevel
from .helpers import read_text
from .models import Finding
from .modules_system import BaseModule

# ── Security Module ──
def sshd_settings(path: str = "/etc/ssh/sshd_config", depth: int = 0) -> Dict[str, str]:
    """What sshd uses: the first value of a setting counts, included files in
    their place, Match blocks only for some connections."""
    found: Dict[str, str] = {}
    for line in (read_text(path) or "").splitlines():
        m = re.match(r"\s*(\w+)(?:\s+|\s*=\s*)(.+?)\s*$", line.split("#")[0])
        if not m:
            continue
        name, value = m.group(1).lower(), m.group(2).strip('"')
        if name == "match":
            break
        if name == "include" and depth < 5:
            for pattern in value.split():
                for part in sorted(glob.glob(os.path.join("/etc/ssh", pattern))):
                    found = {**sshd_settings(part, depth + 1), **found}
        else:
            found.setdefault(name, value)
    return found

class SecurityModule(BaseModule):
    NAME = "security"

    def run(self) -> List[Finding]:
        self._check_selinux_apparmor(); self._check_core_dumps()
        self._check_aslr(); self._check_ssh_config(); self._check_umask()
        return self.findings

    def _check_selinux_apparmor(self):
        enforce = read_text("/sys/fs/selinux/enforce")
        if enforce is not None:
            if enforce.strip() == "1":
                self._add(SeverityLevel.INFO, "SELinux enforcing", "", key="Mandatory access control")
            else:
                self._add(SeverityLevel.MEDIUM, "SELinux in permissive mode", "It only logs.",
                          suggestion="Enable enforcing: setenforce 1", key="Mandatory access control")
        elif (read_text("/sys/module/apparmor/parameters/enabled") or "").strip() == "Y":
            profiles = read_text("/sys/kernel/security/apparmor/profiles")
            count = f"{len(profiles.splitlines())} profiles loaded." if profiles else ""
            self._add(SeverityLevel.INFO, "AppArmor active", count, key="Mandatory access control")
        else:
            self._add(SeverityLevel.MEDIUM, "No MAC framework (SELinux/AppArmor)", "",
                      suggestion="Enable AppArmor: apt-get install apparmor && systemctl enable apparmor", key="Mandatory access control")

    def _check_core_dumps(self):
        if resource.getrlimit(resource.RLIMIT_CORE)[0] != 0:
            self._add(SeverityLevel.LOW, "Core dumps enabled",
                      "Core dumps may expose sensitive memory.",
                      suggestion="Disable: echo '* hard core 0' >> /etc/security/limits.conf")
        if (read_text("/proc/sys/fs/suid_dumpable") or "").strip() == "1":
            self._add(SeverityLevel.MEDIUM, "Core dumps of SUID programs enabled", "fs.suid_dumpable is 1.",
                      suggestion="Set: sysctl -w fs.suid_dumpable=0")

    def _check_aslr(self):
        val = (read_text("/proc/sys/kernel/randomize_va_space") or "").strip()
        if val == "2":
            self._add(SeverityLevel.INFO, "ASLR fully enabled (2)", "", key="ASLR")
        elif val == "1":
            self._add(SeverityLevel.LOW, "ASLR partially enabled (1)", "",
                      suggestion="Enable full ASLR: sysctl -w kernel.randomize_va_space=2", key="ASLR")
        elif val == "0":
            self._add(SeverityLevel.HIGH, "ASLR disabled (0)",
                      "Memory attacks are significantly easier.",
                      suggestion="Enable: sysctl -w kernel.randomize_va_space=2", key="ASLR")
        else:
            self._skip("ASLR")

    def _check_ssh_config(self):
        path = "/etc/ssh/sshd_config"
        if not os.path.exists(path): return     # no SSH server here
        if read_text(path) is None:
            self._skip(path, "needs root"); return
        used = sshd_settings()
        checks = [
            # setting, value if it is not set, bad value, level, what it means, what to do
            ("PermitRootLogin",        "prohibit-password", "yes", SeverityLevel.HIGH,
             "Root SSH login with a password is permitted.",
             "Set: PermitRootLogin no"),
            ("PasswordAuthentication", "yes", "yes", SeverityLevel.MEDIUM,
             "Password auth enabled (prefer key-based).",
             "Set: PasswordAuthentication no"),
            ("PermitEmptyPasswords",   "no",  "yes", SeverityLevel.HIGH,
             "Accounts without a password can log in.",
             "Set: PermitEmptyPasswords no"),
            ("X11Forwarding",          "no",  "yes", SeverityLevel.LOW,
             "X11 forwarding increases attack surface.",
             "Set: X11Forwarding no"),
        ]
        for name, default, bad, sev, desc, advice in checks:
            value = used.get(name.lower(), default)
            how   = "" if name.lower() in used else " (not set, this is the default)"
            if value.lower() == bad:
                self._add(sev, f"SSH: {name} = '{value}'{how}", desc, suggestion=advice, key=f"SSH {name}")
            else:
                self._add(SeverityLevel.INFO, f"SSH: {name} = '{value}'{how}", "", key=f"SSH {name}")

    def _check_umask(self):
        mask = os.umask(0o022)
        os.umask(mask)
        if not mask & 0o002:
            self._add(SeverityLevel.HIGH, f"Insecure umask ({mask:03o})",
                      "Everybody can write to new files.",
                      suggestion="Set umask 027 in /etc/profile", key="umask")
        else:
            self._add(SeverityLevel.INFO, f"umask: {mask:03o}", "", key="umask")
