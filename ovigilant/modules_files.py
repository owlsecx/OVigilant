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

from .deps import List, os, stat
from .enums import SeverityLevel
from .helpers import is_root, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Files Module ──
class FilesModule(BaseModule):
    NAME = "files"

    def run(self) -> List[Finding]:
        if not is_root():
            self._skip("files in folders of other users", "needs root")
        self._check_suid_sgid(); self._check_world_writable()
        self._check_tmp(); self._check_passwd_shadow_perms()
        return self.findings

    def _find(self, *tests: str) -> List[str]:
        """Files on the system disk that pass these tests of find."""
        out, err, rc = run_cmd(["find", "/", "-xdev", *tests, "-print0"], timeout=300)
        if rc == -1:
            self._skip("search on /", err)
        return sorted(p for p in out.split("\0") if p)

    def _check_suid_sgid(self):
        files = self._find("-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")")
        self._add(SeverityLevel.INFO, f"{len(files)} SUID/SGID file(s) found",
                  "They run with the rights of their owner; compare the list with an earlier scan (--baseline).",
                  evidence="\n".join(files), key="SUID/SGID files", listing=True)
        odd = [f for f in files if f.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/srv/"))]
        if odd:
            self._add(SeverityLevel.HIGH, f"{len(odd)} SUID/SGID file(s) outside the program folders",
                      "No package installs such files there.", evidence="\n".join(odd),
                      suggestion="Review each file; remove unnecessary SUID: chmod -s <file>", key="SUID/SGID files outside program folders", listing=True)

    def _check_world_writable(self):
        files = [f for f in self._find("-type", "f", "-perm", "-0002") if not f.startswith(("/proc/", "/sys/"))]
        if files:
            self._add(SeverityLevel.MEDIUM, f"{len(files)} world-writable file(s) found",
                      "Any user can write to these files.", evidence="\n".join(files),
                      suggestion="Fix: chmod o-w <file>", key="World-writable files", listing=True)

    def _check_tmp(self):
        execs = []
        try:
            for e in os.scandir("/tmp"):
                if e.is_file(follow_symlinks=False) and e.stat(follow_symlinks=False).st_mode & 0o111:
                    execs.append(e.path)
        except OSError as e:
            self._skip("/tmp", e.strerror or ""); return
        if execs:
            self._add(SeverityLevel.MEDIUM, "Executable files in /tmp",
                      "Executables in /tmp may indicate malicious activity.",
                      evidence="\n".join(sorted(execs)),
                      suggestion="Look at them; /tmp can be mounted with noexec in /etc/fstab")
        else:
            self._add(SeverityLevel.INFO, "No executable files in /tmp", "Looked at the files directly in /tmp.", key="Executable files in /tmp")

    def _check_passwd_shadow_perms(self):
        for path, limit in (("/etc/passwd", 0o644), ("/etc/shadow", 0o640)):
            try:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            except OSError as e:
                self._skip(path, e.strerror or ""); continue
            if mode & ~limit:
                self._add(SeverityLevel.HIGH, f"Insecure permissions on {path}",
                          f"Permissions {mode:03o} (at most {limit:o}).",
                          suggestion=f"Fix: chmod {limit:o} {path}", key=f"Permissions of {path}")
            else:
                self._add(SeverityLevel.INFO, f"{path} permissions OK", f"Permissions: {mode:03o}", key=f"Permissions of {path}")
