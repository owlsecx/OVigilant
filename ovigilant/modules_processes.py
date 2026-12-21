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

from .deps import List, PSUTIL_AVAILABLE, psutil
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Processes Module ──────────────────────────────────────────────────────────
class ProcessesModule(BaseModule):
    NAME = "processes"

    def run(self) -> List[Finding]:
        self._check_top_cpu(); self._check_top_mem()
        self._check_zombie(); self._check_suspicious()
        return self.findings

    def _check_top_cpu(self):
        if not PSUTIL_AVAILABLE: return
        procs = sorted(psutil.process_iter(["pid","name","cpu_percent","username"]),
                       key=lambda p: p.info.get("cpu_percent") or 0, reverse=True)[:5]
        ev = "\n".join(f"  PID {p.info['pid']:>6}  CPU {p.info.get('cpu_percent',0):>5.1f}%"
                       f"  {p.info.get('username','?'):<15} {p.info['name']}" for p in procs)
        self._add(SeverityLevel.INFO, "Top 5 CPU processes", "", evidence=ev)

    def _check_top_mem(self):
        if not PSUTIL_AVAILABLE: return
        procs = sorted(psutil.process_iter(["pid","name","memory_percent","username"]),
                       key=lambda p: p.info.get("memory_percent") or 0, reverse=True)[:5]
        ev = "\n".join(f"  PID {p.info['pid']:>6}  MEM {p.info.get('memory_percent',0):>5.1f}%"
                       f"  {p.info.get('username','?'):<15} {p.info['name']}" for p in procs)
        self._add(SeverityLevel.INFO, "Top 5 Memory processes", "", evidence=ev)

    def _check_zombie(self):
        out, _, _ = run_cmd("ps aux 2>/dev/null | awk '$8~/Z/{print $2,$11}'")
        if out:
            self._add(SeverityLevel.LOW, "Zombie processes detected", "",
                      evidence=out, suggestion="Restart the parent process or reboot.")
        else:
            self._add(SeverityLevel.INFO, "No zombie processes", "")

    def _check_suspicious(self):
        suspects = ["nc ","ncat","netcat","xmrig","minerd","cryptominer"]
        out, _, _ = run_cmd("ps aux 2>/dev/null")
        found = [s.strip() for s in suspects if s in out.lower()]
        if found:
            self._add(SeverityLevel.HIGH, "Suspicious process names detected", "",
                      evidence=", ".join(found),
                      suggestion="Investigate: ps aux | grep -E 'nc|ncat|xmrig'")
