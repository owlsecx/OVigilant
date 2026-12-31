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

from .deps import List, PSUTIL_AVAILABLE, os, psutil, time
from .enums import SeverityLevel
from .helpers import read_text
from .models import Finding
from .modules_system import BaseModule

# ── Processes Module ──
class ProcessesModule(BaseModule):
    NAME = "processes"

    # names of the program itself, not words anywhere in a command line
    SUSPECTS = {"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "xmrig", "minerd", "cpuminer", "cryptominer", "ccminer", "ethminer"}

    def run(self) -> List[Finding]:
        self._check_top_cpu(); self._check_top_mem()
        self._check_zombie(); self._check_suspicious()
        return self.findings

    @staticmethod
    def _list(kind: str, unit: str) -> str:
        """Top five by this value of psutil."""
        rows = []
        for p in psutil.process_iter(["pid", "name", "username", kind]):
            rows.append((p.info.get(kind) or 0, p.info["pid"], p.info.get("username") or "?", p.info.get("name") or "?"))
        rows.sort(key=lambda r: (-r[0], r[1]))
        return "\n".join(f"PID {pid:>7}  {unit} {value:>5.1f}%  {user:<15} {name}" for value, pid, user, name in rows[:5])

    def _check_top_cpu(self):
        if not PSUTIL_AVAILABLE:
            self._skip("CPU and memory of the processes", "psutil is not installed"); return
        for p in psutil.process_iter():         # the first reading only starts the measurement
            try:
                p.cpu_percent()
            except psutil.Error:
                continue
        time.sleep(1)
        self._add(SeverityLevel.INFO, "Top 5 CPU processes", "Measured over one second; 100% is one core.", evidence=self._list("cpu_percent", "CPU"))

    def _check_top_mem(self):
        if PSUTIL_AVAILABLE:
            self._add(SeverityLevel.INFO, "Top 5 Memory processes", "", evidence=self._list("memory_percent", "MEM"))

    @staticmethod
    def _processes() -> list:
        """(pid, name, state) from /proc"""
        found = []
        for pid in filter(str.isdigit, os.listdir("/proc")):
            text = read_text(f"/proc/{pid}/stat")
            if text and ")" in text:
                found.append((int(pid), text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2]))
        return sorted(found)

    def _check_zombie(self):
        dead = [f"{pid} {name}" for pid, name, state in self._processes() if state == "Z"]
        if dead:
            self._add(SeverityLevel.LOW, f"{len(dead)} zombie process(es)", "",
                      evidence="\n".join(dead), suggestion="Restart the parent process or reboot.", key="Zombie processes")
        else:
            self._add(SeverityLevel.INFO, "No zombie processes", "", key="Zombie processes")

    def _check_suspicious(self):
        found = []
        for pid, name, _ in self._processes():
            if name.lower() in self.SUSPECTS:
                command = (read_text(f"/proc/{pid}/cmdline") or "").replace("\0", " ").strip()
                found.append(f"{pid} {command or name}")
        if found:
            self._add(SeverityLevel.HIGH, "Suspicious programs are running", "Network relays and miners.",
                      evidence="\n".join(found), suggestion="Find out who started them: ps -fp <PID>")
