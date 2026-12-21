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

from .deps import Dict, List, PSUTIL_AVAILABLE, logging, platform, psutil, re, sys
from .enums import SeverityLevel
from .helpers import bytes_to_human, get_hostname, run_cmd
from .models import Finding

# ─── Scan Modules ─────────────────────────────────────────────────────────────
class BaseModule:
    NAME = "base"

    def __init__(self, logger: logging.Logger):
        self.logger   = logger
        self.findings: List[Finding] = []

    def _add(self, sev: SeverityLevel, title: str, desc: str,
             evidence: str = "", suggestion: str = ""):
        self.findings.append(Finding(
            module=self.NAME, severity=sev, title=title,
            description=desc, evidence=evidence, suggestion=suggestion,
        ))

    def run(self) -> List[Finding]:
        raise NotImplementedError

# ── System Module ─────────────────────────────────────────────────────────────
class SystemModule(BaseModule):
    NAME = "system"

    def run(self) -> List[Finding]:
        self._check_os(); self._check_uptime(); self._check_memory()
        self._check_disk(); self._check_cpu(); self._check_kernel()
        self._check_updates()
        return self.findings

    def get_info(self) -> Dict[str, str]:
        info: Dict[str, str] = {
            "OS": platform.system(), "Release": platform.release(),
            "Version": platform.version()[:60], "Machine": platform.machine(),
            "Hostname": get_hostname(), "Python": sys.version.split()[0],
        }
        out, _, _ = run_cmd("lsb_release -d 2>/dev/null || head -3 /etc/os-release 2>/dev/null")
        if out:
            info["Distro"] = out.split("\n")[0].replace("Description:","").replace('"',"").strip()
        out, _, _ = run_cmd("uname -r")
        if out: info["Kernel"] = out
        if PSUTIL_AVAILABLE:
            m = psutil.virtual_memory()
            info["RAM"]       = f"{bytes_to_human(m.total)} (used: {m.percent}%)"
            info["CPU Cores"] = str(psutil.cpu_count(logical=True))
        return info

    def _check_os(self):
        out, _, _ = run_cmd("cat /etc/os-release 2>/dev/null")
        if "Ubuntu" in out or "Debian" in out:
            self._add(SeverityLevel.INFO, "Debian-based OS detected",
                      "System is running a Debian/Ubuntu-based distribution.")
        else:
            self._add(SeverityLevel.LOW, "Non-Debian OS",
                      "OVigilant is optimised for Debian-based systems.",
                      suggestion="Consider using a Debian-based distribution.")

    def _check_uptime(self):
        out, _, _ = run_cmd("uptime -p 2>/dev/null || uptime")
        days = 0
        m = re.search(r"(\d+)\s+day", out)
        if m: days = int(m.group(1))
        sev = SeverityLevel.MEDIUM if days > 180 else SeverityLevel.INFO
        self._add(sev, f"System uptime: {days} day(s)", f"Uptime: {out}", evidence=out,
                  suggestion="Schedule a maintenance window to apply kernel updates." if days > 180 else "")

    def _check_memory(self):
        if not PSUTIL_AVAILABLE: return
        m = psutil.virtual_memory()
        ev = f"Used: {bytes_to_human(m.used)} / {bytes_to_human(m.total)}"
        if m.percent > 90:
            self._add(SeverityLevel.HIGH, f"Critical memory usage ({m.percent:.1f}%)",
                      "RAM usage is critically high.", evidence=ev,
                      suggestion="Check: ps aux --sort=-%mem | head")
        elif m.percent > 75:
            self._add(SeverityLevel.MEDIUM, f"High memory usage ({m.percent:.1f}%)", "", evidence=ev)
        else:
            self._add(SeverityLevel.INFO, f"Memory OK ({m.percent:.1f}%)", "", evidence=ev)

    def _check_disk(self):
        if not PSUTIL_AVAILABLE: return
        for part in psutil.disk_partitions(all=False):
            try: usage = psutil.disk_usage(part.mountpoint)
            except PermissionError: continue
            pct = usage.percent
            ev  = f"{bytes_to_human(usage.used)} / {bytes_to_human(usage.total)}"
            if pct > 95:
                self._add(SeverityLevel.CRITICAL, f"Disk critically full: {part.mountpoint} ({pct:.1f}%)",
                          "Disk is nearly full.", evidence=ev,
                          suggestion="Free space immediately to avoid system failures.")
            elif pct > 85:
                self._add(SeverityLevel.HIGH, f"Disk nearly full: {part.mountpoint} ({pct:.1f}%)",
                          "", evidence=ev, suggestion="Run: apt autoremove && apt autoclean")
            elif pct > 70:
                self._add(SeverityLevel.MEDIUM, f"Disk filling up: {part.mountpoint} ({pct:.1f}%)", "", evidence=ev)

    def _check_cpu(self):
        if not PSUTIL_AVAILABLE: return
        cpu = psutil.cpu_percent(interval=1)
        if cpu > 90:
            self._add(SeverityLevel.HIGH, f"CPU overloaded ({cpu:.1f}%)", "",
                      suggestion="Check: top -b -n1 | head -20")
        elif cpu > 70:
            self._add(SeverityLevel.MEDIUM, f"High CPU usage ({cpu:.1f}%)", "")
        else:
            self._add(SeverityLevel.INFO, f"CPU OK ({cpu:.1f}%)", "")

    def _check_kernel(self):
        out, _, _ = run_cmd("uname -r")
        self._add(SeverityLevel.INFO, f"Kernel: {out}", "Current kernel version.", evidence=out)

    def _check_updates(self):
        out, _, _ = run_cmd("apt-get -s upgrade 2>/dev/null | grep -c '^Inst' || echo 0")
        try: count = int(out.strip())
        except ValueError: count = 0
        if count > 0:
            self._add(SeverityLevel.MEDIUM, f"{count} pending package update(s)",
                      "System has uninstalled updates.",
                      suggestion="Run: sudo apt-get update && sudo apt-get upgrade")
        else:
            self._add(SeverityLevel.INFO, "System packages up to date", "")
