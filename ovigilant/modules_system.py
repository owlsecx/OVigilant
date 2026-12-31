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

from .deps import Dict, List, PSUTIL_AVAILABLE, logging, platform, psutil, sys
from .enums import SeverityLevel
from .helpers import bytes_to_human, get_hostname, read_text, run_cmd
from .models import Finding

# ─── Scan Modules ─────────────────────────────────────────────────────────────
class BaseModule:
    NAME = "base"

    def __init__(self, logger: logging.Logger):
        self.logger   = logger
        self.findings: List[Finding] = []
        self.not_checked: List[str] = []

    def _add(self, sev: SeverityLevel, title: str, desc: str,
             evidence: str = "", suggestion: str = "", key: str = "", listing: bool = False):
        self.findings.append(Finding(
            module=self.NAME, severity=sev, title=title,
            description=desc, evidence=evidence, suggestion=suggestion,
            key=key or title, listing=listing,
        ))

    def _skip(self, what: str, why: str = "") -> None:
        """Something this run cannot tell: neither good nor bad."""
        self.not_checked.append(f"{self.NAME}: {what}" + (f" ({why})" if why else ""))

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
        release = _os_release()
        if release.get("PRETTY_NAME"):
            info["Distro"] = release["PRETTY_NAME"]
        if PSUTIL_AVAILABLE:
            m = psutil.virtual_memory()
            info["RAM"]       = f"{bytes_to_human(m.total)} (used: {m.percent}%)"
            info["CPU Cores"] = str(psutil.cpu_count(logical=True))
        return info

    def _check_os(self):
        release = _os_release()
        family  = f"{release.get('ID', '')} {release.get('ID_LIKE', '')}".lower()
        name    = release.get("PRETTY_NAME", platform.system())
        if "debian" in family or "ubuntu" in family:
            self._add(SeverityLevel.INFO, "Debian-based OS detected", f"System: {name}")
        else:
            self._add(SeverityLevel.INFO, "Non-Debian OS",
                      f"System: {name}. OVigilant is made for Debian-based systems; some checks may find nothing here.")

    def _check_uptime(self):
        text = read_text("/proc/uptime")
        if not text:
            self._skip("uptime"); return
        days = int(float(text.split()[0]) // 86400)
        self._add(SeverityLevel.MEDIUM if days > 180 else SeverityLevel.INFO, f"System uptime: {days} day(s)", "Time since the last start.",
                  suggestion="Schedule a maintenance window to apply kernel updates." if days > 180 else "", key="System uptime")

    def _check_memory(self):
        if not PSUTIL_AVAILABLE:
            self._skip("memory", "psutil is not installed"); return
        m = psutil.virtual_memory()
        ev = f"Used: {bytes_to_human(m.used)} / {bytes_to_human(m.total)}"
        if m.percent > 90:
            self._add(SeverityLevel.HIGH, f"Critical memory usage ({m.percent:.1f}%)",
                      "RAM usage is critically high.", evidence=ev,
                      suggestion="Check: ps aux --sort=-%mem | head", key="Memory")
        elif m.percent > 75:
            self._add(SeverityLevel.MEDIUM, f"High memory usage ({m.percent:.1f}%)", "", evidence=ev, key="Memory")
        else:
            self._add(SeverityLevel.INFO, f"Memory OK ({m.percent:.1f}%)", "", evidence=ev, key="Memory")

    def _check_disk(self):
        if not PSUTIL_AVAILABLE:
            self._skip("disks", "psutil is not installed"); return
        for part in psutil.disk_partitions(all=False):
            try: usage = psutil.disk_usage(part.mountpoint)
            except OSError: continue
            if part.fstype in ("squashfs", "iso9660", "erofs"): continue     # read-only images are always full
            pct = usage.percent
            ev  = f"{bytes_to_human(usage.used)} / {bytes_to_human(usage.total)}"
            if pct > 95:
                self._add(SeverityLevel.CRITICAL, f"Disk critically full: {part.mountpoint} ({pct:.1f}%)",
                          "Disk is nearly full.", evidence=ev,
                          suggestion="Free space immediately to avoid system failures.", key=f"Disk {part.mountpoint}")
            elif pct > 85:
                self._add(SeverityLevel.HIGH, f"Disk nearly full: {part.mountpoint} ({pct:.1f}%)",
                          "", evidence=ev, suggestion="Run: apt autoremove && apt autoclean", key=f"Disk {part.mountpoint}")
            elif pct > 70:
                self._add(SeverityLevel.MEDIUM, f"Disk filling up: {part.mountpoint} ({pct:.1f}%)", "", evidence=ev, key=f"Disk {part.mountpoint}")

    def _check_cpu(self):
        if not PSUTIL_AVAILABLE:
            self._skip("processor", "psutil is not installed"); return
        cpu = psutil.cpu_percent(interval=1)
        if cpu > 90:
            self._add(SeverityLevel.HIGH, f"CPU overloaded ({cpu:.1f}%)", "",
                      suggestion="Check: top -b -n1 | head -20", key="CPU")
        elif cpu > 70:
            self._add(SeverityLevel.MEDIUM, f"High CPU usage ({cpu:.1f}%)", "", key="CPU")
        else:
            self._add(SeverityLevel.INFO, f"CPU OK ({cpu:.1f}%)", "", key="CPU")

    def _check_kernel(self):
        self._add(SeverityLevel.INFO, f"Kernel: {platform.release()}", "Current kernel version.", key="Kernel")

    def _check_updates(self):
        out, err, rc = run_cmd(["apt-get", "-s", "upgrade"], timeout=120)
        if rc != 0:
            self._skip("package updates", err.splitlines()[0] if err else "apt-get failed"); return
        names = [line.split()[1] for line in out.splitlines() if line.startswith("Inst ")]
        if names:
            self._add(SeverityLevel.MEDIUM, f"{len(names)} pending package update(s)",
                      "System has uninstalled updates.", evidence="\n".join(names),
                      suggestion="Run: sudo apt-get update && sudo apt-get upgrade", key="Package updates")
        else:
            self._add(SeverityLevel.INFO, "No pending package updates", "As of the last 'apt-get update' on this system.", key="Package updates")

def _os_release() -> Dict[str, str]:
    found = {}
    for line in (read_text("/etc/os-release") or "").splitlines():
        name, sign, value = line.partition("=")
        if sign:
            found[name] = value.strip().strip('"')
    return found
