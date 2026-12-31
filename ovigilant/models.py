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

from .deps import Any, Dict, List, asdict, dataclass, datetime, field
from .constants import VERSION
from .enums import SeverityLevel

# ─── Data Classes ────────────────────────────────────────────────────────────
@dataclass
class Finding:
    module:      str
    severity:    SeverityLevel
    title:       str
    description: str
    evidence:    str            = ""
    suggestion:  str            = ""
    key:         str            = ""    # the same from scan to scan, unlike a title with numbers
    listing:     bool           = False # evidence is a list of things that stay
    timestamp:   str            = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

@dataclass
class ScanResult:
    scan_id:    str
    hostname:   str
    start_time: str
    end_time:   str            = ""
    duration:   float          = 0.0
    modules:    List[str]      = field(default_factory=list)
    findings:   List[Finding]  = field(default_factory=list)
    not_checked: List[str]     = field(default_factory=list)
    accepted:   List[Dict[str, Any]] = field(default_factory=list)
    comparison: Dict[str, Any] = field(default_factory=dict)

    def summary(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in SeverityLevel}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version":  VERSION,          "scan_id":  self.scan_id, "hostname": self.hostname,
            "start":    self.start_time,  "end":      self.end_time,
            "duration": self.duration,    "modules":  self.modules,
            "summary":  self.summary(),   "not_checked": self.not_checked,
            "findings": [f.to_dict() for f in self.findings],
            "accepted": self.accepted,    "comparison": self.comparison,
        }
