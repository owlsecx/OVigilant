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

from .deps import Any, Dict, List, asdict, dataclass, datetime, field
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
    stats:      Dict[str, Any] = field(default_factory=dict)

    def summary(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in SeverityLevel}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
