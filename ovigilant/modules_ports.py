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

from .deps import List, re
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Ports Module ──────────────────────────────────────────────────────────────
class PortsModule(BaseModule):
    NAME = "ports"
    DANGEROUS_PORTS = {
        21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
        80:"HTTP", 110:"POP3", 111:"RPCBind", 135:"MSRPC", 139:"NetBIOS",
        143:"IMAP", 389:"LDAP", 443:"HTTPS", 445:"SMB", 512:"rexec",
        513:"rlogin", 514:"rsh/syslog", 515:"LPD", 631:"IPP/CUPS",
        873:"rsync", 1433:"MSSQL", 2049:"NFS", 3306:"MySQL", 3389:"RDP",
        5432:"PostgreSQL", 5900:"VNC", 6379:"Redis", 8080:"HTTP-alt",
        8443:"HTTPS-alt", 27017:"MongoDB",
    }

    def run(self) -> List[Finding]:
        self._check_listening_ports()
        return self.findings

    def _check_listening_ports(self):
        out, _, _ = run_cmd("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
        if not out:
            self._add(SeverityLevel.LOW, "Cannot enumerate ports", "ss/netstat unavailable.")
            return
        open_ports = []
        for line in out.splitlines():
            m = re.search(r":(\d+)\s", line)
            if m and "LISTEN" in line:
                open_ports.append((int(m.group(1)), line.strip()))
        self._add(SeverityLevel.INFO, f"{len(open_ports)} listening port(s)", "")
        for port, raw in open_ports:
            if port in self.DANGEROUS_PORTS:
                svc = self.DANGEROUS_PORTS[port]
                sev = SeverityLevel.HIGH if port in (23,512,513,514) else SeverityLevel.MEDIUM
                self._add(sev, f"Exposed: {svc} (:{port})",
                          f"Port {port} ({svc}) is listening.", evidence=raw,
                          suggestion=f"Ensure {svc} on :{port} is intentional and firewalled.")
