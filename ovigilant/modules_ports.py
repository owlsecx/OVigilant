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
        out, err, rc = run_cmd(["ss", "-H", "-tulnp"])
        if rc != 0:
            self._skip("listening ports", err)
            return self.findings
        self.judge(out)
        return self.findings

    def judge(self, out: str) -> None:
        """out: lines of ss -tulnp"""
        ports = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            address, _, port = parts[4].rpartition(":")
            program = re.search(r'\(\("([^"]+)"', line)
            if port.isdigit():
                ports.add((int(port), parts[0], address.split("%")[0].strip("[]"), program.group(1) if program else ""))
        self._add(SeverityLevel.INFO, f"{len(ports)} listening port(s)", "", key="Listening ports", listing=True,
                  evidence="\n".join(f"{proto} {address}:{port} {program}".rstrip() for port, proto, address, program in sorted(ports)))
        for port, proto in sorted({(p, proto) for p, proto, _, _ in ports if p in self.DANGEROUS_PORTS}):
            here = [(a, prog) for p, pr, a, prog in sorted(ports) if (p, pr) == (port, proto)]
            svc  = self.DANGEROUS_PORTS[port]
            raw  = "\n".join(f"{proto} {a}:{port} {prog}".rstrip() for a, prog in here)
            if all(a.startswith("127.") or a == "::1" or a.startswith("::ffff:127.") for a, _ in here):
                self._add(SeverityLevel.INFO, f"Only for this machine: {svc} ({proto} {port})", "Not reachable from the network.", evidence=raw, key=f"Port {proto} {port}")
                continue
            sev = SeverityLevel.HIGH if port in (23, 512, 513, 514) and proto == "tcp" else SeverityLevel.MEDIUM
            self._add(sev, f"Exposed: {svc} ({proto} {port})",
                      f"Port {port} ({svc}) accepts connections from the network.", evidence=raw,
                      suggestion=f"Ensure {svc} on port {port} is intentional and firewalled.", key=f"Port {proto} {port}")
