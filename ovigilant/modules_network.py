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

from .deps import Dict, List
from .enums import SeverityLevel
from .helpers import read_text, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Network Module ──
class NetworkModule(BaseModule):
    NAME = "network"

    def run(self) -> List[Finding]:
        self._check_interfaces(); self._check_default_gw()
        self._check_dns(); self._check_ip_forward(); self._check_arp()
        return self.findings

    def get_info(self) -> Dict[str, str]:
        info: Dict[str, str] = {}
        out, _, _ = run_cmd(["ip", "-br", "addr"])
        if out: info["Interfaces"] = "\n" + out
        out, _, _ = run_cmd(["ip", "route"])
        if out: info["Routes"] = "\n" + out
        return info

    def _check_interfaces(self):
        out, err, rc = run_cmd(["ip", "-br", "addr"])
        if rc != 0:
            self._skip("interfaces", err); return
        self._add(SeverityLevel.INFO, "Network interfaces", "", evidence=out)

    def _check_default_gw(self):
        found = [run_cmd(["ip", *family, "route", "show", "default"])[0] for family in ([], ["-6"])]
        if not any(found):
            self._add(SeverityLevel.LOW, "No default gateway configured",
                      "This system reaches only its own networks.",
                      suggestion="Add if unwanted: ip route add default via <GW_IP>", key="Default gateway")
        else:
            self._add(SeverityLevel.INFO, "Default gateway present", "", evidence="\n".join(filter(None, found)), key="Default gateway")

    def _check_dns(self):
        content = read_text("/etc/resolv.conf")
        if content is None:
            self._add(SeverityLevel.MEDIUM, "/etc/resolv.conf missing", "Names cannot be resolved without it.", key="DNS")
            return
        ns = [l.split()[1] for l in content.splitlines()
              if l.startswith("nameserver") and len(l.split()) >= 2]
        if not ns:
            self._add(SeverityLevel.MEDIUM, "No DNS servers configured", "/etc/resolv.conf names no server.",
                      suggestion="Add a line: nameserver <address>", key="DNS")
        else:
            self._add(SeverityLevel.INFO, "DNS configured", f"Nameservers: {', '.join(ns)}", key="DNS")

    def _check_ip_forward(self):
        for name, path in (("IPv4", "/proc/sys/net/ipv4/ip_forward"), ("IPv6", "/proc/sys/net/ipv6/conf/all/forwarding")):
            if (read_text(path) or "").strip() == "1":
                self._add(SeverityLevel.MEDIUM, f"{name} forwarding enabled",
                          "Expected on routers and hosts of containers or virtual machines; review otherwise.",
                          suggestion=f"Disable if unneeded: sysctl -w {path[10:].replace('/', '.')}=0")

    def _check_arp(self):
        out, _, rc = run_cmd(["ip", "neigh"])
        if rc == 0 and out:
            self._add(SeverityLevel.INFO, "Neighbours (ARP / NDP table)", "", evidence=out)
