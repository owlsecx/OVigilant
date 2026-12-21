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

from .deps import Dict, List, Path
from .enums import SeverityLevel
from .helpers import run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Network Module ────────────────────────────────────────────────────────────
class NetworkModule(BaseModule):
    NAME = "network"

    def run(self) -> List[Finding]:
        self._check_interfaces(); self._check_default_gw()
        self._check_dns(); self._check_ip_forward(); self._check_arp()
        return self.findings

    def get_info(self) -> Dict[str, str]:
        info: Dict[str, str] = {}
        out, _, _ = run_cmd("ip -br addr 2>/dev/null || ifconfig 2>/dev/null")
        if out: info["Interfaces"] = out
        out, _, _ = run_cmd("ip route 2>/dev/null")
        if out: info["Routes"] = out
        return info

    def _check_interfaces(self):
        out, _, _ = run_cmd("ip -br addr 2>/dev/null")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "DOWN" and parts[0] != "lo":
                self._add(SeverityLevel.LOW, f"Interface {parts[0]} is DOWN",
                          f"Network interface {parts[0]} is not active.",
                          suggestion=f"Bring up with: ip link set {parts[0]} up")

    def _check_default_gw(self):
        out, _, _ = run_cmd("ip route show default 2>/dev/null")
        if not out:
            self._add(SeverityLevel.HIGH, "No default gateway configured",
                      "No default route found.",
                      suggestion="Add: ip route add default via <GW_IP>")
        else:
            self._add(SeverityLevel.INFO, "Default gateway present", "", evidence=out)

    def _check_dns(self):
        resolv = Path("/etc/resolv.conf")
        if not resolv.exists():
            self._add(SeverityLevel.HIGH, "/etc/resolv.conf missing", "DNS config file absent.")
            return
        content = resolv.read_text(errors="replace")
        ns = [l.split()[1] for l in content.splitlines()
              if l.startswith("nameserver") and len(l.split()) >= 2]
        if not ns:
            self._add(SeverityLevel.MEDIUM, "No DNS servers configured",
                      suggestion="Add: nameserver 1.1.1.1  to /etc/resolv.conf")
        else:
            self._add(SeverityLevel.INFO, "DNS configured", f"Nameservers: {', '.join(ns)}")

    def _check_ip_forward(self):
        out, _, _ = run_cmd("cat /proc/sys/net/ipv4/ip_forward 2>/dev/null")
        if out.strip() == "1":
            self._add(SeverityLevel.MEDIUM, "IP forwarding enabled",
                      "IPv4 forwarding is active. Expected on routers/containers; review otherwise.",
                      suggestion="Disable if unneeded: sysctl -w net.ipv4.ip_forward=0")

    def _check_arp(self):
        out, _, _ = run_cmd("arp -n 2>/dev/null | awk 'NR>1{print $1,$3}' | head -30")
        if out:
            self._add(SeverityLevel.INFO, "ARP table", "Current ARP cache:", evidence=out)
