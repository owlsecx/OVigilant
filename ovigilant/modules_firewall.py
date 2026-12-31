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

from .deps import Dict, List, re
from .enums import SeverityLevel
from .helpers import is_root, run_cmd
from .models import Finding
from .modules_system import BaseModule

# ── Firewall Module ──
def iptables_filters_input(rules: str) -> bool:
    """Does "iptables -S" stop anything that comes in?"""
    if re.search(r"^-P INPUT (?:DROP|REJECT)", rules, re.M):
        return True
    # a rule of INPUT, or of a chain it jumps to, that drops or rejects
    chains, seen = ["INPUT"], set()
    while chains:
        chain = chains.pop()
        if chain in seen:
            continue
        seen.add(chain)
        for target in re.findall(rf"^-A {re.escape(chain)} .*?-[jg] (\S+)", rules, re.M):
            if target in ("DROP", "REJECT"):
                return True
            chains.append(target)
    return False

def nftables_filters_input(ruleset: str) -> bool:
    """Is there an input chain that drops or rejects, by policy, rule or a chain it jumps to?"""
    chains: Dict[str, str] = {}
    name = None
    for line in ruleset.splitlines():
        m = re.match(r"\s*chain (\S+) \{", line)
        if m:
            name = m.group(1)
            chains.setdefault(name, "")
        elif line.strip() == "}":
            name = None
        elif name:
            chains[name] += line + "\n"
    todo, seen = [n for n, text in chains.items() if "hook input" in text], set()
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        text = chains.get(n, "")
        if re.search(r"policy drop|\b(?:drop|reject)\b", text):
            return True
        todo += re.findall(r"\b(?:jump|goto) (\S+)", text)
    return False

class FirewallModule(BaseModule):
    NAME = "firewall"

    def run(self) -> List[Finding]:
        if not is_root():
            self._skip("firewall rules", "needs root")
            return self.findings
        active = [self._check_ufw(), self._check_iptables(), self._check_nftables()]
        if active == [None, None, None]:
            self._skip("firewall rules", "neither ufw, iptables nor nft is installed")
        elif not any(active):
            self._add(SeverityLevel.MEDIUM, "Incoming traffic is not filtered",
                      "Neither ufw, iptables nor nftables stops anything that comes in.",
                      suggestion="Enable: ufw default deny incoming && ufw enable", key="Incoming traffic")
        else:
            self._add(SeverityLevel.INFO, "Incoming traffic is filtered", "", key="Incoming traffic")
        return self.findings

    # each returns True: filters, False: does not, None: not installed

    def _check_ufw(self):
        out, _, rc = run_cmd(["ufw", "status"])
        if rc != 0:
            return None
        active = "Status: active" in out
        self._add(SeverityLevel.INFO, "UFW is active" if active else "UFW is installed but not enabled", "", evidence=out, key="UFW")
        return active

    def _check_iptables(self):
        found = None
        for tool in ("iptables", "ip6tables"):
            out, _, rc = run_cmd([tool, "-S"])
            if rc == 0:
                good = iptables_filters_input(out)
                self._add(SeverityLevel.INFO, f"{tool}: incoming traffic {'filtered' if good else 'not filtered'}", "", evidence=out, key=tool)
                found = bool(found) or good
        return found

    def _check_nftables(self):
        out, _, rc = run_cmd(["nft", "list", "ruleset"])
        if rc != 0:
            return None
        good = nftables_filters_input(out)
        if out:
            self._add(SeverityLevel.INFO, f"nftables: incoming traffic {'filtered' if good else 'not filtered'}", "", evidence=out, key="nftables")
        return good
