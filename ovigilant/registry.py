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

from .deps import Dict
from .modules_cron import CronModule
from .modules_files import FilesModule
from .modules_firewall import FirewallModule
from .modules_logs import LogsModule
from .modules_network import NetworkModule
from .modules_ports import PortsModule
from .modules_processes import ProcessesModule
from .modules_security import SecurityModule
from .modules_services import ServicesModule
from .modules_system import SystemModule
from .modules_users import UsersModule

# ─── Module Registry ─────────────────────────────────────────────────────────
MODULE_MAP: Dict[str, type] = {
    "system":    SystemModule,    "network":   NetworkModule,
    "ports":     PortsModule,     "users":     UsersModule,
    "processes": ProcessesModule, "services":  ServicesModule,
    "files":     FilesModule,     "logs":      LogsModule,
    "firewall":  FirewallModule,  "cron":      CronModule,
    "security":  SecurityModule,
}
