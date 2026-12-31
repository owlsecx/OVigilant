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

from .deps import Dict, List, Optional, Tuple, datetime, hashlib, os, socket, subprocess, sys

# ─── Helper Utilities ────────────────────────────────────────────────────────
def _environment() -> Dict[str, str]:
    """English messages, and not the library path of a packaged program."""
    env = {**os.environ, "LC_ALL": "C", "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
    if hasattr(sys, "_MEIPASS"):
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    return env

def run_cmd(cmd: List[str], timeout: int = 60) -> Tuple[str, str, int]:
    """(output, errors, exit code); the code is -1 if it did not run to its end."""
    try:
        proc = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, env=_environment(), text=True, errors="replace")
        return proc.stdout.rstrip(), proc.stderr.strip(), proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"{cmd[0]}: no answer after {timeout} s", -1
    except OSError as e:
        return "", f"{cmd[0]}: {e.strerror or e}", -1

def read_text(path: str) -> Optional[str]:
    """None if it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None

def bytes_to_human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"

def generate_scan_id() -> str:
    ts  = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    uid = hashlib.md5(os.urandom(8)).hexdigest()[:6].upper()
    return f"OVG-{ts}-{uid}"

def is_root() -> bool:
    return os.geteuid() == 0

def get_hostname() -> str:
    return socket.gethostname()
