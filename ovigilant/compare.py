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

from .deps import Any, Dict, List, date, fnmatchcase, json
from .enums import LEVELS
from .models import ScanResult

# ─── Accepted Findings and Comparison ──
def load_accepted(path: str) -> List[Dict[str, str]]:
    """[{"module": "ports", "finding": "Port tcp 22", "reason": "…", "expires": "2027-06-30"}]
    finding is the key or title and may use * and ?. ValueError tells what is wrong."""
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("a list of entries is expected")
    for n, e in enumerate(data, 1):
        if not isinstance(e, dict) or not e.get("finding") or not str(e.get("reason") or "").strip():
            raise ValueError(f'entry {n} needs "finding" and "reason"')
        if e.get("expires"):
            date.fromisoformat(str(e["expires"]))
    return [e for e in data if not e.get("expires") or date.fromisoformat(str(e["expires"])) >= date.today()]

def apply_accepted(result: ScanResult, entries: List[Dict[str, str]]) -> None:
    """Accepted findings leave the counts and stay listed."""
    left = []
    for f in result.findings:
        e = next((e for e in entries if fnmatchcase(f.module, str(e.get("module", "*")))
                  and (fnmatchcase(f.key, str(e["finding"])) or fnmatchcase(f.title, str(e["finding"])))), None)
        if e and f.severity.value != "INFO":
            result.accepted.append({**f.to_dict(), "reason": str(e["reason"])})
        else:
            left.append(f)
    result.findings = left

def read_report(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list) or not isinstance(data.get("modules"), list):
        raise ValueError("this is no JSON report of OVigilant")
    if any(not isinstance(f, dict) or not f.get("key") for f in data["findings"]):
        raise ValueError("this report is from a version before 2.0.0 and cannot be compared")
    return data

def _all(report: Dict[str, Any]) -> Dict[Any, Dict[str, Any]]:
    return {(f["module"], f["key"]): f for f in report["findings"] + report.get("accepted", [])}

def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Only modules that both scans ran can be compared."""
    a, b = _all(old), _all(new)
    both = set(old["modules"]) & set(new["modules"])
    a, b = ({k: f for k, f in part.items() if k[0] in both} for part in (a, b))
    show = lambda f: {"module": f["module"], "severity": f["severity"], "title": f["title"]}
    out: Dict[str, Any] = {"old": old.get("start", ""), "modules": sorted(both),
                           "new": [show(b[k]) for k in b if k not in a and b[k]["severity"] != "INFO"],
                           "resolved": [show(a[k]) for k in a if k not in b and a[k]["severity"] != "INFO"], "changed": [], "lists": []}
    for k in b:
        if k not in a:
            continue
        if a[k]["severity"] != b[k]["severity"]:
            worse = LEVELS.index(b[k]["severity"]) > LEVELS.index(a[k]["severity"])
            out["changed"].append({"module": k[0], "title": b[k]["title"], "from": a[k]["severity"], "to": b[k]["severity"], "worse": worse})
        if b[k].get("listing"):
            before, after = (set(x["evidence"].splitlines()) for x in (a[k], b[k]))
            if before != after:
                out["lists"].append({"module": k[0], "list": k[1], "added": sorted(after - before), "removed": sorted(before - after)})
    return out

def comparison_lines(c: Dict[str, Any]) -> List[str]:
    lines  = [f"+ new      [{f['severity']}] {f['module']}: {f['title']}" for f in c["new"]]
    lines += [f"- resolved [{f['severity']}] {f['module']}: {f['title']}" for f in c["resolved"]]
    lines += [f"~ {'worse ' if f['worse'] else 'better'}   [{f['from']} → {f['to']}] {f['module']}: {f['title']}" for f in c["changed"]]
    for item in c["lists"]:
        lines += [f"+ {item['module']}: {item['list']}: {x}" for x in item["added"]] + [f"- {item['module']}: {item['list']}: {x}" for x in item["removed"]]
    return lines or ["no difference"]
