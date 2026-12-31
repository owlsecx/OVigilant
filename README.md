<h1 align="center">🦉 OVigilant</h1>

<p align="center"><b>Host security audit scanner across system, network, ports, users, processes and services</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OVigilant/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVigilant is a system monitoring and security audit tool for Debian Linux. It runs eleven audit modules — system, network, ports, users, processes, services, files, logs, firewall, cron and security — and reports findings by severity. It can run every module or a chosen subset, show quick system and network information, and save results to a file in JSON or another supported format.

---

## ✨ Features

- Eleven audit modules: system, network, ports, users, processes, services, files, logs, firewall, cron and security
- Full scan or a selected subset of modules (--modules)
- Severity filtering on the screen (--severity LEVEL shows this level and higher ones); a saved report holds everything
- What a run could not check, for example without root, is listed instead of passing as good
- Comparison with an earlier scan (--baseline, or `compare` for two saved reports): new, resolved, worse, better, and changed lists such as SUID files
- Accepted findings with reason and end date (--accept)
- Quick system and network information (sysinfo) and a module list with descriptions (list-modules)
- Result saving as JSON, self-contained HTML page, CSV, XML or text (-o, -f) or skipping the save prompt (--no-save)
- Rich terminal output with a plain --no-color mode, verbose logging and an optional log file

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**; `psutil` (memory, disk and CPU figures) and `rich` (coloured tables) are optional; without `psutil` those checks are listed as not checked

## 📥 Install

```bash
git clone https://github.com/owlsecx/OVigilant.git
cd OVigilant
pip install .          # installs the `OVigilant` command
# or run it without installing:
python3 -m ovigilant
```

## 🚀 Usage

```bash
OVigilant scan
OVigilant scan -m users ports security --severity high
OVigilant scan -o report.html
OVigilant scan -o report.json
OVigilant scan --baseline report.json
OVigilant compare old.json new.json
OVigilant sysinfo
OVigilant list-modules
OVigilant --help

# without installing:
python3 -m ovigilant --help
```

### Accepted findings

`--accept accepted.json` takes known findings out of the counts; they stay listed. `finding`
is the title or the key of a finding in the JSON report and may use `*` and `?`:

```json
[
  {"module": "ports", "finding": "Port tcp 22", "reason": "administration", "expires": "2027-06-30"}
]
```

---
## 🗂️ Project layout

A Python package (`ovigilant/`): `cli`, `cli_helpers`, `compare`, `constants`, `deps`, `display`, `engine`, `entry_point`, `enums`, `helpers`, `htmlkit`, `interrupt`, `logger`, `models`, `modules_cron`, `modules_files`, `modules_firewall`, `modules_logs`, `modules_network`, `modules_ports`, `modules_processes`, `modules_security`, `modules_services`, `modules_system`, `modules_users`, `output`, `registry`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVigilant/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
