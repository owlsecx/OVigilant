<h1 align="center">🦉 OVigilant</h1>

<p align="center"><b>Host security audit scanner across system, network, ports, users, processes and services</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVigilant is a system monitoring and security audit tool for Debian Linux. It runs eleven audit modules — system, network, ports, users, processes, services, files, logs, firewall, cron and security — and reports findings by severity. It can run every module or a chosen subset, show quick system and network information, and save results to a file in JSON or another supported format.

---

## ✨ Features

- Eleven audit modules: system, network, ports, users, processes, services, files, logs, firewall, cron and security
- Full scan or a selected subset of modules (--modules)
- Severity filtering of the findings (--severity)
- Quick system and network information (sysinfo) and a module list with descriptions (list-modules)
- Result saving to a chosen path and format (-o, -f) or skipping the save prompt (--no-save)
- Rich terminal output with a plain --no-color mode, verbose logging and an optional log file

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**; `psutil`, `requests` and `rich` are optional and the tool falls back to plain output without them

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
OVigilant scan -o report.json -f json
OVigilant sysinfo
OVigilant list-modules
OVigilant --help

# without installing:
python3 -m ovigilant --help
```

## 🗂️ Project layout

A Python package (`ovigilant/`): `cli`, `cli_helpers`, `constants`, `deps`, `display`, `engine`, `entry_point`, `enums`, `helpers`, `logger`, `models`, `modules_cron`, `modules_files`, `modules_firewall`, `modules_logs`, `modules_network`, `modules_ports`, `modules_processes`, `modules_security`, `modules_services`, `modules_system`, `modules_users`, `output`, `registry`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVigilant/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
