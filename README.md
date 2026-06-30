# macOS PF Firewall Manager

> Interactive Packet Filter (PF) Firewall Management Utility for macOS

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![Platform](https://img.shields.io/badge/Platform-macOS-lightgrey.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

---

## Overview

macOS PF Firewall Manager is an interactive Python application that simplifies the management of Apple's built-in Packet Filter (PF) firewall.

Instead of manually editing `/etc/pf.conf`, the application provides a simple menu-driven interface for creating, managing and deploying PF anchor blocklists safely.

The program validates the firewall configuration before applying changes and automatically creates backups to help prevent configuration errors.

---

## Features

- Create and manage PF anchor blocklists
- Interactive firewall rule creation
- Add TCP, UDP and ICMP rules
- Enable or disable blocklists
- Remove blocklists
- Automatic backup of `/etc/pf.conf`
- PF syntax validation before reload
- IP/CIDR validation
- Port validation
- Duplicate rule detection
- Interactive terminal interface

---

## Requirements

- macOS
- Python 3.10 or newer
- Root privileges (`sudo`)
- Packet Filter (PF)

No third-party Python libraries are required.

---

## Installation

Clone the repository:

```bash
git clone https://github.com/ThanosKous/macos-pf-manager.git

cd macos-pf-manager
```

Run the application:

```bash
sudo python3 macos_pf_manager.py
```

---

## Menu

```
==== macOS PF Firewall Manager ====

1) Show entries
2) Add new entry
3) Remove entry
4) Enable firewall with this blocklist
5) Disable this blocklist
6) Delete blocklist completely
7) Validate pf.conf
8) Quit
```

---

## Example Rule

Destination:

```
192.168.1.50
```

Protocol:

```
TCP
```

Port:

```
443
```

Generated PF Rule:

```
block log drop out quick on en0 proto tcp to 192.168.1.50 port 443
```

---

## Safety

Before applying any firewall changes the program:

- Validates the PF configuration
- Creates automatic backups
- Checks for duplicate rules
- Validates IP addresses and CIDR notation
- Validates ports and ranges

Changes are only applied if `pfctl` reports a valid configuration.

---

## Project Structure

```
macos-pf-manager/
│
├── macos_pf_manager.py
├── README.md
├── LICENSE
└── .gitignore
```

---

## Disclaimer

This application modifies the macOS Packet Filter configuration.

Incorrect firewall rules may interrupt network connectivity.

Always review your firewall rules before enabling them.

Use at your own risk.

---

## Author

**PsySecOps**

Python Developer • Cybersecurity Enthusiast

GitHub:
https://github.com/ThanosKous

---

## License

MIT License

Copyright © 2026 PsySecOps

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files to deal in the Software without restriction, subject to the conditions of the MIT License.
