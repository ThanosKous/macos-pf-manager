#!/usr/bin/env python3
#
# ==============================================================================
#  macOS PF Firewall Manager
# ==============================================================================
#
#  Description:
#      Interactive Packet Filter (PF) Firewall Manager for macOS.
#      Provides a menu-driven interface for creating, managing and deploying
#      PF anchor blocklists safely.
#
#  Author:
#      PsySecOps
#
#  GitHub:
#      https://github.com/ThanosKous
#
#  Copyright:
#      Copyright (c) 2026 PsySecOps
#
#  License:
#      MIT License
#
#  Repository:
#      https://github.com/ThanosKous/macos-pf-manager
#
# ==============================================================================

__title__ = "macOS PF Firewall Manager"
__author__ = "PsySecOps"
__version__ = "1.0.0"
__license__ = "MIT"

import os
import re
import shutil
import subprocess
import ipaddress
from pathlib import Path
from datetime import datetime


ANCHORS_DIR = Path("/etc/pf.anchors")
PF_CONF = Path("/etc/pf.conf")
BACKUP_DIR = Path("/etc/pf.backups")
DEFAULT_IFACE = "en0"


def require_root() -> None:
    if os.geteuid() != 0:
        print("This script must be run with sudo/root.")
        raise SystemExit(1)


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []

    try:
        return path.read_text(encoding="utf-8").splitlines(keepends=True)
    except OSError as error:
        print(f"Failed to read {path}: {error}")
        return []


def write_lines(path: Path, lines: list[str]) -> bool:
    try:
        path.write_text("".join(lines), encoding="utf-8")
        return True
    except OSError as error:
        print(f"Failed to write {path}: {error}")
        return False


def backup_file(path: Path) -> Path | None:
    try:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = BACKUP_DIR / f"{path.name}.{timestamp}.bak"
        shutil.copy2(path, backup_path)
        return backup_path
    except OSError as error:
        print(f"Failed to create backup for {path}: {error}")
        return None


def validate_blocklist_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]+", name))


def validate_interface_name(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]+", value))


def validate_ip_or_subnet(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def validate_port(value: str) -> bool:
    if re.fullmatch(r"\d+", value):
        port = int(value)
        return 1 <= port <= 65535

    if re.fullmatch(r"\d+:\d+", value):
        start, end = map(int, value.split(":"))
        return 1 <= start <= end <= 65535

    return False


def get_blocklist_path() -> tuple[str, Path]:
    while True:
        name = input("Enter blocklist name, or 'q' to quit: ").strip()

        if name.lower() == "q":
            print("Exiting.")
            raise SystemExit(0)

        if not name:
            print("Blocklist name is required.")
            continue

        if not validate_blocklist_name(name):
            print("Invalid name. Use only letters, numbers, dots, dashes, and underscores.")
            continue

        return name, ANCHORS_DIR / name


def get_interface() -> str:
    iface = input(f"Network interface, default {DEFAULT_IFACE}: ").strip() or DEFAULT_IFACE

    if not validate_interface_name(iface):
        print(f"Invalid interface name. Using default: {DEFAULT_IFACE}")
        return DEFAULT_IFACE

    return iface


def anchor_exists(name: str, lines: list[str]) -> bool:
    anchor_line = f'anchor "{name}"'
    load_line = f'load anchor "{name}"'
    return any(anchor_line in line or load_line in line for line in lines)


def append_anchor_to_pf(name: str) -> bool:
    lines = read_lines(PF_CONF)

    if anchor_exists(name, lines):
        print("Anchor already exists in pf.conf.")
        return False

    anchor_line = f'anchor "{name}"\n'
    load_line = f'load anchor "{name}" from "/etc/pf.anchors/{name}"\n'

    print("\nThe following lines will be added to /etc/pf.conf:")
    print(anchor_line.strip())
    print(load_line.strip())

    confirm = input("Proceed? (y/n): ").strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return False

    backup_path = backup_file(PF_CONF)
    if backup_path is None:
        print("Cancelled because backup could not be created.")
        return False

    print(f"Backup created: {backup_path}")

    lines.append("\n")
    lines.append(anchor_line)
    lines.append(load_line)

    return write_lines(PF_CONF, lines)


def remove_anchor_from_pf(name: str) -> bool:
    lines = read_lines(PF_CONF)

    new_lines = [
        line for line in lines
        if f'anchor "{name}"' not in line
        and f'load anchor "{name}"' not in line
    ]

    if lines == new_lines:
        print("No matching anchor entries found in pf.conf.")
        return False

    confirm = input("Remove anchor from pf.conf and reload firewall? (y/n): ").strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return False

    backup_path = backup_file(PF_CONF)
    if backup_path is None:
        print("Cancelled because backup could not be created.")
        return False

    print(f"Backup created: {backup_path}")

    return write_lines(PF_CONF, new_lines)


def validate_pf_conf() -> bool:
    result = run_cmd(["pfctl", "-nf", str(PF_CONF)])

    if result.returncode != 0:
        print("pf.conf validation failed:")
        print(result.stderr.strip())
        return False

    return True


def apply_pf_changes() -> bool:
    print("\nValidating pf.conf...")

    if not validate_pf_conf():
        print("Changes were not activated.")
        return False

    print("Reloading pf.conf...")
    reload_result = run_cmd(["pfctl", "-f", str(PF_CONF)])

    if reload_result.returncode != 0:
        print("Failed to reload pf.conf:")
        print(reload_result.stderr.strip())
        return False

    enable_result = run_cmd(["pfctl", "-e"])

    if enable_result.returncode not in (0, 1):
        print("Warning: pfctl -e returned an unexpected result:")
        print(enable_result.stderr.strip())

    print("Firewall enabled and configuration loaded.")
    return True


def enable_blocklist(path: Path) -> None:
    name = path.name

    print(f"\nYou are about to enable firewall rules from anchor: {name}")
    confirm = input("This may block network services. Continue? (y/n): ").strip().lower()

    if confirm != "y":
        print("Cancelled.")
        return

    changed = append_anchor_to_pf(name)

    if changed:
        apply_pf_changes()
    else:
        print("No pf.conf change made.")


def disable_blocklist(name: str) -> None:
    print(f"\nDisabling blocklist anchor: {name}")

    changed = remove_anchor_from_pf(name)

    if changed:
        apply_pf_changes()
        print("Blocklist disabled.")


def delete_blocklist(name: str, path: Path) -> None:
    print(f"\nDeleting blocklist: {name}")

    disable_blocklist(name)

    if path.exists():
        confirm = input(f"Delete file {path}? (y/n): ").strip().lower()
        if confirm == "y":
            try:
                path.unlink()
                print("Blocklist file deleted.")
            except OSError as error:
                print(f"Failed to delete {path}: {error}")
        else:
            print("File deletion cancelled.")


def show_entries(path: Path) -> None:
    lines = read_lines(path)

    print("\nCurrent entries:")

    if not lines:
        print("(empty)")
    else:
        for index, line in enumerate(lines, 1):
            print(f"{index}: {line.strip()}")

    print()


def add_entry(path: Path) -> None:
    print("\nCREATE NEW FIREWALL RULE\n")

    ip = input("Destination IP/subnet: ").strip()

    if not validate_ip_or_subnet(ip):
        print("Invalid IP or subnet.")
        return

    while True:
        proto = input("Protocol tcp/udp/icmp, default tcp: ").strip().lower() or "tcp"

        if proto in ("tcp", "udp", "icmp"):
            break

        print("Invalid protocol. Choose tcp, udp, or icmp.")

    iface = get_interface()

    if proto == "icmp":
        rule = f"block log drop out quick on {iface} proto icmp to {ip}\n"
    else:
        port = input("Port or range, example 443 or 5228:5230: ").strip()

        if not validate_port(port):
            print("Invalid port or range.")
            return

        rule = f"block log drop out quick on {iface} proto {proto} to {ip} port {port}\n"

    lines = read_lines(path)

    if rule in lines:
        print("This rule already exists.")
        return

    print("\nRule to be added:")
    print(rule.strip())

    confirm = input("Save? (y/n): ").strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return

    if write_lines(path, lines + [rule]):
        print("Rule saved.")


def remove_entry(path: Path) -> None:
    lines = read_lines(path)

    if not lines:
        print("No entries.")
        return

    print("\nEntries:")
    for index, line in enumerate(lines, 1):
        print(f"{index}: {line.strip()}")

    selected = input("\nSelect entry number to delete, blank to cancel: ").strip()

    if not selected:
        print("Cancelled.")
        return

    if not selected.isdigit():
        print("Invalid selection.")
        return

    index = int(selected)

    if index < 1 or index > len(lines):
        print("Invalid selection.")
        return

    selected_rule = lines[index - 1].strip()

    confirm = input(f"Remove entry '{selected_rule}'? (y/n): ").strip().lower()

    if confirm != "y":
        print("Cancelled.")
        return

    del lines[index - 1]

    if write_lines(path, lines):
        print("Entry removed.")


def create_blocklist_file(path: Path) -> bool:
    try:
        ANCHORS_DIR.mkdir(parents=True, exist_ok=True)

        if not path.exists():
            path.touch(mode=0o600)
            print(f"Created blocklist: {path}")

        return True

    except OSError as error:
        print(f"Failed to create blocklist file {path}: {error}")
        return False


def menu(path: Path) -> None:
    name = path.name

    while True:
        print(f"""
==== macOS PF Firewall Manager ====
by {__author__}
Version {__version__}

Blocklist file: {path}

1) Show entries
2) Add new entry
3) Remove entry
4) Enable firewall with this blocklist
5) Disable this blocklist
6) Delete blocklist completely
7) Validate pf.conf
8) Quit
""")

        choice = input("Select option: ").strip()

        if choice == "1":
            show_entries(path)
        elif choice == "2":
            add_entry(path)
        elif choice == "3":
            remove_entry(path)
        elif choice == "4":
            enable_blocklist(path)
        elif choice == "5":
            disable_blocklist(name)
        elif choice == "6":
            delete_blocklist(name, path)
        elif choice == "7":
            if validate_pf_conf():
                print("pf.conf is valid.")
            else:
                print("pf.conf has errors.")
        elif choice == "8":
            print("Goodbye.")
            break
        else:
            print("Invalid option.")


def main() -> None:
    require_root()
    _, path = get_blocklist_path()

    if not create_blocklist_file(path):
        raise SystemExit(1)

    menu(path)


if __name__ == "__main__":
    main()