#!/usr/bin/env python3
"""Install or remove only the MegaVault SQLite inventory timer."""
from __future__ import annotations

import argparse
import sqlite3
import subprocess
from pathlib import Path


REPO = Path.home() / "MegaVault"
UNIT_DIR = Path.home() / ".config" / "systemd" / "user"
UNITS = ("megavault-database-inventory.service", "megavault-database-inventory.timer")


def source(name: str) -> Path:
    return REPO / "tools" / "systemd" / name


def verify_source() -> None:
    if Path(__file__).resolve().parents[1] != REPO.resolve():
        raise SystemExit("install_from_integrated_canonical_checkout_only")
    if not all(source(name).is_file() for name in UNITS):
        raise SystemExit("inventory_unit_source_missing")
    with sqlite3.connect(f"file:{REPO / 'megavault.sqlite'}?mode=ro", uri=True) as conn:
        if conn.execute("select 1 from sqlite_master where type='table' and name='database_inventory'").fetchone() is None:
            raise SystemExit("database_inventory_missing")


def install() -> None:
    verify_source()
    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    for name in UNITS:
        target = UNIT_DIR / name
        content = source(name).read_bytes()
        if target.exists() and target.read_bytes() != content:
            raise SystemExit("existing_systemd_ownership_conflict:" + name)
        target.write_bytes(content)
    subprocess.run(["systemd-analyze", "--user", "verify", *(str(UNIT_DIR / name) for name in UNITS)], check=True)
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "--user", "enable", "--now", "megavault-database-inventory.timer"], check=True)
    print('{"status":"installed","timer":"megavault-database-inventory.timer"}')


def rollback() -> None:
    subprocess.run(["systemctl", "--user", "disable", "--now", "megavault-database-inventory.timer"], check=False)
    for name in UNITS:
        target = UNIT_DIR / name
        if target.exists() and source(name).is_file() and target.read_bytes() == source(name).read_bytes():
            target.unlink()
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    print('{"status":"rolled_back","timer":"megavault-database-inventory.timer"}')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    rollback() if args.rollback else install()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
