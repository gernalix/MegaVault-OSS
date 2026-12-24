"""Paths and safe cutover helpers for the single writable MegaVault database."""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path


CANONICAL_REPO = Path.home() / "MegaVault"
COMPATIBILITY_DB = CANONICAL_REPO / "megavault.sqlite"
RUNTIME_DIR = Path.home() / ".local" / "share" / "megavault"
RUNTIME_DB = RUNTIME_DIR / "megavault.sqlite"
CANONICAL_LOCK = Path.home() / ".local" / "state" / "megavault" / "canonical-update.lock"


def is_canonical_database(path: Path | str) -> bool:
    """Recognize both names of the same canonical database after cutover."""
    candidate = Path(path).expanduser().resolve(strict=False)
    return candidate in {
        COMPATIBILITY_DB.resolve(strict=False),
        RUNTIME_DB.resolve(strict=False),
    }


def verify_database(path: Path) -> None:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("sqlite_integrity_failed")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("sqlite_foreign_keys_failed")


def open_holder_pids(path: Path) -> list[int]:
    """Return processes holding the database inode open on Linux."""
    identity = path.stat().st_dev, path.stat().st_ino
    holders: set[int] = set()
    for process in Path("/proc").glob("[0-9]*"):
        try:
            pid = int(process.name)
        except ValueError:
            continue
        try:
            descriptors = (process / "fd").iterdir()
            for descriptor in descriptors:
                try:
                    stat = descriptor.stat()
                except (FileNotFoundError, PermissionError, OSError):
                    continue
                if (stat.st_dev, stat.st_ino) == identity:
                    holders.add(pid)
                    break
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return sorted(holders)


def cutover_runtime_database(*, backup: Path) -> dict[str, str]:
    """Move the live DB inode outside Git and install the compatibility symlink.

    The operation is retry-safe.  A crash after the rename is recovered by a
    later call which verifies the runtime file before recreating the link.
    """
    compatibility = COMPATIBILITY_DB
    runtime = RUNTIME_DB
    backup = backup.expanduser().resolve(strict=False)
    runtime.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    runtime.parent.chmod(0o700)

    if compatibility.is_symlink():
        if compatibility.resolve(strict=False) != runtime:
            raise ValueError("compatibility_symlink_points_elsewhere")
        if not runtime.is_file():
            raise ValueError("runtime_database_missing")
        saved_link = runtime.parent / ".megavault-compatibility-link"
        if saved_link.is_symlink() and saved_link.resolve(strict=False) == runtime:
            saved_link.unlink()
        elif saved_link.exists() or saved_link.is_symlink():
            raise ValueError("saved_compatibility_link_invalid")
        verify_database(runtime)
        return {"status": "PASS", "changed": "false", "runtime_db": str(runtime)}

    if runtime.exists():
        if compatibility.exists():
            raise ValueError("two_database_files_present")
        verify_database(runtime)
        saved_link = runtime.parent / ".megavault-compatibility-link"
        if saved_link.is_symlink():
            if saved_link.resolve(strict=False) != runtime:
                raise ValueError("saved_compatibility_symlink_points_elsewhere")
            os.replace(saved_link, compatibility)
            return {"status": "PASS", "changed": "true", "runtime_db": str(runtime)}
        temporary_link = compatibility.with_name(".megavault.sqlite.link.tmp")
        if temporary_link.exists() or temporary_link.is_symlink():
            temporary_link.unlink()
        temporary_link.symlink_to(runtime)
        os.replace(temporary_link, compatibility)
        return {"status": "PASS", "changed": "true", "runtime_db": str(runtime)}

    if not compatibility.is_file():
        raise ValueError("compatibility_database_missing")
    if not backup.is_file():
        raise ValueError("verified_backup_missing")
    verify_database(compatibility)
    verify_database(backup)
    holders = open_holder_pids(compatibility)
    if holders:
        raise ValueError("database_open_by_other_process:" + ",".join(map(str, holders)))
    if compatibility.stat().st_dev != runtime.parent.stat().st_dev:
        raise ValueError("runtime_directory_not_same_filesystem")
    for suffix in ("-journal", "-wal", "-shm"):
        if Path(str(compatibility) + suffix).exists():
            raise ValueError("sqlite_sidecar_present:" + suffix)

    original_inode = compatibility.stat().st_ino
    os.replace(compatibility, runtime)
    runtime.chmod(0o600)
    temporary_link = compatibility.with_name(".megavault.sqlite.link.tmp")
    if temporary_link.exists() or temporary_link.is_symlink():
        temporary_link.unlink()
    temporary_link.symlink_to(runtime)
    os.replace(temporary_link, compatibility)
    if compatibility.stat().st_ino != original_inode or not compatibility.samefile(runtime):
        raise ValueError("runtime_inode_changed")
    verify_database(runtime)
    return {"status": "PASS", "changed": "true", "runtime_db": str(runtime)}
