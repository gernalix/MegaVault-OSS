"""Unix storage primitives for project owners. No implicit migrations or secrets."""
from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


def outside_git(path: Path) -> Path:
    """Reject worktrees (including .git files), symlinks and bare repositories."""
    path = path.expanduser().absolute()
    for part in (path, *path.parents):
        if part.is_symlink() or part.name in {".git", ".."} or os.path.lexists(part / ".git"):
            raise ValueError("private storage requires a physical path outside Git")
        if (part / "HEAD").is_file() and (part / "objects").is_dir() and (part / "refs").is_dir():
            raise ValueError("bare Git repository")
    return path


def private_dir(directory: Path) -> Path:
    """Create missing parents owner-only. Never chmod a caller's existing shared directory."""
    directory = outside_git(directory)
    if directory in (Path.home(), Path(directory.anchor)):
        raise ValueError("a dedicated directory is required")
    pending = []
    current = directory
    while not current.exists():
        pending.append(current)
        current = current.parent
    for new in reversed(pending):
        new.mkdir(mode=0o700)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError("expected an owned 0700 directory")
    return directory


def private_file(path: Path) -> Path:
    path = outside_git(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise PermissionError("expected an owned 0600 file")
    return path


def _ready(path: Path) -> None:
    private_file(path)
    private_dir(path.parent)
    for ext in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(path) + ext)
        if os.path.lexists(sidecar):
            private_file(sidecar)


def verify(conn: sqlite3.Connection) -> None:
    if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("database integrity failed")
    if conn.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("foreign key violation")


def _layout(conn: sqlite3.Connection) -> tuple:
    return (
        conn.execute("PRAGMA application_id").fetchone(),
        conn.execute("PRAGMA user_version").fetchone(),
        conn.execute("PRAGMA page_count").fetchone(),
        conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name").fetchall(),
    )


def sync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def backup(database: Path, folder: Path) -> Path:
    """Back up committed state (including WAL), verify on reopen and publish without replacement."""
    database = outside_git(database)
    _ready(database)
    folder = private_dir(folder)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        target = Path(temp) / "snapshot.sqlite"
        target.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as src:
            src.execute("BEGIN")
            original = _layout(src)
            with closing(sqlite3.connect(target)) as dst:
                src.backup(dst)
        with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as check:
            verify(check)
            if _layout(check) != original:
                raise ValueError("backup readback mismatch")
        with target.open("rb") as file:
            os.fsync(file.fileno())
        result = folder / f"{database.stem}-{stamp}.sqlite"
        os.link(target, result)
        sync_dir(folder)
    return private_file(result)


@contextmanager
def migration(database: Path, folder: Path) -> Iterator[sqlite3.Connection]:
    """One writer, one verified pre-image. Use execute() inside the transaction, never executescript()."""
    database = outside_git(database)
    _ready(database)
    with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, isolation_level=None)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE")
        try:
            # The reserved lock prevents another writer changing the source between
            # this separate read-only snapshot and the first schema/data operation.
            backup(database, folder)
            db.set_authorizer(_migration_guard)
            try:
                yield db
            finally:
                db.set_authorizer(None)
            if not db.in_transaction:
                raise RuntimeError("owner ended migration transaction early")
            verify(db)
            db.commit()
        except BaseException:
            db.rollback()
            raise

_FORBIDDEN = {
    sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH,
    sqlite3.SQLITE_DROP_TABLE, sqlite3.SQLITE_DROP_VIEW, sqlite3.SQLITE_DROP_TRIGGER,
    sqlite3.SQLITE_DROP_INDEX, sqlite3.SQLITE_DROP_VTABLE, sqlite3.SQLITE_DELETE,
    sqlite3.SQLITE_PRAGMA, sqlite3.SQLITE_ALTER_TABLE,
}


def _migration_guard(action, arg1, arg2, database, trigger):
    # Bound trusted owner code to the same transaction. This is not a SQL sandbox.
    return sqlite3.SQLITE_DENY if action in _FORBIDDEN else sqlite3.SQLITE_OK
