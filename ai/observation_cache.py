"""Small, disposable cursors for local read-only commands. No command bodies or logs."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from pathlib import Path


def fingerprint(obj):
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class Cache:
    def __init__(self, db):
        self.db = db

    def get(self, bucket, key):
        row = self.db.execute("SELECT payload FROM observations WHERE bucket=? AND key=?",
                              (bucket, fingerprint(key))).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, bucket, key, value):
        self.db.execute("INSERT OR REPLACE INTO observations VALUES(?,?,?,?)",
                        (bucket, fingerprint(key), json.dumps(value, allow_nan=False), int(time.time())))


@contextmanager
def cache(directory=None, *, github=False):
    """Serialize a single observation. Roll back on a failed or incomplete read."""
    root = Path(directory or Path(os.environ.get("XDG_STATE_HOME", Path.home()/".local/state"))
                /"megavault"/("actions-delta" if github else "operational-checks")).expanduser().absolute()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or root.resolve() != root):
        raise ValueError("private_state_directory_required")
    file = root/"observations.sqlite"
    for suffix in ("-wal", "-shm", "-journal", ""):
        path = Path(str(file)+suffix)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                         | (0 if suffix else os.O_CREAT), 0o600)
        except FileNotFoundError:
            if suffix:
                continue
            raise
        try:
            s = os.fstat(fd)
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1
                    or s.st_uid != os.geteuid() or s.st_mode & 0o077):
                raise ValueError("unsafe_state_file")
        finally:
            os.close(fd)
    with closing(sqlite3.connect(file, timeout=10)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        app = db.execute("PRAGMA application_id").fetchone()[0]
        if app != 0x4D564F31:
            if app or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise ValueError("unexpected_state_file")
            db.execute("PRAGMA application_id=0x4D564F31")
        db.execute("""CREATE TABLE IF NOT EXISTS observations (
                      bucket TEXT NOT NULL, key TEXT NOT NULL, payload TEXT NOT NULL,
                      observed INTEGER NOT NULL, PRIMARY KEY(bucket,key))""")
        db.execute("DELETE FROM observations WHERE observed < ?", (int(time.time()) - 30*86400,))
        yield Cache(db)
