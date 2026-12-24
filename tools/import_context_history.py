#!/usr/bin/env python3
"""Offline, lossless import of a frozen context checkout. No collector or network."""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import zlib

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai import private_storage as storage
from tools.private_source import git, relative


def snapshot(source, revision):
    if (source.resolve() != source or git(source, "rev-parse", "--show-prefix").strip()
            or revision != git(source, "rev-parse", "--verify", "HEAD").decode().strip()):
        raise ValueError("Check input revision")
    types = {"timeline": ".jsonl", "summaries": ".json", "metadata": ".json", "incidents": ".json"}
    for record in git(source, "ls-tree", "-r", "-z", revision).split(b"\0"):
        if not record:
            continue
        meta, name = record.decode().split("\t", 1)
        mode, kind, oid = meta.split()
        path = relative(name)
        if (kind != "blob" or mode != "100644" or len(path.parts) < 2 or
                types.get(path.parts[0]) != path.suffix):
            raise ValueError("Unexpected history member")
        file = source / name
        info = file.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or file.resolve() != file
                or info.st_size > 256 * 1024 * 1024):
            raise ValueError("Review file type or size")
        data = file.read_bytes()
        if git(source, "hash-object", "--no-filters", "--stdin", data=data).decode().strip() != oid:
            raise ValueError("Local changes detected")
        yield name, data


def verify(database: Path, source: Path, revision: str) -> int:
    storage.private_file(database)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        storage.verify(db)
        if db.execute("SELECT commit_id FROM provenance").fetchall() != [(revision,)]:
            raise ValueError("Different source")
        count = 0
        for name, original in snapshot(source, revision):
            row = db.execute("SELECT checksum,content FROM partitions WHERE path=?", (name,)).fetchone()
            if (not row or hashlib.sha256(original).digest() != row[0]
                    or zlib.decompress(row[1]) != original):
                raise ValueError("Readback mismatch")
            count += 1
        if not count or count != db.execute("SELECT COUNT(*) FROM partitions").fetchone()[0]:
            raise ValueError("Unexpected archive size")
    return count


def freeze(source: Path, revision: str, folder: Path):
    folder = storage.private_dir(folder)
    destination = folder / "private-archive.sqlite"
    if os.path.lexists(destination):
        raise FileExistsError("Preserve the previous archive")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        path = Path(temp) / destination.name
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE provenance(commit_id TEXT PRIMARY KEY NOT NULL);
                CREATE TABLE partitions(path TEXT PRIMARY KEY NOT NULL, content BLOB NOT NULL,
                                        checksum BLOB NOT NULL);
                PRAGMA user_version=1;
            """)
            db.execute("INSERT INTO provenance VALUES (?)", (revision,))
            for name, raw in snapshot(source, revision):
                db.execute("INSERT INTO partitions VALUES (?,?,?)",
                           (name, zlib.compress(raw), hashlib.sha256(raw).digest()))
        count = verify(path, source, revision)
        copy = storage.backup(path, folder / "backups")
        if verify(copy, source, revision) != count:
            raise ValueError("Backup mismatch")
        os.link(path, destination)
        storage.sync_dir(folder)
    return verify(destination, source, revision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        folder = args.folder.expanduser().absolute()
        source = args.source.expanduser().absolute()
        if args.verify:
            count = verify(folder / "private-archive.sqlite", source, args.revision)
        else:
            count = freeze(source, args.revision, folder)
        print(f"OK partitions={count}")
        return 0
    except (OSError, sqlite3.Error, ValueError, zlib.error, subprocess.SubprocessError) as exc:
        print(f"ERROR category={type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
