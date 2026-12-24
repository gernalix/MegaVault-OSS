"""Local command-menu routing. The service still obtains credentials from 1Password."""
from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from urllib.parse import urlsplit

from . import private_storage as storage
from .runtime_db import RUNTIME_DIR

SETTINGS = RUNTIME_DIR / "private-settings.sqlite"
_ENV = "MEGAVAULT_TELEGRAM_WEBAPP_ORIGIN"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


@dataclass(frozen=True)
class Route:
    origin: str
    bot_username: str

    def __post_init__(self):
        if not isinstance(self.origin, str) or not re.fullmatch(
                rf"https://{_LABEL}(?:\.{_LABEL})+(?::[1-9][0-9]{{0,4}})?", self.origin):
            raise ValueError("An HTTPS origin is required")
        parts = urlsplit(self.origin)
        if len(parts.hostname) > 253 or parts.port == 443:
            raise ValueError("Use a canonical origin")
        if not isinstance(self.bot_username, str) or not re.fullmatch(
                r"[a-z][a-z0-9_]{1,28}bot", self.bot_username, re.ASCII):
            raise ValueError("Unexpected bot identity")


def load(path: Path = SETTINGS) -> Route:
    storage.private_dir(path.parent)
    file = storage.private_file(path)
    for ext in ("-wal", "-shm", "-journal"):
        if os.path.lexists(str(file) + ext):
            storage.private_file(Path(str(file) + ext))
    with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        if db.execute("SELECT type FROM sqlite_schema WHERE name='command_menu'").fetchall() != [("table",)]:
            raise ValueError("Missing command menu")
        rows = db.execute("SELECT singleton, origin, bot_username FROM command_menu LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise ValueError("Expected one private route")
    return Route(*rows[0][1:])


def origin(path: Path = SETTINGS) -> str:
    approved = load(path).origin
    # A cached pre-migration unit may still supply its origin. Never let it
    # silently override the owner's record or grant access to another site.
    if _ENV in os.environ and os.environ[_ENV] != approved:
        raise ValueError("Conflicting origin")
    return approved


def initialize(route: Route, path: Path = SETTINGS) -> None:
    if not isinstance(route, Route):
        raise ValueError("Invalid route")
    parent = storage.private_dir(path.parent)
    target = storage.outside_git(path)
    if os.path.lexists(target):
        if load(target) != route:
            raise ValueError("Keep the existing installation")
        return
    if any(os.path.lexists(str(target) + ext) for ext in ("-wal", "-shm", "-journal")):
        raise ValueError("Recovery files already present")
    with tempfile.TemporaryDirectory(dir=parent) as directory:
        staged = Path(directory) / "route.sqlite"
        staged.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(staged)) as db, db:
            db.execute("""CREATE TABLE command_menu(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                origin TEXT NOT NULL, bot_username TEXT NOT NULL
            ) STRICT""")
            db.execute("INSERT INTO command_menu VALUES(1,?,?)", (route.origin, route.bot_username))
            storage.verify(db)
        if load(staged) != route:
            raise ValueError("Route readback mismatch")
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        os.link(staged, target)
        storage.sync_dir(parent)
    if load(target) != route:
        raise ValueError("Published route mismatch")


def _fields(pairs):
    if len(pairs) != 2 or {name for name, _ in pairs} != {"origin", "bot_username"}:
        raise ValueError("Unexpected fields")
    return dict(pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", action="store_true", help="read two non-secret fields from stdin")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.initialize:
            raw = sys.stdin.buffer.read(1025)
            if len(raw) > 1024:
                raise ValueError("Oversized input")
            initialize(Route(**json.loads(raw, object_pairs_hook=_fields)))
        origin()
    except (ValueError, TypeError, OSError, sqlite3.Error, RecursionError):
        parser.exit(1, "Private menu configuration unavailable or inconsistent.\n")
    print("Private menu verified")


if __name__ == "__main__":
    main()
