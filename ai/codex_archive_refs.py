"""Index references to archived native Codex JSONL without copying archive metadata.

MegaVault owns chat and Pn identities. The archive index owns file paths,
hashes and import status; the canonical chat UUID joins these two SQLite stores.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime
import gzip
import hashlib
import math
import re
import tempfile
import zlib
import os
from pathlib import Path
import sqlite3

from .prompt_chats import chat_id
from .prompt_codex import now

from .installation import input_path


def index_path(path=None, *, optional=False):
    selected = path or os.getenv("CODEX_SESSION_ARCHIVE_DB") or input_path("codex", optional=True)
    if selected:
        return Path(selected).expanduser().resolve()
    if not optional:
        raise ValueError("Codex archive index unavailable")
    return None


def indexed_sessions(path):
    """Read a coherent, validated snapshot; never treat archive indexes as writable."""
    db = index_path(path)
    if not db.is_file():
        raise ValueError("Codex archive index unavailable")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=20)) as c:
        c.row_factory = sqlite3.Row
        try:
            rows = [dict(r) for r in c.execute(
                "SELECT archive_id,session_id,raw_archive_path,normalized_path,"
                "source_path,source_sha256,status,first_timestamp_utc,last_timestamp_utc "
                "FROM sessions ORDER BY archive_id"
            )]
        except sqlite3.Error as exc:
            raise ValueError("unsupported Codex archive index") from exc
    # Validate every locator BEFORE touching the writable registry.
    root = db.parent.parent.resolve()
    seen = set()
    for row in rows:
        archive_id = chat_id(row["archive_id"])
        chat_uuid = chat_id(row["session_id"])
        if archive_id in seen:
            raise ValueError(f"duplicate archive locator: {archive_id}")
        seen.add(archive_id)
        row["archive_id"] = archive_id
        row["session_id"] = chat_uuid
        for key, suffix in (("raw_archive_path", ".jsonl.gz"), ("normalized_path", ".jsonl")):
            value = Path(row[key])
            if not value.is_absolute() or not value.name.endswith(suffix):
                raise ValueError(f"invalid {key} for {archive_id}")
            if not value.resolve().is_relative_to(root):
                raise ValueError(f"unsafe {key} for {archive_id}")
            if not value.is_file():
                raise ValueError(f"missing archived JSONL for {archive_id}: {key}")
    return db, rows


def sync(registry, path=None):
    """Register only verified source locators; existing chat/Pn/analysis state stays intact."""
    db, rows = indexed_sessions(path)
    unique_chats = {row["session_id"] for row in rows}
    with registry.writer() as c:
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_chat_archive_refs'").fetchone() is None:
            raise ValueError("archive reference schema missing; run prompt migrate first")
        current = dict(c.execute("SELECT archive_id,chat_id FROM codex_chat_archive_refs"))
        for row in rows:
            existing = current.get(row["archive_id"])
            if existing is not None and existing != row["session_id"]:
                raise ValueError(f"conflicting immutable archive locator: {row['archive_id']}")
        stamp = now()
        added_chats = 0
        for uuid in sorted(unique_chats):
            added_chats += c.execute(
                "INSERT OR IGNORE INTO codex_chats(chat_id,created_at,updated_at) VALUES(?,?,?)",
                (uuid, stamp, stamp),
            ).rowcount
        added_sources = 0
        for row in rows:
            added_sources += c.execute(
                "INSERT OR IGNORE INTO codex_chat_archive_refs(archive_id,chat_id,discovered_at) VALUES(?,?,?)",
                (row["archive_id"], row["session_id"], stamp),
            ).rowcount
        if c.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("chat archive reference foreign-key validation failed")
    return {
        "status": "ok", "archive_index": str(db),
        "archive_records": len(rows), "unique_chats": len(unique_chats),
        "new_chats": added_chats, "new_archive_refs": added_sources,
    }


def sources(c, value, path=None):
    """Resolve current JSONL paths from their single metadata owner, the archive index."""
    uuid = chat_id(value)
    references = [r[0] for r in c.execute(
        "SELECT archive_id FROM codex_chat_archive_refs WHERE chat_id=? ORDER BY archive_id", (uuid,)
    )]
    db = index_path(path, optional=True)
    result = {"index_path": str(db) if db else None, "reference_count": len(references),
              "sources": [], "missing_archive_ids": []}
    if db is None or not db.is_file():
        result["status"] = "index_unavailable"
        return result
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=20)) as archive:
        archive.row_factory = sqlite3.Row
        try:
            actual = {r["archive_id"]: dict(r) for r in archive.execute(
                "SELECT archive_id,source_path,raw_archive_path,normalized_path,"
                "source_sha256,status,first_timestamp_utc,last_timestamp_utc "
                "FROM sessions WHERE session_id=? ORDER BY first_timestamp_utc,archive_id",
                (uuid,),
            )}
        except sqlite3.Error as exc:
            raise ValueError("unsupported Codex archive index") from exc
    # Do not hand an assistant a file path that has gone missing or escaped the
    # private archive boundary since the reference was first registered.
    root = db.parent.parent.resolve()
    verified = {}
    for aid, item in actual.items():
        if all(Path(item[key]).name.endswith(suffix)
               and Path(item[key]).is_file()
               and Path(item[key]).resolve().is_relative_to(root)
               for key, suffix in (("raw_archive_path", ".jsonl.gz"),
                                   ("normalized_path", ".jsonl"))):
            verified[aid] = item
    result["sources"] = sorted(
        (verified[a] for a in references if a in verified),
        key=lambda source: (source["first_timestamp_utc"] or "", source["archive_id"]),
    )
    result["missing_archive_ids"] = [a for a in references if a not in verified]
    result["status"] = "ok" if not result["missing_archive_ids"] else "incomplete"
    return result


@contextmanager
def verified_rollout(uuid, source_path, updated_at, path=None, *, max_bytes):
    """Yield a temporary original rollout, authenticated by its archive owner.

    This is a missing-file fallback only. Callers retain all public-message,
    identity and completion checks; no managed Codex file or index is changed.
    """
    uuid = chat_id(uuid)
    db = index_path(path)
    if not db.is_file():
        raise ValueError("Codex archive index unavailable")
    if (isinstance(updated_at, bool) or not isinstance(updated_at, (int, float))
            or not math.isfinite(updated_at) or updated_at < 0):
        raise ValueError("archive freshness cannot be verified")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=20)) as c:
        c.row_factory = sqlite3.Row
        try:
            rows = [dict(r) for r in c.execute(
                "SELECT source_path,raw_archive_path,source_sha256,source_size_bytes,"
                "raw_archive_sha256,raw_archive_size_bytes,status,last_timestamp_utc "
                "FROM sessions WHERE session_id=?", (uuid,))]
        except sqlite3.Error as exc:
            raise ValueError("unsupported Codex archive index") from exc
    if len(rows) != 1:
        raise ValueError("missing or ambiguous archived rollout")
    row = rows[0]
    if (row["status"] != "complete"
            or Path(row["source_path"]).expanduser().resolve() != source_path):
        raise ValueError("archive source ownership mismatch or incomplete archive")
    try:
        stamp = datetime.fromisoformat(row["last_timestamp_utc"].replace("Z", "+00:00"))
        fresh = stamp.tzinfo is not None and stamp.timestamp() >= updated_at
    except (TypeError, ValueError, AttributeError, OverflowError):
        fresh = False
    if not fresh:
        raise ValueError("archived rollout predates current thread or has no valid timestamp")
    raw = Path(row["raw_archive_path"])
    if (not raw.is_absolute() or not raw.name.endswith(".jsonl.gz")
            or not raw.resolve().is_relative_to(db.parent.parent.resolve())):
        raise ValueError("unsafe raw_archive_path")
    for key in ("source_sha256", "raw_archive_sha256"):
        if not isinstance(row[key], str) or not re.fullmatch(r"[0-9a-f]{64}", row[key]):
            raise ValueError("invalid archived rollout digest")
    for key in ("source_size_bytes", "raw_archive_size_bytes"):
        if type(row[key]) is not int or not 0 < row[key] <= max_bytes:
            raise ValueError("archived rollout exceeds bounded export size")
    def signature(stat):
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
    try:
        with raw.open("rb") as compressed:
            before = os.fstat(compressed.fileno())
            if before.st_size != row["raw_archive_size_bytes"]:
                raise ValueError("archived rollout compressed size mismatch")
            checksum = hashlib.sha256()
            consumed = 0
            for block in iter(lambda: compressed.read(1024 * 1024), b""):
                consumed += len(block)
                if consumed > max_bytes:
                    raise ValueError("archived rollout exceeds bounded export size")
                checksum.update(block)
            if checksum.hexdigest() != row["raw_archive_sha256"]:
                raise ValueError("archived rollout compressed digest mismatch")
            compressed.seek(0)
            with tempfile.TemporaryDirectory(prefix="megavault-verified-rollout-") as directory:
                target = Path(directory) / "rollout.jsonl"
                descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                checksum = hashlib.sha256()
                consumed = 0
                with os.fdopen(descriptor, "wb") as output, gzip.GzipFile(fileobj=compressed) as original:
                    for block in iter(lambda: original.read(1024 * 1024), b""):
                        consumed += len(block)
                        if consumed > max_bytes or consumed > row["source_size_bytes"]:
                            raise ValueError("archived rollout exceeds bounded export size")
                        checksum.update(block)
                        output.write(block)
                if (consumed != row["source_size_bytes"]
                        or checksum.hexdigest() != row["source_sha256"]):
                    raise ValueError("archived rollout source digest or size mismatch")
                if (signature(before) != signature(os.fstat(compressed.fileno()))
                        or signature(before) != signature(raw.stat())):
                    raise ValueError("archived rollout changed while reading")
                yield target
                if (signature(before) != signature(os.fstat(compressed.fileno()))
                        or signature(before) != signature(raw.stat())):
                    raise ValueError("archived rollout changed while reading")
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError("unreadable or malformed archived rollout") from exc
