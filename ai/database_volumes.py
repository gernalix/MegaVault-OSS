"""Resumable local-volume discovery for database_inventory. No event storage."""

from __future__ import annotations

import array
import collections
import dataclasses
import hashlib
import json
import os
import sqlite3
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from . import database_inventory as inventory


@dataclasses.dataclass(frozen=True)
class Volume:
    key: str
    root: str
    excluded: frozenset[str] = frozenset()


SYSTEM_ROOTS = {"/", "/home", "/boot", "/boot/efi"}
EXCLUDED_ROOTS = frozenset({"/mnt", "/media", "/run", "/var/mnt"})


def _disks(source: str):
    """Trace device mapper partitions through sysfs, never through file probes."""
    if not source.startswith("/dev/"):
        return set()
    device = Path(source.split("[", 1)[0]).resolve().name
    node = Path("/sys/class/block") / device
    if not node.exists():
        return set()
    children = list((node / "slaves").glob("*"))
    if children:
        return set().union(*(_disks("/dev/" + child.name) for child in children))
    return {node.resolve().parent.name if (node / "partition").exists() else device}


def system_volumes(mounts, disks=_disks) -> list[Volume]:
    """Fail closed: only Fedora roots backed by the system disk.

    All other mount points are traversal boundaries, even bind mounts inside
    the home directory. A disconnected mount directory is never a fallback.
    """
    base = mounts.get("/")
    if not base or not base["source"].startswith("/dev/"):
        raise OSError("unknown_system_root")
    internal = disks(base["source"])
    volumes = []
    for root, item in mounts.items():
        if root not in SYSTEM_ROOTS:
            continue
        same_fs = item["maj:min"] == base["maj:min"]
        if not same_fs and (not internal or disks(item["source"]) != internal):
            continue
        identity = (item["uuid"] or item["source"], item["fsroot"], root)
        key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
        children = frozenset(p for p in mounts if p.startswith(root.rstrip("/") + "/") and p != root)
        volumes.append(Volume(key, root, children | EXCLUDED_ROOTS))
    return volumes


def mounted() -> list[Volume]:
    raw = subprocess.check_output(
        ["findmnt", "--json", "--list", "--all", "--output",
         "TARGET,FSTYPE,MAJ:MIN,UUID,FSROOT,SOURCE"], timeout=5,
        stderr=subprocess.DEVNULL,
    )
    return system_volumes({m["target"]: m for m in json.loads(raw)["filesystems"]})


class VolumeHeaders(inventory.NegativeHeaderCache):
    """Same negative stat fingerprints, per volume, with checksummed append blocks.

    The cache is disposable. Only verified negatives may be skipped. Interrupted
    appends, a bad digest or an overfull cache cause a fresh probe. No paths,
    SQLite rows or positive matches are cached.
    """

    block = struct.Struct("!I32s")
    max_records = 12_000_000
    width = 16
    threshold = 262_144
    buckets = 65_536

    def __init__(self, path: Path):
        self.path = path
        self.packed_path = path.with_suffix(".buckets")
        self.offsets = array.array("I")
        self.data = b""
        self._load_buckets()
        self.keys = set()
        self.pending = bytearray()
        self.reset = False
        try:
            with path.open("rb") as stream:
                while header := stream.read(self.block.size):
                    size, digest = self.block.unpack(header)
                    if not 0 < size <= 4 * 1024**2 or size % self.width:
                        raise ValueError
                    data = stream.read(size)
                    if len(data) != size or hashlib.sha256(data).digest() != digest:
                        raise ValueError
                    self.keys.update(data[i:i + self.width] for i in range(0, size, self.width))
                    if len(self.keys) >= self.max_records:
                        raise ValueError
        except (OSError, ValueError, struct.error):
            self.keys.clear()
            self.reset = True

    def _load_buckets(self):
        try:
            with self.packed_path.open("rb") as stream:
                expected = stream.read(32)
                offsets = array.array("I")
                offsets.fromfile(stream, self.buckets + 1)
                data = stream.read(self.max_records * self.width + 1)
            checksum = hashlib.sha256(offsets)
            checksum.update(data)
            if (checksum.digest() == expected and offsets[0] == 0 and offsets[-1] == len(data)
                    and len(data) % self.width == 0):
                self.offsets, self.data = offsets, data
        except (OSError, EOFError, ValueError):
            pass

    def contains(self, key):
        if not key:
            return False
        if key in self.keys:
            return True
        if not self.data:
            return False
        i = (key[0] << 8) | key[1]
        # An unaligned substring is never proof of a hit.
        position = self.data.find(key, self.offsets[i], self.offsets[i + 1])
        return position >= 0 and position % self.width == 0

    def compact(self):
        """Keep old fingerprints in a flat byte string, not millions of Python objects."""
        if len(self.keys) < self.threshold:
            return
        chunks = [bytearray() for _ in range(self.buckets)]
        if self.data and len(self.data) // self.width + len(self.keys) < self.max_records:
            for i, block in enumerate(chunks):
                block.extend(self.data[self.offsets[i]:self.offsets[i + 1]])
        for key in self.keys:
            chunks[(key[0] << 8) | key[1]].extend(key)
        offsets = array.array("I", [0])
        for block in chunks:
            offsets.append(offsets[-1] + len(block))
        data = b"".join(chunks)
        checksum = hashlib.sha256(offsets)
        checksum.update(data)
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as stream:
                tmp = Path(stream.name)
                stream.write(checksum.digest())
                stream.write(offsets)
                stream.write(data)
            os.replace(tmp, self.packed_path)
            self.path.unlink(missing_ok=True)
            self.keys.clear()
            self.data, self.offsets = data, offsets
            self.reset = False
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)

    def key(self, info):
        raw = super().key(info)
        return hashlib.sha256(raw).digest()[:self.width] if raw else None

    def remember(self, key: bytes) -> None:
        if len(self.keys) < self.max_records and key not in self.keys:
            self.keys.add(key)
            self.pending.extend(key)
            if len(self.pending) >= 1024 * 1024 and self.save() and len(self.keys) >= self.threshold:
                try:
                    self.compact()
                except OSError:
                    pass

    def save(self) -> bool:
        if not self.pending:
            return True
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
        flags |= os.O_TRUNC if self.reset else os.O_APPEND
        try:
            with os.fdopen(os.open(self.path, flags, 0o600), "wb") as stream:
                stream.write(self.block.pack(len(self.pending), hashlib.sha256(self.pending).digest()))
                stream.write(self.pending)
            self.reset = False
            return True
        except OSError:
            return False
        finally:
            self.pending.clear()


# An extension is a hint only for reporting unreadable/opaque candidates.
# It is never a filter on header detection, or proof of encryption.
HINTS = (".db", ".db3", ".sqlite", ".sqlite3", ".sqlcipher", ".sqlite.enc",
         ".sqlite3.enc", ".db.enc", ".sqlite.encrypted", ".db.encrypted")


def _header_status(fd, size):
    # A damaged or truncated SQLite signature is not a queryable database.
    header = os.pread(fd, 24, 0)
    page = int.from_bytes(header[16:18], "big")
    page = 65536 if page == 1 else page
    if (len(header) < 24 or page < 512 or page > 65536 or page & (page - 1)
            or size < page or header[18] not in (1, 2) or header[19] not in (1, 2)):
        return "invalid_header"
    return "present"


def probe(path: str, info: os.stat_result, cache: VolumeHeaders, counts: collections.Counter,
          *, known: bool = False) -> str | None:
    hint = known or path.lower().endswith(HINTS)
    if info.st_size < len(inventory.SQLITE_HEADER):
        counts["too_small"] += 1
        return "too_small" if hint else None
    key = cache.key(info)
    if not hint and cache.contains(key):
        counts["negative_hits"] += 1
        return None
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    counts["probes"] += 1
    try:
        fd = os.open(path, flags)
        try:
            current = os.fstat(fd)
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(info, current):
                counts["changed"] += 1
                return "changed" if hint else None
            if inventory._matches_sqlite_header(fd):
                return _header_status(fd, current.st_size)
            if key and not hint and key == cache.key(current) == cache.key(os.fstat(fd)):
                cache.remember(key)
            return "opaque" if hint else None
        finally:
            os.close(fd)
    except FileNotFoundError:
        counts["vanished"] += 1
    except OSError:
        counts["file_errors"] += 1
        return "unreadable" if hint else None
    return None


def walk(volume: Volume, after: str, counts: collections.Counter, skip: set[str]):
    """Depth-first component order, resumable even when the last name disappeared."""
    boundary = tuple(after.split("/")) if after else ()
    try:
        device = os.stat(volume.root, follow_symlinks=False).st_dev
    except OSError:
        counts["directory_errors"] += 1
        return
    stack = [(volume.root, boundary)]
    while stack:
        root, resume = stack.pop()
        if not isinstance(root, str):  # suspended directory iterator
            entries, directory = root
        else:
            directory = root
            try:
                # The mount snapshot may age during a long sweep. Do not enter
                # a directory replaced by a symlink or a different device.
                current = os.stat(directory, follow_symlinks=False)
                if current.st_dev != device or not stat.S_ISDIR(current.st_mode):
                    counts["directory_changes"] += 1
                    continue
                with os.scandir(directory) as stream:
                    entries = iter(sorted(stream, key=lambda e: e.name))
                counts["directories"] += 1
            except OSError:
                counts["directory_errors"] += 1
                continue
        for item in entries:
            if resume and item.name < resume[0]:
                continue
            if resume and item.name == resume[0] and len(resume) == 1:
                continue
            path = item.path
            if path in volume.excluded or path in skip:
                continue
            try:
                if item.is_dir(follow_symlinks=False):
                    stack.append(((entries, directory), ()))
                    stack.append((path, resume[1:] if resume and item.name == resume[0] else ()))
                    break
                if item.is_file(follow_symlinks=False):
                    info = item.stat(follow_symlinks=False)
                    if info.st_dev == device and stat.S_ISREG(info.st_mode):
                        yield path, info
                        continue
                counts["non_regular"] += 1
            except FileNotFoundError:
                counts["vanished"] += 1
            except OSError:
                counts["file_errors"] += 1


def _physical_reads():
    try:
        for line in Path("/proc/self/io").read_text().splitlines():
            if line.startswith("read_bytes:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def scan(volume: Volume, directory: Path, *, after="", deadline=float("inf"),
         known=None, on_match=None, budget=None):
    """One bounded slice. The caller publishes the cursor with the results."""
    counts = collections.Counter()
    cache = VolumeHeaders(directory / (volume.key + ".headers"))
    cursor = ""
    known = known or {}
    try:
        for path, info in walk(volume, after, counts, {str(directory)}):
            counts["files"] += 1
            previous = known.get(path)
            if (previous and previous["status"] == "present" and previous.get("base_version")
                    and previous["base_version"] == (cache.key(info) or b"").hex()):
                status = "present"
                counts["positive_hits"] += 1
            else:
                status = probe(path, info, cache, counts, known=path in known)
            if status:
                counts[status] += 1
                if on_match:
                    on_match(path, info, status)
            if (time.monotonic() >= deadline or (budget and counts["files"] % 1024 == 0 and budget())):
                cursor = os.path.relpath(path, volume.root)
                try:
                    cursor.encode()
                except UnicodeError:
                    cursor = ""
                    continue
                break
    finally:
        try:
            if cache.save():
                cache.compact()
            else:
                counts["cache_errors"] += 1
        except OSError:
            counts["cache_errors"] += 1
    return cursor, counts


def ensure_schema(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS database_inventory_volumes(
            volume_key TEXT PRIMARY KEY, root TEXT NOT NULL, online INTEGER NOT NULL,
            cursor TEXT NOT NULL DEFAULT '', started_at TEXT, completed_at TEXT,
            checked_at TEXT, counts TEXT NOT NULL DEFAULT '{}', last_pass TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_database_inventory_volume "
                 "ON database_inventory(host_id, volume_key, status)")


def _mapping(conn):
    roots = {}
    home = Path.home()
    for pid, slug in conn.execute("SELECT project_id,slug FROM projects WHERE slug IS NOT NULL"):
        for prefix in (home / ".local/share", home / ".local/state", home / ".config", Path("/var/lib")):
            roots[str(prefix / slug)] = (pid, slug, None, "runtime_directory")
    for item in inventory._registered_repositories(conn):
        if item["host_id"] in (None, "H0001") and item["worktree_path"]:
            roots[str(Path(item["worktree_path"]).expanduser())] = (
                item["project_id"], item["slug"], item["repository_id"], "repository")
    return roots


def _owner(roots, path):
    for parent in Path(path).parents:
        if str(parent) in roots:
            return roots[str(parent)]
    if Path(path).suffix.lower() == ".db":
        from .installation import snapshot_pattern
        pattern = snapshot_pattern()
        owner = None
        if (pattern and Path(path).parent == Path(pattern["directory"])
                and Path(path).name.lower().startswith(pattern["file_prefix"].lower() + "-")):
            owner = roots.get(pattern["owner_root"])
        if owner:
            return owner[0], owner[1], None, "export_name"
    for folder, app in ((".config/google-chrome", "chrome"), (".local/share/activitywatch", "activitywatch"),
                        (".codex", "codex"), (".config/Codex", "codex"), (".mozilla/firefox", "firefox")):
        if path.startswith(str(Path.home() / folder) + "/"):
            return None, None, None, "application:" + app
    return None, None, None, "unknown"


def _stat(path):
    try:
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not_regular")
        return info
    except FileNotFoundError:
        return None


def version(path):
    """Include sidecars. A base mtime alone can miss committed WAL changes."""
    parts = [_stat(path + suffix) for suffix in ("", "-wal", "-shm", "-journal")]
    if not parts[0]:
        raise FileNotFoundError
    signature = tuple((s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
                      if s else None for s in parts)
    return hashlib.sha256(repr(signature).encode()).hexdigest(), parts


def _record(path, status, info, roots, volume, previous=None, target=None):
    pid, slug, repo, basis = _owner(roots, path)
    declared = bool(previous and previous["declared"])
    kind = inventory.classify(path, declared=declared, metadata=(previous or {}).get("notes") or "")
    if previous and previous["project_id"] is not None:
        pid, slug, repo = previous["project_id"], previous["project_slug"], previous["repository_id"]
        basis = previous["owner_basis"] or ("declared" if declared else "registry")
    if declared or (previous and previous["classification"] in ("backup", "historical", "test", "fixture", "cache")):
        kind = previous["classification"]
    row = dict(inventory_id=previous["inventory_id"] if previous else inventory._inventory_id("H0001", path),
               project_id=pid, project_slug=slug, repository_id=repo, owner_basis=basis,
               volume_key=volume.key, source_path=path, db_name=os.path.basename(path),
               classification=kind, canonical=int(kind == "canonical"), status=status,
               file_identity=None, file_version=None, base_version=None, disk_size_bytes=None,
               wal_size_bytes=None, shm_size_bytes=None, measurement_source=status)
    if info is None:
        return row
    try:
        signature, (main, wal, shm, _) = version(target or path)
        if not os.path.samestat(main, info):
            row["status"] = "changed"
            return row
        raw = inventory.NegativeHeaderCache.record.pack(
            main.st_dev, main.st_ino, main.st_size, main.st_mtime_ns, main.st_ctime_ns)
        row.update(file_identity=f"{main.st_dev}:{main.st_ino}", file_version=signature,
                   base_version=hashlib.sha256(raw).digest()[:VolumeHeaders.width].hex(),
                   disk_size_bytes=main.st_size + (wal.st_size if wal else 0) + (shm.st_size if shm else 0),
                   wal_size_bytes=wal.st_size if wal else 0, shm_size_bytes=shm.st_size if shm else 0,
                   measurement_source="stat")
    except FileNotFoundError:
        row["status"] = "missing"
    except OSError:
        row["status"] = "unreadable"
    return row


def _known(conn, where="", params=()):
    cursor = conn.execute("""SELECT inventory_id, source_path, project_id, project_slug,
        repository_id, owner_basis, classification, notes, declared, volume_key, status,
        file_version, base_version, last_seen FROM database_inventory WHERE host_id='H0001'""" + where, params)
    columns = [item[0] for item in cursor.description]
    return {row[1]: dict(zip(columns, row)) for row in cursor}


def _publish(conn, rows, now):
    if not rows:
        return
    columns = tuple(rows[0])
    updates = ", ".join(f"{key}=excluded.{key}" for key in columns
                        if key not in ("inventory_id", "source_path"))
    # Keep manual publication decisions, declarations and stable inventory IDs.
    # A measurement, digest or link made for different bytes is no longer evidence.
    conn.executemany(f"""
        INSERT INTO database_inventory({','.join(columns)},host_id,last_seen,measurement_at)
        VALUES ({','.join(':'+key for key in columns)},'H0001',
                CASE WHEN :status='present' THEN :now END, :now)
        ON CONFLICT(host_id,source_path) DO UPDATE SET {updates},
            last_seen=coalesce(excluded.last_seen,database_inventory.last_seen),
            measurement_at=excluded.measurement_at,
            logical_size_bytes=CASE WHEN file_version IS excluded.file_version THEN logical_size_bytes END,
            content_sha256=CASE WHEN file_version IS excluded.file_version THEN content_sha256 END,
            integrity_status=CASE WHEN file_version IS excluded.file_version THEN integrity_status END,
            integrity_checked_at=CASE WHEN file_version IS excluded.file_version THEN integrity_checked_at END,
            duplicate_of=CASE WHEN file_version IS excluded.file_version THEN duplicate_of END,
            duplicate_kind=CASE WHEN file_version IS excluded.file_version THEN duplicate_kind END
        WHERE database_inventory.file_version IS NOT excluded.file_version
           OR database_inventory.status<>excluded.status
           OR database_inventory.volume_key IS NOT excluded.volume_key
           OR database_inventory.classification<>excluded.classification
           OR database_inventory.project_id IS NOT excluded.project_id
           OR database_inventory.owner_basis IS NOT excluded.owner_basis
        """, ({**row, "now": now} for row in rows))


def _digest(path, expected, volumes):
    try:
        target = checked_path(path, volumes)
        if not target:
            return None
        current, (_, wal, shm, journal) = version(target)
        if current != expected or wal or shm or journal:
            return None
        with os.fdopen(os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        if version(target)[0] == expected:
            return value
    except OSError:
        pass
    return None


def duplicates(conn, byte_limit, deadline, volumes):
    """Only alias an identical inode or a complete stable digest without a WAL."""
    rows = conn.execute("""
        SELECT inventory_id, source_path, file_identity, file_version,
               disk_size_bytes, wal_size_bytes, shm_size_bytes, content_sha256,
               duplicate_of, duplicate_kind
          FROM database_inventory
         WHERE host_id='H0001' AND status='present' AND file_identity IS NOT NULL
         ORDER BY disk_size_bytes, canonical DESC, classification IN ('backup','historical','test','fixture','cache'),
                  declared DESC, length(source_path), source_path
        """).fetchall()
    sizes = collections.Counter(r[4] for r in rows if not (r[5] or r[6]))
    identities, hashes, updates = {}, {}, []
    read = 0
    for key, path, identity, fingerprint, size, wal, shm, digest, old_target, old_reason in rows:
        old_digest = digest
        if _volume_for(path, volumes) is None:
            continue
        same = identities.get(identity)
        reason = "inode" if same else None
        if not same and not (wal or shm) and size and sizes[size] > 1:
            if (not digest and size <= min(256 * 1024**2, byte_limit - read)
                    and time.monotonic() < deadline):
                digest = _digest(path, fingerprint, volumes)
                # Count the budget even on failure. Prefer small files so a
                # few large candidates cannot starve thousands of small ones.
                read += size
            if digest:
                same = hashes.get(digest)
                hashes.setdefault(digest, key)
                reason = "sha256" if same else None
        identities[identity] = same or key
        if (old_digest, old_target, old_reason) != (digest, same, reason):
            updates.append((digest, same, reason, key, fingerprint))
    for pos in range(0, len(updates), 500):
        with conn:
            conn.executemany("""UPDATE database_inventory
                      SET content_sha256=?, duplicate_of=?, duplicate_kind=?
                    WHERE inventory_id=? AND file_version=?""", updates[pos:pos + 500])
    return read


def _volume_for(path, volumes):
    if not os.path.isabs(path) or path.startswith("//") or os.path.normpath(path) != path:
        return None
    for volume in sorted(volumes, key=lambda v: -len(v.root)):
        if path.startswith(volume.root.rstrip("/") + "/"):
            if any(path == p or path.startswith(p + "/") for p in volume.excluded):
                return None
            return volume
    return None


def checked_path(path, volumes, *, allow_link=False):
    """Check a registered name component by component before following anything.

    A registered parent directory may have been replaced by a link since the
    last sweep. Even realpath() could stat an external target in that case.
    Only an explicitly allowed leaf link can redirect, once, within Fedora.
    """
    volume = _volume_for(path, volumes)
    if not volume:
        return None
    current = volume.root
    for part in os.path.relpath(path, volume.root).split("/"):
        current = os.path.join(current, part)
        if stat.S_ISLNK(os.lstat(current).st_mode):
            if not allow_link or current != path:
                return None
            destination = os.path.normpath(os.path.join(os.path.dirname(path), os.readlink(path)))
            return checked_path(destination, volumes)
    return current


def _refresh(source_path, previous, roots, volume):
    path = None
    try:
        path = checked_path(source_path, [volume], allow_link=previous["declared"])
        if path is None:
            return _record(source_path, "excluded_link", None, roots, volume, previous)
        info = _stat(path)
        status = "missing"
        if info:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            try:
                status = _header_status(fd, info.st_size) if inventory._matches_sqlite_header(fd) else "opaque"
            finally:
                os.close(fd)
    except FileNotFoundError:
        info, status = None, "missing"
    except OSError:
        info, status = None, "unreadable"
    return _record(source_path, status, info, roots, volume, previous, path)


def slice_volume(conn, volume, volumes, directory, deadline, *, verify_mounts=mounted, budget=None):
    """No registry write transaction during traversal, header reads or hashing."""
    after, started, previous_counts = conn.execute(
        "SELECT cursor,started_at,counts FROM database_inventory_volumes WHERE volume_key=?",
        (volume.key,)).fetchone()
    if not after:
        started = inventory._utc_now()
        previous_counts = "{}"
    known = _known(conn)
    roots = _mapping(conn)
    rows = {}
    skipped = collections.Counter()

    def match(path, info, status):
        try:
            path.encode()
        except UnicodeError:
            skipped["unrepresentable"] += 1
            return
        prev = known.get(path)
        if prev and prev["volume_key"] not in (None, volume.key):
            skipped["volume_conflicts"] += 1
            return
        rows[path] = _record(path, status, info, roots, volume, prev)

    cursor, counts = scan(volume, directory, after=after, deadline=deadline, known=known,
                          on_match=match, budget=budget)
    counts.update(skipped)
    if not cursor:
        # Never infer absence from an incomplete walk. Stat unvisited known paths,
        # including compatibility links, after completion and distinguish errors.
        for path, prev in known.items():
            if path in rows or prev["volume_key"] not in (None, volume.key):
                continue
            if _volume_for(path, volumes) != volume:
                continue
            if not prev["declared"] and prev["volume_key"] and prev["status"] == "present":
                try:
                    if checked_path(path, [volume]) and version(path)[0] == prev["file_version"]:
                        continue
                except OSError:
                    pass
            refreshed = _refresh(path, prev, roots, volume)
            if refreshed:
                rows[path] = refreshed
    # A file may have rotated since its directory was visited. Recheck
    # positive identities outside the registry transaction, never at query cost.
    for path, row in list(rows.items()):
        if row["status"] != "present":
            continue
        try:
            target = checked_path(path, [volume], allow_link=(known.get(path) or {}).get("declared"))
            if target and version(target)[0] == row["file_version"]:
                continue
        except OSError:
            pass
        prev = known.get(path, {**row, "declared": 0})
        refreshed = _refresh(path, prev, roots, volume)
        if refreshed is not None:
            rows[path] = refreshed
        else:
            del rows[path]
    if volume not in verify_mounts():
        raise OSError("mount_changed")
    combined = collections.Counter(json.loads(previous_counts)) + counts
    now = inventory._utc_now()
    # Small idempotent batches keep the existing writer available to other
    # consumers. Only publish the cursor after the last batch. A crash replays
    # the original slice, without deleting anything or advancing over a gap.
    changed = [r for p, r in rows.items() if p not in known or any(
        r[k] != known[p][k] for k in ("status", "file_version", "volume_key", "classification",
                                    "project_id", "owner_basis"))]
    write_seconds = 0.0
    for pos in range(0, len(changed), 500):
        chunk = changed[pos:pos + 500]
        start_write = time.monotonic()
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            ids = ",".join("?" for _ in chunk)
            current = _known(conn, f" AND inventory_id IN ({ids})", [r["inventory_id"] for r in chunk])
            if any(known.get(r["source_path"]) != current.get(r["source_path"]) for r in chunk):
                raise RuntimeError("inventory_inputs_changed")
            _publish(conn, chunk, now)
        write_seconds += time.monotonic() - start_write
    start_write = time.monotonic()
    with conn:
        conn.execute("""UPDATE database_inventory_volumes SET
            cursor=?, started_at=?, checked_at=?, counts=?,
            last_pass=CASE WHEN ?='' THEN ? ELSE last_pass END,
            completed_at=CASE WHEN ?='' THEN ? ELSE completed_at END
            WHERE volume_key=?""",
            (cursor, started, now, json.dumps(combined), cursor, json.dumps(combined),
             cursor, now, volume.key))
    return dict(counts), not cursor, write_seconds + time.monotonic() - start_write


def _refresh_priority(conn, volumes):
    """Keep declarations and reviewed timeline sources fresh between sweeps."""
    from .installation import rows as configured_rows
    watched = [r["location"] for r in configured_rows(conn, "private_input_path")
               if r["purpose"] == "timeline"]
    explicit = " OR source_path IN (" + ",".join("?" for _ in watched) + ")" if watched else ""
    known = _known(conn, """ AND (declared=1 OR db_name IN ('History','archive.sqlite')
           OR db_name GLOB '*-????-??-??-????.db' OR db_name GLOB 'state_*.sqlite'"""
                   + explicit + ")", watched)
    roots = _mapping(conn)
    rows = []
    for path, prev in known.items():
        volume = _volume_for(path, volumes)
        if not volume or prev["volume_key"] not in (None, volume.key):
            continue
        if not prev["declared"] and prev["classification"] in ("backup", "fixture", "test", "cache"):
            continue
        row = _refresh(path, prev, roots, volume)
        if row and (row["status"] != prev["status"] or row["file_version"] != prev["file_version"]):
            rows.append(row)
    if rows:
        with conn:
            _publish(conn, rows, inventory._utc_now())
    return len(rows)


def reconcile(conn, directory: Path, *, seconds=15.0, complete=False, verify_mounts=mounted):
    started = time.monotonic()
    cpu_start = time.process_time()
    io_start = _physical_reads()
    stop = float("inf") if complete else started + seconds

    def exhausted():
        return (not complete and (time.process_time() - cpu_start >= 7.0 or
                _physical_reads() - io_start >= 384 * 1024**2))
    directory.mkdir(exist_ok=True, mode=0o700, parents=True)
    volumes = verify_mounts()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        ensure_schema(conn)
        keys = [v.key for v in volumes]
        placeholders = ",".join("?" for _ in keys)
        conn.execute(f"""UPDATE database_inventory_volumes SET online=0
                       WHERE online=1 AND volume_key NOT IN ({placeholders})""", keys)
        conn.execute("""UPDATE database_inventory SET status='offline',duplicate_of=NULL,duplicate_kind=NULL
                      WHERE host_id='H0001' AND status<>'offline' AND volume_key IN
                      (SELECT volume_key FROM database_inventory_volumes WHERE online=0)""")
        conn.executemany("""INSERT INTO database_inventory_volumes(volume_key,root,online)
                         VALUES(?,?,1) ON CONFLICT(volume_key) DO UPDATE SET online=1 WHERE online=0""",
                         [(v.key, v.root) for v in volumes])
    # Oldest first: a large or slow mount cannot starve the other mounts.
    order = dict(conn.execute("SELECT volume_key,coalesce(checked_at,'') FROM database_inventory_volumes"))
    counts = collections.Counter()
    write_seconds = 0
    completed = 0
    for volume in sorted(volumes, key=lambda v: order[v.key]):
        if time.monotonic() >= stop or exhausted():
            break
        stats, done, write = slice_volume(conn, volume, volumes, directory, stop,
                                          verify_mounts=verify_mounts, budget=exhausted)
        counts.update(stats)
        write_seconds += write
        completed += int(done)
    refreshed = _refresh_priority(conn, volumes)
    hashed = duplicates(conn, (4096 if complete else 16) * 1024**2, stop, volumes)
    return {
        "volumes": len(volumes), "completed": completed, "scan": dict(counts), "priority_changes": refreshed,
        "hash_bytes": hashed, "write_lock_ms": round(write_seconds * 1000),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "cpu_ms": round((time.process_time() - cpu_start) * 1000),
        "read_bytes": _physical_reads() - io_start,
        "statuses": dict(conn.execute("SELECT status,count(*) FROM database_inventory "
                                      "WHERE host_id='H0001' AND volume_key IN "
                                      "(SELECT volume_key FROM database_inventory_volumes WHERE online=1) "
                                      "GROUP BY status")),
    }
