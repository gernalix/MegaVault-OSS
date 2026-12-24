"""Private, read-only timeline source boundaries and reviewed temporal fields."""

from __future__ import annotations

import fcntl
import os
import re
import sqlite3
import tempfile
import time
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import database_volumes, installation


@dataclass(frozen=True)
class Feed:
    table: str
    start: str
    codec: str
    category: str
    description: str
    key: str = "id"
    end: str = ""
    duration: str = ""
    unit: str = ""
    extra: tuple[str, ...] = ()
    role: str = "event"
    inferred: bool = False
    deleted: str = ""
    optional: bool = False
    zero_missing: tuple[str, ...] = ()

    def fields(self):
        return {k for k in (self.start, self.end, self.duration, self.deleted, *self.extra) if k}


# Only the declared IDs, timestamps and durations are selected from these tables.
# Neither profile discovery nor querying requires URLs, text, titles or payloads.
ADAPTERS = installation.adapters()
PROFILES = {
    "activitywatch": (
        Feed("eventmodel", "timestamp", "iso", "activity", "Evento ActivityWatch",
             duration="duration", unit="s"),
    ),
    "chrome": (
        Feed("visits", "visit_time", "chrome_us", "web", "Visita Chrome",
             duration="visit_duration", unit="us"),
        Feed("downloads", "start_time", "chrome_us", "download", "Download Chrome",
             end="end_time", role="start", extra=("last_access_time",), optional=True,
             zero_missing=("end_time", "last_access_time")),
    ),
    "codex": (
        Feed("sessions", "first_timestamp_utc", "iso", "session",
             "Sessione Codex, dal primo all’ultimo evento", key="archive_id", end="last_timestamp_utc",
             extra=("imported_at_utc", "updated_at_utc"), role="start"),
    ),
    "codex-state": (
        Feed("threads", "created_at_ms", "unix_ms", "creation",
             "Creazione di una conversazione Codex", role="created",
             extra=("created_at", "updated_at", "updated_at_ms", "archived_at",
                    "recency_at", "recency_at_ms", "section_entered_at_ms")),
    ),
    "usage": (
        Feed("quota_snapshots", "acquired_at_utc", "iso", "measurement",
             "Rilevazione della quota Codex", key="snapshot_id",
             extra=("created_at_utc", "acquired_minute_utc", "weekly_reset_at_utc")),
        Feed("notification_events", "created_at_utc", "iso", "notification",
             "Creazione di una notifica di quota Codex", key="notification_id",
             role="created", optional=True),
    ),
    "application": (
        Feed("sessions", "start_ms", "unix_ms", "timer", "Sessione Timer",
             end="end_ms", role="start", extra=("expected_end_ms", "created_at_ms", "updated_at_ms"),
             deleted="deleted_at_ms"),
        Feed("quick_event_entries", "timestamp_ms", "unix_ms", "manual", "Evento rapido",
             extra=("created_at_ms", "updated_at_ms"), deleted="deleted_at_ms"),
        Feed(ADAPTERS["session_table"], "started_at_utc_ms", "unix_ms", "session", "Sessione dell’applicazione",
             end="ended_at_utc_ms", role="start"),
    ),
    "fsm": (
        Feed("events", "timestamp_utc", "iso", "system", "Evento di sistema",
             extra=("timestamp_local", "first_seen_utc", "last_seen_utc")),
        Feed("alerts", "timestamp_utc", "iso", "alert", "Avviso di sistema",
             extra=("timestamp_local", "first_seen_utc", "last_seen_utc",
                    "recovered_at_utc", "last_notified_utc")),
        Feed("systemd_executions", "started_at_utc", "iso", "service", "Esecuzione di servizio",
             end="ended_at_utc", role="start", extra=("duration_seconds",)),
        Feed("process_scans", "timestamp", "unix_s", "measurement", "Rilevazione dei processi",
             extra=("duration_ms",)),
    ),
    "legacy-incidents": (
        Feed("incident_events", "timestamp_utc", "iso", "incident", "Evento del registro incidenti storico"),
    ),
    "megavault": (
        Feed("service_runtime_transitions", "observed_at", "iso", "service",
             "Cambio di stato di un servizio", key="transition_id"),
        Feed("incident_events", "event_time_utc", "iso", "incident",
             "Aggiornamento di un incidente", key="incident_event_id"),
        Feed("command_runs", "requested_at", "iso", "command",
             "Richiesta di comando, fino alla chiusura", key="run_id",
             end="ended_at", role="created", extra=("started_at",), optional=True),
    ),
}
# Schema evidence only. A bucket's unqualified creation time and the first/last
# observations of an incident are not separate records of user activity.
CATALOG_ONLY = {
    "activitywatch": (Feed("bucketmodel", "created", "iso", "", "", key="key", role="created"),),
    "megavault": (Feed("incidents", "first_seen_utc", "iso", "", "",
                       key="incident_id", end="last_seen_utc", role="start"),),
}
PUBLIC_PROFILES = {"fsm", "megavault", "legacy-incidents"}
CONSENT = {"usage": "codex", "codex-state": "codex"}


@dataclass(frozen=True)
class Source:
    inventory_id: str
    profile: str
    path: Path
    status: str
    classification: str
    identity: str | None = None
    snapshot: bool = False
    version: str | None = None
    digest: str | None = None

    def label(self):
        return {"source": self.profile, "inventory_id": self.inventory_id, "snapshot": self.snapshot}


class Unavailable(Exception):
    """Fixed reason codes only. No path, sample value or raw SQLite error."""


def quoted(name: str):
    return '"' + name.replace('"', '""') + '"'


def _fixed_paths(home, registry):
    from .installation import local_rows
    paths = {registry: "megavault", home / "MegaVault/megavault.sqlite": "megavault"}
    for record in local_rows("private_input_path"):
        if record["purpose"] != "timeline":
            continue
        profile, path = record["source"], Path(record["location"])
        if profile == ADAPTERS["quota_profile"]:
            profile = "usage"
        if profile not in PROFILES or profile == "megavault" or path in paths or not path.is_absolute():
            raise ValueError("invalid timeline configuration")
        paths[path] = profile
    return paths


def identify(path: Path, home: Path, registry: Path, *, known=None, snapshot=None):
    if known is None:
        from .installation import snapshot_pattern
        known, snapshot = _fixed_paths(home,registry), snapshot_pattern()
    if path in known:
        return known[path]
    if path.parent == home / ".codex" and re.fullmatch(r"state_[0-9]+[.]sqlite", path.name):
        return "codex-state"
    if path.parent.parent == home / ".config/google-chrome" and path.name == "History":
        if re.fullmatch(r"Default|Profile [0-9]+", path.parent.name):
            return "chrome"
    if snapshot and path.parent == Path(snapshot["directory"]) and re.fullmatch(
            re.escape(snapshot["file_prefix"]) + r"-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4}\.db", path.name, re.I):
        return "application"
    return None


def select_sources(conn, registry, *, allow=(), wanted=(), home=None):
    """Only registered local paths. Never interpret a user-supplied path or SQL."""
    home = home or Path.home()
    wanted, allow = set(wanted), set(allow)
    selected, issues = [], []
    volumes = database_volumes.mounted()
    found = set()
    # Prefer the declared name of a compatibility link. Newer dated application
    # exports supersede older snapshots; a timestamp is not proof of freshness.
    from .installation import snapshot_pattern
    snapshot = snapshot_pattern()
    known = _fixed_paths(home, registry)
    fixed = [str(path) for path in known]
    ids = [name for name in wanted if name.startswith("DBI-")]
    # Filter inside SQLite before constructing any paths. Tens of thousands of
    # backups must not become per-query Python objects.
    tests = ["source_path IN (" + ",".join("?" for _ in fixed) + ")",
             "source_path GLOB ?", "source_path GLOB ?"]
    params = [*fixed, str(home / ".config/google-chrome/*/History"),
              str(home / ".codex/state_*.sqlite")]
    if snapshot:
        tests.append("lower(source_path) GLOB ?")
        params.append(str(Path(snapshot["directory"]) / (snapshot["file_prefix"] + "-*.db")).lower())
    if ids:
        tests.append("inventory_id IN (" + ",".join("?" for _ in ids) + ")")
        params.extend(ids)
    rows = conn.execute(f"""SELECT inventory_id,source_path,status,classification,file_identity,
                                   file_version,content_sha256
        FROM database_inventory WHERE host_id='H0001' AND ({" OR ".join(tests)})
        ORDER BY status='present' DESC,declared DESC,length(source_path) DESC,source_path DESC""", params)
    for key, raw, status, kind, identity, version, digest in rows:
        path = Path(raw)
        profile = identify(path, home, registry, known=known, snapshot=snapshot)
        if profile is None and key not in wanted:
            continue
        if wanted and key not in wanted and profile not in wanted:
            continue
        if profile in ("application", "megavault", "codex-state") and profile in found and key not in wanted:
            continue
        profile = profile or "generic"
        found.update((profile, key))
        item = Source(key, profile, path, status, kind, identity,
                      profile in ("application", "legacy-incidents") or kind in ("backup", "historical"),
                      version, digest)
        if database_volumes._volume_for(raw, volumes) is None:
            issues.append({**item.label(), "reason": "outside_fedora"})
        elif profile not in PUBLIC_PROFILES and key not in allow and (
                profile == "generic" or (profile not in allow and CONSENT.get(profile) not in allow)):
            issues.append({**item.label(), "reason": "consent_required"})
        elif status != "present":
            issues.append({**item.label(), "reason": status})
        else:
            selected.append(item)
    for name in sorted((wanted or set(PROFILES)) - found):
        issues.append({"source": name, "reason": "not_in_inventory"})
    return selected, issues


def _reflink(stack, actual, before, volumes):
    """Local, unnamed after open. Never fall back to copying the bytes."""
    if not hasattr(fcntl, "FICLONE"):
        raise Unavailable("reflink_unavailable")
    parent = Path.home() / ".local/state/megavault"
    if not database_volumes._volume_for(str(parent), volumes):
        raise Unavailable("outside_fedora")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not database_volumes.checked_path(str(parent), volumes):
        raise Unavailable("outside_fedora")
    folder = stack.enter_context(tempfile.TemporaryDirectory(dir=parent, prefix=".timeline-"))
    target = Path(folder) / "snapshot"
    with actual.open("rb") as original, target.open("xb") as snapshot:
        fcntl.ioctl(snapshot.fileno(), fcntl.FICLONE, original.fileno())
    if database_volumes.version(str(actual))[0] != before:
        raise Unavailable("changed_during_read")
    return target


@contextmanager
def reader(source: Source, seconds=8, *, long_read=False):
    """Pin one database per read transaction; discard unstable idle-WAL reads.

    SQLite can try to create missing -wal/-shm even with mode=ro. A non-empty
    WAL requires normal SQLite locking with an existing shm. A closed or
    empty WAL or Chrome's exclusive, empty-journal state is read only if all
    file versions stay equal throughout. Never ignore an active journal.
    """
    path = source.path
    volumes = database_volumes.mounted()
    checked = database_volumes.checked_path(
        str(path), volumes, allow_link=source.profile == "megavault")
    if not checked:
        raise Unavailable("outside_fedora")
    actual = Path(checked)
    before, (main, wal, shm, journal) = database_volumes.version(str(actual))
    if source.identity and f"{main.st_dev}:{main.st_ino}" != source.identity:
        raise Unavailable("identity_changed")
    if journal and journal.st_size:
        if source.profile != "chrome":
            raise Unavailable("journal_busy")
        with Path(str(actual) + "-journal").open("rb") as stream:
            if stream.read(8) != bytes(8):
                raise Unavailable("journal_busy")
    with actual.open("rb") as stream:
        header = stream.read(20)
    if header[:16] != b"SQLite format 3\0" or len(header) != 20:
        raise Unavailable("not_sqlite")
    if wal and wal.st_size and (not shm or not shm.st_size):
        raise Unavailable("wal_without_shm")
    # Even mode=ro may reinitialize an existing -shm on the first reader.
    # A zero-byte WAL has no frames. Use the same change guard as for an
    # absent WAL and discard every result if a writer appends a frame.
    guarded = (not wal or not wal.st_size) and (
        header[18] == 2 or source.profile == "chrome" or wal is not None)
    deadline = time.monotonic() + seconds
    with ExitStack() as stack:
        target = actual
        if guarded and source.profile == "chrome" and journal:
            # Chrome can hold an exclusive rollback lock even between commits.
            # Only a stable, zero-header journal and a local CoW snapshot qualify.
            # No byte copy fallback. The temporary inode is unlinked at open.
            target = _reflink(stack, actual, before, volumes)
        elif (guarded and long_read and source.profile == "activitywatch" and
              not (wal or shm or journal) and main.st_size <= 256 * 1024**2 and hasattr(fcntl, "FICLONE")):
            # A full reference pass may span several brief WAL open/close
            # cycles. Pin a stable closed image when the filesystem permits.
            try:
                target = _reflink(stack, actual, before, volumes)
            except OSError:
                target = actual  # the usual before/after stability check still applies
        uri = target.as_uri() + "?mode=ro" + ("&immutable=1" if guarded else "")
        conn = stack.enter_context(closing(sqlite3.connect(uri, uri=True, timeout=0.15)))
        if target != actual:
            target.unlink()
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-4096")
        if hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_DQS_DML, False)
        conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 5000)
        conn.execute("BEGIN")
        yield conn
    after, files = database_volumes.version(str(actual))
    if (guarded and actual == target and before != after) or not os.path.samestat(main, files[0]):
        raise Unavailable("changed_during_read")


def reason(error):
    if isinstance(error, Unavailable):
        return str(error)
    if isinstance(error, FileNotFoundError):
        return "missing"
    if isinstance(error, PermissionError):
        return "permission_denied"
    if isinstance(error, sqlite3.Error):
        return getattr(error, "sqlite_errorname", "sqlite_error")
    return "unavailable"
