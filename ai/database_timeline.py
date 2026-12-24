"""One private JSON interface to time ranges across original SQLite sources."""

from __future__ import annotations

import argparse
import collections
import fcntl
import heapq
import json
import re
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

from . import database_catalog as catalog
from . import database_inventory as inventory
from . import database_sources as sources
from . import database_time as clock
from . import database_volumes
from .database_sources import Feed, Source, Unavailable, quoted


CONTRACT = "megavault.timeline.v1"
ZONES = {"UTC": clock.UTC, "Europe/Copenhagen": clock.COPENHAGEN}
ERRORS = (OSError, sqlite3.Error, Unavailable)
RETRYABLE = {"changed_during_read", "SQLITE_BUSY", "SQLITE_LOCKED", "journal_busy"}


def _range(conn, feed, begin, end):
    """Conservative native bounds. Final overlap is tested in integer UTC µs.

    A maximum duration from the same read transaction admits arbitrarily
    long carry-in events. No fixed lookback or cached maximum is safe here.
    """
    if feed.inferred:
        return "", []
    start = quoted(feed.start)
    if feed.duration:
        maximum = conn.execute(f"SELECT max({quoted(feed.duration)}) FROM {quoted(feed.table)}").fetchone()[0]
        if maximum is not None:
            try:
                begin -= max(0, clock.decode(maximum, "unix_" + feed.unit))
            except (ValueError, OverflowError):
                return "", []
    if feed.codec == "iso":
        # ISO date prefixes stay sortable for both space and T separators.
        # Pad one civil day on both sides for numeric offsets.
        try:
            lo = (clock.EPOCH + timedelta(microseconds=begin, days=-1)).date().isoformat()
            hi = (clock.EPOCH + timedelta(microseconds=end - 1, days=2)).date().isoformat()
        except OverflowError:
            return "", []
    elif feed.codec in clock.SCALE:
        factor = clock.SCALE[feed.codec]
        offset = clock.CHROME_OFFSET if feed.codec == "chrome_us" else 0
        lo, hi = begin // factor + offset, -(-end // factor) + offset
        if feed.codec == "unix_s":
            lo, hi = lo - 1, hi + 1
    else:
        return "", []
    if feed.end:
        return f"{start} < ? AND ({start} >= ? OR {quoted(feed.end)} >= ?)", [hi, lo, lo]
    return f"{start} >= ? AND {start} < ?", [lo, hi]


def _event(source: Source, feed: Feed, row, zone, assume, begin, end):
    reference, value, recorded_end, duration = row
    if not isinstance(reference, (int, str)) or (isinstance(reference, str) and len(reference) > 160):
        raise ValueError("invalid_reference")
    start = clock.decode(value, feed.codec, assume)
    finish = None
    basis = None
    if recorded_end is not None and not (recorded_end == 0 and feed.end in feed.zero_missing):
        finish = clock.decode(recorded_end, feed.codec, assume)
        basis = "recorded_end"
    elif duration is not None:
        finish = start + clock.decode(duration, "unix_" + feed.unit)
        basis = "recorded_duration"
    elif feed.codec in ("date", "compact_date"):
        local = datetime.fromisoformat(clock.render(start, assume)).replace(tzinfo=None)
        finish = clock.civil(local + timedelta(days=1), assume)
        basis = "civil_day"
    if finish is not None and finish < start:
        raise ValueError("negative_duration")
    if start >= end or (start < begin and (finish is None or finish <= begin)):
        return None
    return {
        **source.label(), "table": feed.table, "column": feed.start,
        "record": {"key": feed.key, "value": reference},
        "category": feed.category, "description": feed.description, "role": feed.role,
        "evidence": "inferred" if feed.inferred else "recorded",
        "interval_basis": basis,
        "duration_origin": ("recorded" if basis == "recorded_duration" else "computed") if basis else None,
        "start_utc": clock.render(start), "start_local": clock.render(start, zone),
        "end_utc": clock.render(finish) if finish is not None else None,
        "end_local": clock.render(finish, zone) if finish is not None else None,
        "duration_us": finish - start if finish is not None else None,
        "carry_in": start < begin,
    }


def _sort(event):
    return (event["start_utc"].removesuffix("Z"), event["inventory_id"], event["table"],
            event["column"], str(event["record"]["value"]))


def _extract(conn, source, feeds, begin, end, zone, assume, report):
    available = catalog.tables(conn)
    for feed in feeds:
        if feed.table not in available:
            if not feed.optional:
                report["unavailable_tables"].append(feed.table)
            continue
        columns = {r[1] for r in conn.execute("SELECT * FROM pragma_table_xinfo(?)", (feed.table,))
                   if r[6] == 0}
        required = {f for f in (feed.key, feed.start, feed.end, feed.duration, feed.deleted) if f}
        if not available[feed.table]:
            columns |= {"rowid", "oid", "_rowid_"}
        if not required.issubset(columns):
            report["unavailable_tables"].append(feed.table)
            continue
        predicate, args = _range(conn, feed, begin, end)
        where = [f"{quoted(feed.start)} IS NOT NULL"]
        if predicate:
            where.append(predicate)
        if feed.deleted:
            where.append(f"{quoted(feed.deleted)} IS NULL")
        scalar = catalog._safe_value if feed.inferred else quoted
        projection = quoted(feed.key) + ", " + ", ".join(
            scalar(f) if f else "NULL" for f in (feed.start, feed.end, feed.duration))
        query = f"SELECT {projection} FROM {quoted(feed.table)} WHERE {' AND '.join(where)}"
        counts = dict(table=feed.table, column=feed.start, matched=0, rejected=0, carry_in=0)
        report["streams"].append(counts)
        for row in conn.execute(query, args):
            try:
                event = _event(source, feed, row, zone, assume, begin, end)
            except (ValueError, OverflowError, TypeError):
                counts["rejected"] += 1
                continue
            if event:
                counts["matched"] += 1
                counts["carry_in"] += int(event["carry_in"])
                yield event


def _fingerprints(source):
    current, (info, *_rest) = database_volumes.version(str(source.path.resolve(strict=True)))
    keys = [("inode", info.st_dev, info.st_ino)]
    if source.digest and source.version == current:
        keys.append(("sha256", source.digest))
    return keys


def _iterate(selected, excluded, process):
    pending = list(selected)
    for attempt in range(2):
        retry = []
        for source in pending:
            try:
                process(source)
            except ERRORS as error:
                reason = sources.reason(error)
                if not attempt and reason in RETRYABLE:
                    retry.append(source)
                else:
                    excluded.append({**source.label(), "reason": reason})
        pending = retry
        if not pending:
            break


def _status(reports, excluded):
    if not reports:
        return "BLOCKED"
    if any(item["reason"] not in ("duplicate", "consent_required") for item in excluded):
        return "PARTIAL"
    if any(r.get("unavailable_tables") or any(s["rejected"] for s in r.get("streams", [])) for r in reports):
        return "PARTIAL"
    return "OK"


def query(conn, registry, *, begin, end, allow=(), wanted=(), limit=1000,
          zone=clock.COPENHAGEN, assume=None, include_inferred=False, timeout=8):
    selected, excluded = sources.select_sources(conn, registry, allow=allow, wanted=wanted)
    reports, events, seen = [], [], {}

    def read_one(source):
        nonlocal events
        start = time.monotonic()
        feeds = sources.PROFILES.get(source.profile)
        if feeds is None:
            feeds = catalog.generic_feeds(conn, source, include_inferred=include_inferred)
            if not feeds:
                raise Unavailable("catalog_or_inferred_opt_in_required")
        report = {**source.label(), "streams": [], "unavailable_tables": []}
        with sources.reader(source, timeout) as db:
            keys = _fingerprints(source)
            same = next((seen[k] for k in keys if k in seen), None)
            if same:
                excluded.append({**source.label(), "reason": "duplicate", "duplicate_of": same})
                return
            if source.profile == "generic":
                expected = conn.execute("""SELECT schema_version FROM database_time_tables
                                        WHERE inventory_id=? LIMIT 1""", (source.inventory_id,)).fetchone()
                if not expected or expected[0] != db.execute("PRAGMA schema_version").fetchone()[0]:
                    raise Unavailable("catalog_stale")
            stream = _extract(db, source, feeds, begin, end, zone, assume, report)
            if limit:
                staged = heapq.nsmallest(limit, stream, key=_sort)
            else:
                collections.deque(stream, maxlen=0)
                staged = []
        if not report["streams"]:
            raise Unavailable("incompatible_schema")
        # Commit results only after snapshot stability has been checked.
        seen.update((k, source.inventory_id) for k in keys)
        events = heapq.nsmallest(limit, (*events, *staged), key=_sort)
        report["elapsed_ms"] = round((time.monotonic() - start) * 1000, 3)
        reports.append(report)

    _iterate(selected, excluded, read_one)
    count = sum(s["matched"] for r in reports for s in r["streams"])
    return dict(contract=CONTRACT, status=_status(reports, excluded), zone=str(zone), start_utc=clock.render(begin),
                end_exclusive_utc=clock.render(end), total=count, returned=len(events), truncated=count > len(events),
                sources=reports, excluded=excluded, events=events)


def build_catalog(conn, registry, *, allow=(), wanted=(), assume=None, timeout=20):
    selected, excluded = sources.select_sources(conn, registry, allow=allow, wanted=wanted)
    reports, completed = [], []

    def inspect(source):
        with sources.reader(source, timeout, long_read=True) as db:
            tables, total = catalog.analyze(db, source, assume)
        fields = [f for table in tables for f in table["fields"]]
        available = {table["table_name"]: table["columns"] for table in tables}
        missing = [feed.table for feed in sources.PROFILES.get(source.profile, ())
                   if (not feed.optional or feed.table in available) and
                   not all(name in available.get(feed.table, {}) for name in
                              (feed.key, feed.start, feed.end, feed.deleted, feed.duration) if name)]
        completed.append((source, tables))
        reports.append({**source.label(), "tables_present": total, "tables_reviewed": len(tables),
                        "unavailable_tables": missing,
                        "fields": len(fields), "ambiguous": sum(f["ambiguity"] is not None for f in fields),
                        "with_bounds": sum(f["min_utc"] is not None for f in fields),
                        "foreign_keys": sum(len(t["relations"]) for t in tables),
                        "indexed_fields": sum(f["indexes_json"] != "[]" for f in fields)})

    _iterate(selected, excluded, inspect)
    if completed:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            catalog.ensure_schema(conn)
            for source, tables in completed:
                current = conn.execute("""SELECT source_path,status,file_identity FROM database_inventory
                                       WHERE inventory_id=?""", (source.inventory_id,)).fetchone()
                if current != (str(source.path), "present", source.identity):
                    raise Unavailable("inventory_changed")
                catalog.save(conn, source, tables)
    return dict(contract=CONTRACT, status=_status(reports, excluded), sources=reports, excluded=excluded)


def _usage():
    import resource
    stats = resource.getrusage(resource.RUSAGE_SELF)
    counters = {}
    try:
        for line in Path("/proc/self/io").read_text().splitlines():
            key, value = line.split(":")
            if key in ("rchar", "wchar", "read_bytes", "write_bytes"):
                counters[key] = int(value)
    except OSError:
        pass
    return {"wall_ms": time.monotonic() * 1000, "cpu_ms": (stats.ru_utime + stats.ru_stime) * 1000,
            "peak_rss_kib": stats.ru_maxrss, **counters}


def _token(text):
    if text in sources.PROFILES or re.fullmatch(r"DBI-[0-9a-f]{24}", text):
        return text
    raise argparse.ArgumentTypeError("expected profile or exact inventory ID")


def dispatch(argv, db_path):
    parser = argparse.ArgumentParser(prog="megavault.py database-timeline",
                                     description="Local Fedora SQLite timeline. Metadata only. No paths or SQL as input.")
    commands = parser.add_subparsers(dest="action", required=True)
    subparsers = {}
    for name in ("sources", "catalog", "query"):
        cmd = subparsers[name] = commands.add_parser(name)
        cmd.add_argument("--source", type=_token, action="append", default=[], help="profile or DBI identifier")
        cmd.add_argument("--allow", type=_token, action="append", default=[],
                         help="explicit local permission for a named profile or exact inventory ID, for this call")
        cmd.add_argument("--assume-zone", choices=ZONES, help="zone for unqualified generic source values")
        cmd.add_argument("--timeout", type=int, default=20 if name == "catalog" else 8, choices=range(1, 121),
                         metavar="SECONDS")
    cmd = subparsers["query"]
    cmd.add_argument("start", help="ISO day, instant, Unix timestamp or START/END (exclusive)")
    cmd.add_argument("--until", help="exclusive ISO or Unix boundary")
    cmd.add_argument("--zone", choices=ZONES, default="Europe/Copenhagen")
    cmd.add_argument("--limit", type=int, default=1000, help="first N events, zero for counts only")
    cmd.add_argument("--include-inferred", action="store_true", help="enable a catalogued generic source by exact ID")
    args = parser.parse_args(argv)
    before = _usage()
    try:
        write = args.action == "catalog"
        if args.action == "query":
            if not 0 <= args.limit <= 100000:
                parser.error("--limit must be in 0..100000")
            zone = ZONES[args.zone]
            begin, end = clock.window(args.start, args.until, zone)
        uri = db_path.resolve(strict=True).as_uri() + ("?mode=rw" if write else "?mode=ro")
        with closing(sqlite3.connect(uri, uri=True, timeout=1.5)) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            if not write:
                conn.execute("PRAGMA query_only=ON")
            opts = dict(allow=args.allow, wanted=args.source)
            if args.action == "sources":
                selected, issues = sources.select_sources(conn, db_path, **opts)
                result = dict(contract=CONTRACT, status="OK", selected=[s.label() for s in selected], excluded=issues)
            else:
                opts.update(assume=ZONES.get(args.assume_zone), timeout=args.timeout)
                if write:
                    inventory.RECONCILE_LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with inventory.RECONCILE_LOCK.open("a+") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        result = build_catalog(conn, db_path, **opts)
                else:
                    result = query(conn, db_path, begin=begin, end=end, zone=zone, limit=args.limit,
                                   include_inferred=args.include_inferred, **opts)
    except (ValueError, OverflowError):
        parser.error("invalid time, reversed interval or ambiguous local time (supply a UTC offset)")
    except ERRORS as error:
        result = dict(contract=CONTRACT, status="BLOCKED",
                      reason="inventory_busy" if isinstance(error, BlockingIOError) else sources.reason(error))
    result["metrics"] = {k: round(v - before[k], 3) if k != "peak_rss_kib" else v
                         for k, v in _usage().items() if k in before}
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
    return {"OK": 0, "PARTIAL": 3, "BLOCKED": 2}[result["status"]]
