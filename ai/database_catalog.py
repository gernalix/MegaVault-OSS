"""Temporal schema evidence in MegaVault, keyed by the existing inventory ID."""

from __future__ import annotations

import collections
import json
import re

from . import database_time as clock
from .database_inventory import _utc_now
from .database_sources import CATALOG_ONLY, PROFILES, Feed, Source, Unavailable, quoted


def ensure_schema(conn):
    # All DDL stays in the inventory transaction. No source views or tables.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS database_time_tables (
          inventory_id TEXT NOT NULL REFERENCES database_inventory(inventory_id) ON DELETE CASCADE,
          table_name TEXT NOT NULL, profile TEXT NOT NULL, schema_version INTEGER NOT NULL,
          columns_json TEXT NOT NULL, relations_json TEXT NOT NULL, indexes_json TEXT NOT NULL,
          row_reference TEXT, catalogued_at TEXT NOT NULL,
          PRIMARY KEY(inventory_id,table_name)
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS database_time_columns (
          inventory_id TEXT NOT NULL, table_name TEXT NOT NULL, column_name TEXT NOT NULL,
          role TEXT NOT NULL, codec TEXT, zone TEXT, resolution TEXT,
          confidence TEXT NOT NULL, ambiguity TEXT, sample_count INTEGER NOT NULL,
          min_utc TEXT, max_utc TEXT, bounds_method TEXT, indexes_json TEXT NOT NULL,
          PRIMARY KEY(inventory_id,table_name,column_name),
          FOREIGN KEY(inventory_id,table_name) REFERENCES database_time_tables(inventory_id,table_name)
              ON DELETE CASCADE
        )""")
    conn.execute("""
        CREATE VIEW IF NOT EXISTS database_time_catalog_read AS
        SELECT t.profile,t.catalogued_at,i.status,i.classification,c.*
          FROM database_time_columns c JOIN database_time_tables t USING(inventory_id,table_name)
          JOIN database_inventory i USING(inventory_id)
        """)


def tables(conn):
    # Virtual tables, views, generated expressions, and extension shadow tables
    # are not trusted as executable SQL.
    return {r[1]: bool(r[4]) for r in conn.execute("PRAGMA main.table_list")
            if r[0] == "main" and r[2] == "table" and not r[1].startswith("sqlite_")}


def describe(conn, name, without_rowid):
    columns = {r[1]: {"type": r[2], "pk": r[5], "not_null": bool(r[3])}
               for r in conn.execute("SELECT * FROM pragma_table_xinfo(?)", (name,)) if r[6] == 0}
    foreign = [{"column": r[3], "table": r[2], "target": r[4], "fk": r[0], "sequence": r[1]}
               for r in conn.execute("SELECT * FROM pragma_foreign_key_list(?)", (name,))]
    indexes = []
    for _, key, unique, _, partial in conn.execute("SELECT * FROM pragma_index_list(?)", (name,)):
        fields = [r[2] for r in conn.execute("SELECT * FROM pragma_index_info(?)", (key,))]
        indexes.append({"name": key, "columns": fields, "partial": bool(partial), "unique": bool(unique)})
    aliases = {"rowid", "oid", "_rowid_"}
    available = sorted(aliases - {c.lower() for c in columns})
    reference = available[0] if not without_rowid and available else None
    primary = [k for k, v in columns.items() if v["pk"]]
    if len(primary) == 1 and columns[primary[0]]["type"].upper() == "INTEGER":
        reference = primary[0]
    return {"columns": columns, "relations": foreign, "indexes": indexes, "reference": reference}


def duration_unit(column):
    return {"ms": "ms", "millis": "ms", "milliseconds": "ms", "us": "us", "micros": "us",
            "s": "s", "seconds": "s", "sec": "s", "ns": "ns"}.get(column.lower().split("_")[-1])


def _safe_value(column):
    # For an explicitly granted generic table only pass plausible scalar
    # encodings out of SQLite. Never return free text, URLs, blobs or JSON.
    q = quoted(column)
    return (f"CASE WHEN typeof({q}) IN ('integer','real') THEN {q} "
            f"WHEN typeof({q})='text' AND length({q}) BETWEEN 8 AND 40 "
            f"AND {q} NOT GLOB '*[^0-9T Z:+.-]*' THEN {q} END")


PRIVATE_NAME = re.compile(r"(^|_)(id|uuid|password|token|key|secret|body|json|url|text|title|message|"
                          r"name|address|email|phone|payload|latitude|longitude|latitude_e7|longitude_e7)($|_)", re.I)


def _classify(column, values, feed):
    role = clock.role(column)
    is_start = feed is not None and column == feed.start
    is_end = feed is not None and column == feed.end
    if is_start:
        role = feed.role
    if is_end:
        role = "end"
    if role == "duration" or (feed and column == feed.duration):
        unit = feed.unit if feed and column == feed.duration else duration_unit(column)
        return ("duration", "duration", None, unit, "verified" if unit and feed else "medium",
                None if unit else "unknown_duration_unit")
    formats = collections.Counter(filter(None, map(clock.detect, values)))
    if not formats and not (feed or role != "ambiguous"):
        return None
    fmt, zone, precision = formats.most_common(1)[0][0] if formats else (None, None, None)
    if is_start or is_end:
        if feed.codec == "iso" and any(item[1] == "unknown" for item in formats):
            return role, feed.codec, "unknown", precision, "low", "timezone_required"
        if sum(formats.values()) != len(values):
            return role, feed.codec, zone, precision, "low", "invalid_samples"
        if formats and any(item[0] != feed.codec for item in formats):
            return role, feed.codec, zone, precision, "low", "profile_mismatch"
        zone = "offset" if any(item[1] == "offset" for item in formats) else "UTC"
        return role, feed.codec, zone, precision or feed.codec, "verified", None
    if not formats:
        return role, None, None, None, "low", "empty_or_unrecognized"
    if len({item[0] for item in formats}) > 1:
        return role, None, None, None, "low", "mixed_encodings"
    zones = {item[1] for item in formats}
    if "unknown" in zones:
        if len(zones) > 1:
            return role, fmt, "mixed", precision, "low", "mixed_timezones"
        return role, fmt, "unknown", precision, "low", "timezone_required"
    if role == "ambiguous":
        return role, fmt, zone, precision, "low", "value_shape_only"
    if sum(formats.values()) != len(values):
        return role, fmt, zone, precision, "low", "invalid_samples"
    return role, fmt, zone, precision, "high" if feed else "medium", None


def analyze_table(conn, name, schema, feed=None, assume=None):
    if feed:
        fields = [c for c in schema["columns"] if c in feed.fields()]
    else:
        fields = [c for c, meta in schema["columns"].items()
                  if meta["type"].upper() != "BLOB" and not PRIVATE_NAME.search(c)]
    if not fields:
        return []
    target = quoted(name)
    findings = []
    # Bound SQL width on very wide schemas. Sample the front and back to
    # notice format changes and sparse, recently populated fields.
    for offset in range(0, len(fields), 40):
        columns = fields[offset:offset + 40]
        select = ",".join((quoted if feed else _safe_value)(c) for c in columns)
        order = schema["reference"]
        sample = list(conn.execute(f"SELECT {select} FROM {target} LIMIT 32"))
        if order and len(sample) == 32:
            sample.extend(conn.execute(f"SELECT {select} FROM {target} ORDER BY {quoted(order)} DESC LIMIT 16"))
        for index, col in enumerate(columns):
            skip_zero = feed and col in feed.zero_missing
            values = [r[index] for r in sample if r[index] is not None and not (skip_zero and r[index] == 0)]
            if not values and (feed or clock.role(col) != "ambiguous"):
                expr = quoted(col) if feed else _safe_value(col)
                predicate = f"{quoted(col)} <> 0" if skip_zero else f"{quoted(col)} IS NOT NULL"
                values = [r[0] for r in conn.execute(
                    f"SELECT {expr} FROM {target} WHERE {predicate} LIMIT 8") if r[0] is not None]
            item = _classify(col, values, feed)
            if not item:
                continue
            role, fmt, zone, resolution, level, issue = item
            usable = [i["name"] for i in schema["indexes"]
                      if i["columns"][:1] == [col] and not i["partial"]]
            findings.append(dict(column_name=col, role=role, codec=fmt, zone=zone, resolution=resolution,
                                 confidence=level, ambiguity=issue, sample_count=len(values),
                                 min_utc=None, max_utc=None, bounds_method=None,
                                 indexes_json=json.dumps(usable)))
    _bounds(conn, target, findings, feed, assume)
    return findings


def _bounds(conn, target, findings, feed, assume):
    # A single scan for all unindexed reviewed fields. Indexed endpoints
    # are fetched individually so both can use the index.
    def expression(field):
        column = quoted(field["column_name"])
        if feed and field["column_name"] in feed.zero_missing:
            return f"nullif({column},0)"
        return column

    native = []
    for field in findings:
        fmt = field["codec"]
        if not fmt or fmt == "duration" or field["zone"] == "mixed":
            continue
        if field["zone"] == "unknown" and not assume:
            continue
        col = expression(field)
        if feed and field["zone"] == "UTC" and field["ambiguity"] is None:
            if field["indexes_json"] == "[]" or field["column_name"] in feed.zero_missing:
                native.append(field)
                continue
            values = [conn.execute(f"SELECT {agg}({col}) FROM {target}").fetchone()[0]
                      for agg in ("min", "max")]
            _store_bounds(field, values, "indexed_extrema", assume)
        else:
            expr = col if feed else _safe_value(field["column_name"])
            cap = 250000 if feed else 50000
            rows = conn.execute(f"SELECT {expr} FROM {target} WHERE {col} IS NOT NULL LIMIT ?", (cap + 1,))
            values = [r[0] for r in rows]
            method = "normalized" if len(values) <= cap else f"partial_{cap}"
            _store_bounds(field, values[:cap], method, assume)
    for pos in range(0, len(native), 40):
        group = native[pos:pos + 40]
        query = ",".join(f"{op}({expression(f)})" for f in group for op in ("min", "max"))
        row = conn.execute(f"SELECT {query} FROM {target}").fetchone()
        for i, field in enumerate(group):
            _store_bounds(field, row[2*i:2*i+2], "native_extrema", assume)


def _store_bounds(field, values, method, assume):
    valid, invalid = [], 0
    for value in values:
        if value is None:
            continue
        try:
            valid.append(clock.decode(value, field["codec"], assume))
        except (ValueError, OverflowError):
            invalid += 1
    if invalid:
        field.update(confidence="low", ambiguity="invalid_values")
    if valid:
        field.update(min_utc=clock.render(min(valid)), max_utc=clock.render(max(valid)),
                     bounds_method=method)
        if field["zone"] == "unknown":
            field.update(zone=str(assume), ambiguity="timezone_assumed")
    else:
        field["bounds_method"] = "empty_or_invalid"


def analyze(conn, source: Source, assume=None):
    feeds = {f.table: f for f in PROFILES.get(source.profile, ()) + CATALOG_ONLY.get(source.profile, ())}
    result = []
    available = tables(conn)
    version = conn.execute("PRAGMA schema_version").fetchone()[0]
    for name, without_rowid in available.items():
        if feeds and name not in feeds:
            continue
        info = describe(conn, name, without_rowid)
        fields = analyze_table(conn, name, info, feeds.get(name), assume)
        result.append(dict(table_name=name, schema_version=version, **info, fields=fields))
    if not result:
        raise Unavailable("no_matching_tables")
    return result, len(available)


def save(conn, source, result):
    now = _utc_now()
    conn.execute("DELETE FROM database_time_tables WHERE inventory_id=?", (source.inventory_id,))
    for table in result:
        conn.execute("""INSERT INTO database_time_tables
            (inventory_id,table_name,profile,schema_version,columns_json,relations_json,indexes_json,
             row_reference,catalogued_at) VALUES(?,?,?,?,?,?,?,?,?)""",
            (source.inventory_id, table["table_name"], source.profile, table["schema_version"],
             json.dumps(table["columns"]), json.dumps(table["relations"]), json.dumps(table["indexes"]),
             table["reference"], now))
        conn.executemany("""INSERT INTO database_time_columns
            (inventory_id,table_name,column_name,role,codec,zone,resolution,confidence,
             ambiguity,sample_count,min_utc,max_utc,bounds_method,indexes_json)
            VALUES(:inventory_id,:table_name,:column_name,:role,:codec,:zone,:resolution,:confidence,
                   :ambiguity,:sample_count,:min_utc,:max_utc,:bounds_method,:indexes_json)""",
            ({**f, "inventory_id": source.inventory_id, "table_name": table["table_name"]}
             for f in table["fields"]))


def generic_feeds(conn, source, *, include_inferred=False):
    """No automatic promotion of ambiguous columns or unknown units."""
    if not include_inferred:
        return []
    feeds = []
    for table in conn.execute("""SELECT table_name,row_reference FROM database_time_tables
                                WHERE inventory_id=? AND profile='generic'""", (source.inventory_id,)):
        name, reference = table
        if not reference:
            continue
        rows = list(conn.execute("""SELECT column_name,role,codec,resolution,ambiguity FROM database_time_columns
            WHERE inventory_id=? AND table_name=? ORDER BY column_name""", (source.inventory_id, name)))
        starts = [r for r in rows if r[1] == "start"]
        ends = [r for r in rows if r[1] == "end"]
        durations = [r for r in rows if r[1] == "duration" and r[3]]
        for column, role, codec, _, issue in rows:
            if (not codec or role in ("duration", "end", "planned") or
                    issue not in (None, "timezone_required", "timezone_assumed", "value_shape_only")):
                continue
            end, duration, unit = "", "", ""
            if role == "start" and len(starts) == 1:
                if len(ends) == 1 and ends[0][2] == codec:
                    end = ends[0][0]
                elif len(durations) == 1:
                    duration, unit = durations[0][0], durations[0][3]
            feeds.append(Feed(name, column, codec, "inferred", "Campo temporale rilevato",
                              key=reference, end=end, duration=duration, unit=unit,
                              role=role, inferred=True))
    return feeds
