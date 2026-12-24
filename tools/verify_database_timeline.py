#!/usr/bin/env python3
"""Compare reviewed feeds to independent, full sequential reads. Aggregates only."""

from __future__ import annotations

import argparse
import collections
import json
import sqlite3
import statistics
import subprocess
import sys
import time
from contextlib import closing
from datetime import date, datetime, time as wall_time, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ai import database_sources as sources  # noqa: E402


LOCAL = ZoneInfo("Europe/Copenhagen")
UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WINDOWS = datetime(1601, 1, 1, tzinfo=UTC)


def reference_time(profile, value):
    if profile == "chrome":
        return WINDOWS + timedelta(microseconds=int(value))
    if profile in ("application", "codex-state"):
        return EPOCH + timedelta(milliseconds=int(value))
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=UTC)
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("unqualified_source_time")
    return parsed.astimezone(UTC)


def bounds(day):
    def midnight(d):
        return datetime.combine(d, wall_time.min, LOCAL).astimezone(UTC)
    return midnight(day), midnight(day + timedelta(days=1))


def gaps(days):
    days = sorted(days)
    if not days:
        return {"active_days": 0}
    differences = [((b - a).days - 1, a, b) for a, b in zip(days, days[1:]) if (b - a).days > 1]
    result = {"first_day": days[0].isoformat(), "last_day": days[-1].isoformat(),
              "active_days": len(days), "calendar_span_days": (days[-1] - days[0]).days + 1,
              "days_without_starts": sum(item[0] for item in differences)}
    if differences:
        n, a, b = max(differences)
        result["longest_internal_gap"] = dict(days=n, first=(a + timedelta(days=1)).isoformat(),
                                               last=(b - timedelta(days=1)).isoformat())
    return result


def direct(source, windows):
    """Reuse only the authorization, schema and read policy, not production
    predicates, decoding, duration arithmetic, interval handling or event output.
    No source payload is requested. Discard the whole sample if the reader fails.
    """
    matches = {day: collections.Counter() for day in windows}
    coverage = []
    with sources.reader(source, seconds=60, long_read=True) as conn:
        ordinary = {row[1] for row in conn.execute("PRAGMA main.table_list")
                    if row[0] == "main" and row[2] == "table" and not row[1].startswith("sqlite_")}
        for feed in sources.PROFILES[source.profile]:
            if feed.table not in ordinary:
                if feed.optional:
                    continue
                raise sources.Unavailable("incompatible_schema")
            days = set()
            count = invalid = unclosed = 0
            key, stamp = sources.quoted(feed.key), sources.quoted(feed.start)
            other = sources.quoted(feed.end or feed.duration) if feed.end or feed.duration else "NULL"
            query = f"SELECT {key},{stamp},{other} FROM {sources.quoted(feed.table)} NOT INDEXED"
            if feed.deleted:
                query += f" WHERE {sources.quoted(feed.deleted)} IS NULL"
            for record, value, second in conn.execute(query):
                if value is None:
                    invalid += 1
                    continue
                try:
                    instant = reference_time(source.profile, value)
                    finish = None
                    if source.profile == "chrome" and feed.table == "downloads" and second == 0:
                        second = None
                    if feed.end and second is None:
                        unclosed += 1
                    if second is not None:
                        if feed.end:
                            finish = reference_time(source.profile, second)
                        elif source.profile == "activitywatch":
                            if isinstance(second, float):
                                finish = instant + timedelta(seconds=second)
                            else:
                                finish = instant + timedelta(microseconds=round(Decimal(str(second)) * 1000000))
                        elif source.profile == "chrome":
                            finish = instant + timedelta(microseconds=int(second))
                    if finish is not None and finish < instant:
                        invalid += 1
                        continue
                except (TypeError, ValueError, OverflowError, OSError):
                    invalid += 1
                    continue
                count += 1
                days.add(instant.astimezone(LOCAL).date())
                for day, (left, right) in windows.items():
                    if left <= instant < right or (finish is not None and instant < left < finish):
                        matches[day][(source.inventory_id, feed.table, feed.start, record, instant, finish)] += 1
            coverage.append(dict(source=source.profile, table=feed.table, valid=count, invalid=invalid,
                                 no_end=unclosed, snapshot=source.snapshot, **gaps(days)))
    return matches, coverage


def compare(result, expected):
    received = collections.Counter()
    previous = None
    chronology_errors = duration_errors = local_errors = 0
    for event in result["events"]:
        start = datetime.fromisoformat(event["start_utc"])
        end = datetime.fromisoformat(event["end_utc"]) if event["end_utc"] else None
        if previous is not None and start < previous:
            chronology_errors += 1
        previous = start
        if event["start_local"] != start.astimezone(LOCAL).isoformat() or (
                end is not None and event["end_local"] != end.astimezone(LOCAL).isoformat()):
            local_errors += 1
        duration = (end - start) // timedelta(microseconds=1) if end else None
        if event["duration_us"] != duration:
            duration_errors += 1
        received[(event["inventory_id"], event["table"], event["column"],
                  event["record"]["value"], start, end)] += 1
    common = (received & expected).total()
    return dict(expected=expected.total(), received=received.total(), matched=common,
                missing=(expected - received).total(), extra=(received - expected).total(),
                duration_errors=duration_errors, chronology_errors=chronology_errors, local_errors=local_errors,
                recall=common / expected.total() if expected else None,
                precision=common / received.total() if received else None)


def measure(day, allow):
    argv = [sys.executable, "-B", str(ROOT / "megavault.py"), "database-timeline", "query",
            day.isoformat(), "--limit", "100000"]
    for token in allow:
        argv.extend(("--allow", token))
    begin = time.monotonic()
    run = subprocess.run(argv, capture_output=True, timeout=180, cwd=ROOT, check=False)
    elapsed = (time.monotonic() - begin) * 1000
    try:
        result = json.loads(run.stdout)
    except (ValueError, UnicodeError):
        result = {"status": "BLOCKED", "reason": "invalid_cli_response"}
    if result["status"] == "BLOCKED":
        result.setdefault("events", [])
        result.setdefault("excluded", [{"reason": result.get("reason", "blocked")}])
        result.setdefault("metrics", {})
    result["metrics"].update(cli_ms=round(elapsed, 3), exit_code=run.returncode)
    return result


def benchmark(registry, days, allow, repeats):
    windows = {day: bounds(day) for day in days}
    expected = {day: collections.Counter() for day in windows}
    coverage, trials, failures = [], [], []
    with closing(sqlite3.connect(registry.resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        selected, issues = sources.select_sources(conn, registry, allow=allow)
    names = {source.inventory_id: source.profile for source in selected}
    for source in selected:
        for attempt in range(2):
            try:
                by_day, summary = direct(source, windows)
                for day, records in by_day.items():
                    expected[day].update(records)
                coverage.extend(summary)
                break
            except (OSError, sqlite3.Error, sources.Unavailable) as error:
                reason = sources.reason(error)
                if attempt or reason not in ("changed_during_read", "journal_busy", "SQLITE_BUSY"):
                    failures.append(dict(source=source.profile, reason=reason))
                    break
    exclusions = [{"source": r["source"], "reason": r["reason"]} for r in issues]
    if failures or not selected:
        # A partial ground truth cannot support a precision measurement.
        # In particular, do not mislabel every event in a busy DB as extra.
        return dict(status="PARTIAL", days=len(windows), sources=len(selected), metrics={},
                    trials=[], coverage=coverage, failures=failures, excluded=exclusions)
    for trial in range(1, repeats + 1):
        for day in windows:
            result = measure(day, allow)
            verification = compare(result, expected[day])
            errors = sum(verification[k] for k in ("missing", "extra", "duration_errors",
                                                    "chronology_errors", "local_errors"))
            if (errors or result["status"] != "OK" or result["truncated"]
                    or result["total"] != verification["received"] or result["metrics"]["exit_code"]):
                failures.append(dict(day=day.isoformat(), trial=trial, reason="query_or_comparison_failed",
                                     excluded=[s["reason"] for s in result["excluded"]]))
            sources_count = collections.Counter()
            for item, n in expected[day].items():
                sources_count[names[item[0]]] += n
            trials.append(dict(day=day.isoformat(), trial=trial,
                               local_hours=(windows[day][1] - windows[day][0]) // timedelta(hours=1),
                               original_counts=dict(sources_count), **verification, **result["metrics"]))
    measures = ("cli_ms", "wall_ms", "cpu_ms", "peak_rss_kib", "read_bytes", "write_bytes", "rchar")
    metrics = {}
    for key in measures:
        values = [t[key] for t in trials if key in t]
        if values:
            metrics[key] = {"min": min(values), "median": statistics.median(values), "max": max(values)}
    return dict(status="PASS_LOCAL" if not failures and selected else "PARTIAL", days=len(windows),
                sources=len(selected), metrics=metrics, trials=trials, coverage=coverage, failures=failures,
                excluded=exclusions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("days", nargs="+", type=date.fromisoformat)
    parser.add_argument("--allow", action="append", default=[], choices=sorted(sources.PROFILES))
    parser.add_argument("--repeats", type=int, default=3, choices=range(1, 11))
    args = parser.parse_args()
    if any(day >= datetime.now(LOCAL).date() for day in args.days):
        parser.error("use past local dates only")
    report = benchmark(ROOT / "megavault.sqlite", args.days, args.allow, args.repeats)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS_LOCAL" else 3


if __name__ == "__main__":
    raise SystemExit(main())
