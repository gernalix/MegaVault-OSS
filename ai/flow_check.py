"""Compose existing owner evidence on demand; no collector, writer or scheduler."""
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import subprocess

from tools.systemd_periodic_snapshot import properties

from . import installation


def archive_contract():
    """Only sources explicitly required by the owner count towards coverage."""
    config = installation.local_rows("private_health_source")
    if not config:
        raise ValueError("archive sources unavailable")
    records = sorted(config, key=lambda row: row["position"])
    schemas = {row["report_schema"] for row in records}
    revisions = {row["source_revision"] for row in records}
    if (len(schemas) != 1 or len(revisions) != 1
            or any(row["position"] != i for i, row in enumerate(records, 1))):
        raise ValueError("inconsistent archive sources")
    return schemas.pop(), tuple(row["source_name"] for row in records)


UNITS = ("megavault-canonical-update.service", "megavault-database-inventory.service")


def archive_evidence(path, now):
    try:
        data = json.loads(Path(path).read_text())
        stamp = datetime.fromisoformat(data["checked_utc"].replace("Z", "+00:00"))
        age = (now - stamp).total_seconds()
        schema, expected = archive_contract()
        if data["schema"] != schema or age < -60 or age > 1800:
            return {"status": "UNKNOWN", "reason": "owner evidence absent, stale or unsupported"}
        sources = {}
        for key in expected:
            value = data["sources"][key]
            status = value["status"]
            if status not in {"OK", "RUNNING", "ERROR", "MISSING", "STALE", "INCOMPLETE"}:
                raise ValueError("unsupported status")
            sources[key] = {"status": status}
            for field in ("conversations", "expected", "missing", "sessions"):
                if type(value.get(field)) is int and value[field] >= 0:
                    sources[key][field] = value[field]
        good = all(item["status"] in {"OK", "RUNNING"} for item in sources.values())
        return {"status": "OK" if good else "DEGRADED", "checked_utc": data["checked_utc"],
                "sources": sources}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"status": "UNKNOWN", "reason": "owner evidence absent, stale or unsupported"}


def classify_unit(info):
    if info.get("LoadState") != "loaded":
        return "UNKNOWN"
    if info.get("ActiveState") in {"active", "activating"}:
        return "RUNNING"
    if info.get("Result") != "success" or info.get("ExecMainStatus") != "0":
        return "ERROR"
    if not info.get("ExecMainExitTimestamp"):
        return "UNKNOWN"
    return "LAST_RUN_OK"


def snapshot(path, *, now=None):
    now = now or datetime.now(timezone.utc)
    archive = archive_evidence(path, now)
    units = {}
    for unit in UNITS:
        try:
            info = properties("user", unit,
                              "LoadState,ActiveState,Result,ExecMainStatus,ExecMainExitTimestamp")
            units[unit] = {"status": classify_unit(info),
                           "last_exit": info.get("ExecMainExitTimestamp") or None}
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            units[unit] = {"status": "UNKNOWN"}
    enabled = [r for r in installation.local_rows('private_local_probe') if r['name']=='browser' and r['enabled']==1]
    browser = "UNCONFIGURED"
    if len(enabled)==1:
        try:
            with socket.create_connection(("127.0.0.1", enabled[0]['port']), timeout=1):
                browser = "LISTENING"
        except OSError:
            browser = "UNAVAILABLE"
    good = browser == "LISTENING" and archive["status"] == "OK" and all(
        item["status"] in {"LAST_RUN_OK", "RUNNING"} for item in units.values())
    return {"schema": "megavault-flow-check/v1", "checked_utc": now.isoformat(),
            "status": "OK" if good else "DEGRADED", "archive": archive, "units": units,
            "browser_probe": browser,
            "limitations": "Local owner evidence only; last run success is not full history coverage or release acceptance."}
