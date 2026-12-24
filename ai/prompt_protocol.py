"""Fresh remote protocol gate for prompt creation and execution."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


CAPABILITY = "pn-batches-v1"
from tools.protocol_resolver import REF, REMOTE
SELECTORS = (
    "META_INFRASTRUCTURE.md#Protocol resolution",
    "PN_PROTOCOL.md",
    "PN_PROTOCOL.md#Immutable prompts and canonical chats",
    "PN_PROTOCOL.md#CLI and Telegram transport",
    "PN_PROTOCOL.md#Batch catalog before creation",
)


class ProtocolBootstrapBlocked(ValueError):
    pass


def _blocked(reason: str) -> ProtocolBootstrapBlocked:
    return ProtocolBootstrapBlocked("protocol_bootstrap_blocked:" + reason)


def resolve(repo: Path | None = None, *, run=subprocess.run) -> dict:
    """Resolve current policy without updating or requiring a clean checkout."""
    repo = (repo or Path(__file__).resolve().parents[1]).resolve()
    resolver = repo / "tools" / "protocol_resolver.py"
    if not resolver.is_file():
        raise _blocked("resolver_missing")
    try:
        process = run(
            [sys.executable, str(resolver), "--repo", str(repo), "read", *SELECTORS],
            capture_output=True,
            text=True,
            timeout=45,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        report = json.loads(process.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        raise _blocked("resolver_unavailable") from exc
    if process.returncode or report.get("remote_verified") is not True:
        raise _blocked(str(report.get("reason", "remote_unverified")))
    revision = report.get("revision")
    if (report.get("ref") != REF or report.get("remote") != REMOTE
            or not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision)):
        raise _blocked("invalid_remote_receipt")
    sections = report.get("sections")
    if not isinstance(sections, list) or len(sections) != len(SELECTORS):
        raise _blocked("incomplete_sections")
    hashes = {}
    preamble = None
    for selector, item in zip(SELECTORS, sections):
        name, separator, heading = selector.partition("#")
        text = item.get("text") if isinstance(item, dict) else None
        digest = item.get("sha256") if isinstance(item, dict) else None
        if (not isinstance(item, dict) or item.get("path") != "ai/" + name
                or item.get("heading") != (heading if separator else None)
                or not isinstance(text, str) or not text.strip()
                or digest != hashlib.sha256(text.encode("utf-8")).hexdigest()):
            raise _blocked("section_readback_invalid")
        hashes[selector] = digest
        if selector == "PN_PROTOCOL.md":
            preamble = text
    match = re.search(r"^PROMPT_RUNTIME_CAPABILITY=([a-z0-9-]+)$", preamble or "", re.MULTILINE)
    if not match:
        raise _blocked("remote_capability_missing")
    if match.group(1) != CAPABILITY:
        raise _blocked("runtime_capability_mismatch")
    runtime_revision = None
    try:
        runtime = run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        candidate = runtime.stdout.strip()
        if runtime.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", candidate):
            runtime_revision = candidate
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {
        "policy": {
            "state": "remote_verified",
            "revision": revision,
            "ref": REF,
            "section_sha256": hashes,
        },
        "runtime": {
            "state": "synchronized" if runtime_revision == revision else "compatible_not_synchronized",
            "revision": runtime_revision,
            "capability": CAPABILITY,
        },
        "git_purity": {"state": "not_checked", "required_for_protocol_read": False},
    }
