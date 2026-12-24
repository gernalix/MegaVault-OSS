#!/usr/bin/env python3
"""Reconcile Pn link metadata from CCS SQLite into MegaVault via its canonical writer.

The first line of the *Chrome* note must be exactly Pn (e.g. P6).
This never writes to CCS, allocates prompt IDs, or sends Telegram messages.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sqlite3
import sys
from urllib.parse import quote, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.prompt_codex import Registry, validate_link  # noqa: E402

from ai import installation
VAULT_DB = Path.home() / "MegaVault/megavault.sqlite"
PN = re.compile(r"P[1-9][0-9]*")


def readonly_connection(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError("database_missing")
    uri = "file:" + quote(str(path.resolve()), safe="/") + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    return db


def web_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    cleaned = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
    validate_link("chatgpt_source_url", cleaned)
    return cleaned


def read_ccs(path: Path) -> dict[str, list[dict]]:
    records: dict[str, list[dict]] = defaultdict(list)
    with readonly_connection(path) as db:
        rows = db.execute("""
            SELECT c.id, c.url, c.note, t.codex_deep_link
            FROM contexts AS c LEFT JOIN twins AS t ON t.context_id=c.id
        """).fetchall()
    for row in rows:
        first_line = str(row["note"] or "").split("\n", 1)[0].strip()
        if not PN.fullmatch(first_line):
            continue
        records[first_line].append({
            "url": str(row["url"] or "").strip(),
            "codex_deeplink": str(row["codex_deep_link"] or "").strip(),
        })
    return records


def reconcile(ccs_db: Path, vault_db: Path, *, dry_run: bool = False) -> dict:
    contexts = read_ccs(ccs_db)
    with readonly_connection(vault_db) as db:
        rows = db.execute(
            "SELECT id, status, chatgpt_source_url, origin FROM prompt_codex"
        ).fetchall()
        bindings=defaultdict(list)
        for binding in db.execute('SELECT prompt_id,chat_id FROM prompt_codex_chats'):
            bindings[binding['prompt_id']].append(binding['chat_id'])
    registered = {"P" + str(r["id"]): dict(r) for r in rows}
    for row in registered.values(): row['chat_ids']=bindings[row['id']]

    counts: dict[str, int] = {
        "noted_prompts": len(contexts), "updated": 0, "unchanged": 0,
        "planned": 0, "waiting_codex": 0, "blocked": 0,
    }
    problems: list[dict] = []
    registry = Registry(vault_db)
    for pid, entries in sorted(contexts.items(), key=lambda item: int(item[0][1:])):
        def blocked(reason: str) -> None:
            counts["blocked"] += 1
            problems.append({"prompt_id": pid, "reason": reason})

        entries=list({(entry['url'],entry['codex_deeplink']):entry for entry in entries}.values())
        if len(entries) != 1:
            blocked("ambiguous_ccs_note")
            continue
        row = registered.get(pid)
        if row is None:
            blocked("pn_not_registered")
            continue
        if row["status"] == "cancelled":
            blocked("pn_cancelled")
            continue
        entry = entries[0]
        try:
            source = web_url(entry["url"]) if row["origin"]=="chatgpt_web" else None
        except ValueError:
            blocked("invalid_chatgpt_context_url")
            continue
        link = entry["codex_deeplink"]
        if link:
            try:
                validate_link("codex_deeplink", link)
            except ValueError:
                blocked("invalid_codex_deeplink")
                continue
        incoming = {'chatgpt_source_url':source} if source is not None else {}
        if link:
            from ai.prompt_chats import chat_id
            cid=chat_id(link)
            if cid not in row['chat_ids']: incoming['codex_deeplink']='codex://threads/'+cid
        else:
            counts['waiting_codex']+=1
        if source is not None and row['chatgpt_source_url'] not in (None,source):
            blocked('immutable_metadata_conflict')
            continue
        changes={key:value for key,value in incoming.items() if key=='codex_deeplink' or row[key] is None}
        if not changes:
            counts["unchanged"] += 1
            continue
        if dry_run:
            counts["planned"] += 1
            continue
        try:
            result = registry.update(pid, changes)
            if not result["verification"]["VALID"] or any((value.rsplit('/',1)[1] not in result['chat_ids']) if key=='codex_deeplink' else result[key]!=value for key,value in changes.items()):
                raise ValueError("canonical_readback_failed")
        except (sqlite3.Error, ValueError, OSError):
            blocked("canonical_writer_rejected")
            continue
        counts["updated"] += 1
    return {"state": "PARTIAL" if problems else "PASS", "dry_run": dry_run, **counts, "problems": problems}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ccs-db", type=Path)
    parser.add_argument("--vault-db", type=Path, default=VAULT_DB)
    parser.add_argument("--dry-run", action="store_true")
    ns = parser.parse_args()
    try:
        print(json.dumps(reconcile(ns.ccs_db or installation.input_path("switcher"), ns.vault_db, dry_run=ns.dry_run), sort_keys=True))
        return 0
    except (sqlite3.Error, FileNotFoundError, OSError, ValueError) as exc:
        print(json.dumps({"state": "FAIL", "error_class": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
