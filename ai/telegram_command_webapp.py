"""Authenticated Telegram Mini App adapter for the command-run API.

The adapter owns no command queue and no execution state.  It verifies Telegram
``initData`` and delegates every run/receipt to :mod:`ai.command_run`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from . import command_run


NONCE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
COMMAND = re.compile(r"^CMD[1-9][0-9]*$")
RECEIPT = re.compile(r"^CR[1-9][0-9]*$")
MAX_INIT_DATA = 8192
MAX_BODY = 32768
AUTH_MAX_AGE = 300


class WebAppError(ValueError):
    """A safe, client-visible request error."""

    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class Identity:
    user_id: int
    auth_date: int
    init_hash: str


def _pairs(raw: str) -> dict[str, str]:
    if not raw or len(raw.encode("utf-8")) > MAX_INIT_DATA:
        raise WebAppError("telegram_auth_missing", 401)
    try:
        items = parse_qsl(raw, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise WebAppError("telegram_auth_invalid", 401) from exc
    result: dict[str, str] = {}
    for key, value in items:
        if key in result:
            raise WebAppError("telegram_auth_duplicate_field", 401)
        result[key] = value
    return result


def verify_init_data(raw: str, *, bot_token: str, allowed_user_id: int,
                     now: int | None = None, max_age: int = AUTH_MAX_AGE) -> Identity:
    """Verify Telegram's HMAC, freshness and the private owner identity."""
    fields = _pairs(raw)
    supplied = fields.pop("hash", "")
    if not re.fullmatch(r"[0-9a-f]{64}", supplied):
        raise WebAppError("telegram_auth_hash_invalid", 401)
    check = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    secret = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(supplied, expected):
        raise WebAppError("telegram_auth_signature_invalid", 401)
    try:
        auth_date = int(fields["auth_date"])
        user = json.loads(fields["user"])
        user_id = int(user["id"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise WebAppError("telegram_auth_identity_invalid", 401) from exc
    instant = int(time.time() if now is None else now)
    if auth_date > instant + 30 or instant - auth_date > max_age:
        raise WebAppError("telegram_auth_expired", 401)
    if user_id != int(allowed_user_id) or bool(user.get("is_bot")):
        raise WebAppError("telegram_user_forbidden", 403)
    # The configured owner private chat has the same numeric identity as its
    # user.  If Telegram supplies an explicit chat, it must agree as well.
    if "chat" in fields:
        try:
            chat = json.loads(fields["chat"])
            chat_id = int(chat["id"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise WebAppError("telegram_chat_invalid", 403) from exc
        if chat_id != int(allowed_user_id) or chat.get("type") not in {"private", "sender"}:
            raise WebAppError("telegram_chat_forbidden", 403)
    return Identity(user_id=user_id, auth_date=auth_date, init_hash=supplied)


def session_status(identity: Identity, *, now: int | None = None) -> dict[str, int]:
    """Expose the remaining verified login lifetime, without issuing credentials."""
    instant = int(time.time() if now is None else now)
    expires_at = identity.auth_date + AUTH_MAX_AGE
    return {"expires_at": expires_at, "expires_in_seconds": max(0, expires_at - instant)}


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("pragma foreign_keys=on")
    return connection


def list_commands(db_path: Path) -> list[dict[str, Any]]:
    """Return every executable-contract command, including blocked entries."""
    connection = _connect_ro(db_path)
    try:
        rows = connection.execute(
            """select po.*,p.name project_name,p.slug project_slug,
                 (select allowed from command_authorization_events cae
                   where cae.operation_id=po.operation_id order by authorization_id desc limit 1) authorized,
                 (select command_digest from command_authorization_events cae
                   where cae.operation_id=po.operation_id order by authorization_id desc limit 1) authorized_digest
               from project_operations po join projects p on p.project_id=po.project_id
              where po.contract_version='megavault.command/v1' and po.source_digest is not null
                and po.tombstoned_at is null order by lower(p.name),lower(po.operation),po.operation_id"""
        ).fetchall()
    finally:
        connection.close()
    result = []
    for row in rows:
        enabled = row["enabled_status"] == "enabled" and int(row["execution_allowed"] or 0) == 1
        authorized = bool(row["authorized"]) and row["authorized_digest"] == row["source_digest"]
        local = str(row["host"]) in {"fedora", "H0001"}
        reason = None
        if not enabled:
            reason = "command_not_enabled"
        elif not authorized:
            reason = "command_not_authorized"
        elif not local:
            reason = "target_host_not_local_fedora"
        result.append({
            "command": f"CMD{row['operation_id']}", "project_id": row["project_id"],
            "project": row["project_name"], "project_slug": row["project_slug"],
            "display_title": row["display_title"] if "display_title" in row.keys() else "Comando registrato · CMD" + str(row["operation_id"]),
            "name": row["operation"], "description": row["scope"], "host": row["host"],
            "risk": row["risk_level"], "idempotency": row["idempotency"],
            "available": reason is None, "blocked_reason": reason,
            "inputs": json.loads(row["input_schema_json"]),
            "requires_confirmation": row["risk_level"] == "high" or row["idempotency"] == "non_idempotent",
        })
    return result


def _request_key(identity: Identity, nonce: str) -> str:
    if not NONCE.fullmatch(nonce):
        raise WebAppError("request_nonce_invalid")
    value = hashlib.sha256(f"{identity.init_hash}\0{nonce}".encode("utf-8")).hexdigest()
    return "telegram-webapp:" + value


def run(db_path: Path, identity: Identity, payload: dict[str, Any]) -> dict[str, Any]:
    command = payload.get("command")
    nonce = payload.get("nonce")
    inputs = payload.get("inputs", {})
    if not isinstance(command, str) or not COMMAND.fullmatch(command):
        raise WebAppError("command_reference_invalid")
    if not isinstance(nonce, str):
        raise WebAppError("request_nonce_invalid")
    if not isinstance(inputs, dict) or not all(isinstance(key, str) for key in inputs):
        raise WebAppError("command_inputs_invalid")
    encoded = []
    for key in sorted(inputs):
        encoded.append(f"{key}={json.dumps(inputs[key], ensure_ascii=False, separators=(',', ':'))}")
    try:
        result = command_run.run_command(
            db_path, command, inputs=encoded, actor=f"telegram:{identity.user_id}",
            request_key=_request_key(identity, nonce),
            confirm_risk=command if payload.get("confirm") is True else None, background=True,
        )
        return _panel_result(result)
    except KeyError as exc:
        raise WebAppError("command_not_found", 404) from exc
    except ValueError as exc:
        raise WebAppError(str(exc)) from exc


from . import installation
EBOKS_COUNTS = ("letters", "attachments", "original_files", "inbox_public", "inbox_company",
                "extract_pending", "summary_pending")
EBOKS_REASONS = {
    "share_authenticated_eboks_tab": "Apri e-Boks in Chrome, autenticati con MitID se necessario e concedi la scheda a Browse.",
    "check_eboks_session_reauthenticate_mitid_if_expired": "Controlla la sessione e-Boks in Chrome. Se scaduta, autenticati nuovamente mediante MitID.",
    "ambiguous_eboks_tab_use_tab": "Concedi una sola scheda e-Boks oppure usa --tab da terminale.",
    "download_missing_or_association_unverified": "Download non verificabile: controlla il salvataggio Chrome e riprendi la sincronizzazione.",
    "sync_in_progress": "Sincronizzazione e-Boks già in corso.",
    "inbox_changed_or_incomplete_repeat_sync": "Posta cambiata durante la verifica. Ripeti la sincronizzazione.",
    "sync_failed_check_session_or_private_transit": "Verifica la sessione e-Boks, MitID e i download privati su Fedora.",
}


def attach_eboks_result(result: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    """Expose only bounded aggregate data associated with this exact command receipt."""
    if not installation.matches_route("mail",result.get("project"),result.get("command_key")):
        return result
    if result.get("status") not in {"PASS", "FAIL"}:
        return result
    try:
        if path is None:
            path = installation.required_path("mail_report")
        if path.is_symlink() or path.stat().st_size > 8192:
            return result
        report = json.loads(path.read_text(encoding="utf-8"))
        if report.get("reference") != result.get("reference") or report.get("status") != result.get("status"):
            return result
        counts = {key: report[key] for key in EBOKS_COUNTS}
        if any(type(value) is not int or not 0 <= value <= 1000000 for value in counts.values()):
            return result
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return result
    message = f"{counts['letters']} nuove lettere, {counts['attachments']} allegati; {counts['summary_pending']} riassunti da produrre."
    if result["status"] == "FAIL":
        message += " " + EBOKS_REASONS.get(report.get("reason"), "Controlla la sincronizzazione su Fedora.")
    return {**result, "sync_result": counts, "reason": message}


def _panel_result(result: dict[str, Any]) -> dict[str, Any]:
    """Use the state recorded at execution time for both POST and receipt GET."""
    if not installation.matches_route("status",result.get("project"),result.get("command_key")):
        return attach_eboks_result(result)
    key = result.get("status"), result.get("reason")
    if key == ("PASS", "dryer_running"):
        title = "Asciugatrice in funzione"
        message = "Il dispositivo rileva il ciclo ed è in ascolto per lo stop."
    elif key == ("PASS", "dryer_idle"):
        title = "Asciugatrice ferma"
        message = "Il dispositivo non rileva un ciclo attivo. Se l’hai appena avviata, ricontrolla tra un minuto."
    elif key in {("FAIL", "dryer_unavailable"), ("FAIL", "dryer_timeout")}:
        title = "Stato asciugatrice non disponibile"
        message = "Nessuna lettura valida e aggiornata. Controlla il collegamento del dispositivo e riprova."
    else:
        return result  # Preserve earlier receipts, authorization errors and in-flight runs.
    return {**result, "result_title": title, "reason": f"{title}. {message}", "result_note": message}


def receipt(db_path: Path, reference: str) -> dict[str, Any]:
    if not RECEIPT.fullmatch(reference):
        raise WebAppError("receipt_reference_invalid")
    try:
        result = command_run.get_receipt(db_path, reference)
    except KeyError as exc:
        raise WebAppError("receipt_not_found", 404) from exc
    result["terminal"] = {
        "available": False,
        "coverage": result.get("coverage"),
        "message": "Output integrale non acquisito dall'archivio proprietario. Nessun log parallelo è stato creato.",
    }
    return _panel_result(result)


def parse_json_body(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_BODY:
        raise WebAppError("request_body_invalid")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebAppError("request_json_invalid") from exc
    if not isinstance(value, dict):
        raise WebAppError("request_json_object_required")
    return value


def load_runtime_identity() -> tuple[str, int]:
    """Read only the two required values from the systemd credential boundary."""
    directory = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if not directory or not Path(directory).is_absolute():
        raise RuntimeError("telegram_credential_unavailable_or_unsafe")
    path = Path(directory) / "telegram.env"
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise RuntimeError("telegram_credential_unavailable_or_unsafe")
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() in {"TELEGRAM_BOT_TOKEN", "TELEGRAM_ALLOWED_USER_ID"}:
            values[key.strip()] = value.strip().strip("'\"")
    try:
        token = values["TELEGRAM_BOT_TOKEN"]
        owner = int(values["TELEGRAM_ALLOWED_USER_ID"])
    except (KeyError, ValueError) as exc:
        raise RuntimeError("telegram_credential_fields_missing") from exc
    if not token or owner <= 0:
        raise RuntimeError("telegram_credential_fields_invalid")
    return token, owner
