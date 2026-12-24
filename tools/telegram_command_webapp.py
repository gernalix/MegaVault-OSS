#!/usr/bin/env python3
"""Local HTTP surface for the authenticated Telegram command Mini App."""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ai.private_webapp import origin as command_origin  # noqa: E402
from ai.runtime_db import RUNTIME_DB  # noqa: E402
from ai.telegram_command_webapp import (  # noqa: E402
    MAX_BODY, WebAppError, list_commands, load_runtime_identity, parse_json_body,
    receipt, run, session_status, verify_init_data,
)

STATIC = ROOT / "tools" / "telegram_command_webapp_static"


def runtime_nv() -> int:
    version = (ROOT / "NV.txt").read_text(encoding="utf-8")
    if not re.fullmatch(r"[1-9][0-9]*\n", version):
        raise WebAppError("runtime_nv_invalid", 503)
    return int(version)


class Handler(BaseHTTPRequestHandler):
    server_version = "MegaVaultTelegram/1"

    def log_message(self, fmt: str, *args: object) -> None:
        # No URLs, auth headers, query strings, bodies or Telegram identities.
        sys.stderr.write("telegram-webapp request completed\n")

    def _headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' https://telegram.org; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors https://web.telegram.org https://*.telegram.org")
        self.end_headers()

    def _json(self, status: int, value: object) -> None:
        data = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(data))
        self.wfile.write(data)

    def _identity(self):
        prefix = "tma "
        value = self.headers.get("Authorization", "")
        if not value.startswith(prefix):
            raise WebAppError("telegram_auth_missing", 401)
        return verify_init_data(value[len(prefix):], bot_token=self.server.bot_token,
                                allowed_user_id=self.server.allowed_user_id)

    def _static(self, filename: str, content_type: str) -> None:
        data = (STATIC / filename).read_bytes()
        if filename in {"index.html", "actions.html", "people.html"}:
            data = data.replace(b"__PROJECT_NV__", str(runtime_nv()).encode("ascii"))
        self._headers(200, content_type, len(data))
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            if path in {"/", "/index.html"}:
                return self._static("index.html", "text/html; charset=utf-8")
            if path == "/actions.html":
                return self._static("actions.html", "text/html; charset=utf-8")
            if path == "/actions.js":
                return self._static("actions.js", "text/javascript; charset=utf-8")
            if path == "/people.html":
                return self._static("people.html", "text/html; charset=utf-8")
            if path == "/people.js":
                return self._static("people.js", "text/javascript; charset=utf-8")
            if path == "/people.css":
                return self._static("people.css", "text/css; charset=utf-8")
            if path in {"/app.82c839687a0f.js", "/app.js"}:
                return self._static(path.removeprefix("/"), "text/javascript; charset=utf-8")
            if path == "/style.css":
                return self._static("style.css", "text/css; charset=utf-8")
            if path == "/api/version":
                return self._json(200, {"nv": runtime_nv()})
            identity = self._identity()
            if path == "/api/people":
                from ai.chat_people import overview
                return self._json(200, overview())
            if path == "/api/session":
                return self._json(200, session_status(identity))
            if path == "/api/git-actions":
                from ai.git_actions import overview
                return self._json(200, overview(self.server.db_path))
            if path == "/api/git-actions/integrations":
                from ai.git_actions import integration_overview
                return self._json(200, integration_overview())
            if path == "/api/commands":
                return self._json(200, {"user": identity.user_id, "commands": list_commands(self.server.db_path), "session": session_status(identity)})
            if path.startswith("/api/receipts/"):
                return self._json(200, receipt(self.server.db_path, path.rsplit("/", 1)[1]))
            raise WebAppError("not_found", 404)
        except WebAppError as exc:
            self._json(exc.status, {"status": "BLOCKED", "reason": exc.code})

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = urlsplit(self.path).path
            if path not in {"/api/run", "/api/people"}:
                raise WebAppError("not_found", 404)
            if self.headers.get("Origin") != self.server.public_origin:
                raise WebAppError("origin_forbidden", 403)
            if self.headers.get_content_type() != "application/json":
                raise WebAppError("content_type_invalid", 415)
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise WebAppError("content_length_invalid", 411) from exc
            if size <= 0 or size > MAX_BODY:
                raise WebAppError("request_body_invalid", 413)
            identity = self._identity()
            payload = parse_json_body(self.rfile.read(size))
            if path == "/api/people":
                from ai.chat_people import handle
                return self._json(200, handle(payload, f"telegram:{identity.user_id}"))
            self._json(200, run(self.server.db_path, identity, payload))
        except WebAppError as exc:
            self._json(exc.status, {"status": "BLOCKED", "reason": exc.code})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, *, db_path: Path, bot_token: str, allowed_user_id: int, public_origin: str):
        super().__init__(address, Handler)
        self.db_path = db_path
        self.bot_token = bot_token
        self.allowed_user_id = allowed_user_id
        self.public_origin = public_origin.rstrip("/")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--db", type=Path, default=RUNTIME_DB)
    args = parser.parse_args(argv)
    if args.bind not in {"127.0.0.1", "::1"}:
        parser.error("public binding is forbidden; use the authenticated HTTPS reverse proxy")
    try:
        origin = command_origin()
    except (OSError, sqlite3.Error, ValueError):
        parser.error("Command menu configuration unavailable or inconsistent")
    token, owner = load_runtime_identity()
    server = Server((args.bind, args.port), db_path=args.db, bot_token=token,
                    allowed_user_id=owner, public_origin=origin)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
