#!/usr/bin/env python3
"""Transport-only oneshot. Never allocates IDs or executes tasks."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.prompt_codex import Registry
from ai.prompt_transport import cycle
from ai.runtime_db import RUNTIME_DB


def main():
    owner = os.environ.pop("TELEGRAM_ALLOWED_USER_ID", "").strip()
    if not owner.isascii() or not owner.isdecimal() or owner.startswith("0") or len(owner) > 16:
        raise RuntimeError("Missing or invalid authorization")
    return cycle(Registry(RUNTIME_DB), owner)


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Exception as exc:
        print(json.dumps({"cycle": "FAIL", "error_class": type(exc).__name__}))
        sys.exit(1)
