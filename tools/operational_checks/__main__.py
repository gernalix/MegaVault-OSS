"""Bounded local reports. No scheduler, remote execution or changes to observed resources."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from . import preflight, processes, threads


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    threads.register(sub)
    preflight.register(sub)
    processes.register(sub)
    args = parser.parse_args(argv)
    try:
        result = args.handler(args)
        print(json.dumps(result, sort_keys=True, ensure_ascii=False, allow_nan=False))
        return 0 if result["status"] in {"OK", "NO_EVENT", "READY"} else 2
    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError, AttributeError, OverflowError) as err:
        print(json.dumps({"status": "UNAVAILABLE", "reason": type(err).__name__}), file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
