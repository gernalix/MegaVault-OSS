#!/usr/bin/env python3
"""Read-only runtime overview, including when invoked from a task worktree."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.git_actions import dispatch
from ai.runtime_db import RUNTIME_DB

if __name__ == '__main__':
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--db', type=Path, default=RUNTIME_DB)
    args, filters = parser.parse_known_args()
    raise SystemExit(dispatch(['git-actions', 'list', *filters], db_path=args.db))
