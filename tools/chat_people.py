#!/usr/bin/env python3
"""Maintain the private chat integration without printing names or messages."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai import chat_people as people
from ai.chat_people_import import sms_xml, telegram_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=people.ROOT)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('refresh')
    sub.add_parser('status')
    for action in ('telegram-json', 'sms-xml'):
        cmd = sub.add_parser(action)
        cmd.add_argument('--file', type=Path, required=True)
        cmd.add_argument('--account', required=True, help='Stable private account namespace, reused on every import')
    args = parser.parse_args()
    if args.action == 'refresh':
        result = people.refresh(args.root)
    elif args.action == 'status':
        data = people.overview(args.root)
        result = dict(people=len(data['people']), chats=len(data['chats']),
                      sources=data['sources'], associated=sum(c['person_id'] is not None for c in data['chats']))
    else:
        if not args.account.strip() or len(args.account) > 100:
            parser.error('account namespace must have 1–100 characters')
        reader = telegram_json if args.action == 'telegram-json' else sms_xml
        platform = 'telegram' if args.action == 'telegram-json' else 'sms'
        # Materialize validation before starting the import transaction.
        chats = list(reader(args.file, args.account))
        if not chats:
            parser.error('No supported direct chats in this export')
        with closing(people.connect(args.root)) as db, db:
            count = people.ingest(db, chats)
            import time
            db.execute('INSERT OR REPLACE INTO sources VALUES(?,?,?)', (platform, 'available', int(time.time())))
            if db.execute('PRAGMA foreign_key_check').fetchone() or db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                raise ValueError('Archive integrity check failed')
        result = dict(chats=count, messages=sum(len(c['messages']) for c in chats))
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        print('Import failed; verify source format. Previous archive preserved.', file=sys.stderr)
        raise SystemExit(2)
