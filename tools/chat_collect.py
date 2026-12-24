#!/usr/bin/env python3
"""Run bounded read-only acquisitions. Never print exception/provider payloads."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ai.chat_collect import collect_telegram, lock
from ai.chat_people import ROOT
from ai.chat_phone import collect_phone, enroll


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', choices=['telegram','phone','enroll-phone'])
    parser.add_argument('--serial')
    parser.add_argument('--jar',type=Path)
    args=parser.parse_args()
    try:
        with lock(ROOT/'acquisition.lock'):
            if args.source=='telegram':
                result=collect_telegram()
            elif args.source=='enroll-phone':
                if not args.serial: parser.error('--serial is required for enrollment')
                result=enroll(args.serial)
            else:
                if not args.jar: parser.error('--jar is required for the reviewed reader')
                result=collect_phone(args.jar)
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception as error:
        print('Acquisition deferred/failed: '+type(error).__name__+'; saved data preserved.',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
