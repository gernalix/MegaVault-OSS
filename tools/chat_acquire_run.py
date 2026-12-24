#!/usr/bin/env python3
"""One bounded scheduled cycle. stdout contains counts/statuses only."""
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
import time

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
from ai import chat_people as people


def main():
    jar=Path(os.environ['CHAT_PEOPLE_READER_JAR'])
    collector=BASE/'tools/chat_collect.py'
    results={}
    jobs=[('sms',[sys.executable,'-B',str(collector),'phone','--jar',str(jar)],180),
          ('telegram',[str(Path.home()/'.local/bin/op-credential'),'--ref','EXAMPLE_TELEGRAM_API_ENV',
                       '--var','TELEGRAM_API_ID','--var','TELEGRAM_API_HASH','--',sys.executable,'-B',str(collector),'telegram'],240)]
    for platform,command,timeout in jobs:
        try:
            run=subprocess.run(command,capture_output=True,text=True,timeout=timeout)
            if run.returncode:raise RuntimeError('Source deferred')
            results[platform]=json.loads(run.stdout)
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
            results[platform]={'status':'deferred'}
            with closing(people.connect()) as db,db:
                db.execute('INSERT OR REPLACE INTO collection_runs VALUES(?,?,?)',(platform,'deferred',int(time.time())))
    # Existing WhatsApp/archive collectors retain their sole scheduling authority.
    results['archives']=people.refresh()
    print(json.dumps(results,sort_keys=True))
    return 0  # an offline phone/session is visible as deferred, not lost data


if __name__=='__main__':raise SystemExit(main())
