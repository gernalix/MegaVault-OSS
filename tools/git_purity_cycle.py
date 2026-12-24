#!/usr/bin/python3
"""One bounded timer run; no commits, goal reservations or mass purification."""
import fcntl
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ai.git_purity import sync
from ai.git_purity_store import CANONICAL, connect, resolve
from ai.git_trace import drain_spool


def main():
    root=Path.home()/'.local/state/megavault/git-purity';root.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (root/'cycle.lock').open('a+') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return 75
        result={'deltas':[], 'git_stage':'failed'}
        try:
            with connect(CANONICAL,True) as c:projects=resolve(c,all_projects=True)
            history=drain_spool(CANONICAL)
            result=sync(CANONICAL,projects,defer_busy_versions=True)
            result.update(history=history,git_stage='observed')
        finally:
            # Keep the receipt compatible while the timer runs only local Git work.
            result['actions']={'status':'disabled','refreshed':0}
            result['actions_recovery']={'result':'disabled'}
            temp=root/'delta.tmp';temp.write_text(json.dumps(result));temp.chmod(0o600);temp.replace(root/'delta.json')
        print(json.dumps({'checked':len(result['deltas']),'changed':sum(d['changed'] for d in result['deltas']),'history':history,
                          'deferred_versions':len(result['deferred_version_repositories']),'actions':result['actions']}))
    return 0

if __name__=='__main__':raise SystemExit(main())
