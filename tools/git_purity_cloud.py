#!/usr/bin/python3
"""GitHub-only independent evidence; no Fedora/Oracle connection or DB writes."""
from datetime import datetime,timezone
import json
from pathlib import Path
import sqlite3
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ai.git_observe import gh_api,norm


def main():
    c=sqlite3.connect('file:megavault.sqlite?mode=ro',uri=True)
    result=[]
    for rid,url in c.execute('SELECT repository_id,remote_url FROM repositories WHERE remote_url IS NOT NULL ORDER BY repository_id'):
        key=norm(url)
        if not key:continue
        meta=gh_api('repos/'+key)
        branches=gh_api('repos/'+key+'/branches?per_page=100') if meta else None
        prs=gh_api('repos/'+key+'/pulls?state=open&per_page=100') if meta else None
        result.append({'repository_id':rid,'identity':key,'verified':bool(meta and isinstance(branches,list) and isinstance(prs,list)),
                       'default':meta.get('default_branch') if meta else None,
                       'heads':{b['name']:b['commit']['sha'] for b in branches} if isinstance(branches,list) else {},
                       'prs':[{'number':p['number'],'sha':p['head']['sha'],'url':p['html_url']} for p in prs] if isinstance(prs,list) else [],
                       'reason':None if meta else 'token scope/access unavailable; absence not inferred'})
    path=Path(sys.argv[1]);path.write_text(json.dumps({'schema':1,'checked_at':datetime.now(timezone.utc).isoformat(),'repositories':result},sort_keys=True))
    print(json.dumps({'verified':sum(r['verified'] for r in result),'unknown':sum(not r['verified'] for r in result)}))

if __name__=='__main__':main()
