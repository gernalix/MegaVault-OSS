"""Targeted observations and ancestry checks on the inventory.
No filesystem discovery and no original-repository fetches.
"""
import concurrent.futures
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from .git_purity_store import FLAGS, utc, digest, inventory_identity

ENV=dict(os.environ,GIT_OPTIONAL_LOCKS='0',GIT_TERMINAL_PROMPT='0',PYTHONDONTWRITEBYTECODE='1')
def run(args,t=30):
    try:
        p=subprocess.run(args,capture_output=True,text=True,env=ENV,timeout=t)
        return p.returncode,p.stdout.rstrip("\n"),'command failed' if p.returncode else ''
    except (subprocess.TimeoutExpired,OSError):return 124,'','unavailable'
def git(path,*args):return run([sys.executable,str(Path(__file__).resolve().parents[1]/'tools/git-trace'),'-C',str(path),*args])

def norm(u):
 if not u:return None
 m=re.search(r'(?:github\.com[:/])([^/\s]+/[^/\s]+)',u,re.I)
 return m[1].rstrip('/').removesuffix('.git').lower() if m else None

def remote_key(url, seen=None):
    key = norm(url)
    if key or not url or not url.startswith('/'):
        return key
    seen = set() if seen is None else seen
    if url in seen:
        return None
    seen.add(url)
    rc, origin, _ = git(url, 'remote', 'get-url', 'origin')
    return remote_key(origin, seen) if rc == 0 else None

def classify_graph(d, BASE):
    byid={}
    for l in d['local']:
     k=l.get('identity') or remote_key(l['remotes'].get('origin'))
     if k:byid.setdefault(k,[]).append(l)
    def inspect(k):
     live=d['live'][k];default=live['default'] or d['github'][k]['default_branch'];heads=live['heads'];ds=byid.get(k,[]);p=BASE/'graphs'/k.replace('/','_');p.parent.mkdir(exist_ok=True,parents=True)
     rc,o,e=run([sys.executable,str(Path(__file__).resolve().parents[1]/'tools/git-trace'),'init','--bare','-q',str(p)])
     objs=[str(Path(l['common'])/'objects') for l in ds];(p/'objects/info/alternates').write_text('\n'.join(objs)+'\n' if objs else '')
     def g(*args):return git(p,*args)
     needed=list(heads.values())
     if any(g('cat-file','-e',sha+'^{commit}')[0] for sha in needed):
      rc,o,e=g('fetch','--quiet','--filter=blob:none','--no-tags','--no-write-fetch-head','https://github.com/'+k+'.git','+refs/heads/*:refs/heads/*')
      fetcherror=e if rc else None
     else:fetcherror=None
     def compare(a,b):
      if not a or not b:return {'state':'non verificabile'}
      if any((Path(l['common'])/'shallow').is_file() for l in ds):
       return {'state':'non verificabile','reason':'clone shallow: ascendenza completa non garantita'}
      rc,o,e=g('rev-list','--left-right','--count',a+'...'+b)
      if rc:return {'state':'non verificabile','reason':'oggetti/storia mancanti'}
      behind,ahead=map(int,o.split());return {'state':'merged' if ahead==0 else 'unmerged','ahead':ahead,'behind':behind}
     branches=[]
     for b,sha in sorted(heads.items()):
      if b!=default:branches.append({'scope':'remoto live','branch':b,'sha':sha,'comparison':compare(heads.get(default),sha)})
     for l in ds:
      for fields in l['refs']:
       ref,sha,up,track=(fields+['']*4)[:4]
       if ref.startswith('refs/heads/'):
        b=ref.removeprefix('refs/heads/');upstate='mancante' if not up else 'presente'
        match=re.match('refs/remotes/([^/]+)/(.+)',up)
        divergence=None
        if match:
         remote,ub=match.groups();uk=(l.get('remote_keys') or {}).get(remote) or remote_key(l['remotes'].get(remote))
         if l['remotes'].get(remote,'').startswith('/'):
          rc,target,_=git(l['remotes'][remote],'rev-parse','refs/heads/'+ub)
          if rc:upstate='upstream locale non verificabile'
          else:divergence=compare(target,sha)
         elif uk==k:
          if ub not in heads:upstate='branch upstream assente su remoto live'
          else:divergence=compare(heads[ub],sha)
         elif uk in d['live'] and not d['live'][uk]['rc']:
          other=d['live'][uk]['heads'].get(ub)
          if not other:upstate='branch upstream assente su remoto live'
          else:
           if g('cat-file','-e',other+'^{commit}')[0]:g('fetch','--quiet','--no-tags','--filter=blob:none','https://github.com/'+uk+'.git','refs/heads/'+ub)
           divergence=compare(other,sha)
         else:upstate='upstream non verificabile'
        elif up.startswith('refs/heads/'):
         target=next((x[1] for x in l['refs'] if x[0]==up),None);divergence=compare(target,sha)
        entry={'scope':'locale','branch':b,'sha':sha,'path':l['path'],'comparison':compare(heads.get(default),sha),'upstream':up,'upstate':upstate,'divergence':divergence}
        if b!=default:branches.append(entry)
        elif upstate!='presente' or (divergence and (divergence.get('ahead',0) or divergence.get('behind',0))):branches.append(dict(entry,scope='default locale anomalo'))
     return k,{'default':default,'branches':branches,'fetch_error':fetcherror}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:d['graph']=dict(pool.map(inspect,sorted(d['github'])))
    
    return d

def observation(r,kind,key,evidence,flags,verified=True,sha=None,stamp=None,source='fedora:git+github-api'):
    return dict(inventory_fingerprint=inventory_identity(r),repository_id=r['repository_id'],project_id=r['project_id'],host_id=r['host_id'],kind=kind,key=key,
                checked_at=stamp or utc(),source=source,verified=verified,sha=sha,evidence=evidence,flags=flags)

def gh_api(endpoint, *, paginate=True):
    args=['gh','api',endpoint]
    if paginate:args.extend(['--paginate','--slurp'])
    rc,out,_=run(args)
    if rc:return None
    try:
        pages=json.loads(out)
        if not paginate:return pages
        return sum(pages,[]) if pages and isinstance(pages[0],list) else pages[0]
    except (ValueError,IndexError):return None

def statuses(out):
    entries=[]; parts=out.split('\0');i=0
    while i<len(parts):
        item=parts[i];i+=1
        if not item:continue
        entries.append(item[:2])
        if 'R' in item[:2] or 'C' in item[:2]:i+=1
    return entries

def collect_repository(r,host_name,cache=None):
    flags={f:0 for f in FLAGS}; result=[]
    local=r['kind']!='remote' and (r.get('repository_kind') or '')!='remote'
    path=r.get('worktree_path') or r['location']
    if r.get('project_archived'):
        return [observation(r,'repository',path,{'reason':'retired project; not inspected'},{f:None for f in FLAGS},False)]
    from .git_remote_roots import matches
    if host_name != 'fedora' and matches(r,host_name):
        from .git_remote_roots import collect
        try:return collect(r)
        except (ValueError,OSError,subprocess.TimeoutExpired):
            return [observation(r,'repository',path,{'reason':'remote Git verification unavailable'},{f:None for f in FLAGS},False)]
    if local and host_name!='fedora':
        flags={f:None for f in FLAGS};flags['unverifiable']=1
        return [observation(r,'repository',path,{'reason':'host not locally accessible; no access attempted'},flags,False)]
    declared=norm(r.get('remote_url'))
    actual=None; l=None
    if local:
        if not Path(path).is_dir():
            flags.update(local_missing=1,paths_missing=1,unverifiable=1)
            for f in ('staged','unstaged','untracked','dirty','conflicts','dirty_worktrees','local_side_branches','unmerged','diverged','upstream_missing','venv_noncompliant'):flags[f]=None
            return [observation(r,'repository',path,{'reason':'registered local path absent'},flags,False)]
        rc,common,_=git(path,'rev-parse','--path-format=absolute','--git-common-dir')
        if rc:
            flags.update(db_inconsistent=None,unverifiable=1)
            return [observation(r,'repository',path,{'reason':'registered path is not readable Git repository'},flags,False)]
        _,head_before,_=git(path,'rev-parse','HEAD')
        _,remout,_=git(path,'remote','-v');remotes={}
        for line in remout.splitlines():
            bits=line.split()
            if len(bits)>=3:remotes.setdefault(bits[0],bits[1])
        actual=remote_key(remotes.get('origin'))
        flags['remote_missing']=int(not remotes)
        flags['remote_invalid']=None if bool(remotes) and actual is None else 0
        flags['db_inconsistent']=None if declared and actual is None else int(bool(declared) and declared!=actual)
        _,wtout,_=git(path,'worktree','list','--porcelain')
        wts=[]
        for block in wtout.split('\n\n'):
            d=dict(line.partition(' ')[::2] for line in block.splitlines())
            if 'worktree' in d:wts.append(d)
        _,refout,_=git(path,'for-each-ref','--format=%(refname)%09%(objectname)%09%(upstream)%09%(upstream:track)','refs/heads','refs/remotes')
        refs=[line.split('\t') for line in refout.splitlines()]
        l=dict(identity=actual,remote_keys={k:remote_key(v) for k,v in remotes.items()},path=path,common=common,refs=refs,remotes=remotes)
        if len(wts)>500:
            wts=wts[:500];flags['unverifiable']=1
        for w in wts:
            wp=w['worktree'];rc,out,_=git(wp,'status','--porcelain=v1','-z','--untracked-files=normal')
            xy=statuses(out)
            wf={'staged':int(any(s[0] not in ' ?!' for s in xy)),
                'unstaged':int(any(s[1] not in ' ?!' for s in xy)),
                'untracked':int('??' in xy),'dirty':int(bool(xy)),
                'conflicts':int(any(s in ('DD','AU','UD','UA','DU','AA','UU') for s in xy)),
                'dirty_worktrees':int(bool(xy)), 'paths_missing':int(not Path(wp).is_dir()),
                'venv_noncompliant':int(any((Path(wp)/n).exists() for n in ('.venv','venv','env') if (Path(wp)/n/'pyvenv.cfg').exists())),
                'unverifiable':int(rc!=0)}
            if rc:
                for f in ('staged','unstaged','untracked','dirty','conflicts','dirty_worktrees','venv_noncompliant'):wf[f]=None
            result.append(observation(r,'worktree',wp,{'branch':w.get('branch'),'status_counts':{s:xy.count(s) for s in set(xy)},'status_fingerprint':digest(out),'reason':'status unreadable' if rc else 'Git metadata; no file content'},wf,not rc,w.get('HEAD')))
        flags['dirty_worktrees']=0 # individual worktrees own this observation
        original_refs=refout
        original_status={w['key']:w['evidence']['status_counts'] for w in result if w['kind']=='worktree'}
        flags['local_side_branches']=None # requires live default identity
    key=actual or declared
    meta=gh_api('repos/'+key) if key else None
    if not meta:
        for f in ('remote_side_branches','unmerged','diverged','upstream_missing'):flags[f]=None
        flags['unverifiable']=1
        # 404/auth failure is UNKNOWN, not confirmed missing.
        result.append(observation(r,'repository',path,{'identity':key,'reason':'remote identity/access unknown'},flags,False))
        return result
    branches=gh_api('repos/'+key+'/branches?per_page=100')
    prs=gh_api('repos/'+key+'/pulls?state=open&per_page=100')
    if not isinstance(branches,list) or not isinstance(prs,list):
        flags['unverifiable']=1;flags['remote_side_branches']=None;flags['unmerged']=None
        result.append(observation(r,'repository',path,{'identity':key,'reason':'remote branch/PR coverage incomplete'},flags,False));return result
    default=meta['default_branch']; heads={b['name']:b['commit']['sha'] for b in branches}
    if default not in heads:flags['unverifiable']=1
    flags['remote_side_branches']=int(any(b!=default for b in heads))
    flags['local_side_branches']=int(bool(l and any(x[0].startswith('refs/heads/') and x[0]!='refs/heads/'+default for x in l['refs'])))
    # No local requirement is inferred for explicitly remote-only inventory entries.
    if not local:
        for f in ('local_missing','paths_missing','venv_noncompliant','staged','unstaged','untracked','dirty','conflicts','dirty_worktrees','upstream_missing','diverged'):flags[f]=None
    graph_key=digest({'heads':heads,'refs':l['refs'] if l else []})
    if cache and cache.get('key')==graph_key:
        graph=cache['graph']
    else:
        data={'github':{key:{'default_branch':default}},'live':{key:{'default':default,'heads':heads}},'local':[l] if l else []}
        with tempfile.TemporaryDirectory(prefix='mv-git-graph-') as td:
            graph=classify_graph(data,Path(td))['graph'][key]
        if cache is not None:cache.update(key=graph_key,graph=graph)
    flags['unmerged']=0
    for b in graph['branches']:
        comp=b.get('comparison') or {};dv=b.get('divergence') or {}
        bf={'unmerged':int(comp.get('state')=='unmerged') if comp.get('state') in ('merged','unmerged') else None}
        if b['scope']!='remoto live':
            bf.update(upstream_missing=int(b.get('upstate') in ('mancante','branch upstream assente su remoto live')),
                      diverged=int(bool(dv.get('ahead') or dv.get('behind'))) if dv.get('state') in ('merged','unmerged') else None)
        flags['unmerged']=max(flags['unmerged'],bf['unmerged'] or 0)
        result.append(observation(r,'branch',b['scope']+':'+(b.get('path') or '')+':'+b['branch'],
                                  {'branch':b['branch'],'scope':b['scope'],'comparison':comp,'divergence':dv,'upstream_state':b.get('upstate')},bf,comp.get('state') in ('merged','unmerged'),b['sha']))
    if local:
        _,head_after,_=git(path,'rev-parse','HEAD')
        _,newrefs,_=git(path,'for-each-ref','--format=%(refname)%09%(objectname)%09%(upstream)%09%(upstream:track)','refs/heads','refs/remotes')
        if head_before!=head_after or newrefs!=original_refs:flags['unverifiable']=1
        for wp,oldstatus in original_status.items():
            rc,status,_=git(wp,'status','--porcelain=v1','-z','--untracked-files=normal')
            xy=statuses(status)
            if rc or {x:xy.count(x) for x in set(xy)}!=oldstatus:flags['unverifiable']=1
        # Check every local branch upstream, even an otherwise regular default.
        for ref in l['refs']:
            name,sha,up,track=(ref+['']*4)[:4]
            if not name.startswith('refs/heads/'):continue
            if not up:flags['upstream_missing']=1
            match=re.match(r'refs/remotes/([^/]+)/(.+)',up)
            if match and l['remote_keys'].get(match[1])==key:
                remote_sha=heads.get(match[2])
                if remote_sha is None:flags['upstream_missing']=1
                elif remote_sha!=sha:flags['diverged']=1
            elif up:
                flags['diverged']=None if flags['diverged']!=1 else 1
    evidence={'identity':key,'default_branch':default,'heads':heads,'open_prs':[{'number':p['number'],'head':p['head']['ref'],'sha':p['head']['sha'],'url':p['html_url']} for p in prs],
              'remote_head':heads.get(default),'ancestry_verified':not graph.get('fetch_error'),'retired':bool(meta.get('archived'))}
    if graph.get('fetch_error'):flags['unverifiable']=1
    result.append(observation(r,'repository',path,evidence,flags,not flags['unverifiable'],heads.get(default)))
    if local and actual and not flags['unverifiable']:
        # The same read-only engine owns the single-main-branch criterion,
        # including recovery refs, ignored artifacts and terminal ownership.
        from .git_purify_engine import execute
        try:
            policy=execute(path,actual,prs=prs)
            evidence['purification']={k:policy.get(k,[]) for k in ('status','blockers','actions')}
        except (ValueError,OSError,subprocess.TimeoutExpired):
            evidence['purification']={'status':'UNKNOWN','reason':'live purification inventory unavailable'}
            result[-1]['verified']=False
            result[-1]['flags']['unverifiable']=1
    return result


def import_historical(c,snapshot):
    """Original timestamps retained; imports never set current project purity."""
    import hashlib
    raw = Path(snapshot).read_bytes()
    source = "inventory:sha256:" + hashlib.sha256(raw).hexdigest()
    data = json.loads(raw)
    stamp = data['started']
    datetime_check=__import__('datetime').datetime.fromisoformat(stamp)
    if datetime_check.tzinfo is None:raise ValueError('historical timestamp must be aware')
    count=0
    for row in data['rows']:
        r=c.execute('SELECT * FROM repositories WHERE repository_id=? AND project_id=?',(row['repository_id'],row['project_id'])).fetchone()
        if not r:continue
        path=row.get('worktree_path') or row['location']
        local=next((l for l in data['local'] if path in l.get('candidates',[]) or any(w['worktree']==path for w in l['worktrees'])),None)
        # Retain only structured Git facts; never raw errors or remote URLs.
        evidence={'historical':True,'source_timestamp':stamp,'local_verified':local is not None,
                  'worktrees':[{'path':w['worktree'],'sha':w.get('head'),'branch':w.get('branch'),'dirty':bool(w.get('status')),'verified':w.get('status_rc')==0} for w in local['worktrees']] if local else []}
        fp=digest(evidence)
        c.execute('INSERT OR IGNORE INTO git_observations VALUES(?,?,?,?,?,?,?,?,?,?,?)',(r['repository_id'],'historical',fp,r['project_id'],r['host_id'],stamp,source,0,None,json.dumps(evidence),fp));count+=1
    return count
