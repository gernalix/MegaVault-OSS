"""Bounded Git-only Oracle checkout verification and explicitly reviewed alignment.

No services, jobs, databases, credentials or ignored runtime files are changed.
Published objects travel in a bundle; remote Git needs no GitHub credential.
"""
import base64
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import uuid

from . import git_purity_store as store

from . import installation


def reviewed_roots():
    return {row['repository_id']: (row['project_id'], row['runtime_path'],
                                  row['remote_slug'].lower(), row['host_name'])
            for row in installation.local_rows('private_remote_root')}


def matches(r, host_name):
    from .git_observe import norm
    expected = reviewed_roots().get(r['repository_id'])
    actual = (r['project_id'], r.get('runtime_path'), norm(r.get('remote_url')), host_name)
    return bool(expected and expected == actual and not r.get('project_archived'))


REMOTE = r'''
import base64,fcntl,hashlib,json,os,pathlib,subprocess,sys,tempfile,tarfile
request=json.load(sys.stdin);root=pathlib.Path(request['root']);os.environ['GIT_OPTIONAL_LOCKS']='0'
def git(*args,required=True):
 p=subprocess.run(['git','-c','safe.directory='+str(root),'-C',str(root),*args],capture_output=True,timeout=90)
 if required and p.returncode:raise ValueError('remote Git operation failed: '+args[0])
 return p
def out(*args):return git(*args).stdout.decode().strip()
def snapshot():
 if root.resolve()!=root or out('rev-parse','--show-toplevel')!=str(root):raise ValueError('root identity changed')
 state=dict(head=out('rev-parse','HEAD'),branch=out('symbolic-ref','--short','HEAD'),
   refs=out('for-each-ref','--format=%(refname) %(objectname)'),
   worktrees=out('worktree','list','--porcelain'),
   upstream=git('rev-parse','--symbolic-full-name','@{u}',required=False).stdout.decode().strip(),
   status=git('status','--porcelain=v1','-z','--untracked-files=all').stdout.decode(),
   origin=git('remote','get-url','origin',required=False).stdout.decode().strip(),
   index_flags=out('ls-files','-v'))
 names=['MERGE_HEAD','CHERRY_PICK_HEAD','REVERT_HEAD','rebase-merge','rebase-apply','sequencer','index.lock']
 state['operations']=[n for n in names if pathlib.Path(out('rev-parse','--path-format=absolute','--git-path',n)).exists()]
 state['fingerprint']=hashlib.sha256(json.dumps(state,sort_keys=True).encode()).hexdigest()
 return state
if request['operation']=='observe':
 print(json.dumps(snapshot()));sys.exit(0)
lockpath=pathlib.Path(out('rev-parse','--path-format=absolute','--git-path','megavault-purify.lock'))
with lockpath.open('a') as lock:
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 before=snapshot();review=request['review'];sha=review['target_sha']
 if before['fingerprint']!=review['fingerprint'] or before['head']!=review['expected_head']:raise ValueError('remote state changed since review')
 if before['operations'] or any(not n.startswith('H ') for n in before['index_flags'].splitlines()):raise ValueError('operation or hidden index flag')
 if len([x for x in before['refs'].splitlines() if x.startswith('refs/heads/')])!=1 or before['worktrees'].count('worktree ')!=1:raise ValueError('remote side branches/worktrees require separate review')
 origin=request['origin']
 normalize=lambda s:s.removesuffix('.git').removesuffix('/').lower().replace('git@github.com:','https://github.com/')
 if before['origin'] and normalize(before['origin'])!=normalize(origin):raise ValueError('origin identity mismatch')
 if not before['origin'] and not review.get('bind_origin'):raise ValueError('origin binding review required')
 preservation=pathlib.Path('/var/lib/megavault/git-purification')/hashlib.sha256(json.dumps(review,sort_keys=True).encode()).hexdigest()
 preservation.mkdir(parents=True,exist_ok=True,mode=0o700)
 if preservation.is_symlink() or preservation.stat().st_mode&0o077:raise ValueError('private preservation root required')
 preservation=pathlib.Path(tempfile.mkdtemp(prefix='capture-',dir=preservation))
 bundle=preservation/'incoming.bundle';bundle.write_bytes(base64.b64decode(request['bundle'],validate=True));bundle.chmod(0o600)
 git('bundle','verify',str(bundle))
 refs=out('bundle','list-heads',str(bundle)).split()
 if refs!=[sha,request['bundle_ref']]:raise ValueError('incoming published bundle mismatch')
 # Fetch objects privately before changing any ref belonging to the checkout.
 git('bundle','unbundle',str(bundle))
 if git('merge-base','--is-ancestor',before['head'],sha,required=False).returncode:raise ValueError('remote history diverged')
 changed=git('diff','--name-only','-z',before['head'],sha).stdout.decode().split('\0');changed=[p for p in changed if p]
 if sorted(changed)!=sorted(review['allowed_paths']):raise ValueError('published paths differ from review')
 if git('diff','--cached','--quiet','HEAD',required=False).returncode:raise ValueError('staged remote changes require review')
 missing_docs=[]
 mode=review['mode'];names=git('ls-tree','-rz','--name-only',sha).stdout.decode().split('\0');names=[p for p in names if p]
 if mode=='already-published':
  # Verify every published file against bytes and executable mode in the runtime.
  for name in names:
   p=root/name
   if not p.exists() and not p.is_symlink():
    is_doc=name.startswith(('docs/','operations/task-state/','.megavault/','.github/')) or name in ['README.md','BACKLOG.md','AGENTS.md','NV.txt','project-capsule.yaml']
    if not is_doc or git('cat-file','-e',before['head']+':'+name,required=False).returncode==0:raise ValueError('runtime file missing')
    missing_docs.append(name);continue
   if p.is_symlink() or not p.is_file() or git('show',sha+':'+name).stdout!=p.read_bytes():raise ValueError('unpublished runtime content')
   tree=out('ls-tree',sha,'--',name).split()[0]
   if bool(p.stat().st_mode&0o111)!=(tree=='100755'):raise ValueError('runtime mode differs')
  # Untracked files must either be exactly published or remain ignored runtime data.
  untracked=git('ls-files','--others','--exclude-standard','-z').stdout.decode().split('\0')
  if any(p and p not in names for p in untracked):raise ValueError('unpublished untracked runtime content')
 elif mode=='docs-only':
  if before['status']:raise ValueError('clean runtime required for docs-only update')
  if any(not (p.startswith(('docs/','operations/task-state/','.github/','.megavault/')) or p in ['README.md','AGENTS.md','NV.txt','project-capsule.yaml']) for p in changed):raise ValueError('runtime code/config update is outside docs-only mode')
 else:raise ValueError('unknown alignment mode')
 # Preserve full Git history and all non-ignored working files before index/ref changes.
 git('bundle','create',str(preservation/'original.bundle'),'--all');git('bundle','verify',str(preservation/'original.bundle'))
 (preservation/'original.bundle').chmod(0o600)
 files=set(p for p in git('ls-files','-z','--cached','--others','--exclude-standard').stdout.decode().split('\0') if p)
 with tarfile.open(preservation/'original-files.tar.gz','w:gz') as archive:
  for name in sorted(files):
   p=root/name
   if p.exists() or p.is_symlink():archive.add(p,arcname=name,recursive=False)
 (preservation/'original-files.tar.gz').chmod(0o600)
 index=pathlib.Path(out('rev-parse','--path-format=absolute','--git-path','index'));saved=index.read_bytes();(preservation/'index').write_bytes(saved);(preservation/'index').chmod(0o600)
 if snapshot()['fingerprint']!=before['fingerprint']:raise ValueError('runtime state changed during preservation')
 if not before['origin']:git('remote','add','origin',origin)
 git('fetch','--no-tags',str(bundle),request['bundle_ref']+':refs/remotes/origin/'+request['default'])
 try:
  if mode=='already-published':
   git('read-tree',sha)
   if missing_docs:git('update-index','--force-remove','--',*missing_docs)
  git('merge','--ff-only',sha)
 except Exception:
  if out('rev-parse','HEAD')==before['head']:index.write_bytes(saved)
  raise
 git('branch','--set-upstream-to=origin/'+request['default'],before['branch'])
 after=snapshot()
 if after['head']!=sha or after['status']:raise ValueError('final Git alignment verification failed')
 receipt=dict(status='aligned',before=before,after=after,preservation=str(preservation))
 (preservation/'receipt.json').write_text(json.dumps(receipt,sort_keys=True));(preservation/'receipt.json').chmod(0o600)
 print(json.dumps(receipt))
'''


def row(path, repository_id):
    from .project_scope import build_scope
    build_scope(Path(path), repository_ids=(repository_id,))
    with store.connect(path, True) as c:
        r = dict(c.execute('''SELECT r.*,h.name AS host_name,p.archived AS project_archived
          FROM repositories r JOIN hosts h USING(host_id) JOIN projects p USING(project_id)
          WHERE repository_id=?''', (repository_id,)).fetchone())
    if not matches(r, r['host_name']):
        raise ValueError('unreviewed remote repository identity')
    return r


def invoke(r, operation='observe', **kwargs):
    payload = dict(root=r['runtime_path'], operation=operation, **kwargs)
    p = subprocess.run([str(installation.required_path('ssh_wrapper')), 'sudo -n python3 -c '+shlex.quote(REMOTE)], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=240)
    if p.returncode:
        raise ValueError(next((line for line in reversed(p.stderr.splitlines()) if line.startswith('ValueError:')), 'remote Git preflight/alignment failed; original source preserved'))
    return json.loads(p.stdout)


def collect(r):
    from .git_observe import observation, gh_api, norm
    state = invoke(r)
    key = norm(r['remote_url']); meta = gh_api('repos/'+key)
    heads = gh_api('repos/'+key+'/branches?per_page=100'); prs = gh_api('repos/'+key+'/pulls?state=open&per_page=100')
    if not meta or not isinstance(heads,list) or not isinstance(prs,list):raise ValueError('remote provider coverage unavailable')
    default=meta['default_branch']; remote_heads={b['name']:b['commit']['sha'] for b in heads}
    refs=dict(line.split(' ',1) for line in state['refs'].splitlines())
    flags={f:0 for f in store.FLAGS}
    flags.update(dirty=int(bool(state['status'])),local_side_branches=int(sum(n.startswith('refs/heads/') for n in refs)!=1),
                 dirty_worktrees=int(state['worktrees'].count('worktree ')!=1),remote_missing=int(not state['origin']),
                 remote_invalid=int(bool(state['origin']) and norm(state['origin'])!=key),
                 remote_side_branches=int(set(remote_heads)!={default}),unmerged=int(bool(prs)),
                 diverged=int(state['head']!=remote_heads.get(default)),
                 upstream_missing=int(state['upstream']!='refs/remotes/origin/'+default),
                 unverifiable=int(bool(state['operations'])))
    evidence=dict(identity=key,remote_head=remote_heads.get(default),default_branch=default,open_prs=[p['number'] for p in prs],
                  remote_git=state,ancestry_verified=state['head']==remote_heads.get(default))
    return [observation(r,'repository',r['runtime_path'],evidence,flags,not flags['unverifiable'],remote_heads.get(default),source='remote:git+github-api')]


def verify(path, repository_id, project_id):
    """Verify the two already supported deployments without authorizing writes."""
    r = row(path, repository_id)
    if r['project_id'] != project_id:
        raise ValueError('remote repository/project identity mismatch')
    from .project_scope import active_status
    with store.connect(path, True) as conn:
        project = conn.execute('SELECT legacy_status FROM codex_project_index WHERE project_id=?',
                               (project_id,)).fetchone()
    if project is None or not active_status(project['legacy_status']):
        raise ValueError('inactive project or unverified lifecycle')
    observations = collect(r)
    flags = {flag: any(o.get('flags', {}).get(flag) != 0 for o in observations)
             for flag in store.FLAGS}
    complete = bool(observations) and all(o.get('verified') for o in observations)
    clean = complete and not any(flags.values())
    return {'status': 'PASS' if clean else 'BLOCKED', 'actions': [],
            'blockers': [] if clean else [{'reason': 'remote Git requires explicit review or verification',
                                          'flags': [flag for flag, blocked in flags.items() if blocked]}],
            'remote_verification': observations, 'performed': []}


def align(path, repository_id, review_file, chat_id):
    r=row(path,repository_id);review=json.loads(Path(review_file).read_text());uuid.UUID(chat_id)
    if review['chat_id']!=chat_id or review['repository_id']!=repository_id:raise ValueError('remote review scope mismatch')
    from .git_observe import gh_api, norm
    key=norm(r['remote_url']);meta=gh_api('repos/'+key);default=meta['default_branch']
    published=gh_api('repos/'+key+'/git/ref/heads/'+default)['object']['sha']
    if published!=review['target_sha']:raise ValueError('published canonical changed since review')
    with store.connect(path,True) as c:
        local=c.execute('''SELECT r.worktree_path FROM repositories r JOIN hosts h USING(host_id)
         WHERE r.project_id=? AND h.name='fedora' AND r.remote_url=?''',(r['project_id'],r['remote_url'])).fetchall()
    if len(local)!=1:raise ValueError('unique registered source required')
    repo=Path(local[0][0]);ref='refs/remotes/origin/'+default
    from .git_purify_scope import WriteScope
    with store.connect(path,True) as c:rid=c.execute("SELECT repository_id FROM repositories WHERE worktree_path=? AND project_id=?",(str(repo),r['project_id'])).fetchone()[0]
    guard=WriteScope(path,r['project_id'],rid);guard()
    with tempfile.TemporaryDirectory(prefix='mv-remote-bundle-') as tmp:
        bundle=Path(tmp)/'published.bundle'
        subprocess.run(['git','-C',str(repo),'fetch','--no-tags','origin',f'refs/heads/{default}:{ref}'],check=True,capture_output=True,timeout=90)
        actual=subprocess.check_output(['git','-C',str(repo),'rev-parse',ref],text=True).strip()
        if actual!=published:raise ValueError('local published source changed')
        subprocess.run(['git','-C',str(repo),'bundle','create',str(bundle),ref],check=True,capture_output=True,timeout=90)
        if row(path,repository_id)!=r:raise ValueError('registered remote identity changed')
        return invoke(r,'align',review=review,origin=r['remote_url'],default=default,bundle_ref=ref,
                      bundle=base64.b64encode(bundle.read_bytes()).decode())
