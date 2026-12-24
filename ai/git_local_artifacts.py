"""Explicit preservation of an unused, ignored Python environment; no deletion."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import uuid


def consumer_fingerprints(scope):
    """Verify every registered local consumer uses global Python or is masked."""
    with sqlite3.connect(Path(scope.path).resolve().as_uri()+'?mode=ro',uri=True) as c:
        rows=c.execute('SELECT name,unit,scope FROM services WHERE project_id=? AND host_id=?',
                       (scope.project_id,scope.expected['host_id'])).fetchall()
    if not rows or any(r[2]!='user' for r in rows):
        raise ValueError('complete supported local consumer inventory required')
    units=set()
    for name,unit,_ in rows:
        candidate=name if (name or '').endswith('.service') else unit
        if not candidate or not re.fullmatch(r'[A-Za-z0-9_.@-]+\.(service|timer)',candidate):
            raise ValueError('unverified registered consumer unit')
        units.add(candidate.removesuffix('.timer')+'.service' if candidate.endswith('.timer') else candidate)
    result={}
    for unit in sorted(units):
        p=subprocess.run(['systemctl','--user','show',unit,
                          '--property=LoadState,ActiveState,MainPID,ExecStart'],
                         capture_output=True,text=True,timeout=20)
        values=dict(line.partition('=')[::2] for line in p.stdout.splitlines() if '=' in line)
        command=values.get('ExecStart','');state=values.get('ActiveState')
        masked=values.get('LoadState')=='masked' and state=='inactive' and values.get('MainPID')=='0'
        if p.returncode or not (masked or (values.get('LoadState')=='loaded' and '/usr/bin/python3' in command)):
            raise ValueError('consumer is not verified on global Python: '+unit)
        if re.search(r'/(?:\.venv|venv|env)/',command):
            raise ValueError('consumer still references a local environment: '+unit)
        if not masked and state=='active':
            pid=values.get('MainPID','')
            if not pid.isdecimal() or int(pid)<=0:raise ValueError('active consumer PID unavailable')
            args=(Path('/proc')/pid/'cmdline').read_bytes().split(b'\0')
            if not args or args[0]!=b'/usr/bin/python3' or any(re.search(rb'/(?:\.venv|venv|env)/',a) for a in args):
                raise ValueError('running consumer is not verified on global Python: '+unit)
        elif not masked and state not in {'inactive','failed'}:
            raise ValueError('consumer transition prevents environment preservation: '+unit)
        result[unit]=hashlib.sha256(command.encode()).hexdigest()
    return result


def preserve_reviewed_environment(repo, review_file, *, scope_guard):
    from .git_purify_engine import owner,git
    writer=owner();gc=importlib.import_module('repo_gc')
    review_file=Path(review_file)
    if review_file.is_symlink():raise ValueError('owned review file required')
    raw=review_file.read_bytes();review=json.loads(raw)
    required={'artifact','repository','expected_head','fingerprint','consumers','chat_id','reason'}
    if set(review)!=required or any(not isinstance(review[k],str) or not review[k].strip() for k in required-{'consumers'}):
        raise ValueError('complete explicit environment review required')
    uuid.UUID(review['chat_id']);repo=Path(repo).resolve()
    if review['artifact'] not in {'.venv','venv','env'} or Path(review['repository']).resolve()!=repo:
        raise ValueError('review must identify a project-local Python environment')
    if not re.fullmatch(r'[0-9a-f]{40}',review['expected_head']) or not re.fullmatch(r'[0-9a-f]{64}',review['fingerprint']):
        raise ValueError('exact head and file fingerprint required')
    source=repo/review['artifact'];key=hashlib.sha256(raw).hexdigest()
    root=writer.STATE_ROOT/'preserved-artifacts'/scope_guard.slug.replace('/','_')/key
    if repo==root or repo in root.resolve().parents:raise ValueError('preservation must be outside the checkout')
    snapshot=lambda path:gc.worktree_snapshot(path)
    fingerprint=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
    with writer.RepoLock(scope_guard.slug):
        scope_guard(repo,scope_guard.slug)
        if writer._operation_in_progress(repo):raise ValueError('unfinished Git operation prevents preservation')
        if git(repo,'rev-parse','HEAD')!=review['expected_head']:raise ValueError('reviewed source head changed')
        if consumer_fingerprints(scope_guard)!=review['consumers']:raise ValueError('reviewed consumers changed')
        receipt=root/'receipt.json';original=root/'original'
        if receipt.is_file() and not source.exists():
            saved=json.loads(receipt.read_text())
            if saved.get('status')=='preserved' and original.is_dir() and fingerprint(snapshot(original))==review['fingerprint']:
                return saved
            raise ValueError('preserved original requires review')
        if source.is_symlink() or not source.is_dir() or not (source/'pyvenv.cfg').is_file() or (source/'pyvenv.cfg').is_symlink() or (source/'.git').exists():
            raise ValueError('ordinary Python environment directory required')
        if git(repo,'ls-files','--',review['artifact']):raise ValueError('tracked environment must be reconciled as source')
        git(repo,'check-ignore','-q','--',review['artifact']+'/pyvenv.cfg')
        if git(repo,'ls-files','--others','--exclude-standard','--',review['artifact']):
            raise ValueError('nonignored environment files require source reconciliation')
        before=snapshot(source)
        if fingerprint(before)!=review['fingerprint']:raise ValueError('reviewed environment files changed')
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
            raise ValueError('private preservation directory required')
        def save(name,data):
            with (root/name).open('wb') as f:
                os.chmod(root/name,0o600);f.write(data);f.flush();os.fsync(f.fileno())
        save('review.json',raw);save('manifest.json',json.dumps(before,sort_keys=True).encode())
        scope_guard(repo,scope_guard.slug)
        if consumer_fingerprints(scope_guard)!=review['consumers'] or snapshot(source)!=before or git(repo,'rev-parse','HEAD')!=review['expected_head']:
            raise ValueError('source or consumers changed during preservation')
        if original.exists():raise ValueError('preserved original destination occupied')
        # Rename the complete original. No copy-and-delete, service restart or
        # dereferencing of symlinks; open descriptors still refer to preserved data.
        os.rename(source,original)
        if snapshot(original)!=before:
            if not source.exists():os.rename(original,source)
            raise ValueError('environment changed during relocation; original retained')
        result={'status':'preserved','source':str(source),'original':str(original),
                'preservation':str(root),'fingerprint':review['fingerprint']}
        save('receipt.json',json.dumps(result,sort_keys=True).encode())
        return result
