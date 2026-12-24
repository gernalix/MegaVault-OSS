"""Preserve local changes and reconcile reviewed text in a writer-owned task tree.

This prepares work for the existing single writer; it never commits, pushes, edits
the source checkout, merges SQLite bytes, or chooses one side of a conflict.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile


def git(repo, *args, required=True):
    result=subprocess.run(['git','-C',str(repo),*args],capture_output=True,
                          env=dict(os.environ,GIT_OPTIONAL_LOCKS='0'),timeout=60)
    if required and result.returncode:
        raise ValueError('Git reconciliation command failed: '+args[0])
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def resume(source,target,provenance,keep_local=None):
    """Resume only the exact preserved source and prepared task, without recapture."""
    source=Path(source).resolve();target=Path(target).resolve();provenance=Path(provenance)
    if provenance.is_symlink():raise ValueError('symlink provenance is not an owned receipt')
    provenance=provenance.resolve()
    if provenance.name!='provenance.json' or provenance.parent.stat().st_mode&0o077:
        raise ValueError('owner-only preserved provenance required')
    raw=provenance.read_bytes();receipt=json.loads(raw);keep_local=keep_local or {}
    if Path(receipt['preservation']).resolve()!=provenance.parent or receipt['status'] not in ({'IN INTEGRAZIONE','RICHIEDE AI'} if keep_local else {'IN INTEGRAZIONE'}):
        raise ValueError('receipt is not a prepared reconciliation')
    common=lambda p:git(p,'rev-parse','--path-format=absolute','--git-common-dir').stdout.strip()
    if common(source)!=common(target):raise ValueError('source/task repository identity mismatch')
    for path,key in ((source,'source_head'),(target,'target_head')):
        if git(path,'rev-parse','HEAD').stdout.decode().strip()!=receipt[key]:
            raise ValueError('preserved reconciliation head changed')
    if git(target,'symbolic-ref','--short','HEAD').stdout.decode().strip()!=receipt['task_branch']:
        raise ValueError('preserved task branch changed')
    pending_writes=[]
    blocked_capture=receipt['status']=='RICHIEDE AI'
    if blocked_capture and git(target,'status','--porcelain').stdout:
        raise ValueError('prepared task contents changed')
    for entry in receipt['entries']:
        current=safe_path(source,entry['path']);data=current.read_bytes() if current.is_file() else None
        if (digest(data) if data is not None else None)!=entry['versions']['local']:
            raise ValueError('preserved source contents changed')
        for stage,key in ((None,'index'),(1,'stage1'),(2,'stage2'),(3,'stage3')):
            value=git(source,'show',(':' if stage is None else ':'+str(stage)+':')+entry['path'],required=False)
            if (digest(value.stdout) if value.returncode==0 else None)!=entry['versions'][key]:
                raise ValueError('preserved source index changed')
        if entry['status']=='PREPARATA':
            prepared=safe_path(target,entry['path'])
            if blocked_capture:
                current_target=prepared.read_bytes() if prepared.is_file() else None
                if (digest(current_target) if current_target is not None else None)!=entry['versions']['target']:
                    raise ValueError('prepared task contents changed')
                preserved=provenance.parent/digest(os.fsencode(entry['path']))
                merged=preserved/'merge.txt'
                data=(merged if merged.is_file() else preserved/'local.bin').read_bytes()
                if digest(data)!=entry['merged_sha256']:
                    raise ValueError('preserved merge contents changed')
                pending_writes.append((prepared,data,int(entry['source_mode'],8)))
            else:
                if not prepared.is_file() or digest(prepared.read_bytes())!=entry['merged_sha256']:
                    raise ValueError('prepared task contents changed')
                if oct(prepared.stat().st_mode&0o777)!=entry['source_mode']:
                    raise ValueError('prepared task mode changed')
    if keep_local:
        selected={e['path']:e for e in receipt['entries']}
        for name,reason in keep_local.items():
            if name not in selected or not isinstance(reason,str) or not reason.strip():
                raise ValueError('unknown or empty local disposition')
            entry=selected[name]
            if entry['status']=='PREPARATA':raise ValueError('prepared source cannot be reclassified as a local artifact')
            entry.update(status='CONSERVATA LOCALE',reason=reason)
        receipt['status']='IN INTEGRAZIONE' if all(e['status'] in {'PREPARATA','CONSERVATA LOCALE'} for e in receipt['entries']) else 'RICHIEDE AI'
        write_private(provenance.parent/'disposition-reviews'/(digest(raw)+'.json'),raw)
        if receipt['status']=='IN INTEGRAZIONE':
            for destination,data,mode in pending_writes:
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_bytes(data);destination.chmod(mode)
        write_private(provenance,json.dumps(receipt,sort_keys=True).encode())
    return receipt


def write_private(path,data):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with path.open('wb') as stream:
        os.chmod(path,0o600);stream.write(data)


def safe_path(root,name):
    relative=Path(name)
    if relative.is_absolute() or '..' in relative.parts or '.git' in relative.parts:
        raise ValueError('unsafe reconciliation path')
    path=root/relative
    if any(p.is_symlink() for p in (path,*path.parents) if p!=root and root in p.parents):
        raise ValueError('symlink requires owner review')
    return path


def secret_like(name,data):
    # Selection is an explicit ownership/publication review, not permission to
    # publish a credential. Suspect files are preserved privately for review.
    if Path(name).name in ('.env','credentials.json','credential-ref.json'):
        return True
    return bool(re.search(rb'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|'
        rb'(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})|'
        rb'(?i:password|api[_-]?key|access[_-]?token|secret)\s*[:=]\s*[\"\'][^\"\']{8,}[\"\']',data))


def prepare(source,target,archive,include=(),keep_local=None):
    source=Path(source).resolve();target=Path(target).resolve();archive=Path(archive).resolve()
    keep_local=keep_local or {};include=set(include)
    if source==target or any(archive==p or p in archive.parents for p in (source,target)):
        raise ValueError('preservation must be outside both checkouts')
    archive.mkdir(parents=True,exist_ok=True,mode=0o700)
    if archive.stat().st_mode & 0o077:raise ValueError('owner-only preservation directory required')
    archive=Path(tempfile.mkdtemp(prefix='capture-',dir=archive))
    common=lambda p:git(p,'rev-parse','--path-format=absolute','--git-common-dir').stdout.strip()
    if common(source)!=common(target):raise ValueError('source/task repository identity mismatch')
    branch=git(target,'symbolic-ref','--short','HEAD').stdout.decode().strip()
    if not branch.startswith('task/'):raise ValueError('writer-owned task branch required')
    if git(target,'status','--porcelain').stdout:raise ValueError('task worktree already occupied')
    base=git(source,'rev-parse','HEAD').stdout.decode().strip()
    target_head=git(target,'rev-parse','HEAD').stdout.decode().strip()
    names=set()
    for args in (('diff','--name-only','-z','HEAD'),('ls-files','--others','--exclude-standard','-z'),
                 ('ls-files','--others','--ignored','--exclude-standard','-z')):
        names.update(os.fsdecode(x) for x in git(source,*args).stdout.split(b'\0') if x)
    if len(names)>1000:raise ValueError('inventory exceeds bounded reconciliation; explicit owner review required')
    if not include.issubset(names) or not set(keep_local).issubset(names):
        raise ValueError('selection is not in current inventory')
    if include.intersection(keep_local) or any(not reason.strip() for reason in keep_local.values()):
        raise ValueError('ambiguous/empty artifact disposition')
    entries=[];writes=[]
    for name in sorted(names):
        original=safe_path(source,name);destination=safe_path(target,name)
        parent=archive/digest(os.fsencode(name));parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        versions={}
        for label,repo,ref in (('base',source,base+':'+name),('index',source,':'+name),
                               ('target',target,target_head+':'+name),
                               ('stage1',source,':1:'+name),('stage2',source,':2:'+name),('stage3',source,':3:'+name)):
            read=git(repo,'show',ref,required=False)
            versions[label]=read.stdout if read.returncode==0 else None
        versions['local']=original.read_bytes() if original.is_file() else None
        entry={'path':name,'versions':{k:digest(v) if v is not None else None for k,v in versions.items()},
               'status':'RICHIEDE AI','reason':'unreviewed content','source_mode':oct(original.stat().st_mode & 0o777) if original.exists() else None}
        for label,data in versions.items():
            if data is not None:write_private(parent/(label+'.bin'),data)
        local=versions['local']
        if local and local.startswith(b'SQLite format 3\0'):
            snapshot=parent/'sqlite-backup.sqlite'
            # Consistent recovery evidence, never a writable operational owner.
            with closing(sqlite3.connect('file:'+str(original)+'?mode=ro',uri=True)) as src, closing(sqlite3.connect(snapshot)) as dst:
                src.backup(dst)
                if dst.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or dst.execute('PRAGMA foreign_key_check').fetchall():
                    raise ValueError('SQLite preservation failed integrity/FK')
            snapshot.chmod(0o600)
            entry.update(reason='SQLite requires semantic reconciliation by its data owner',sqlite_backup_sha256=digest(snapshot.read_bytes()))
        elif name in keep_local:
            entry.update(status='CONSERVATA LOCALE',reason=keep_local[name])
        elif name in include and local is not None:
            if secret_like(name,local) or any(secret_like(name,v) for v in versions.values() if v):
                entry['reason']='credential-like content; private preservation only'
            elif b'\0' in local or any(b'\0' in v for v in versions.values() if v):
                entry['reason']='binary requires semantic owner reconciliation'
            elif versions['stage2'] is not None or versions['stage3'] is not None:
                entry['reason']='unmerged index; all conflict stages preserved for AI'
            elif versions['index'] not in (None,versions['base'],local):
                entry['reason']='distinct staged/local versions require AI reconciliation'
            elif versions['base'] is None and versions['target'] not in (None,local):
                entry['reason']='add/add conflict; both originals preserved'
            else:
                merged=local
                if versions['base'] is not None and versions['target'] is None:
                    entry['reason']='modify/delete conflict; both histories preserved'
                    entries.append(entry);continue
                if versions['target'] is not None:
                    result=subprocess.run(['git','merge-file','--stdout','--diff3',str(parent/'target.bin'),
                        str(parent/'base.bin'),str(parent/'local.bin')],capture_output=True,timeout=30) if versions['base'] is not None else None
                    if result is not None:
                        write_private(parent/'merge.txt',result.stdout)
                        if result.returncode:
                            entry['reason']='text conflict; AI must incorporate both sides'
                            entries.append(entry);continue
                        merged=result.stdout
                # Never overwrite a task's untracked/ignored runtime artifact.
                if destination.exists() and (versions['target'] is None or destination.read_bytes()!=versions['target']):
                    entry['reason']='task destination changed/occupied'
                else:
                    entry.update(status='PREPARATA',reason='both text changes reconciled; tests and writer receipt still required',merged_sha256=digest(merged))
                    writes.append((destination,merged,original.stat().st_mode & 0o777))
        entries.append(entry)
    receipt={'source_head':base,'target_head':target_head,'task_branch':branch,'entries':entries,
             'status':'RICHIEDE AI' if any(e['status']=='RICHIEDE AI' for e in entries) else 'IN INTEGRAZIONE',
             'preservation':str(archive),
             'integration_owner':'repo_single_writer.py finish with candidate checks and remote SHA readback',
             'refs':git(source,'for-each-ref','--format=%(refname) %(objectname)').stdout.decode(),
             'worktrees':git(source,'worktree','list','--porcelain').stdout.decode(),
             'other_worktrees':'preserved in place; no automatic mutation or attribution',
             'source_unchanged':True}
    # Persist provenance before preparing any file. Never call finish with an
    # incomplete reconciliation: its checkpoint would blindly publish artifacts.
    write_private(archive/'provenance.json',json.dumps(receipt,ensure_ascii=False,indent=2).encode())
    if git(source,'rev-parse','HEAD').stdout.decode().strip()!=base or git(target,'rev-parse','HEAD').stdout.decode().strip()!=target_head:
        raise ValueError('repository head changed during preservation')
    if git(target,'status','--porcelain').stdout:
        raise ValueError('task changed during preservation; prepared files not written')
    for entry in entries:
        current=safe_path(source,entry['path']);data=current.read_bytes() if current.is_file() else None
        if (digest(data) if data is not None else None)!=entry['versions']['local']:
            raise ValueError('source changed during preservation; original retained, task not mutated')
        index=git(source,'show',':'+entry['path'],required=False)
        if (digest(index.stdout) if index.returncode==0 else None)!=entry['versions']['index']:
            raise ValueError('source index changed during preservation; task not mutated')
        for stage in (1,2,3):
            read=git(source,'show',f':{stage}:'+entry['path'],required=False)
            if (digest(read.stdout) if read.returncode==0 else None)!=entry['versions']['stage'+str(stage)]:
                raise ValueError('source conflict stages changed during preservation; task not mutated')
    if receipt['status']=='RICHIEDE AI':return receipt
    for destination,data,mode in writes:
        destination.parent.mkdir(parents=True,exist_ok=True)
        destination.write_bytes(data);destination.chmod(mode)
    return receipt
