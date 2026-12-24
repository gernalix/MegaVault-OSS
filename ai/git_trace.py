"""Trace2 pipe capture: raw argv never reaches disk; stdout is never captured.

Coverage: PATH wrapper calls only. Absolute Git, overridden PATH, libgit and
GitHub API operations are explicitly outside this coverage. Raw event retention=0.
The bounded sanitized spool is a transport, not a second history/lifecycle DB.
"""
from collections import defaultdict
from datetime import datetime,timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

ROOT=Path.home()/'.local/state/megavault/git-trace'
COMMANDS=set('add am apply archive bisect branch bundle checkout cherry-pick clean clone commit config describe diff fetch format-patch gc init log ls-files ls-remote merge merge-base mv notes pull push rebase reflog remote reset restore rev-list rev-parse revert rm show show-ref sparse-checkout stash status submodule switch tag update-index worktree'.split())
MUTATIONS=set('add am apply bisect branch checkout cherry-pick clean clone commit config fetch gc init merge mv notes pull push rebase reflog remote reset restore revert rm sparse-checkout stash submodule switch tag update-index worktree'.split())
SAFE_FLAGS={'--all','--bare','--cached','--check','--count','--dry-run','--force-with-lease','--no-tags','--porcelain','--porcelain=v1','--quiet','--short','--stat','--symref','-q','-z','--no-write-fetch-head'}
SESSION_RE=re.compile(r'[A-Za-z0-9_.:/-]{1,300}')


class IngestBusy(TimeoutError):
    """Another reader owns the Git trace queue."""


def utc():return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def sanitized_command(args):
    result=['git'];command=None;skip=False
    for arg in args:
        if skip:result.append('[redacted]');skip=False;continue
        if arg in ('-c','-C','--git-dir','--work-tree'):result.append(arg);skip=True;continue
        if command is None and arg in COMMANDS:command=arg;result.append(arg);continue
        result.append(arg if arg in SAFE_FLAGS or re.fullmatch('[0-9a-f]{40}',arg) else '[redacted]')
    return result,command


def state(path):
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_TRACE')}
    env.update(GIT_OPTIONAL_LOCKS='0',GIT_TERMINAL_PROMPT='0')
    command = ['/usr/bin/git', '-C', str(path)]
    result = subprocess.run(
        [*command, 'rev-parse', '--is-inside-work-tree', 'HEAD', '--symbolic-full-name', 'HEAD'],
        capture_output=True, text=True, env=env, timeout=5,
    )
    lines = result.stdout.splitlines()
    if not lines or lines[0] != 'true':
        return None, None
    sha = lines[1] if len(lines) > 1 and re.fullmatch('[a-f0-9]{40}', lines[1]) else None
    if result.returncode == 0 and len(lines) > 2:
        ref = lines[2]
    else:
        # An unborn branch or ambiguous name may omit the symbolic ref.
        symbolic = subprocess.run(
            [*command, 'symbolic-ref', '--quiet', 'HEAD'],
            capture_output=True, text=True, env=env, timeout=5,
        )
        ref = symbolic.stdout.rstrip('\n') if symbolic.returncode == 0 else ''
    return sha, ref.removeprefix('refs/heads/') if ref and ref != 'HEAD' else None


def _spool_count(root):
    try:
        with os.scandir(root) as entries:
            return sum(1 for entry in entries if entry.name.endswith(('.json', '.json.ingesting')))
    except FileNotFoundError:
        return 0


def _write_atomic(path,event):
    temporary=path.parent/('.'+event['event_id']+'.'+str(os.getpid())+'.tmp')
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(event,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(temporary,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def aggregation_key(event):
    if event.get('mutating') or event.get('exit_code')!=0:return None
    payload={key:event.get(key) for key in ('worktree','actor','session','prompt_id','command_json','origin','coverage')}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def append_event(event,root=ROOT):
    root=Path(root);root.mkdir(parents=True,exist_ok=True,mode=0o700)
    event=dict(event,event_count=event.get('event_count',1),total_duration=event.get('total_duration',event.get('duration')),
               last_timestamp_utc=event.get('last_timestamp_utc',event['timestamp_utc']))
    key=aggregation_key(event);path=root/((('query-'+key) if key else event['event_id'])+'.json')
    with (root/'.spool.lock').open('a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if path.exists() and key:
            try:prior=json.loads(path.read_text())
            except (OSError,ValueError):return False
            prior['event_count']=prior.get('event_count',1)+event['event_count']
            prior['total_duration']=(prior.get('total_duration') or prior.get('duration') or 0)+(event.get('total_duration') or 0)
            prior['duration']=prior['total_duration']
            prior['last_timestamp_utc']=max(prior.get('last_timestamp_utc',prior['timestamp_utc']),event['last_timestamp_utc'])
            prior['trace_session_last']=event.get('trace_session_last') or prior.get('trace_session_last')
            prior['trace_session_count']=prior.get('trace_session_count',0)+event.get('trace_session_count',0)
            _write_atomic(path,prior);return True
        # Drop explicitly, never delete or overwrite undelivered events.
        if _spool_count(root)>=10000:return False
        _write_atomic(path,event);return True


def wrap(args,root=ROOT):
    argv,command=sanitized_command(args);cwd=os.getcwd();started=utc()
    for i,arg in enumerate(args[:-1]):
        if arg=='-C':cwd=os.path.abspath(os.path.join(cwd,args[i+1]))
    if command=='init' and args and args[-1].startswith('/'):
        cwd=args[-1]
    readonly_query=(command=='remote' and any(a in args for a in ('-v','get-url','show'))) or (command=='config' and any(a in args for a in ('--get','--get-all','--get-regexp','--list','-l'))) or (command=='worktree' and 'list' in args)
    mutating=command is None or (command in MUTATIONS and not readonly_query)
    initial=initial_branch=None
    if mutating:
        try:initial,initial_branch=state(cwd)
        except (OSError,subprocess.TimeoutExpired):pass
    session={}
    def drain():
        with os.fdopen(read_fd,'rb') as stream:
            while True:
                line=stream.readline(65537)
                if not line:break
                if len(line)>65536:
                    # Consume/discard the oversized event, retaining no fragments.
                    while line and not line.endswith(b'\n'):line=stream.readline(65537)
                    continue
                try:event=json.loads(line)
                except (ValueError,UnicodeDecodeError):continue
                if event.get('event')=='start' and not session:
                    sid=event.get('sid','')
                    if SESSION_RE.fullmatch(sid):session['sid']=sid
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_TRACE')}
    begin=time.monotonic()
    if mutating:
        read_fd,write_fd=os.pipe();thread=threading.Thread(target=drain);thread.start()
        env['GIT_TRACE2_EVENT']='/proc/self/fd/'+str(write_fd)
        try:
            process=subprocess.Popen(['/usr/bin/git',*args],env=env,pass_fds=(write_fd,))
            os.close(write_fd);code=process.wait()
        finally:
            try:os.close(write_fd)
            except OSError:pass
            thread.join(timeout=5)
    else:code=subprocess.Popen(['/usr/bin/git',*args],env=env).wait()
    final=final_branch=None
    if mutating:
        try:final,final_branch=state(cwd)
        except (OSError,subprocess.TimeoutExpired):pass
    pn=os.environ.get('MV_PN');pn=pn if pn and re.fullmatch('P[1-9][0-9]*',pn) else None
    context_session=os.environ.get('MV_GIT_SESSION') or os.environ.get('CODEX_THREAD_ID')
    context_session=context_session if context_session and SESSION_RE.fullmatch(context_session) else None
    trace_session=session.get('sid')
    event=dict(event_id=hashlib.sha256((session.get('sid','')+started+str(os.getpid())).encode()).hexdigest(),timestamp_utc=started,
               worktree=cwd,actor='systemd' if os.environ.get('INVOCATION_ID') else 'codex' if pn else 'user-or-automation',
               session=context_session or (trace_session if mutating or code else None),prompt_id=pn,command_json=argv,duration=time.monotonic()-begin,exit_code=code,
               initial_head=initial,final_head=final,initial_branch=initial_branch,final_branch=final_branch,origin='git-trace2-pipe',
               coverage='PATH wrapper and mv-git probes; Trace2 and HEAD sampled for possible mutations; successful read-only queries aggregate by sanitized command and stable context; absolute Git/libgit/API bypass; no stdout/content; raw retention zero',mutating=mutating,
               trace2_observed=bool(session),trace_session_first=trace_session,trace_session_last=trace_session,
               trace_session_count=1 if trace_session else 0)
    try:append_event(event,root)
    except OSError:pass # Preserve actual Git exit; spool failure is visible via coverage probe.
    return code


def ingest(path,root=ROOT,limit=500):
    root=Path(root);root.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (root/'.ingest.lock').open('a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise IngestBusy('Git trace queue is already being ingested') from exc
        return _ingest_batch(path, root, limit)


def _claim_files(root, limit):
    # Take the directory snapshot before blocking appenders. A pending file
    # accumulated in the meantime is claimed with its latest contents.
    claimed = sorted(root.glob('*.json.ingesting'))
    if len(claimed) >= limit:
        return claimed[:limit]
    seen_claims = set(claimed)
    pending = []
    for entry in root.glob('*.json'):
        target = entry.with_name(entry.name + '.ingesting')
        if target in seen_claims:
            continue
        try:
            pending.append((entry.stat().st_mtime_ns, entry, target))
        except FileNotFoundError:
            continue
    files = claimed[:limit]
    with (root/'.spool.lock').open('a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for _, entry, target in sorted(pending):
            if len(files) >= limit:
                break
            if target.exists():
                continue
            try:
                os.replace(entry, target)
            except FileNotFoundError:
                continue
            files.append(target)
    return files


def _ingest_batch(path, root, limit):
    from .git_purity_store import writer
    files = _claim_files(root, limit)
    if not files:
        return {'inserted':0,'represented':0,'consumed':0,'remaining':_spool_count(root),'raw_retention':0}
    consumed=[];inserted=0;represented=0
    with writer(path) as c:
        repositories=[dict(r) for r in c.execute('SELECT * FROM repositories')]
        bindings = defaultdict(set)
        for worktree, rid in c.execute("SELECT observation_key,repository_id FROM git_observations WHERE kind='worktree'"):
            bindings[worktree].add(rid)
        matched_worktrees = {}
        groups={}
        for f in files:
            # Unfinished writes are left untouched for the next cycle.
            try:event=json.loads(f.read_text())
            except ValueError:continue
            required={'event_id','timestamp_utc','worktree','command_json','origin','coverage'}
            if not required<=event.keys():raise ValueError('unsupported sanitized trace event')
            command,_=sanitized_command(event['command_json'][1:])
            if command!=event['command_json']:raise ValueError('unsanitized event rejected')
            worktree = event['worktree']
            if worktree not in matched_worktrees:
                candidates = [r for r in repositories if r.get('worktree_path')
                              and (worktree == r['worktree_path'] or worktree.startswith(r['worktree_path'] + '/'))]
                if not candidates:
                    candidates = [r for r in repositories if r['repository_id'] in bindings.get(worktree, ())]
                candidates.sort(key=lambda r: len(r.get('worktree_path') or ''), reverse=True)
                r = candidates[0] if candidates else {}
                if (len(candidates) > 1 and r['project_id'] != candidates[1]['project_id']
                        and len(r.get('worktree_path') or '') == len(candidates[1].get('worktree_path') or '')):
                    r = {}
                matched_worktrees[worktree] = r
            r = matched_worktrees[worktree]
            pn=event.get('prompt_id');pid=int(pn[1:]) if pn and c.execute('SELECT 1 FROM prompt_codex WHERE id=?',(int(pn[1:]),)).fetchone() else None
            aggregate=(not event.get('mutating') and event.get('exit_code')==0
                       and event.get('initial_head')==event.get('final_head')
                       and event.get('initial_branch')==event.get('final_branch'))
            legacy='trace_session_count' not in event
            context_session=None if aggregate and legacy else event.get('session')
            trace_first=event.get('session') if legacy else event.get('trace_session_first')
            trace_last=event.get('session') if legacy else event.get('trace_session_last')
            trace_count=(1 if event.get('session') else 0) if legacy else event.get('trace_session_count',0)
            prepared=dict(event=event,repository=r,prompt_id=pid,command=command,session=context_session,
                          trace_first=trace_first,trace_last=trace_last,trace_count=trace_count)
            if aggregate:
                identity=(r.get('project_id'),r.get('repository_id'),r.get('host_id'),event['worktree'],
                          event.get('actor','unknown'),context_session,pid,json.dumps(command),event['origin'],event['coverage'])
                key='aggregate:'+hashlib.sha256(json.dumps(identity,separators=(',',':')).encode()).hexdigest()
            else:key='exact:'+event['event_id']
            groups.setdefault(key,[]).append(prepared)
            represented+=event.get('event_count',1)
            consumed.append(f)
        for key,items in groups.items():
            first=min(items,key=lambda item:item['event']['timestamp_utc']);last=max(items,key=lambda item:item['event'].get('last_timestamp_utc',item['event']['timestamp_utc']))
            event=first['event'];r=first['repository'];aggregate=key.startswith('aggregate:')
            count=sum(item['event'].get('event_count',1) for item in items)
            total=sum(item['event'].get('total_duration',item['event'].get('duration') or 0) or 0 for item in items)
            event_id=(hashlib.sha256(('aggregate-v1\0'+'\0'.join(sorted(item['event']['event_id'] for item in items))).encode()).hexdigest() if aggregate else event['event_id'])
            n=c.execute('''INSERT OR IGNORE INTO git_history(event_id,timestamp_utc,project_id,repository_id,host_id,worktree,actor,session,prompt_id,command_json,duration,exit_code,initial_head,final_head,initial_branch,final_branch,origin,coverage,event_count,total_duration,last_timestamp_utc,trace_session_first,trace_session_last,trace_session_count)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',(event_id,event['timestamp_utc'],r.get('project_id'),r.get('repository_id'),r.get('host_id'),event['worktree'],event.get('actor','unknown'),first['session'],first['prompt_id'],json.dumps(first['command']),total,event.get('exit_code'),None if aggregate else event.get('initial_head'),None if aggregate else event.get('final_head'),None if aggregate else event.get('initial_branch'),None if aggregate else event.get('final_branch'),event['origin'],event['coverage'],count,total,last['event'].get('last_timestamp_utc',last['event']['timestamp_utc']),first['trace_first'],last['trace_last'],sum(item['trace_count'] for item in items))).rowcount
            inserted+=n
            if n and event.get('mutating') and r:c.execute('UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id=?',(r['project_id'],))
    # Delete only after canonical COMMIT; crash replay is idempotent by event_id.
    for f in consumed:f.unlink(missing_ok=True)
    return {'inserted':inserted,'represented':represented,'consumed':len(consumed),'remaining':_spool_count(root),'raw_retention':0}


def drain_spool(path, root=ROOT, *, batch_size=500, max_batches=20, seconds=30):
    """Drain a bounded amount of history, releasing the database lock between batches."""
    from .git_purity_store import WriterBusy
    summary = {'inserted':0,'represented':0,'consumed':0,'remaining':0,'raw_retention':0,
               'batches':0,'deferred':False}
    deadline = time.monotonic() + seconds
    for _ in range(max_batches):
        try:
            result = ingest(path, root, limit=batch_size)
        except (IngestBusy, WriterBusy):
            summary['remaining'] = _spool_count(root)
            summary['deferred'] = True
            break
        for key in ('inserted', 'represented', 'consumed'):
            summary[key] += result[key]
        summary['remaining'] = result['remaining']
        summary['batches'] += int(result['consumed'] > 0)
        if not summary['remaining'] or result['consumed'] == 0 or time.monotonic() >= deadline:
            break
    return summary


def main(args=None):
    args=sys.argv[1:] if args is None else args
    if args and args[0]=='--ingest':
        print(json.dumps(ingest(args[1])));return 0
    return wrap(args,Path(os.environ.get('MV_GIT_TRACE_SPOOL',str(ROOT))))
