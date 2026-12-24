"""Bounded Oracle bridge and reminders, using the existing bot and SSH boundary."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
from .prompt_codex import Registry, now, connection

from . import installation
import re
STATE=Path.home()/'.local/state/megavault/prompt-delivery.json'

def remote(payload):
    profile = installation.profile()
    host, script = profile.get('ssh_alias'), profile.get('bridge_path')
    if (not host or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',host)
            or not script or Path(script).is_absolute() or '..' in Path(script).parts
            or not re.fullmatch(r'[A-Za-z0-9_./-]+[.]py',script)):
        raise RuntimeError('missing or invalid private transport configuration')
    # Only the remote shell expands HOME. No identity path or input is interpolated.
    command='exec /usr/bin/python3 "$HOME"/' + shlex.quote(script)
    try:
        r=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10',host,command],input=json.dumps(payload),text=True,capture_output=True,timeout=35)
    except (subprocess.TimeoutExpired,OSError) as exc:
        raise RuntimeError('prompt transport unavailable') from exc
    if r.returncode: raise RuntimeError('prompt transport failed (credential-safe)')
    result=json.loads(r.stdout)
    if isinstance(result,dict) and result.get('error'): raise RuntimeError('remote prompt transport rejected')
    return result

def public(snapshot):
    # Exact prompt text remains canonical; never ship it or its hash to Telegram.
    return {k:v for k,v in snapshot.items() if k not in ('prompt_body','request_key','prompt_sha256','registration_sha256')}

def publish(registry,pid,call=remote,reminder_key=None):
    s=registry.show(pid)
    if not s['verification']['VALID']: raise ValueError('invalid prompt; notification refused')
    payload={'action':'publish','snapshot':public(s)}
    if reminder_key: payload['reminder_key']=reminder_key
    result=call(payload)
    if not result.get('published') or not result.get('message_id'): raise ValueError('delivery readback failed')
    return result

def drain(registry,owner,call=remote):
    for event in call({'action':'events'}):
        payload=json.loads(event['payload']); pid=payload.get('prompt_id')
        if str(payload.get('user_id'))!=str(owner) or str(payload.get('chat_id'))!=str(owner):
            result='Non autorizzato'
        else:
            try:
                if payload.get('command')=='pending':
                    rows=registry.pending()
                    result='PENDING: '+json.dumps(rows,ensure_ascii=False)
                elif payload.get('command')=='chat':
                    result=json.dumps(registry.chat(payload['codex_chat_id']),ensure_ascii=False)
                elif payload.get('command') in ('bind','launch'):
                    if payload['command']=='launch':
                        s=registry.update(pid,{'status':'launched','codex_deeplink':payload['codex_deeplink']})
                    else: s=registry.bind(pid,payload['codex_deeplink'])
                    publish(registry,pid,call)
                    result=pid+': chat_ids='+json.dumps(s['chat_ids'])
                elif payload.get('command')=='verify':
                    s=registry.show(pid); v=s['verification']
                    result=pid+': '+('COMPLETE / PASS' if v['VALID'] and v['COMPLETE'] else json.dumps(v,ensure_ascii=False))
                else:
                    s=registry.update(pid,payload['changes'])
                    publish(registry,pid,call)
                    v=s['verification']
                    result=pid+': '+('COMPLETE / PASS' if v['VALID'] and v['COMPLETE'] else 'registrato; '+json.dumps(v,ensure_ascii=False))
            except ValueError as exc:
                result='FAIL: '+str(exc)
        # Transport failures remain queued and are retried against immutable/idempotent values.
        call({'action':'ack','event_key':event['event_key'],'text':result[:4000]})

def cycle(registry,owner,call=remote,state_path=STATE):
    state_path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with state_path.with_suffix('.lock').open('a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=json.loads(state_path.read_text()) if state_path.exists() else {'last_updated':'','last_updated_id':0}
        drain(registry,owner,call)
        with connection(f'file:{registry.path}?mode=ro',uri=True) as c:
            ids=list(c.execute('SELECT id,updated_at FROM prompt_codex WHERE (updated_at,id)>(?,?) ORDER BY updated_at,id LIMIT 20',(state.get('last_updated',''),state.get('last_updated_id',0))))
        for pid,updated_at in ids:
            publish(registry,'P'+str(pid),call)
            state.update(last_updated=updated_at,last_updated_id=pid)
            temp=state_path.with_suffix('.tmp'); temp.write_text(json.dumps(state)); temp.chmod(0o600); temp.replace(state_path)
        cutoff=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat()
        with connection(f'file:{registry.path}?mode=ro',uri=True) as c:
            rows=c.execute("SELECT DISTINCT prompt_id FROM prompt_codex_pending_fields WHERE state='pending' AND responsible='user' AND field_name NOT IN ('chatgpt_source_url','codex_deeplink') AND COALESCE(last_reminded_at,created_at)<? ORDER BY prompt_id LIMIT 10",(cutoff,)).fetchall()
        for (pid,) in rows:
            key=now()
            # Claim before sending. If the network result is uncertain, do not spam on retry.
            with registry.writer() as c:
                changed=c.execute("UPDATE prompt_codex_pending_fields SET last_reminded_at=? WHERE prompt_id=? AND state='pending' AND responsible='user' AND COALESCE(last_reminded_at,created_at)<?",(key,pid,cutoff)).rowcount
            if changed: publish(registry,'P'+str(pid),call,reminder_key=key)
    return {'cycle':'PASS','updated_cards':len(ids),'reminders_due':len(rows)}
