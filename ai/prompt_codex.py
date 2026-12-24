"""Canonical prompt metadata writer. No task lifecycle or historical allocator."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from .runtime_db import CANONICAL_LOCK, is_canonical_database

FIELDS = ('chatgpt_source_url', 'codex_deeplink', 'parent_prompt_id', 'github_issue_ref')
MODES = ('FAST', 'STANDARD', 'STRICT')
REASONINGS = ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max', 'ultra')
SCHEMA = """
CREATE TABLE IF NOT EXISTS prompt_codex (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 request_key TEXT NOT NULL UNIQUE CHECK(length(request_key) BETWEEN 1 AND 180),
 project_id INTEGER NOT NULL REFERENCES projects(project_id),
 title TEXT NOT NULL CHECK(length(trim(title))>0),
 prompt_body TEXT NOT NULL CHECK(length(trim(prompt_body))>0),
 registration_sha256 TEXT NOT NULL CHECK(length(registration_sha256)=64),
 prompt_sha256 TEXT NOT NULL CHECK(length(prompt_sha256)=64 AND prompt_sha256 NOT GLOB '*[^0-9a-f]*'),
 is_goal INTEGER NOT NULL CHECK(is_goal IN (0,1)),
 model TEXT NOT NULL CHECK(length(trim(model))>0),
 reasoning TEXT NOT NULL CHECK(reasoning IN ('none','minimal','low','medium','high','xhigh','max','ultra')),
 megavault_mode TEXT NOT NULL CHECK(megavault_mode IN ('FAST','STANDARD','STRICT')),
 chatgpt_source_url TEXT, codex_deeplink TEXT,
 status TEXT NOT NULL DEFAULT 'registered' CHECK(status IN ('registered','launched','cancelled')),
 parent_prompt_id INTEGER REFERENCES prompt_codex(id), github_issue_ref TEXT,
 reserved_at TEXT NOT NULL, launched_at TEXT, updated_at TEXT NOT NULL,
 CHECK(parent_prompt_id IS NULL OR parent_prompt_id<>id),
 CHECK((status='launched' AND launched_at IS NOT NULL) OR status<>'launched')
);
CREATE TABLE IF NOT EXISTS prompt_codex_pending_fields (
 prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 field_name TEXT NOT NULL CHECK(field_name IN ('chatgpt_source_url','codex_deeplink','parent_prompt_id','github_issue_ref')),
 responsible TEXT NOT NULL CHECK(responsible IN ('user','assistant','integration')),
 state TEXT NOT NULL CHECK(state IN ('pending','resolved','not_applicable')),
 created_at TEXT NOT NULL, resolved_at TEXT, last_reminded_at TEXT, resolution_reason TEXT,
 PRIMARY KEY(prompt_id,field_name),
 CHECK((state='pending' AND resolved_at IS NULL) OR (state<>'pending' AND resolved_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS prompt_codex_updated ON prompt_codex(updated_at,id);
CREATE INDEX IF NOT EXISTS prompt_codex_project ON prompt_codex(project_id,id);
CREATE INDEX IF NOT EXISTS prompt_codex_pending ON prompt_codex_pending_fields(state,responsible,last_reminded_at,prompt_id);
CREATE TRIGGER IF NOT EXISTS prompt_codex_no_delete BEFORE DELETE ON prompt_codex BEGIN SELECT RAISE(ABORT,'prompt IDs are reserved forever'); END;
CREATE TRIGGER IF NOT EXISTS prompt_codex_identity BEFORE UPDATE OF id,request_key,project_id,title,prompt_body,prompt_sha256,registration_sha256,is_goal,model,reasoning,megavault_mode,reserved_at ON prompt_codex BEGIN SELECT RAISE(ABORT,'registration is immutable'); END;
CREATE TABLE IF NOT EXISTS prompt_codex_descriptions (
 prompt_id INTEGER PRIMARY KEY REFERENCES prompt_codex(id),
 human_description TEXT NOT NULL CHECK(length(trim(human_description)) BETWEEN 20 AND 1200),
 prompt_sha256 TEXT NOT NULL CHECK(length(prompt_sha256)=64),
 description_sha256 TEXT NOT NULL CHECK(length(description_sha256)=64),
 source TEXT NOT NULL CHECK(source IN ('chatgpt_web','codex')),
 created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS prompt_codex_description_immutable BEFORE UPDATE ON prompt_codex_descriptions BEGIN SELECT RAISE(ABORT,'description is immutable'); END;
CREATE TRIGGER IF NOT EXISTS prompt_codex_description_no_delete BEFORE DELETE ON prompt_codex_descriptions BEGIN SELECT RAISE(ABORT,'description is permanent'); END;

"""

@contextmanager
def connection(*args, **kwargs):
    c=sqlite3.connect(*args,**kwargs)
    try:
        with c:
            yield c
    finally:
        c.close()

def schema_errors(c):
    errors=[]; statement=''
    def normalize(sql):
        return re.sub(r'\s+',' ',sql.replace('IF NOT EXISTS ','')).strip().rstrip(';').lower()
    for line in SCHEMA.splitlines(True):
        statement+=line
        if sqlite3.complete_statement(statement):
            match=re.search(r'CREATE (?:TABLE|INDEX|TRIGGER) IF NOT EXISTS (\w+)',statement)
            name=match.group(1)
            actual=c.execute('SELECT sql FROM sqlite_master WHERE name=?',(name,)).fetchone()
            if name == 'prompt_codex' and actual:
                from .prompt_analysis import upgraded_table_sql
                allowed = (normalize(statement), normalize(upgraded_table_sql(statement)))
            else:
                allowed = (normalize(statement),)
            if not actual or normalize(actual[0]) not in allowed: errors.append('schema:'+name)
            statement=''
    return errors

def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')

def identifier(value):
    if not re.fullmatch(r'P[1-9][0-9]*', str(value)):
        raise ValueError('expected P{integer} without padding; six-digit IDs are legacy only')
    return int(value[1:])

def validate_link(field, value):
    patterns = {
        'chatgpt_source_url': r'https://chatgpt\.com/(?:g/g-[A-Za-z0-9-]+/)?c/[A-Za-z0-9-]+',
        'codex_deeplink': r'codex://threads/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
        'github_issue_ref': r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[1-9][0-9]*',
    }
    if value is not None and not re.fullmatch(patterns[field], value):
        raise ValueError('invalid '+field)

def expected(row):
    result = {}
    for field in FIELDS:
        applicable = (field == 'chatgpt_source_url' and ('origin' not in row.keys() or row['origin']=='chatgpt_web')) or (field == 'codex_deeplink' and row['launched_at'] is not None) or row[field] is not None
        result[field] = 'resolved' if row[field] is not None or (field=='codex_deeplink' and row.get('chat_ids')) else ('pending' if applicable and row['status']!='cancelled' else 'not_applicable')
    return result

class Registry:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def writer(self):
        # Same lock as the canonical updater: snapshots/pulls cannot race registration.
        lock_path = CANONICAL_LOCK if is_canonical_database(self.path) else Path.home()/'.local/state/megavault/prompt-locks'/(hashlib.sha256(str(self.path.resolve()).encode()).hexdigest()+'.lock')
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open('a+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with connection(self.path, timeout=30) as c:
                c.row_factory = sqlite3.Row
                c.execute('PRAGMA foreign_keys=ON')
                c.execute('BEGIN IMMEDIATE')
                yield c
                from .batches import installed, validate
                if installed(c):
                    validate(c)

    def migrate(self):
        # DDL statements individually to retain the transaction (executescript commits).
        with self.writer() as c:
            from .prompt_analysis import backup_before_migration, ensure_schema
            backup = backup_before_migration(self.path, c)
            from .prompt_chats import schema_errors as chat_schema_errors
            first_chat_migration=not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_chats'").fetchone()
            statement = ''
            for line in SCHEMA.splitlines(True):
                statement += line
                if sqlite3.complete_statement(statement):
                    c.execute(statement)
                    statement = ''
            ensure_schema(c)
            from .prompt_chats import migrate as migrate_chats
            warnings = migrate_chats(c)
            from .batches import migrate as migrate_batches
            migrate_batches(c)
            if first_chat_migration:
                c.execute('UPDATE prompt_codex SET updated_at=?',(now(),))
            for row in c.execute("SELECT * FROM prompt_codex").fetchall():
                self._sync(c, self._effective(c, row))
            if schema_errors(c):
                raise ValueError('registry schema integrity failed')
            if c.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or c.execute('PRAGMA foreign_key_check').fetchone():
                raise ValueError('database integrity failed')
        return {'schema':'prompt_codex', 'migrated':True, 'backup':str(backup) if backup else None, 'warnings':warnings}

    def _sync(self, c, row):
        stamp = now()
        for field,state in expected(row).items():
            c.execute('''INSERT INTO prompt_codex_pending_fields(prompt_id,field_name,responsible,state,created_at,resolved_at,resolution_reason)
              VALUES(?,?,?, ?,?,?,?) ON CONFLICT(prompt_id,field_name) DO UPDATE SET
              state=excluded.state,resolved_at=CASE WHEN state=excluded.state THEN resolved_at ELSE excluded.resolved_at END,
              resolution_reason=excluded.resolution_reason
              WHERE prompt_codex_pending_fields.state<>excluded.state
                OR prompt_codex_pending_fields.resolution_reason IS NOT excluded.resolution_reason''',
              (row['id'],field,'user' if field in ('chatgpt_source_url','codex_deeplink') else 'assistant',state,stamp,None if state=='pending' else stamp,'value persisted' if state=='resolved' else ('conditional field' if state=='not_applicable' else None)))

    def create(self, payload, *, batch=None, batch_review=None, batch_choice='singleton', expected_batch=None, batch_title=None, batch_description=None):
        if is_canonical_database(self.path):
            raise ValueError("Pn creation retired in MV2.2: use native Git/ChatGPT task identity")
        from .batches import check_review, installed, batch_id, Batches
        if batch_choice not in ('singleton','reuse','abort'):
            raise ValueError('batch_choice must be singleton, reuse or abort')
        if batch_choice=='abort':
            return {'aborted':True, 'allocated':False}
        if (batch_choice=='reuse') != (batch is not None):
            raise ValueError('reuse requires a batch; singleton must not specify one')
        if batch is None and (batch_title is not None or batch_description is not None or expected_batch is not None):
            raise ValueError('batch metadata requires reuse')
        batch_intent=json.dumps(dict(batch=batch,choice=batch_choice,title=batch_title,description=batch_description),sort_keys=True,ensure_ascii=False)
        data = dict(payload)
        description = data.pop('human_description', None)
        self._validate_description(description)
        required = ('request_key','project_id','title','prompt_body','is_goal','model','reasoning','megavault_mode')
        if set(data)-set(required)-set(FIELDS)-{'origin','prompt_kind'}:
            raise ValueError('unknown registration fields')
        for key in required:
            if key not in data or data[key] is None:
                raise ValueError('required '+key)
        if type(data['is_goal']) is not bool:
            raise ValueError('is_goal must be boolean')
        if type(data['project_id']) is not int or data['project_id']<=0:
            raise ValueError('project_id must be a positive integer')
        for key in ('request_key','title','prompt_body','model'):
            if not isinstance(data[key],str) or not data[key].strip():
                raise ValueError('required '+key)
        if len(data['request_key'])>180 or data['reasoning'] not in REASONINGS or data['megavault_mode'] not in MODES:
            raise ValueError('invalid registration metadata')
        data.setdefault('origin','chatgpt_web')
        data.setdefault('prompt_kind','initial')
        if data['origin'] not in ('chatgpt_web','codex') or data['prompt_kind'] not in ('initial','steer','followup'):
            raise ValueError('invalid origin or prompt_kind')
        if data['prompt_kind']=='steer' and data.get('parent_prompt_id') is None:
            raise ValueError('steer requires parent_prompt_id')
        for f in FIELDS:
            data.setdefault(f,None)
            if f!='parent_prompt_id': validate_link(f,data[f])
        if data['parent_prompt_id'] is not None: data['parent_prompt_id']=identifier(data['parent_prompt_id'])
        data['is_goal']=int(data['is_goal'])
        legacy_data={k:v for k,v in data.items() if k not in ('origin','prompt_kind')}
        legacy_hash=hashlib.sha256(json.dumps(legacy_data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
        data['registration_sha256']=hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
        data['prompt_sha256']=hashlib.sha256(data['prompt_body'].encode('utf-8')).hexdigest()
        with self.writer() as c:
            if not installed(c):
                raise ValueError('batch migration required: prompt migrate')
            if data['parent_prompt_id'] is not None:
                self._parent(c, None, data['project_id'], data['parent_prompt_id'])
            old=c.execute('SELECT * FROM prompt_codex WHERE request_key=?',(data['request_key'],)).fetchone()
            if old:
                # Optional metadata may have been filled since registration; required payload never changes.
                if old['registration_sha256']!=data['registration_sha256'] and not (data['origin']=='chatgpt_web' and data['prompt_kind']=='initial' and old['registration_sha256']==legacy_hash):
                    raise ValueError('request_key payload conflict')
                pid=old['id']
                creation=c.execute('SELECT choice_json FROM batch_prompt_creations WHERE prompt_id=?',(pid,)).fetchone()
                if (creation and creation[0]!=batch_intent) or (not creation and batch is not None):
                    raise ValueError('request_key batch choice conflict')
            else:
                if is_canonical_database(self.path) or batch_review is not None:
                    check_review(c,batch_review)
                if batch is not None:
                    Batches.expect(c,{batch:expected_batch})
                    if batch_title is not None or batch_description is not None:
                        from .batches import metadata
                        metadata(batch_title,batch_description)
                        c.execute('UPDATE batches SET title=?,description=? WHERE id=?',(batch_title,batch_description,batch_id(batch)))
                data.update(reserved_at=now(),updated_at=now())
                link=data['codex_deeplink']
                data['codex_deeplink']=None
                columns=','.join(data)
                pid=c.execute(f'INSERT INTO prompt_codex({columns}) VALUES({",".join("?" for _ in data)})',tuple(data.values())).lastrowid
                if batch is not None:
                    c.execute('UPDATE batch_members SET batch_id=? WHERE prompt_id=?',(batch_id(batch),pid))
                    c.execute('UPDATE batches SET updated_at=? WHERE id=?',(now(),batch_id(batch)))
                c.execute('INSERT INTO batch_prompt_creations VALUES(?,?)',(pid,batch_intent))
                if link is not None:
                    from .prompt_chats import bind
                    bind(c,pid,link)
                self._sync(c,self._effective(c,c.execute('SELECT * FROM prompt_codex WHERE id=?',(pid,)).fetchone()))
            self._set_description(c, pid, description, data['prompt_sha256'], data['origin'])
        result=self.show('P'+str(pid))
        if any(result[k]!=data[k] for k in required): raise ValueError('registration readback failed')
        return result

    def update(self, pid, changes):
        changes=dict(changes)
        pid=identifier(pid)
        if not changes or set(changes)-set(FIELDS)-{'status'}: raise ValueError('invalid update fields')
        for field,value in changes.items():
            if field in FIELDS and value is None: raise ValueError('cannot clear a recorded value')
            if field=='parent_prompt_id': changes[field]=identifier(value)
            elif field=='status':
                if value not in ('launched','cancelled'): raise ValueError('invalid registration status')
            else: validate_link(field,value)
        with self.writer() as c:
            row=c.execute('SELECT * FROM prompt_codex WHERE id=?',(pid,)).fetchone()
            if row is None: raise ValueError('unknown prompt')
            member=c.execute('SELECT batch_id FROM batch_members WHERE prompt_id=?',(pid,)).fetchone()
            if changes.get('status')=='cancelled':
                descendants=c.execute('''WITH RECURSIVE descendants(id) AS (
                    SELECT id FROM prompt_codex WHERE parent_prompt_id=?
                    UNION SELECT p.id FROM prompt_codex p JOIN descendants d ON p.parent_prompt_id=d.id
                ) SELECT p.id FROM prompt_codex p JOIN descendants d ON p.id=d.id
                  WHERE p.status<>'cancelled' ORDER BY p.id''',(pid,)).fetchall()
                if descendants:
                    raise ValueError('non-cancelled descendants: '+', '.join('P'+str(r[0]) for r in descendants))
            if 'parent_prompt_id' in changes:
                self._parent(c,pid,row['project_id'],changes['parent_prompt_id'])
            for field,value in changes.items():
                if field=='status':
                    if row['status']=='cancelled' and value!='cancelled': raise ValueError('cancelled registration')
                elif field!='codex_deeplink' and row[field] is not None and row[field]!=value: raise ValueError('refusing overwrite '+field)
            link=changes.pop('codex_deeplink',None)
            bound=False
            if link is not None:
                if row['status']=='cancelled': raise ValueError('cancelled registration')
                from .prompt_chats import bind
                bound=bind(c,pid,link)
            changes={k:v for k,v in changes.items() if row[k]!=v}
            if changes.get('status')=='launched' and row['launched_at'] is None: changes['launched_at']=now()
            if changes or bound:
                changes['updated_at']=now()
                c.execute('UPDATE prompt_codex SET '+','.join(k+'=?' for k in changes)+' WHERE id=?',(*changes.values(),pid))
                self._sync(c,self._effective(c,c.execute('SELECT * FROM prompt_codex WHERE id=?',(pid,)).fetchone()))
                if member and changes.get('status')=='cancelled':
                    c.execute('UPDATE batches SET updated_at=? WHERE id=?',(now(),member[0]))
        result=self.show('P'+str(pid))
        if any(result[k]!=v for k,v in changes.items()): raise ValueError('update readback failed')
        if link is not None:
            from .prompt_chats import chat_id
            if chat_id(link) not in result['chat_ids']: raise ValueError('binding readback failed')
        return result

    @staticmethod
    def _compensation_fingerprint(c, pid):
        row=dict(c.execute('SELECT * FROM prompt_codex WHERE id=?',(pid,)).fetchone())
        for key in ('status','updated_at'): row.pop(key)
        from .prompt_analysis import digest
        return digest(row)

    @staticmethod
    def _preserved_digest(c, pid):
        # All data, including sequence high-water and analysis history, except
        # the two compensated fields and their derived pending-field cache.
        data={}
        member=c.execute('SELECT batch_id FROM batch_members WHERE prompt_id=?',(pid,)).fetchone()
        singleton_batch=member[0] if member and c.execute('SELECT count(*) FROM batch_members WHERE batch_id=?',(member[0],)).fetchone()[0]==1 else None
        for (table,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            rows=[]
            for row in c.execute('SELECT * FROM "'+table.replace('"','""')+'"'):
                item=dict(row)
                # Compensation explicitly restores one derived singleton. All other
                # Batch records, receipts and memberships remain covered.
                if table=='batch_members' and item['prompt_id']==pid: continue
                if table=='batches' and item['id']==singleton_batch: continue
                if table=='sqlite_sequence' and item['name']=='batches': continue
                if table=='prompt_codex' and item['id']==pid:
                    item.pop('status'); item.pop('updated_at')
                if table=='prompt_codex_pending_fields' and item['prompt_id']==pid: continue
                rows.append(item)
            data[table]=sorted(rows,key=lambda item:json.dumps(item,sort_keys=True,default=str))
        from .prompt_analysis import digest
        return digest(data)

    @staticmethod
    def _write_receipt(path, receipt):
        temporary=path.with_name(path.name+'.tmp')
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as out:
            json.dump(receipt,out,sort_keys=True,ensure_ascii=False); out.write('\n')
            out.flush(); os.fsync(out.fileno())
        os.replace(temporary,path)
        fd=os.open(path.parent,os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def compensate_cancellation(self, pid, *, reason, expected_status,
                                expected_updated_at, fingerprint, receipt_path):
        from .prompt_analysis import safe_text
        reason=safe_text(reason).strip()
        if not reason: raise ValueError('compensation reason required')
        if len(reason)>1200: raise ValueError('compensation reason too long')
        if expected_status!='cancelled': raise ValueError('expected status must be cancelled')
        number=identifier(pid); receipt_path=Path(receipt_path)
        request=dict(prompt_id=pid,reason=reason,expected_status=expected_status,
                     expected_updated_at=expected_updated_at,fingerprint=fingerprint)
        with self.writer() as c:
            row=c.execute('SELECT * FROM prompt_codex WHERE id=?',(number,)).fetchone()
            if row is None: raise ValueError('unknown prompt')
            if self._compensation_fingerprint(c,number)!=fingerprint:
                raise ValueError('compensation fingerprint mismatch')
            receipt=json.loads(receipt_path.read_text()) if receipt_path.exists() else None
            if receipt and receipt['request']!=request: raise ValueError('compensation receipt conflict')
            if receipt and row['status']=='registered' and row['updated_at']==receipt['after_updated_at']:
                if not self._verify(c,row)['VALID']: raise ValueError('compensation retry verification failed')
                receipt['state']='committed'; self._write_receipt(receipt_path,receipt)
                return receipt
            if row['status']!=expected_status or row['updated_at']!=expected_updated_at:
                raise ValueError('compensation expected state mismatch')
            if row['launched_at'] is not None: raise ValueError('compensation requires never-launched registration')
            if not self._verify(c,row)['VALID']: raise ValueError('invalid registration')
            preserved=self._preserved_digest(c,number)
            if receipt and receipt['preserved_sha256']!=preserved: raise ValueError('compensation receipt stale')
            if not receipt:
                directory=Path.home()/'.local/state/megavault/prompt-backups'
                directory.mkdir(parents=True,exist_ok=True,mode=0o700)
                backup=directory/('compensation-'+pid+'-'+now().replace(':','')+'.sqlite')
                fd=os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(fd)
                with connection(f'file:{self.path}?mode=ro',uri=True) as source, connection(backup) as dest:
                    source.backup(dest)
                    if dest.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or dest.execute('PRAGMA foreign_key_check').fetchone():
                        raise ValueError('compensation backup integrity failed')
                    dest.row_factory=sqlite3.Row
                    if self._preserved_digest(dest,number)!=preserved: raise ValueError('compensation backup mismatch')
                receipt=dict(request=request,state='prepared',before_status=row['status'],
                             before_updated_at=row['updated_at'],after_status='registered',
                             after_updated_at=now(),backup=str(backup),preserved_sha256=preserved)
                self._write_receipt(receipt_path,receipt)
            c.execute("UPDATE prompt_codex SET status='registered',updated_at=? WHERE id=?",
                      (receipt['after_updated_at'],number))
            after=c.execute('SELECT * FROM prompt_codex WHERE id=?',(number,)).fetchone()
            self._sync(c,self._effective(c,after))
            if self._compensation_fingerprint(c,number)!=fingerprint or self._preserved_digest(c,number)!=preserved:
                raise ValueError('compensation immutable readback failed')
            if not self._verify(c,after)['VALID']: raise ValueError('compensation verification failed')
        receipt['state']='committed'; self._write_receipt(receipt_path,receipt)
        return receipt

    def show(self, pid):
        with connection(f'file:{self.path}?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row
            row=c.execute('SELECT * FROM prompt_codex WHERE id=?',(identifier(pid),)).fetchone()
            if row is None: raise ValueError('unknown prompt')
            row=self._effective(c,row)
            result=dict(row)
            result['administrative_fingerprint']=self._compensation_fingerprint(c,row['id'])
            result['legacy_analysis']={k:result.pop(k) for k in ('analizzato','analyzed_at','analysis_source_sha256') if k in result}
            result['prompt_id']=pid
            description=c.execute('SELECT * FROM prompt_codex_descriptions WHERE prompt_id=?',(row['id'],)).fetchone()
            result['human_description']=description['human_description'] if description else None
            result['description_metadata']=dict(description) if description else None
            from .batches import installed
            if installed(c):
                member=c.execute('SELECT batch_id FROM batch_members WHERE prompt_id=?',(row['id'],)).fetchone()
                result['batch_id']='B'+str(member[0]) if member else None
            result['verification']=self._verify(c,row)
            return result

    def _verify(self,c,row):
        row=self._effective(c,row)
        errors=schema_errors(c)
        from .batches import installed, schema_errors as batch_schema_errors, validate as validate_batches
        if installed(c):
            errors.extend(batch_schema_errors(c))
            try: validate_batches(c)
            except ValueError as exc: errors.append(str(exc))
        else:
            errors.append('batch migration required: prompt migrate')
        if c.execute('PRAGMA quick_check').fetchone()[0]!='ok': errors.append('sqlite_integrity')
        if hashlib.sha256(row['prompt_body'].encode()).hexdigest()!=row['prompt_sha256']: errors.append('prompt_sha256')
        for f in FIELDS:
            if f!='parent_prompt_id':
                try: validate_link(f,row[f])
                except ValueError: errors.append(f)
        try:
            if row['prompt_kind']=='steer' and row['parent_prompt_id'] is None: raise ValueError('missing parent')
            if row['parent_prompt_id'] is not None: self._parent(c,row['id'],row['project_id'],row['parent_prompt_id'],allow_cancelled=row['status']=='cancelled')
        except ValueError: errors.append('parent_prompt_id')
        actual={r['field_name']:dict(r) for r in c.execute('SELECT * FROM prompt_codex_pending_fields WHERE prompt_id=?',(row['id'],))}
        required=expected(row)
        pending=[]
        for f,state in required.items():
            responsible='user' if f in ('chatgpt_source_url','codex_deeplink') else 'assistant'
            if f not in actual or actual[f]['state']!=state or actual[f]['responsible']!=responsible: errors.append('pending_fields:'+f)
            if state=='pending': pending.append({'field_name':f,'responsible':responsible})
        if c.execute('PRAGMA foreign_key_check(prompt_codex)').fetchone() or c.execute('PRAGMA foreign_key_check(prompt_codex_pending_fields)').fetchone(): errors.append('foreign_keys')
        if 'analizzato' in row.keys():
            from .prompt_analysis import schema_errors as analysis_schema_errors
            errors.extend(analysis_schema_errors(c))
            from .prompt_chats import schema_errors as chat_schema_errors
            errors.extend(chat_schema_errors(c))
            for table in ('codex_chats','prompt_codex_chats','codex_chat_findings','codex_chat_analysis_history','codex_manual_steers','codex_manual_steer_history'):
                if c.execute(f'PRAGMA foreign_key_check({table})').fetchone(): errors.append('chat_foreign_keys')
            if c.execute('PRAGMA foreign_key_check(prompt_codex_findings)').fetchone(): errors.append('analysis_foreign_keys')
        description=c.execute('SELECT * FROM prompt_codex_descriptions WHERE prompt_id=?',(row['id'],)).fetchone()
        if description:
            if description['prompt_sha256']!=row['prompt_sha256'] or hashlib.sha256(description['human_description'].encode()).hexdigest()!=description['description_sha256']:
                errors.append('human_description_sha256')
            try: self._validate_description(description['human_description'])
            except ValueError: errors.append('human_description')
        if c.execute('PRAGMA foreign_key_check(prompt_codex_descriptions)').fetchone(): errors.append('description_foreign_keys')
        # These checks establish data consistency, never factual ownership of manually supplied links.
        return {'VALID':not errors,'COMPLETE':not errors and not pending,'PENDING':pending,'errors':errors,'factual_links_verified':False}

    @staticmethod
    def _validate_description(text):
        if not isinstance(text,str) or not 20 <= len(text.strip()) <= 1200 or text.strip().lower() in ('non disponibile','descrizione non disponibile'):
            raise ValueError('human_description required: 20..1200 characters, authored from the exact prompt body')
        if '\n' in text.strip() or '\r' in text.strip():
            raise ValueError('human_description must be one plain-language paragraph')

    def _set_description(self,c,pid,text,body_sha,source):
        self._validate_description(text)
        row=c.execute('SELECT prompt_sha256 FROM prompt_codex WHERE id=?',(pid,)).fetchone()
        if not row or row['prompt_sha256']!=body_sha:
            raise ValueError('description prompt hash mismatch')
        if source not in ('chatgpt_web','codex'):
            raise ValueError('invalid description source')
        text=text.strip()
        old=c.execute('SELECT * FROM prompt_codex_descriptions WHERE prompt_id=?',(pid,)).fetchone()
        if old:
            if old['human_description']!=text or old['prompt_sha256']!=body_sha or old['source']!=source:
                raise ValueError('description conflict: recorded text is immutable')
            return
        c.execute('INSERT INTO prompt_codex_descriptions VALUES(?,?,?,?,?,?)',
                  (pid,text,body_sha,hashlib.sha256(text.encode()).hexdigest(),source,now()))
        c.execute('UPDATE prompt_codex SET updated_at=? WHERE id=?',(now(),pid))
        from .batches import installed
        if installed(c):
            c.execute('UPDATE batches SET updated_at=? WHERE id=(SELECT batch_id FROM batch_members WHERE prompt_id=?)',(now(),pid))

    def describe(self,pid,text,body_sha,source='codex'):
        # Add missing historical metadata without changing registration identity.
        with self.writer() as c:
            self._set_description(c,identifier(pid),text,body_sha,source)
        result=self.show(pid)
        if not result['verification']['VALID'] or result['human_description']!=text.strip():
            raise ValueError('description readback failed')
        return result

    def _parent(self,c,pid,project,parent,allow_cancelled=False):
        seen={pid} if pid else set()
        while parent is not None:
            if parent in seen: raise ValueError('parent cycle')
            seen.add(parent)
            row=c.execute('SELECT project_id,parent_prompt_id,status FROM prompt_codex WHERE id=?',(parent,)).fetchone()
            if not row or row['project_id']!=project or (row['status']=='cancelled' and not allow_cancelled):
                raise ValueError('invalid parent project or status')
            parent=row['parent_prompt_id']

    def _effective(self,c,row):
        from .prompt_chats import chat_ids
        result=dict(row)
        ids=chat_ids(c,row['id'])
        result['chat_ids']=ids
        result['codex_deeplink']='codex://threads/'+ids[0] if len(ids)==1 else None
        return result

    def bind(self,pid,link):
        from .prompt_chats import bind
        with self.writer() as c:
            row=c.execute('SELECT * FROM prompt_codex WHERE id=?',(identifier(pid),)).fetchone()
            if not row or row['status']=='cancelled': raise ValueError('unknown or cancelled prompt')
            changed=bind(c,row['id'],link)
            if changed: c.execute('UPDATE prompt_codex SET updated_at=? WHERE id=?',(now(),row['id']))
            self._sync(c,self._effective(c,row))
        result=self.show(pid)
        from .prompt_chats import chat_id
        if chat_id(link) not in result['chat_ids'] or not result['verification']['VALID']:
            raise ValueError('binding readback failed')
        return result

    @staticmethod
    def _archive_sources(c, cid):
        from .codex_archive_refs import sources
        return sources(c, cid)

    def chat(self,value):
        from .prompt_chats import chat_id
        cid=chat_id(value)
        with connection(f'file:{self.path}?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row
            row=c.execute('SELECT * FROM codex_chats WHERE chat_id=?',(cid,)).fetchone()
            if not row: raise ValueError('unknown chat')
            steer_schema=bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_manual_steers'").fetchone())
            return {**dict(row),'codex_deeplink':'codex://threads/'+cid,
                    'prompt_ids':['P'+str(r[0]) for r in c.execute('SELECT prompt_id FROM prompt_codex_chats WHERE chat_id=? ORDER BY prompt_id',(cid,))],
                    'manual_steer_count':c.execute('SELECT count(*) FROM codex_manual_steers WHERE chat_id=?',(cid,)).fetchone()[0] if steer_schema else None,
                    'archive':self._archive_sources(c,cid)}

    def pending(self, responsible=None):
        with connection(f'file:{self.path}?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row
            rows=c.execute('''SELECT DISTINCT p.* FROM prompt_codex p LEFT JOIN prompt_codex_pending_fields f ON f.prompt_id=p.id
              WHERE (f.state='pending' OR p.chatgpt_source_url IS NULL OR (p.launched_at IS NOT NULL AND p.codex_deeplink IS NULL)) AND (? IS NULL OR f.responsible=?) ORDER BY p.id''',(responsible,responsible)).fetchall()
            result=[]
            for row in rows:
                verification=self._verify(c,row)
                if verification['PENDING'] or verification['errors']:
                    result.append({'prompt_id':'P'+str(row['id']),'title':row['title'],**verification})
            return result

def dispatch(args,db_path):
    if not args or args[0]!='prompt': return None
    parser=argparse.ArgumentParser(prog='megavault prompt')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('migrate')
    p=sub.add_parser('create')
    p.add_argument('--request-key',required=True); p.add_argument('--project-id',type=int,required=True)
    p.add_argument('--title',required=True); p.add_argument('--prompt-file',type=Path,required=True)
    p.add_argument('--description-file',type=Path,required=True)
    p.add_argument('--batch-review',required=True,help='review_sha256 from batch queue, after candidate review')
    p.add_argument('--batch-choice',choices=('singleton','reuse','abort'),required=True)
    p.add_argument('--batch'); p.add_argument('--expected-batch-updated-at')
    p.add_argument('--batch-title'); p.add_argument('--batch-description')
    p.add_argument('--goal',choices=('true','false'),required=True); p.add_argument('--model',required=True)
    p.add_argument('--reasoning',choices=REASONINGS,required=True); p.add_argument('--megavault-mode',choices=MODES,required=True)
    p.add_argument('--origin',choices=('chatgpt_web','codex'),default='chatgpt_web'); p.add_argument('--prompt-kind',choices=('initial','steer','followup'),default='initial'); p.add_argument('--parent-prompt-id')
    p=sub.add_parser('describe'); p.add_argument('prompt_id'); p.add_argument('--description-file',type=Path,required=True); p.add_argument('--prompt-sha256',required=True); p.add_argument('--source',choices=('chatgpt_web','codex'),default='codex')
    p=sub.add_parser('bind'); p.add_argument('prompt_id'); p.add_argument('chat_id')
    p=sub.add_parser('launch'); p.add_argument('prompt_id'); p.add_argument('--chat-id',required=True)
    p=sub.add_parser('chat'); p.add_argument('chat_id')
    p=sub.add_parser('archive-sync'); p.add_argument('--archive-index',type=Path)
    for command in ('show','verify','update'):
        p=sub.add_parser(command); p.add_argument('prompt_id')
        if command=='update':
            for f in FIELDS: p.add_argument('--'+f.replace('_','-'))
            p.add_argument('--status',choices=('launched','cancelled'))
    p=sub.add_parser('compensate-cancellation'); p.add_argument('prompt_id')
    p.add_argument('--reason',required=True); p.add_argument('--expected-status',choices=('cancelled',),required=True)
    p.add_argument('--expected-updated-at',required=True); p.add_argument('--fingerprint',required=True)
    p.add_argument('--receipt',type=Path,required=True)
    sub.add_parser('analysis-queue')
    sub.add_parser('analysis-backlog')
    p=sub.add_parser('analysis-export'); p.add_argument('chat_id',help='UUID, deep link, or Pn alias bound to exactly one chat')
    p=sub.add_parser('analysis-commit'); p.add_argument('chat_id',help='whole chat; never a Pn segment'); p.add_argument('--findings-file',type=Path,required=True)
    p=sub.add_parser('finding-resolution'); p.add_argument('finding_id',type=int); p.add_argument('--resolution-prompt-id',required=True)
    p=sub.add_parser('steer-refresh'); p.add_argument('chat_id',help='UUID, deep link, or Pn alias bound to exactly one chat')
    p=sub.add_parser('steer-show'); p.add_argument('chat_id'); p.add_argument('steer_number',type=int)
    p=sub.add_parser('pending'); p.add_argument('--responsible',choices=('user','assistant','integration'))
    ns=parser.parse_args(args[1:]); r=Registry(db_path)
    try:
        protocol_resolution=None
        if ns.command in ('create','launch'):
            from .prompt_protocol import resolve
            protocol_resolution=resolve()
        if ns.command.startswith('analysis-') or ns.command=='finding-resolution':
            from .prompt_analysis import Analysis
            a=Analysis(r)
            if ns.command=='analysis-queue': result=a.queue()
            elif ns.command=='analysis-backlog': result=a.backlog()
            elif ns.command=='analysis-export': result=a.export(ns.chat_id)
            elif ns.command=='analysis-commit': result=a.commit(ns.chat_id,json.loads(ns.findings_file.read_text()))
            else: result=a.link(ns.finding_id,ns.resolution_prompt_id)
        elif ns.command.startswith('steer-'):
            from .prompt_manual_steers import ManualSteers
            steers=ManualSteers(r)
            if ns.command=='steer-refresh': result=steers.refresh(ns.chat_id)
            else: result=steers.show(ns.chat_id,ns.steer_number)
        elif ns.command=='migrate': result=r.migrate()
        elif ns.command=='archive-sync':
            from .codex_archive_refs import sync
            with connection(f'file:{r.path}?mode=ro',uri=True) as c:
                ready=bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_chat_archive_refs'").fetchone())
            if not ready: r.migrate()
            result=sync(r,ns.archive_index)
        elif ns.command=='create':
            result=r.create(dict(request_key=ns.request_key,project_id=ns.project_id,title=ns.title,prompt_body=ns.prompt_file.read_bytes().decode('utf-8'),human_description=ns.description_file.read_text(encoding='utf-8').strip(),is_goal=ns.goal=='true',model=ns.model,reasoning=ns.reasoning,megavault_mode=ns.megavault_mode,origin=ns.origin,prompt_kind=ns.prompt_kind,parent_prompt_id=ns.parent_prompt_id),batch=ns.batch,batch_review=ns.batch_review,batch_choice=ns.batch_choice,expected_batch=ns.expected_batch_updated_at,batch_title=ns.batch_title,batch_description=ns.batch_description)
        elif ns.command=='describe': result=r.describe(ns.prompt_id,ns.description_file.read_text(encoding='utf-8'),ns.prompt_sha256,ns.source)
        elif ns.command=='bind': result=r.bind(ns.prompt_id,ns.chat_id)
        elif ns.command=='launch':
            current=r.show(ns.prompt_id)
            if not current['verification']['VALID']:
                raise ValueError('prompt verification failed before launch')
            result=r.update(ns.prompt_id,{'status':'launched','codex_deeplink':ns.chat_id if ns.chat_id.startswith('codex:') else 'codex://threads/'+ns.chat_id})
        elif ns.command=='chat': result=r.chat(ns.chat_id)
        elif ns.command=='update': result=r.update(ns.prompt_id,{f:getattr(ns,f) for f in (*FIELDS,'status') if getattr(ns,f) is not None})
        elif ns.command=='compensate-cancellation':
            result=r.compensate_cancellation(ns.prompt_id,reason=ns.reason,expected_status=ns.expected_status,expected_updated_at=ns.expected_updated_at,fingerprint=ns.fingerprint,receipt_path=ns.receipt)
        elif ns.command=='pending': result=r.pending(ns.responsible)
        else:
            result=r.show(ns.prompt_id)
            if ns.command=='verify': result=result['verification']
        if protocol_resolution is not None:
            result['protocol_resolution']=protocol_resolution
        if ns.command in ('create','update','bind','launch') and 'prompt_id' in result and is_canonical_database(db_path):
            from .prompt_transport import publish
            try:
                result['telegram']=publish(r,result['prompt_id'])
            except (RuntimeError,ValueError,OSError) as exc:
                result['telegram']={'state':'pending','error_class':type(exc).__name__}
        print(json.dumps(result,ensure_ascii=False,sort_keys=True))
        return 0 if not isinstance(result,dict) or result.get('VALID',result.get('verification',{}).get('VALID',True)) else 2
    except (ValueError,sqlite3.Error,OSError) as exc:
        print(json.dumps({'VALID':False,'error':str(exc)})); return 2
