"""Canonical thread identity and additive Pn/chat binding migration."""
import re
import sqlite3
from uuid import UUID
from .prompt_codex import now

COLUMNS = {
    'origin': "TEXT NOT NULL DEFAULT 'chatgpt_web' CHECK(origin IN ('chatgpt_web','codex'))",
    'prompt_kind': "TEXT NOT NULL DEFAULT 'initial' CHECK(prompt_kind IN ('initial','steer','followup'))",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS codex_chats (
 chat_id TEXT PRIMARY KEY CHECK(length(chat_id)=36 AND chat_id=lower(chat_id) AND substr(chat_id,9,1)='-' AND substr(chat_id,14,1)='-' AND substr(chat_id,19,1)='-' AND substr(chat_id,24,1)='-' AND length(replace(chat_id,'-',''))=32 AND replace(chat_id,'-','') NOT GLOB '*[^0-9a-f]*'),
 analizzato INTEGER NOT NULL DEFAULT 0 CHECK(analizzato IN (0,1)),
 analyzed_at TEXT, analysis_source_sha256 TEXT,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 CHECK((analizzato=0 AND analyzed_at IS NULL AND analysis_source_sha256 IS NULL) OR
 (analizzato=1 AND analyzed_at IS NOT NULL AND length(analysis_source_sha256)=64))
);
CREATE TABLE IF NOT EXISTS prompt_codex_chats (
 prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 bound_at TEXT NOT NULL,
 PRIMARY KEY(prompt_id,chat_id)
);
CREATE INDEX IF NOT EXISTS prompt_codex_chats_chat ON prompt_codex_chats(chat_id,prompt_id);
CREATE TABLE IF NOT EXISTS codex_chat_archive_refs (
 archive_id TEXT PRIMARY KEY NOT NULL,
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 discovered_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS codex_chat_archive_refs_chat ON codex_chat_archive_refs(chat_id,archive_id);
CREATE TRIGGER IF NOT EXISTS codex_chat_archive_refs_no_update BEFORE UPDATE ON codex_chat_archive_refs
 BEGIN SELECT RAISE(ABORT,'archive locator binding is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_chat_archive_refs_no_delete BEFORE DELETE ON codex_chat_archive_refs
 BEGIN SELECT RAISE(ABORT,'archive locator binding is permanent'); END;
CREATE TRIGGER IF NOT EXISTS prompt_chat_metadata_immutable BEFORE UPDATE OF origin,prompt_kind ON prompt_codex
 BEGIN SELECT RAISE(ABORT,'registration is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_chats_no_delete BEFORE DELETE ON codex_chats
 BEGIN SELECT RAISE(ABORT,'chat identity is permanent'); END;
CREATE TRIGGER IF NOT EXISTS codex_chats_identity BEFORE UPDATE OF chat_id ON codex_chats
 BEGIN SELECT RAISE(ABORT,'chat identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS prompt_codex_chats_no_delete BEFORE DELETE ON prompt_codex_chats
 BEGIN SELECT RAISE(ABORT,'chat binding is permanent'); END;
CREATE TRIGGER IF NOT EXISTS prompt_codex_chats_no_update BEFORE UPDATE ON prompt_codex_chats
 BEGIN SELECT RAISE(ABORT,'chat binding is immutable'); END;
CREATE TABLE IF NOT EXISTS codex_chat_analysis_history (
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 source_sha256 TEXT NOT NULL, analyzed_at TEXT NOT NULL, findings_json TEXT NOT NULL,
 PRIMARY KEY(chat_id,source_sha256)
);
CREATE TABLE IF NOT EXISTS codex_manual_steers (
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 steer_number INTEGER NOT NULL CHECK(steer_number>0),
 message_ref TEXT NOT NULL,
 turn_id TEXT,
 message_timestamp TEXT NOT NULL,
 text TEXT NOT NULL CHECK(length(text)>0),
 text_sha256 TEXT NOT NULL CHECK(length(text_sha256)=64 AND text_sha256 NOT GLOB '*[^0-9a-f]*'),
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64 AND source_sha256 NOT GLOB '*[^0-9a-f]*'),
 discovered_at TEXT NOT NULL,
 PRIMARY KEY(chat_id,steer_number),
 UNIQUE(chat_id,message_ref)
);
CREATE TABLE IF NOT EXISTS codex_manual_steer_history (
 observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
 chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id),
 steer_number INTEGER NOT NULL CHECK(steer_number>0),
 message_ref TEXT NOT NULL,
 turn_id TEXT,
 message_timestamp TEXT NOT NULL,
 text TEXT NOT NULL CHECK(length(text)>0),
 text_sha256 TEXT NOT NULL CHECK(length(text_sha256)=64 AND text_sha256 NOT GLOB '*[^0-9a-f]*'),
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64 AND source_sha256 NOT GLOB '*[^0-9a-f]*'),
 observation_status TEXT NOT NULL CHECK(observation_status IN ('canonical','duplicate','conflict')),
 observed_at TEXT NOT NULL,
 UNIQUE(chat_id,steer_number,message_ref,text_sha256)
);
CREATE INDEX IF NOT EXISTS codex_manual_steer_history_lookup
 ON codex_manual_steer_history(chat_id,steer_number,observation_id);
CREATE TRIGGER IF NOT EXISTS codex_manual_steers_no_update BEFORE UPDATE ON codex_manual_steers
 BEGIN SELECT RAISE(ABORT,'manual steer is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_manual_steers_no_delete BEFORE DELETE ON codex_manual_steers
 BEGIN SELECT RAISE(ABORT,'manual steer is permanent'); END;
CREATE TRIGGER IF NOT EXISTS codex_manual_steer_history_no_update BEFORE UPDATE ON codex_manual_steer_history
 BEGIN SELECT RAISE(ABORT,'manual steer history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_manual_steer_history_no_delete BEFORE DELETE ON codex_manual_steer_history
 BEGIN SELECT RAISE(ABORT,'manual steer history is permanent'); END;
"""


def chat_id(value):
    raw=str(value).removeprefix('codex://threads/')
    if not re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',raw):
        raise ValueError('chat_id must be a UUID or codex://threads/<UUID>')
    return str(UUID(raw))


def statements(sql):
    statement=''
    for line in sql.splitlines(True):
        statement+=line
        if sqlite3.complete_statement(statement):
            yield statement
            statement=''


def full_schema():
    from .prompt_analysis import SCHEMA as legacy
    findings=legacy[:legacy.index('CREATE INDEX')]
    findings=findings.replace('prompt_codex_findings','codex_chat_findings').replace('source_prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id)', 'chat_id TEXT NOT NULL REFERENCES codex_chats(chat_id)').replace('UNIQUE(source_prompt_id,finding_key),','UNIQUE(chat_id,finding_key)').replace(' CHECK(resolution_prompt_id IS NULL OR resolution_prompt_id<>source_prompt_id)\n','')
    immutable="""
CREATE TRIGGER IF NOT EXISTS codex_chat_findings_identity BEFORE UPDATE OF finding_id,chat_id,finding_key,created_at ON codex_chat_findings
 BEGIN SELECT RAISE(ABORT,'finding identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_chat_findings_no_delete BEFORE DELETE ON codex_chat_findings
 BEGIN SELECT RAISE(ABORT,'finding history is permanent'); END;
CREATE TRIGGER IF NOT EXISTS codex_chat_history_no_update BEFORE UPDATE ON codex_chat_analysis_history
 BEGIN SELECT RAISE(ABORT,'analysis history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS codex_chat_history_no_delete BEFORE DELETE ON codex_chat_analysis_history
 BEGIN SELECT RAISE(ABORT,'analysis history is permanent'); END;
"""
    findings=findings.replace(' created_at TEXT NOT NULL, updated_at TEXT NOT NULL,', " retained_disposition TEXT CHECK(retained_disposition IS NULL OR retained_disposition IN ('open','acknowledged','resolved','dismissed')),\n created_at TEXT NOT NULL, updated_at TEXT NOT NULL,")
    return SCHEMA+findings+immutable+"CREATE INDEX IF NOT EXISTS codex_chat_findings_chat ON codex_chat_findings(chat_id,disposition);\n"


def schema_errors(c):
    normalize=lambda s: re.sub(r'\s+',' ',s.replace('IF NOT EXISTS ','')).strip().rstrip(';').lower()
    errors=[]
    columns={r[1] for r in c.execute('PRAGMA table_info(prompt_codex)')}
    if not set(COLUMNS)<=columns: errors.append('chat registration columns missing')
    for sql in statements(full_schema()):
        name=re.search(r'CREATE (?:TABLE|INDEX|TRIGGER) IF NOT EXISTS (\w+)',sql)[1]
        actual=c.execute('SELECT sql FROM sqlite_master WHERE name=?',(name,)).fetchone()
        if not actual or normalize(actual[0])!=normalize(sql): errors.append('schema:'+name)
    return errors


def chat_ids(c,pid):
    return [r[0] for r in c.execute('SELECT chat_id FROM prompt_codex_chats WHERE prompt_id=? ORDER BY chat_id',(pid,))]


def bind(c,pid,value):
    cid=chat_id(value); stamp=now()
    c.execute('INSERT OR IGNORE INTO codex_chats(chat_id,created_at,updated_at) VALUES(?,?,?)',(cid,stamp,stamp))
    return c.execute('INSERT OR IGNORE INTO prompt_codex_chats VALUES(?,?,?)',(pid,cid,stamp)).rowcount


def migrate(c):
    first=not c.execute("SELECT 1 FROM sqlite_master WHERE name='codex_chats'").fetchone()
    columns={r[1] for r in c.execute('PRAGMA table_info(prompt_codex)')}
    for name,definition in COLUMNS.items():
        if name not in columns: c.execute(f'ALTER TABLE prompt_codex ADD COLUMN {name} {definition}')
    for sql in statements(full_schema()): c.execute(sql)
    warnings=[]
    if first:
        for row in c.execute('SELECT id,codex_deeplink FROM prompt_codex WHERE codex_deeplink IS NOT NULL').fetchall():
            try: bind(c,row['id'],row['codex_deeplink'])
            except ValueError: warnings.append({'prompt_id':'P'+str(row['id']),'reason':'invalid historical chat link; retained without invented binding'})
        for row in c.execute('SELECT * FROM prompt_codex_findings ORDER BY finding_id').fetchall():
            ids=chat_ids(c,row['source_prompt_id'])
            if len(ids)!=1:
                warnings.append({'finding_id':row['finding_id'],'reason':'historical finding retained; chat association ambiguous'})
                continue
            cid=ids[0]; data=dict(row); data.pop('source_prompt_id'); data['chat_id']=cid
            if c.execute('SELECT 1 FROM codex_chat_findings WHERE chat_id=? AND finding_key=?',(cid,data['finding_key'])).fetchone():
                warnings.append({'finding_id':data['finding_id'],'reason':'historical key collision; retained in legacy evidence only'})
                continue
            c.execute(f'INSERT INTO codex_chat_findings({",".join(data)}) VALUES({",".join("?" for _ in data)})',tuple(data.values()))
        # Old per-Pn hashes and flags remain archived; no chat is marked analysed.
    errors=schema_errors(c)
    if errors: raise ValueError('; '.join(errors))
    return warnings
