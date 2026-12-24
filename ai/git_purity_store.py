"""Canonical Git observations. NULL means insufficient coverage, never clean.

Exemptions are explicit, scoped and expiring. Archived projects are not scanned.
Scans/history never advance versions; only verified integrated revision events do.
"""
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import sqlite3
import time

from .runtime_db import CANONICAL_LOCK, COMPATIBILITY_DB, is_canonical_database

CANONICAL = COMPATIBILITY_DB


class WriterBusy(TimeoutError):
    """The shared Git metadata writer lock could not be acquired in time."""


FLAGS = ('staged','unstaged','untracked','dirty','conflicts','dirty_worktrees',
         'local_missing','remote_missing','remote_invalid','local_side_branches',
         'remote_side_branches','unmerged','diverged','upstream_missing',
         'paths_missing','db_inconsistent','venv_noncompliant','unverifiable')
COLUMNS = {**{'git_'+f:'INTEGER CHECK(git_'+f+' IN (0,1))' for f in FLAGS},
           'purificato':'INTEGER CHECK(purificato IN (0,1))',
           'versione':'INTEGER NOT NULL DEFAULT 1 CHECK(versione>=1)',
           'git_version_source':"TEXT NOT NULL DEFAULT 'integrated_sha'",
           'git_checked_at':'TEXT','git_coverage':'TEXT','git_fingerprint':'TEXT'}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS git_observations (
 repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
 kind TEXT NOT NULL CHECK(kind IN ('repository','worktree','branch','cloud','historical')),
 observation_key TEXT NOT NULL, project_id INTEGER NOT NULL REFERENCES projects(project_id),
 host_id TEXT REFERENCES hosts(host_id), checked_at TEXT NOT NULL,
 source TEXT NOT NULL, verified INTEGER NOT NULL CHECK(verified IN (0,1)),
 sha TEXT, evidence_json TEXT NOT NULL, fingerprint TEXT NOT NULL,
 PRIMARY KEY(repository_id,kind,observation_key)
);
CREATE INDEX IF NOT EXISTS git_observations_project ON git_observations(project_id,checked_at);
CREATE TABLE IF NOT EXISTS git_exemptions (
 project_id INTEGER NOT NULL REFERENCES projects(project_id),
 repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
 check_name TEXT NOT NULL, observation_key TEXT NOT NULL DEFAULT '*',
 reason TEXT NOT NULL CHECK(length(trim(reason))>0), expires_at TEXT NOT NULL,
 PRIMARY KEY(project_id,repository_id,check_name,observation_key)
);
CREATE TABLE IF NOT EXISTS git_version_events (
 project_id INTEGER NOT NULL REFERENCES projects(project_id), sha TEXT NOT NULL,
 version INTEGER NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL,
 PRIMARY KEY(project_id,sha)
);
CREATE TABLE IF NOT EXISTS git_history (
 event_id TEXT PRIMARY KEY, timestamp_utc TEXT NOT NULL,
 project_id INTEGER REFERENCES projects(project_id),
 repository_id TEXT REFERENCES repositories(repository_id), host_id TEXT REFERENCES hosts(host_id),
 worktree TEXT, actor TEXT NOT NULL, session TEXT, prompt_id INTEGER REFERENCES prompt_codex(id),
 command_json TEXT NOT NULL, duration REAL, exit_code INTEGER,
 initial_head TEXT, final_head TEXT, initial_branch TEXT, final_branch TEXT,
 correlated_sha TEXT, pr_url TEXT, run_url TEXT, origin TEXT NOT NULL,
 coverage TEXT NOT NULL
, event_count INTEGER NOT NULL DEFAULT 1 CHECK(event_count>=1), total_duration REAL,
 last_timestamp_utc TEXT, trace_session_first TEXT, trace_session_last TEXT,
 trace_session_count INTEGER NOT NULL DEFAULT 0 CHECK(trace_session_count>=0));
CREATE INDEX IF NOT EXISTS git_history_project ON git_history(project_id,timestamp_utc);
CREATE TRIGGER IF NOT EXISTS git_history_no_update BEFORE UPDATE ON git_history
 BEGIN SELECT RAISE(ABORT,'Git history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS git_history_no_delete BEFORE DELETE ON git_history
 BEGIN SELECT RAISE(ABORT,'Git history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS git_repository_invalidate AFTER UPDATE ON repositories
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL,git_fingerprint=NULL WHERE project_id IN (OLD.project_id,NEW.project_id); END;
CREATE TRIGGER IF NOT EXISTS git_exemption_invalidate_insert AFTER INSERT ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id=NEW.project_id; END;
CREATE TRIGGER IF NOT EXISTS git_exemption_invalidate_delete AFTER DELETE ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id=OLD.project_id; END;
CREATE TRIGGER IF NOT EXISTS git_exemption_invalidate_update AFTER UPDATE ON git_exemptions
 BEGIN UPDATE projects SET purificato=NULL,git_checked_at=NULL WHERE project_id IN (OLD.project_id,NEW.project_id); END;
'''

def utc():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

class ClosingConnection(sqlite3.Connection):
    def __exit__(self, *args):
        try:return super().__exit__(*args)
        finally:self.close()

def connect(path, readonly=False):
    c=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode='+('ro' if readonly else 'rw'),uri=True,timeout=5,factory=ClosingConnection)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c

@contextmanager
def writer(path, timeout=10):
    path=Path(path).resolve()
    root=Path.home()/'.local/state/megavault'
    lockpath=CANONICAL_LOCK if is_canonical_database(path) else root/'prompt-locks'/(hashlib.sha256(str(path).encode()).hexdigest()+'.lock')
    lockpath.parent.mkdir(parents=True,exist_ok=True)
    with lockpath.open('a+') as lock:
        deadline=time.monotonic()+timeout
        while True:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=deadline: raise WriterBusy('canonical writer busy')
                time.sleep(.05)
        c=connect(path)
        try:
            c.execute('BEGIN IMMEDIATE')
            yield c
            c.commit()
        finally:
            c.close()

def schema_errors(c):
    errors=[]
    sql=c.execute("SELECT sql FROM sqlite_master WHERE name='projects'").fetchone()
    normalize=lambda x: ' '.join(x.replace('IF NOT EXISTS ','').lower().split()).rstrip(';')
    table=normalize(sql[0]) if sql else ''
    for name,definition in COLUMNS.items():
        if normalize(name+' '+definition) not in table:errors.append('column:'+name)
    statement=''
    import re
    for line in SCHEMA.splitlines(True):
        statement+=line
        if sqlite3.complete_statement(statement):
            name=re.search(r'CREATE (?:TABLE|INDEX|TRIGGER) IF NOT EXISTS (\w+)',statement)[1]
            existing=c.execute('SELECT sql FROM sqlite_master WHERE name=?',(name,)).fetchone()
            if not existing or normalize(existing[0])!=normalize(statement):errors.append('schema:'+name)
            statement=''
    return errors

def schema_ready(c):
    return not schema_errors(c)

def inventory_identity(row):
    return digest({k:row.get(k) for k in ('repository_id','project_id','host_id','location','kind','worktree_path','remote_url','repository_kind','canonical')})

def migrate(path):
    with writer(path) as c:
        if schema_ready(c): return {'migrated':False,'backup':None}
        root=Path.home()/'.local/state/megavault/git-purity-backups'
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        backup=root/(digest(str(Path(path).resolve()))[:16]+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')+'.sqlite')
        fd=os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
        source=connect(path,True); dest=sqlite3.connect(backup)
        try:
            source.backup(dest)
            if dest.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or dest.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('backup verification failed')
        finally:
            source.close();dest.close()
        before=[tuple(r) for r in c.execute('SELECT * FROM prompt_codex')]
        sequence=c.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone()
        cols={r[1] for r in c.execute('PRAGMA table_info(projects)')}
        for key,definition in COLUMNS.items():
            if key not in cols:c.execute('ALTER TABLE projects ADD COLUMN '+key+' '+definition)
        history_columns={
            'event_count':'INTEGER NOT NULL DEFAULT 1 CHECK(event_count>=1)',
            'total_duration':'REAL','last_timestamp_utc':'TEXT','trace_session_first':'TEXT',
            'trace_session_last':'TEXT','trace_session_count':'INTEGER NOT NULL DEFAULT 0 CHECK(trace_session_count>=0)'}
        history={r[1] for r in c.execute('PRAGMA table_info(git_history)')}
        if history:
            for key,definition in history_columns.items():
                if key not in history:c.execute('ALTER TABLE git_history ADD COLUMN '+key+' '+definition)
        statement=''
        for line in SCHEMA.splitlines(True):
            statement+=line
            if sqlite3.complete_statement(statement):c.execute(statement);statement=''
        if before!=[tuple(r) for r in c.execute('SELECT * FROM prompt_codex')] or sequence!=c.execute("SELECT seq FROM sqlite_sequence WHERE name='prompt_codex'").fetchone():raise ValueError('Pn regression')
        if schema_errors(c):raise ValueError('Git schema mismatch: '+','.join(schema_errors(c)))
        if c.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or c.execute('PRAGMA foreign_key_check').fetchone():raise ValueError('migration integrity failed')
    with connect(path,True) as c:
        if not schema_ready(c):raise ValueError('migration readback failed')
    return {'migrated':True,'backup':str(backup)}

def resolve(c, name=None, project_id=None, all_projects=False):
    if all_projects:return [dict(r) for r in c.execute('SELECT * FROM projects WHERE archived=0 ORDER BY project_id')]
    if project_id is not None:
        rows=c.execute('SELECT * FROM projects WHERE project_id=?',(project_id,)).fetchall()
    else:
        rows=c.execute('''SELECT DISTINCT p.* FROM projects p LEFT JOIN project_aliases a USING(project_id)
            WHERE p.slug=? OR p.name=? OR a.alias=?''',(name,name,name)).fetchall()
    if len(rows)!=1:raise ValueError('unresolved or ambiguous project: '+str(name or project_id))
    return [dict(rows[0])]

def aggregate(observations, exemptions=()):
    flags={f:[] for f in FLAGS}; unknown=False
    for o in observations:
        for f,value in o['flags'].items():
            exempt=any(e['repository_id']==o['repository_id'] and e['check_name']==f and e['observation_key'] in ('*',o['key']) and e['expires_at']>utc() for e in exemptions)
            flags[f].append(0 if exempt else value)
        unknown |= not o['verified']
    values={f:(1 if 1 in v else None if not v or None in v else 0) for f,v in flags.items()}
    violations=any(values[f]==1 for f in FLAGS if f!='unverifiable')
    for o in observations:
        policy=o.get('evidence',{}).get('purification') if o['kind']=='repository' else None
        if policy:
            violations |= policy.get('status') in ('BLOCKED','PARTIAL')
            unknown |= policy.get('status') not in ('PASS','BLOCKED','PARTIAL')
    purity=0 if violations else None if unknown or any(v is None for v in values.values()) else 1
    return values,purity

def _record_verified_tips(conn, project_id, observations):
    """Project the verified default ref into the existing repository index.

    The index describes published history. A task tip or an ahead local HEAD
    cannot stand in for the provider's default branch. This is not a release.
    """
    from .project_scope import active_status, github_remote_name

    project = dict(conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone())
    if (project.get("archived") != 0 or project.get("maintenance_status") != "maintained"
            or not active_status(project.get("status"))):
        return
    for obs in observations:
        if obs["kind"] != "repository" or not obs["verified"] or not obs.get("inventory_fingerprint"):
            continue
        evidence, flags = obs["evidence"], obs["flags"]
        branch, sha = evidence.get("default_branch"), obs.get("sha")
        if (evidence.get("retired") or evidence.get("ancestry_verified") is not True
                or not isinstance(branch, str) or not branch.strip() or not isinstance(sha, str)
                or not re.fullmatch("[0-9a-f]{40}", sha)
                or evidence.get("remote_head") != sha or flags.get("db_inconsistent") != 0
                or any(flags.get(key) != 0 for key in ("unverifiable", "remote_missing", "remote_invalid"))):
            continue
        record = conn.execute("SELECT * FROM repositories WHERE repository_id=? AND project_id=?",
                              (obs["repository_id"], project_id)).fetchone()
        if record is None:
            continue
        row = dict(record)
        identity = github_remote_name(row.get("remote_url") or "")
        if (not identity or not isinstance(evidence.get("identity"), str)
                or identity.lower() != evidence["identity"].lower()
                or "head" not in row or "branch" not in row
                or (row["branch"], row["head"]) == (branch, sha)):
            continue
        if obs["source"] == "fedora:git+github-api":
            heads = evidence.get("heads")
            if (row["repository_kind"] != "local_worktree" or row["worktree_path"] != obs["key"]
                    or not isinstance(heads, dict) or heads.get(branch) != sha):
                continue
        elif obs["source"] == "remote:git+github-api":
            deployed = evidence.get("remote_git", {})
            if (not isinstance(deployed, dict) or row.get("runtime_path") != obs["key"]
                    or deployed.get("head") != sha
                    or not row.get("runtime_path") or not deployed.get("branch")
                    or deployed.get("upstream") != "refs/remotes/origin/" + branch):
                continue
        else:
            continue
        conn.execute("UPDATE repositories SET branch=?,head=? WHERE repository_id=? AND project_id=?",
                     (branch, sha, obs["repository_id"], project_id))


def save_observations(path, projects, observations, *, lock_timeout=10):
    result=[]
    with writer(path, timeout=lock_timeout) as c:
        if not schema_ready(c):raise ValueError('run git-purity migrate first')
        for o in observations:
            row=c.execute('SELECT * FROM repositories WHERE repository_id=?',(o['repository_id'],)).fetchone()
            if row is None or (o.get('inventory_fingerprint') and inventory_identity(dict(row))!=o['inventory_fingerprint']):raise ValueError('repository identity changed during scan; result discarded')
        for p in projects:
            pid=p['project_id']; obs=[o for o in observations if o['project_id']==pid]
            ex=[dict(r) for r in c.execute('SELECT * FROM git_exemptions WHERE project_id=?',(pid,))]
            # A long global scan may finish after a newer project cleanup.
            # Keep its newer complete observation, even if this batch arrives last.
            incoming=min((o['checked_at'] for o in obs if o['kind'] not in ('cloud','historical')),default=None)
            saved=c.execute("SELECT MIN(checked_at) FROM git_observations WHERE project_id=? AND kind NOT IN ('cloud','historical')",(pid,)).fetchone()[0]
            if incoming and saved and datetime.fromisoformat(incoming)<datetime.fromisoformat(saved):
                current=c.execute('SELECT purificato,git_fingerprint FROM projects WHERE project_id=?',(pid,)).fetchone()
                result.append({'project_id':pid,'changed':False,'purificato':current['purificato'],
                               'fingerprint':current['git_fingerprint'],'skipped':'newer_observation_already_saved'})
                continue
            flags,purity=aggregate(obs,ex)
            fp=digest({'observations':[{k:v for k,v in o.items() if k!='checked_at'} for o in obs if o['kind']!='cloud'],'flags':flags,'purity':purity})
            previous=c.execute('SELECT git_fingerprint,git_checked_at FROM projects WHERE project_id=?',(pid,)).fetchone()
            old=previous['git_fingerprint']
            # Repository writes invalidate purity. Update the index only after
            # the stale-scan check and before recording purity in this transaction.
            _record_verified_tips(c, pid, obs)
            # Every successful observation refreshes its receipt timestamp even
            # when the Git facts are unchanged. Fingerprint/version stay stable.
            c.execute('DELETE FROM git_observations WHERE project_id=? AND kind<>\'historical\'',(pid,))
            for o in obs:
                c.execute('INSERT INTO git_observations VALUES(?,?,?,?,?,?,?,?,?,?,?)',(o['repository_id'],o['kind'],o['key'],pid,o['host_id'],o['checked_at'],o['source'],int(o['verified']),o.get('sha'),json.dumps(o['evidence'],sort_keys=True),digest(o['evidence'])))
            stamp=min((o['checked_at'] for o in obs),default=utc())
            assignments=','.join('git_'+f+'=?' for f in FLAGS)
            c.execute('UPDATE projects SET '+assignments+',purificato=?,git_checked_at=?,git_coverage=?,git_fingerprint=? WHERE project_id=?',(*flags.values(),purity,stamp,json.dumps({'complete':purity is not None and not any(v is None for v in flags.values()),'observations':len(obs),'null_semantics':'not verified or no applicable evidence; exemption required for intentional exceptions'}),fp,pid))
            result.append({'project_id':pid,'changed':old!=fp,'purificato':purity,'fingerprint':fp})
    return result

def version_event(path,pid,sha,source,external_version=None,adopt_nv=False,*,legacy_verified=False):
    if len(sha)!=40 or any(x not in '0123456789abcdef' for x in sha):raise ValueError('invalid integrated SHA')
    with writer(path) as c:
        p=c.execute('SELECT versione,git_version_source FROM projects WHERE project_id=?',(pid,)).fetchone()
        if p is None:raise ValueError('unknown project')
        nv_source=p['git_version_source']=='NV.txt' or adopt_nv
        if adopt_nv and p['git_version_source'] not in ('integrated_sha','NV.txt') and not (p['git_version_source']=='version.txt' and legacy_verified and external_version==p['versione']):
            raise ValueError('legacy application migration requires consumer verification')
        if nv_source:
            if type(external_version) is not int or external_version<1:
                raise ValueError('published NV required')
        old=c.execute('SELECT version FROM git_version_events WHERE project_id=? AND sha=?',(pid,sha)).fetchone()
        if old:
            if nv_source and old[0]!=external_version:raise ValueError('SHA/NV receipt conflict')
            if adopt_nv and p['git_version_source']!='NV.txt':
                if external_version!=p['versione']:raise ValueError('adoption receipt is stale')
                c.execute("UPDATE projects SET git_version_source='NV.txt' WHERE project_id=?",(pid,))
            return old[0]
        if nv_source:
            if external_version<p['versione']:raise ValueError('NV regression')
            if external_version>p['versione']+1:raise ValueError('NV release must advance once')
            # Ordinary commits are not release receipts. Avoid recursive DB/Git
            # snapshots and purity invalidation when the published NV is unchanged.
            if p['git_version_source']=='NV.txt' and external_version==p['versione']:
                return external_version
            new=external_version
        elif p['git_version_source']=='version.txt':
            if external_version is None:raise ValueError('application NV required; generic bump forbidden')
            if external_version<p['versione']:raise ValueError('application version regression')
            new=external_version
        elif p['git_version_source']=='integrated_sha':new=p['versione']+1
        else:raise ValueError('unsupported version source')
        c.execute('INSERT INTO git_version_events VALUES(?,?,?,?,?)',(pid,sha,new,source,utc()))
        c.execute('UPDATE projects SET versione=?,purificato=NULL,git_checked_at=NULL WHERE project_id=?',(new,pid))
        if adopt_nv:c.execute("UPDATE projects SET git_version_source='NV.txt' WHERE project_id=?",(pid,))
    return new
