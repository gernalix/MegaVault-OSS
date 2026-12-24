"""Bounded GitHub observations, never a check publisher or execution owner.

Pending means an active queue OR a latest failed control requiring recovery review.
Raw GitHub status/conclusion remain separate. Read views expire even with host off.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from .git_purity_store import writer, connect
from . import git_writer_owner

TTL = 86400
FAILURES = {'failure', 'timed_out', 'action_required', 'startup_failure'}
ACTIVE = {'queued', 'waiting', 'pending', 'requested', 'in_progress'}
SCHEMA = """
CREATE TABLE IF NOT EXISTS git_actions_repositories(
 repo_id INTEGER PRIMARY KEY, repo TEXT NOT NULL UNIQUE,
 project_id INTEGER REFERENCES projects(project_id) ON UPDATE CASCADE ON DELETE SET NULL,
 url TEXT NOT NULL, archived INTEGER NOT NULL CHECK(archived IN (0,1)),
 private INTEGER NOT NULL CHECK(private IN (0,1)),
 observed_at TEXT NOT NULL, coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')),
 summary TEXT NOT NULL CHECK(summary IN ('none','pending','running','unknown')),
 metadata_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS git_actions_repository_links(
 repo_id INTEGER NOT NULL REFERENCES git_actions_repositories(repo_id) ON DELETE CASCADE,
 repository_id TEXT NOT NULL REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
 PRIMARY KEY(repo_id,repository_id));
CREATE TABLE IF NOT EXISTS git_actions(
 repo_id INTEGER NOT NULL REFERENCES git_actions_repositories(repo_id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('workflow','run','job','check','commit_status')),
 github_id INTEGER NOT NULL, name TEXT NOT NULL, status TEXT, conclusion TEXT,
 url TEXT NOT NULL, head_sha TEXT, parent_kind TEXT, parent_id INTEGER,
 recovery_required INTEGER NOT NULL CHECK(recovery_required IN (0,1)),
 credit_blocked INTEGER NOT NULL CHECK(credit_blocked IN (0,1)),
 cause TEXT NOT NULL, evidence_url TEXT, observed_at TEXT NOT NULL, details_json TEXT NOT NULL,
 PRIMARY KEY(repo_id,kind,github_id),
 FOREIGN KEY(repo_id,parent_kind,parent_id) REFERENCES git_actions(repo_id,kind,github_id)
   ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
 CHECK((parent_kind IS NULL)=(parent_id IS NULL)),
 CHECK(credit_blocked=0 OR evidence_url IS NOT NULL));
CREATE TABLE IF NOT EXISTS git_actions_prs(
 repo_id INTEGER NOT NULL REFERENCES git_actions_repositories(repo_id) ON DELETE CASCADE,
 pr_id INTEGER NOT NULL, number INTEGER NOT NULL, url TEXT NOT NULL, head_sha TEXT NOT NULL,
 draft INTEGER NOT NULL CHECK(draft IN (0,1)), observed_at TEXT NOT NULL,
 PRIMARY KEY(repo_id,pr_id), UNIQUE(repo_id,number));
CREATE TABLE IF NOT EXISTS git_actions_pr_checks(
 repo_id INTEGER NOT NULL, pr_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind='check'), check_id INTEGER NOT NULL,
 PRIMARY KEY(repo_id,pr_id,check_id),
 FOREIGN KEY(repo_id,pr_id) REFERENCES git_actions_prs(repo_id,pr_id) ON DELETE CASCADE,
 FOREIGN KEY(repo_id,kind,check_id) REFERENCES git_actions(repo_id,kind,github_id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS git_actions_local_results(
 evidence_key TEXT PRIMARY KEY, repo_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind='check'), check_id INTEGER NOT NULL,
 prompt_id INTEGER NOT NULL, chat_id TEXT NOT NULL,
 repository_id TEXT REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE SET NULL,
 host_id TEXT REFERENCES hosts(host_id) ON UPDATE CASCADE ON DELETE SET NULL,
 command_run_id INTEGER REFERENCES command_runs(run_id) ON DELETE SET NULL,
 head_sha TEXT NOT NULL, result TEXT NOT NULL CHECK(result IN ('PASS_LOCAL','FAIL_LOCAL','BLOCKED')),
 observed_at TEXT NOT NULL, evidence_uri TEXT NOT NULL, details_json TEXT NOT NULL,
 FOREIGN KEY(repo_id,kind,check_id) REFERENCES git_actions(repo_id,kind,github_id) ON DELETE RESTRICT,
 FOREIGN KEY(repo_id,repository_id) REFERENCES git_actions_repository_links(repo_id,repository_id) ON DELETE RESTRICT,
 FOREIGN KEY(prompt_id,chat_id) REFERENCES prompt_codex_chats(prompt_id,chat_id) ON DELETE RESTRICT);
CREATE TABLE IF NOT EXISTS git_actions_refresh(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), discovered_at TEXT NOT NULL,
 account TEXT NOT NULL, complete INTEGER NOT NULL CHECK(complete IN (0,1)),
 metadata_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS git_actions_inventory_gaps(
 repository_id TEXT PRIMARY KEY REFERENCES repositories(repository_id) ON UPDATE CASCADE ON DELETE CASCADE,
 observed_at TEXT NOT NULL, url TEXT, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS git_actions_recovery_attempts(
 repo_id INTEGER NOT NULL REFERENCES git_actions_repositories(repo_id),
 workflow_id INTEGER NOT NULL, head_sha TEXT NOT NULL, run_id INTEGER NOT NULL,
 attempt INTEGER NOT NULL, observed_at TEXT NOT NULL, result TEXT NOT NULL,
 evidence_json TEXT NOT NULL,
 PRIMARY KEY(repo_id,workflow_id,head_sha,run_id,attempt));
CREATE INDEX IF NOT EXISTS idx_git_actions_project ON git_actions_repositories(project_id,observed_at);
CREATE INDEX IF NOT EXISTS idx_git_actions_state ON git_actions(kind,status,conclusion,credit_blocked,recovery_required);
CREATE INDEX IF NOT EXISTS idx_git_actions_parent ON git_actions(repo_id,parent_kind,parent_id);
CREATE INDEX IF NOT EXISTS idx_git_actions_local_prompt ON git_actions_local_results(prompt_id,chat_id);
CREATE INDEX IF NOT EXISTS idx_git_actions_repo_link ON git_actions_repository_links(repository_id);
CREATE INDEX IF NOT EXISTS idx_git_actions_pr_check ON git_actions_pr_checks(repo_id,kind,check_id);
CREATE INDEX IF NOT EXISTS idx_git_actions_local_check ON git_actions_local_results(repo_id,kind,check_id);
CREATE VIEW IF NOT EXISTS git_actions_current AS
 SELECT r.*, CASE WHEN r.coverage='unknown' OR julianday(r.observed_at)<julianday('now','-24 hours')
   OR (r.summary='running' AND julianday(r.observed_at)<julianday('now','-2 hours'))
   THEN 'unknown' ELSE r.summary END AS effective_status,
   CASE WHEN julianday(r.observed_at)<julianday('now','-24 hours') OR
    (r.summary='running' AND julianday(r.observed_at)<julianday('now','-2 hours')) THEN 1 ELSE 0 END AS stale
 FROM git_actions_repositories r;
CREATE VIEW IF NOT EXISTS projects_git_actions AS
 SELECT p.project_id, p.slug, p.git_actions_checked_at,
 CASE WHEN NOT EXISTS(SELECT 1 FROM git_actions_current r WHERE r.project_id=p.project_id)
   THEN 'unknown'
 WHEN EXISTS(SELECT 1 FROM git_actions_current r WHERE r.project_id=p.project_id AND r.effective_status='running') THEN 'running'
 WHEN EXISTS(SELECT 1 FROM git_actions_current r WHERE r.project_id=p.project_id AND r.effective_status='pending') THEN 'pending'
 WHEN EXISTS(SELECT 1 FROM git_actions_current r WHERE r.project_id=p.project_id AND (r.effective_status='unknown' OR r.coverage<>'complete'))
 OR EXISTS(SELECT 1 FROM git_actions_inventory_gaps g JOIN repositories rr USING(repository_id) WHERE rr.project_id=p.project_id) THEN 'unknown'
 ELSE 'none' END AS git_actions_status FROM projects p;
"""


def now():
    return datetime.now(timezone.utc).isoformat()


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def migrate(path):
    with writer(path) as c:
        cols = {r[1] for r in c.execute('PRAGMA table_info(projects)')}
        expected = re.findall(r'CREATE (?:TABLE|VIEW|INDEX) IF NOT EXISTS (\w+)', SCHEMA)
        if {'git_actions_checked_at','git_actions_status'} <= cols and all(c.execute('SELECT 1 FROM sqlite_master WHERE name=?',(name,)).fetchone() for name in expected):
            return {'migrated': False, 'backup': None}
        root = Path.home()/'.local/state/megavault/git-actions-backups'
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup = root/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')+'.sqlite')
        fd = os.open(backup, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600); os.close(fd)
        with connect(path, True) as source, sqlite3.connect(backup) as dest:
            source.backup(dest)
            if dest.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or dest.execute('PRAGMA foreign_key_check').fetchone():
                raise ValueError('backup_integrity_failed')
        for key, definition in [('git_actions_status', "TEXT NOT NULL DEFAULT 'unknown' CHECK(git_actions_status IN ('none','pending','running','unknown'))"), ('git_actions_checked_at', 'TEXT')]:
            if key not in cols:
                c.execute('ALTER TABLE projects ADD COLUMN '+key+' '+definition)
        statement = ''
        for line in SCHEMA.splitlines(True):
            statement += line
            if sqlite3.complete_statement(statement):
                c.execute(statement); statement = ''
        if c.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or c.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('migration_integrity_failed')
    with connect(path, True) as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='projects_git_actions'").fetchone():
            raise ValueError('migration_readback_failed')
    return {'migrated': True, 'backup': str(backup)}


def norm(value):
    m = re.search(r'github\.com[:/]([^/\s]+/[^/\s]+)', value or '', re.I)
    return m[1].removesuffix('.git').rstrip('/').lower() if m else None


def registry(path):
    result = {}
    with connect(path, True) as c:
        for row in c.execute('SELECT * FROM repositories'):
            r = dict(row)
            values = [r.get('remote_url'), r.get('location')]
            location = r.get('worktree_path') or r.get('location') or ''
            if location.startswith('/') and Path(location).is_dir():
                try:
                    p = subprocess.run(['git', '-C', location, 'remote', 'get-url', 'origin'], capture_output=True, text=True, timeout=5)
                    if p.returncode == 0:
                        values.append(p.stdout.strip())
                except subprocess.TimeoutExpired:
                    pass
            for value in values:
                if name := norm(value):
                    result.setdefault(name, {})[r['repository_id']] = r
    return result


def current_checks(snapshot):
    latest = {}
    for c in snapshot.get('checks', []):
        # Different workflows can have the same check name/app at the same SHA.
        # Collapse rerun attempts only within the same workflow run, otherwise
        # a successful independent workflow hides a credit-blocked check.
        run = re.search(r'/actions/runs/(\d+)(?:/|$)', c.get('html_url') or '')
        key = (c['head_sha'], c['name'], (c.get('app') or {}).get('id'),
               int(run.group(1)) if run else None)
        if key not in latest or c['id'] > latest[key]['id']:
            latest[key] = c
    return list(latest.values())


def records(snapshot):
    stamp = snapshot['observed_at']; rows = {}; repo_id = snapshot['repo']['id']
    credits = {e['check_id']: e for e in snapshot.get('credit_evidence', [])}
    def add(kind, value, parent=None, latest=True):
        status = value.get('status') or value.get('state')
        conclusion = value.get('conclusion')
        failure = latest and conclusion in FAILURES
        credit = credits.get(value['id']) if kind in ('check', 'job') and failure else None
        rows[kind, value['id']] = (repo_id, kind, value['id'], value.get('name') or value.get('context') or kind,
            status, conclusion, value.get('html_url') or value.get('target_url') or snapshot['repo']['html_url']+'/actions',
            value.get('head_sha') or value.get('sha'), *(parent or (None, None)), int(failure or status in ACTIVE), int(bool(credit)),
            'billing_credit_limit' if credit else 'cause_unverified' if failure else 'not_applicable',
            credit['annotation_api'] if credit else None, stamp, dump(value))
    workflows = snapshot.get('workflows', [])
    for w in workflows if isinstance(workflows, list) else []:
        add('workflow', w)
    latest_ids = {a['id'] for a in snapshot.get('latest_runs', [])}
    runs = {a['id']: a for a in snapshot.get('latest_runs', [])+snapshot.get('active_runs', [])+snapshot.get('pr_runs', [])}
    pr_shas = {p['head_sha'] for p in snapshot.get('prs', []) if isinstance(p, dict)} if isinstance(snapshot.get('prs'), list) else set()
    latest_pr = {}
    for run in runs.values():
        if run['head_sha'] in pr_shas:
            key = run['workflow_id'], run['head_sha']
            latest_pr[key] = max(latest_pr.get(key, 0), run['id'])
    current_runs = latest_ids | set(latest_pr.values())
    for a in runs.values():
        parent = ('workflow', a['workflow_id']) if ('workflow', a['workflow_id']) in rows else None
        add('run', a, parent, a['id'] in current_runs)
    for job in snapshot.get('jobs', []):
        parent = ('run', job['run_id']) if ('run', job['run_id']) in rows else None
        add('job', job, parent, job['run_id'] in current_runs)
    for check in current_checks(snapshot):
        m = re.search(r'/actions/runs/(\d+)', check.get('html_url') or '')
        parent = ('run', int(m[1])) if m and ('run', int(m[1])) in rows else None
        add('check', check, parent)
    latest_statuses = {}
    for st in snapshot.get('commit_statuses', []):
        key = st['sha'], st['context']
        if key not in latest_statuses or st['id'] > latest_statuses[key]['id']:
            latest_statuses[key] = st
    for st in latest_statuses.values():
        value = dict(st, status='completed' if st['state'] != 'pending' else 'pending', conclusion='failure' if st['state'] in ('failure', 'error') else st['state'])
        add('commit_status', value)
    # Billing on a check is also attached to its observed parent run, with its evidence.
    for row in list(rows.values()):
        if row[1] == 'check' and row[11] and row[8] is not None:
            key = row[8], row[9]
            if key in rows:
                parent = list(rows[key]); parent[11:14] = [1, row[12], row[13]]; rows[key] = tuple(parent)
    return list(rows.values())


def import_snapshot(path, snapshot, links=None):
    repo = snapshot['repo']; rid = repo['id']; stamp = snapshot['observed_at']
    # Observed remote identities are required; never invent a GitHub ID for a 404.
    if not isinstance(rid, int) or not re.fullmatch(r'[^/]+/[^/]+', repo['full_name']):
        raise ValueError('repository_identity_invalid')
    if datetime.fromisoformat(stamp).tzinfo is None:
        raise ValueError('observation_timezone_missing')
    rows = records(snapshot)
    errors = snapshot.get('coverage_errors', [])
    coverage = 'complete' if isinstance(snapshot.get('workflows'), list) and isinstance(snapshot.get('prs'), list) and not errors else 'partial'
    if snapshot.get('unavailable'):
        coverage = 'unknown'
    summary = 'running' if any(r[4] == 'in_progress' for r in rows) else 'pending' if any(r[10] for r in rows) else 'none'
    if coverage != 'complete' and summary == 'none':
        summary = 'unknown'
    links = links if links is not None else registry(path).get(repo['full_name'].lower(), {})
    projects = {r['project_id'] for r in links.values()}
    project_id = next(iter(projects)) if len(projects) == 1 else None
    metadata = {k: snapshot.get(k) for k in ('workflow_files', 'protection', 'rulesets', 'coverage_errors')}
    metadata['mapping'] = 'matched' if project_id else 'ambiguous' if projects else 'unregistered'
    # Permission-limited protection visibility is separate from Actions coverage.
    metadata['protection_coverage'] = 'unknown' if (isinstance(snapshot.get('protection'), dict) and snapshot['protection'].get('http') == '403') or (isinstance(snapshot.get('rulesets'),dict) and snapshot['rulesets'].get('error')) else 'observed'
    from .git_actions_collect import snapshot_token
    metadata['snapshot_token'] = snapshot_token(snapshot)
    metadata['latest_run_ids'] = [r['id'] for r in snapshot.get('latest_runs', [])]
    with writer(path) as c:
        previous = c.execute('SELECT observed_at FROM git_actions_repositories WHERE repo_id=?', (rid,)).fetchone()
        if previous and previous[0] > stamp:
            raise ValueError('observation_regression')
        c.execute('''INSERT INTO git_actions_repositories VALUES(?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(repo_id) DO UPDATE SET repo=excluded.repo,project_id=excluded.project_id,url=excluded.url,
            archived=excluded.archived,private=excluded.private,observed_at=excluded.observed_at,coverage=excluded.coverage,
            summary=excluded.summary,metadata_json=excluded.metadata_json''',
            (rid, repo['full_name'], project_id, repo['html_url'], int(repo['archived']), int(repo['private']), stamp, coverage, summary, dump(metadata)))
        for old in c.execute('SELECT repository_id FROM git_actions_repository_links WHERE repo_id=?',(rid,)).fetchall():
            if old[0] not in links:
                c.execute('''DELETE FROM git_actions_repository_links WHERE repo_id=? AND repository_id=?
                    AND NOT EXISTS(SELECT 1 FROM git_actions_local_results WHERE repo_id=? AND repository_id=?)''',(rid,old[0],rid,old[0]))
        c.executemany('INSERT OR IGNORE INTO git_actions_repository_links VALUES(?,?)', [(rid, key) for key in links])
        c.executemany('DELETE FROM git_actions_inventory_gaps WHERE repository_id=?', [(key,) for key in links])
        for row in rows:
            c.execute('''INSERT INTO git_actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(repo_id,kind,github_id) DO UPDATE SET name=excluded.name,status=excluded.status,
                conclusion=excluded.conclusion,url=excluded.url,head_sha=excluded.head_sha,parent_kind=excluded.parent_kind,
                parent_id=excluded.parent_id,recovery_required=excluded.recovery_required,credit_blocked=excluded.credit_blocked,
                cause=excluded.cause,evidence_url=excluded.evidence_url,observed_at=excluded.observed_at,details_json=excluded.details_json''', row)
        if isinstance(snapshot.get('prs'), list):
            c.execute('DELETE FROM git_actions_prs WHERE repo_id=?', (rid,))
            for p in snapshot['prs']:
                c.execute('INSERT INTO git_actions_prs VALUES(?,?,?,?,?,?,?)', (rid, p['id'], p['number'], p['html_url'], p['head_sha'], int(p['draft']), stamp))
                for row in rows:
                    if row[1] == 'check' and row[7] == p['head_sha']:
                        c.execute('INSERT INTO git_actions_pr_checks VALUES(?,?,?,?)', (rid, p['id'], 'check', row[2]))
        # Latest projection, not history: retained evidence rows become historical, never pending.
        current = {(r[1], r[2]) for r in rows}
        for old in c.execute('SELECT kind,github_id FROM git_actions WHERE repo_id=?', (rid,)).fetchall() if coverage == 'complete' else []:
            if tuple(old) not in current:
                c.execute('UPDATE git_actions SET recovery_required=0 WHERE repo_id=? AND kind=? AND github_id=?', (rid, *old))
        # Keep linked local evidence; discard other superseded leaves immediately (bounded latest state).
        for kind in ('check', 'job', 'commit_status', 'run', 'workflow') if coverage == 'complete' else []:
            c.execute('''DELETE FROM git_actions AS a WHERE repo_id=? AND kind=? AND observed_at<>?
                AND NOT EXISTS(SELECT 1 FROM git_actions_local_results l WHERE l.repo_id=a.repo_id AND l.kind=a.kind AND l.check_id=a.github_id)
                AND NOT EXISTS(SELECT 1 FROM git_actions child WHERE child.repo_id=a.repo_id AND child.parent_kind=a.kind AND child.parent_id=a.github_id)''', (rid, kind, stamp))
        c.execute('''UPDATE projects SET git_actions_status=(SELECT git_actions_status FROM projects_git_actions v WHERE v.project_id=projects.project_id),
            git_actions_checked_at=(SELECT min(observed_at) FROM git_actions_repositories r WHERE r.project_id=projects.project_id)''')
    return {'repo': repo['full_name'], 'project_id': project_id, 'coverage': coverage, 'status': summary, 'rows': len(rows)}


def overview(path, *, repo=None, project_id=None, status=None, kind=None, credit_only=False, conclusion=None):
    with connect(path, True) as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='git_actions'").fetchone():
            return {'repositories': [], 'actions': [], 'projects': [], 'coverage': 'schema_missing', 'counts': {}}
        repos = [dict(r) for r in c.execute('SELECT * FROM git_actions_current ORDER BY repo')]
        repos = [r for r in repos if (not repo or repo.lower() in r['repo'].lower()) and (project_id is None or r['project_id'] == project_id) and (not status or r['effective_status'] == status)]
        for r in repos:
            r['metadata'] = json.loads(r.pop('metadata_json'))
        ids = {r['repo_id'] for r in repos}
        actions = [dict(r) for r in c.execute('SELECT * FROM git_actions ORDER BY repo_id,kind,github_id DESC') if r['repo_id'] in ids and (not kind or r['kind'] == kind) and (not credit_only or r['credit_blocked']) and (not conclusion or r['conclusion'] == conclusion)]
        for a in actions:
            a['details'] = json.loads(a.pop('details_json'))
            a['local_results'] = [dict(r) for r in c.execute('SELECT * FROM git_actions_local_results WHERE repo_id=? AND kind=? AND check_id=? ORDER BY observed_at DESC', (a['repo_id'], a['kind'], a['github_id']))]
        if credit_only:
            ids = {a['repo_id'] for a in actions}; repos = [r for r in repos if r['repo_id'] in ids]
        counts = {s: sum(r['effective_status'] == s for r in repos) for s in ('none', 'pending', 'running', 'unknown')}
        refresh = c.execute('SELECT * FROM git_actions_refresh WHERE singleton=1').fetchone()
        projects = [dict(r) for r in c.execute('SELECT * FROM projects_git_actions')]
        gaps = [dict(r) for r in c.execute('SELECT g.*,r.project_id FROM git_actions_inventory_gaps g JOIN repositories r USING(repository_id)')]
        attempts = []
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='git_actions_recovery_attempts'").fetchone():
            for row in c.execute('SELECT * FROM git_actions_recovery_attempts ORDER BY observed_at DESC'):
                if row['repo_id'] in ids:
                    item = dict(row); item['evidence'] = json.loads(item.pop('evidence_json')); attempts.append(item)
        return {'repositories': repos, 'actions': actions, 'projects': projects, 'counts': counts,
            'recovery_attempts': attempts,
            'inventory_gaps': gaps, 'refresh': dict(refresh) if refresh else None, 'ttl_seconds': TTL, 'running_ttl_seconds': 7200,
            'semantics': 'pending = nonterminal run/check or latest failed control requiring recovery review; completed is never queued. Local results never satisfy GitHub checks.'}


def local_result(path, value):
    required = {'evidence_key', 'repo_id', 'check_id', 'prompt_id', 'chat_id', 'head_sha', 'result', 'evidence_uri', 'details'}
    if not required <= value.keys():
        raise ValueError('local_evidence_incomplete')
    with writer(path) as c:
        check = c.execute("SELECT head_sha,credit_blocked FROM git_actions WHERE repo_id=? AND kind='check' AND github_id=?", (value['repo_id'], value['check_id'])).fetchone()
        if not check or check[0] != value['head_sha'] or not check[1]:
            raise ValueError('local_evidence_not_credit_head')
        row = (value['evidence_key'], value['repo_id'], 'check', value['check_id'], value['prompt_id'], value['chat_id'],
            value.get('repository_id'), value.get('host_id'), value.get('command_run_id'), value['head_sha'], value['result'],
            value.get('observed_at') or now(), value['evidence_uri'], dump(value['details']))
        old = c.execute('SELECT * FROM git_actions_local_results WHERE evidence_key=?', (value['evidence_key'],)).fetchone()
        if old:
            # Exact evidence retries preserve the original observation timestamp.
            if tuple(old)[:11] != row[:11] or tuple(old)[12:] != row[12:]:
                raise ValueError('local_evidence_conflict')
            return {'idempotent': True}
        c.execute('INSERT INTO git_actions_local_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)', row)
    return {'idempotent': False, 'result': value['result']}


def integration_overview():
    """Read the real queue owner; no mirrored lifecycle table."""
    try:
        p = subprocess.run([sys.executable, str(git_writer_owner.entrypoint()), 'status-all'],
                           capture_output=True, text=True, timeout=10)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'coverage': 'unknown', 'tasks': []}
    if p.returncode:
        return {'coverage': 'unknown', 'tasks': []}
    return {'coverage': 'owner_snapshot', 'observed_at': now(), 'tasks': [t for t in json.loads(p.stdout)['tasks'] if t['status'] == 'queued']}


def dispatch(argv, *, db_path):
    if not argv or argv[0] != 'git-actions':
        return None
    parser = argparse.ArgumentParser(prog='megavault git-actions')
    sub = parser.add_subparsers(dest='command', required=True)
    from . import git_actions_delta
    git_actions_delta.register(sub)
    sub.add_parser('migrate')
    ls = sub.add_parser('list')
    ls.add_argument('--repo'); ls.add_argument('--project-id', type=int)
    ls.add_argument('--status', choices=['none','pending','running','unknown'])
    ls.add_argument('--kind', choices=['workflow','run','job','check','commit_status'])
    ls.add_argument('--credit-only', action='store_true')
    ls.add_argument('--conclusion')
    imp = sub.add_parser('import-observation'); imp.add_argument('file', type=Path)
    loc = sub.add_parser('record-local'); loc.add_argument('file', type=Path)
    ref = sub.add_parser('refresh'); ref.add_argument('--limit', type=int, default=4)
    sub.add_parser('integrations')
    rec=sub.add_parser('recover');rec.add_argument('--repo',required=True)
    args = parser.parse_args(argv[1:])
    try:
        if args.command == 'delta':
            result = git_actions_delta.run_delta(args)
            print(dump(result))
            return 0 if result['status'] == 'OBSERVED_SUCCESS' else 3
        if args.command == 'migrate':
            result = migrate(db_path)
        elif args.command == 'list':
            result = overview(db_path, repo=args.repo, project_id=args.project_id, status=args.status, kind=args.kind, credit_only=args.credit_only, conclusion=args.conclusion)
        elif args.command == 'import-observation':
            result = import_snapshot(db_path, json.loads(args.file.read_text()))
        elif args.command == 'record-local':
            result = local_result(db_path, json.loads(args.file.read_text()))
        elif args.command == 'integrations':
            result = integration_overview()
        elif args.command == 'recover':
            from .git_actions_recovery import recover_repository
            result = recover_repository(db_path,args.repo)
        else:
            from .git_actions_collect import refresh
            result = refresh(db_path, limit=args.limit)
        print(dump(result)); return 0
    except (ValueError, sqlite3.Error, OSError, subprocess.SubprocessError) as exc:
        print(dump({'status': 'BLOCKED', 'reason': str(exc)}), file=sys.stderr); return 2
