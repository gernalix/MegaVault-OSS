"""Batch membership and precedence metadata, never an execution authority."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess

from .prompt_codex import connection, identifier, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT,
 description TEXT CHECK(description IS NULL OR length(trim(description)) BETWEEN 20 AND 1200),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_members (
 prompt_id INTEGER PRIMARY KEY REFERENCES prompt_codex(id),
 batch_id INTEGER NOT NULL REFERENCES batches(id),
 UNIQUE(batch_id,prompt_id)
);
CREATE TABLE IF NOT EXISTS batch_dependencies (
 batch_id INTEGER NOT NULL,
 before_id INTEGER NOT NULL,
 after_id INTEGER NOT NULL,
 PRIMARY KEY(batch_id,before_id,after_id),
 FOREIGN KEY(batch_id,before_id) REFERENCES batch_members(batch_id,prompt_id),
 FOREIGN KEY(batch_id,after_id) REFERENCES batch_members(batch_id,prompt_id),
 CHECK(before_id<>after_id)
);
CREATE TABLE IF NOT EXISTS batch_requests (
 request_key TEXT PRIMARY KEY,
 request_json TEXT NOT NULL,
 result_json TEXT NOT NULL,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_deletions (
 batch_id INTEGER PRIMARY KEY,
 deleted_at TEXT NOT NULL,
 prompt_ids_json TEXT NOT NULL,
 potentially_active_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_prompt_creations (
 prompt_id INTEGER PRIMARY KEY REFERENCES prompt_codex(id),
 choice_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS batch_creation_no_update BEFORE UPDATE ON batch_prompt_creations
 BEGIN SELECT RAISE(ABORT,'batch creation choice immutable'); END;
CREATE TRIGGER IF NOT EXISTS batch_creation_no_delete BEFORE DELETE ON batch_prompt_creations
 BEGIN SELECT RAISE(ABORT,'batch creation choice permanent'); END;
CREATE TRIGGER IF NOT EXISTS batch_requests_no_update BEFORE UPDATE ON batch_requests
 BEGIN SELECT RAISE(ABORT,'batch receipt immutable'); END;
CREATE TRIGGER IF NOT EXISTS batch_requests_no_delete BEFORE DELETE ON batch_requests
 BEGIN SELECT RAISE(ABORT,'batch receipt permanent'); END;
CREATE TRIGGER IF NOT EXISTS batch_audit_no_update BEFORE UPDATE ON batch_deletions
 BEGIN SELECT RAISE(ABORT,'batch audit immutable'); END;
CREATE TRIGGER IF NOT EXISTS batch_audit_no_delete BEFORE DELETE ON batch_deletions
 BEGIN SELECT RAISE(ABORT,'batch audit permanent'); END;
CREATE TRIGGER IF NOT EXISTS batch_member_active_insert BEFORE INSERT ON batch_members
 WHEN (SELECT status FROM prompt_codex WHERE id=NEW.prompt_id)='cancelled'
 BEGIN SELECT RAISE(ABORT,'cancelled batch member'); END;
CREATE TRIGGER IF NOT EXISTS batch_member_active_update BEFORE UPDATE ON batch_members
 WHEN NEW.prompt_id<>OLD.prompt_id OR (SELECT status FROM prompt_codex WHERE id=NEW.prompt_id)='cancelled'
 BEGIN SELECT RAISE(ABORT,'invalid batch membership'); END;
CREATE TRIGGER IF NOT EXISTS batch_member_no_orphan BEFORE DELETE ON batch_members
 WHEN (SELECT status FROM prompt_codex WHERE id=OLD.prompt_id)<>'cancelled'
 BEGIN SELECT RAISE(ABORT,'move active Pn instead of removing it'); END;
CREATE TRIGGER IF NOT EXISTS batch_move_edges BEFORE UPDATE OF batch_id ON batch_members
 WHEN OLD.batch_id<>NEW.batch_id
 BEGIN DELETE FROM batch_dependencies WHERE batch_id=OLD.batch_id AND (before_id=OLD.prompt_id OR after_id=OLD.prompt_id); END;
CREATE TRIGGER IF NOT EXISTS batch_remove_edges BEFORE DELETE ON batch_members
 BEGIN DELETE FROM batch_dependencies WHERE batch_id=OLD.batch_id AND (before_id=OLD.prompt_id OR after_id=OLD.prompt_id); END;
CREATE TRIGGER IF NOT EXISTS batch_member_removed AFTER DELETE ON batch_members
 BEGIN
 UPDATE batches SET updated_at=strftime('%Y-%m-%dT%H:%M:%f+00:00','now') WHERE id=OLD.batch_id;
 DELETE FROM batches WHERE id=OLD.batch_id AND NOT EXISTS(SELECT 1 FROM batch_members WHERE batch_id=OLD.batch_id);
 END;
CREATE TRIGGER IF NOT EXISTS batch_member_moved AFTER UPDATE OF batch_id ON batch_members
 WHEN OLD.batch_id<>NEW.batch_id
 BEGIN
 UPDATE batches SET updated_at=strftime('%Y-%m-%dT%H:%M:%f+00:00','now') WHERE id IN (OLD.batch_id,NEW.batch_id);
 DELETE FROM batches WHERE id=OLD.batch_id AND NOT EXISTS(SELECT 1 FROM batch_members WHERE batch_id=OLD.batch_id);
 END;
CREATE TRIGGER IF NOT EXISTS batch_cancelled AFTER UPDATE OF status ON prompt_codex
 WHEN NEW.status='cancelled'
 BEGIN DELETE FROM batch_members WHERE prompt_id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS batch_prompt_insert AFTER INSERT ON prompt_codex
 WHEN NEW.status<>'cancelled'
 BEGIN
 INSERT INTO batches(created_at,updated_at) VALUES(NEW.reserved_at,NEW.updated_at);
 INSERT INTO batch_members(prompt_id,batch_id) VALUES(NEW.id,last_insert_rowid());
 END;
CREATE TRIGGER IF NOT EXISTS batch_prompt_reactivated AFTER UPDATE OF status ON prompt_codex
 WHEN OLD.status='cancelled' AND NEW.status<>'cancelled'
 BEGIN
 INSERT INTO batches(created_at,updated_at) VALUES(NEW.updated_at,NEW.updated_at);
 INSERT INTO batch_members(prompt_id,batch_id) VALUES(NEW.id,last_insert_rowid());
 END;
CREATE TRIGGER IF NOT EXISTS batch_dependency_cycle BEFORE INSERT ON batch_dependencies
 BEGIN
 SELECT RAISE(ABORT,'batch dependency cycle') WHERE NEW.before_id=NEW.after_id OR EXISTS(
 WITH RECURSIVE reachable(id) AS (
 SELECT after_id FROM batch_dependencies WHERE batch_id=NEW.batch_id AND before_id=NEW.after_id
 UNION SELECT d.after_id FROM batch_dependencies d JOIN reachable r ON d.before_id=r.id WHERE d.batch_id=NEW.batch_id
 ) SELECT 1 FROM reachable WHERE id=NEW.before_id);
 END;
CREATE TRIGGER IF NOT EXISTS batch_dependency_no_update BEFORE UPDATE ON batch_dependencies
 BEGIN SELECT RAISE(ABORT,'replace precedence set instead of updating edges'); END;
"""


def statements():
    statement = ''
    for line in SCHEMA.splitlines(True):
        statement += line
        if sqlite3.complete_statement(statement):
            yield statement
            statement = ''


def installed(c):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE name='batches'").fetchone())


def schema_errors(c):
    errors = []
    normalize = lambda s: re.sub(r'\s+', ' ', s.replace('IF NOT EXISTS ', '')).strip().rstrip(';').lower()
    for sql in statements():
        name = re.search(r'CREATE (?:TABLE|TRIGGER) IF NOT EXISTS (\w+)', sql)[1]
        actual = c.execute('SELECT sql FROM sqlite_master WHERE name=?', (name,)).fetchone()
        if not actual or normalize(actual[0]) != normalize(sql):
            errors.append('schema:' + name)
    return errors


def validate(c):
    if c.execute("""SELECT 1 FROM prompt_codex p LEFT JOIN batch_members m ON m.prompt_id=p.id
                    WHERE (p.status<>'cancelled' AND m.prompt_id IS NULL)
                       OR (p.status='cancelled' AND m.prompt_id IS NOT NULL) LIMIT 1""").fetchone():
        raise ValueError('batch membership cardinality failed')
    for row in c.execute('''SELECT b.title,b.description,count(m.prompt_id) n FROM batches b
                           LEFT JOIN batch_members m ON m.batch_id=b.id GROUP BY b.id'''):
        if row['n'] == 0:
            raise ValueError('empty batch')
        if row['n'] > 1:
            metadata(row['title'], row['description'])
    if c.execute('PRAGMA foreign_key_check(batch_members)').fetchone() or c.execute('PRAGMA foreign_key_check(batch_dependencies)').fetchone():
        raise ValueError('batch foreign keys failed')


def migrate(c):
    for sql in statements():
        c.execute(sql)
    for row in c.execute("SELECT id FROM prompt_codex WHERE status<>'cancelled' AND id NOT IN (SELECT prompt_id FROM batch_members) ORDER BY id").fetchall():
        singleton(c, row['id'])
    if schema_errors(c):
        raise ValueError('batch schema integrity failed')
    validate(c)


def singleton(c, pid):
    stamp = now()
    bid = c.execute('INSERT INTO batches(created_at,updated_at) VALUES(?,?)', (stamp, stamp)).lastrowid
    c.execute('INSERT INTO batch_members VALUES(?,?)', (pid, bid))
    return bid


def batch_id(value):
    if not re.fullmatch(r'B[1-9][0-9]*', str(value)):
        raise ValueError('expected B{integer} without padding')
    return int(value[1:])


def metadata(title, description):
    if not isinstance(title, str) or not 1 <= len(title.split()) <= 5:
        raise ValueError('multi-Pn batch title requires 1..5 words')
    if not isinstance(description, str) or not 20 <= len(description.strip()) <= 1200 or '\n' in description.strip() or '\r' in description.strip():
        raise ValueError('batch description requires one Italian paragraph, 20..1200 characters')


def snapshot(c):
    # No bodies, analysis, chats, mutable execution state or historical contents.
    return {'batches': [dict(r) for r in c.execute('SELECT * FROM batches ORDER BY id')],
            'members': [dict(r) for r in c.execute('''SELECT m.*,p.project_id,p.status,p.github_issue_ref,d.description_sha256
                FROM batch_members m JOIN prompt_codex p ON p.id=m.prompt_id
                LEFT JOIN prompt_codex_descriptions d ON d.prompt_id=p.id ORDER BY m.prompt_id''')]}


def review_digest(c):
    return hashlib.sha256(json.dumps(snapshot(c), sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def check_review(c, token):
    if token != review_digest(c):
        raise ValueError('batch catalog changed or unreviewed; run batch queue and review candidates')


def issue_lifecycle(url):
    """Transient GitHub owner read; no persistent completion flag or scheduler."""
    if not url:
        return 'uncertain'
    match = re.fullmatch(r'https://github.com/([\w.-]+/[\w.-]+)/issues/([1-9][0-9]*)', url)
    if not match:
        return 'uncertain'
    try:
        run = subprocess.run(['gh', 'api', f'repos/{match[1]}/issues/{match[2]}'], capture_output=True, text=True, timeout=15)
        if run.returncode:
            return 'uncertain'
        data = json.loads(run.stdout)
        if data.get('html_url') != url:
            return 'uncertain'
        if data.get('state') == 'closed' and data.get('state_reason') in ('completed', 'not_planned'):
            return 'concluded'
        return 'queued' if data.get('state') == 'open' else 'uncertain'
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 'uncertain'


class Batches:
    def __init__(self, registry):
        self.registry = registry

    @staticmethod
    def _summary(c, bid):
        row = c.execute('SELECT * FROM batches WHERE id=?', (bid,)).fetchone()
        if not row:
            raise ValueError('unknown batch')
        result = dict(row)
        members = c.execute('''SELECT p.id,p.project_id,p.title,p.status,p.github_issue_ref,
            d.human_description,d.prompt_sha256 description_body_sha,d.description_sha256,p.prompt_sha256
            FROM batch_members m JOIN prompt_codex p ON p.id=m.prompt_id
            LEFT JOIN prompt_codex_descriptions d ON d.prompt_id=p.id WHERE m.batch_id=? ORDER BY p.id''', (bid,)).fetchall()
        if len(members) == 1:
            child = members[0]
            result['title'] = child['title']
            text = child['human_description']
            verified = text and child['description_body_sha'] == child['prompt_sha256'] and hashlib.sha256(text.encode()).hexdigest() == child['description_sha256']
            result['description'] = result['description'] or (text if verified else None)
        result.update(batch_id='B'+str(bid), prompt_count=len(members),
                      project_ids=sorted({r['project_id'] for r in members}),
                      description_pending=result['description'] is None)
        return result

    def catalog(self, queued=False, lifecycle=issue_lifecycle):
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            c.execute('BEGIN')
            data = snapshot(c)
            token = review_digest(c)
            rows = [self._summary(c, r['id']) for r in data['batches']]
        # Remote calls outside a DB transaction; deduplicate issue references.
        states = {}
        if queued:
            states = {url: lifecycle(url) for url in sorted({r['github_issue_ref'] for r in data['members'] if r['github_issue_ref']})}
        result = []
        for row in rows:
            if queued:
                member_states = [states.get(m['github_issue_ref'], 'uncertain') for m in data['members'] if m['batch_id'] == row['id']]
                if member_states and all(s == 'concluded' for s in member_states):
                    continue
                row['queue_evidence'] = 'uncertain' if 'uncertain' in member_states else 'queued'
                row['uncertainty'] = 'Git/GitHub completion unavailable for one or more members' if 'uncertain' in member_states else None
            result.append(row)
        return {'batches': result, 'review_sha256': token}

    @staticmethod
    def _show(c, bid):
        result = Batches._summary(c, bid)
        result['members'] = [dict(r) for r in c.execute('''SELECT p.id,p.title,p.project_id,p.status FROM batch_members m
            JOIN prompt_codex p ON p.id=m.prompt_id WHERE m.batch_id=? ORDER BY p.id''', (bid,))]
        result['dependencies'] = [['P'+str(r[0]), 'P'+str(r[1])] for r in c.execute('SELECT before_id,after_id FROM batch_dependencies WHERE batch_id=? ORDER BY before_id,after_id', (bid,))]
        remaining = {r['id'] for r in result['members']}
        edges = [(identifier(a), identifier(b)) for a, b in result['dependencies']]
        layers = []
        while remaining:
            ready = sorted(pid for pid in remaining if not any(b == pid and a in remaining for a, b in edges))
            if not ready:
                raise ValueError('batch dependency cycle')
            layers.append(['P'+str(pid) for pid in ready])
            remaining.difference_update(ready)
        result['parallel_layers'] = layers
        result['execution_order'] = [p for layer in layers for p in layer]
        return result

    def show(self, value):
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            c.execute('BEGIN')
            return self._show(c, batch_id(value))

    @staticmethod
    def expect(c, expected):
        for value, stamp in expected.items():
            row = c.execute('SELECT updated_at FROM batches WHERE id=?', (batch_id(value),)).fetchone()
            if not row or row[0] != stamp:
                raise ValueError('stale batch '+value)

    def mutate(self, operation, *, request_key, expected, **args):
        from .runtime_db import is_canonical_database
        if is_canonical_database(self.registry.path):
            raise ValueError("Batch mutations retired in MV2.2; historical records are read-only")
        if not isinstance(request_key, str) or not 1 <= len(request_key) <= 180:
            raise ValueError('batch request_key required')
        request = json.dumps(dict(operation=operation, expected=expected, **args), sort_keys=True, ensure_ascii=False)
        with self.registry.writer() as c:
            old = c.execute('SELECT * FROM batch_requests WHERE request_key=?', (request_key,)).fetchone()
            if old:
                if old['request_json'] != request:
                    raise ValueError('batch request_key conflict')
                return json.loads(old['result_json'])
            self.expect(c, expected)
            bid = batch_id(args['batch']) if args.get('batch') else None
            if operation == 'create' and bid is not None:
                raise ValueError('create makes a new batch; use move for an existing destination')
            if bid is not None and args['batch'] not in expected:
                raise ValueError('expected timestamp required for batch')
            if operation in ('create', 'move', 'reconcile'):
                if operation == 'reconcile':
                    check_review(c, args.get('review'))
                prompts = args.get('prompts', [])
                if not prompts or len(set(prompts)) != len(prompts):
                    raise ValueError('distinct nonempty Pn list required')
                pids = [identifier(p) for p in prompts]
                sources = set()
                for pid in pids:
                    member = c.execute('SELECT batch_id FROM batch_members WHERE prompt_id=?', (pid,)).fetchone()
                    if not member or 'B'+str(member[0]) not in expected:
                        raise ValueError('active Pn and expected source timestamp required')
                    sources.add(member[0])
                if operation == 'create':
                    metadata(args['title'], args['description'])
                    stamp = now()
                    bid = c.execute('INSERT INTO batches(title,description,created_at,updated_at) VALUES(?,?,?,?)', (args['title'], args['description'], stamp, stamp)).lastrowid
                elif bid is None:
                    if len(pids) != 1:
                        raise ValueError('singleton move requires exactly one Pn')
                    stamp = now()
                    bid = c.execute('INSERT INTO batches(created_at,updated_at) VALUES(?,?)', (stamp, stamp)).lastrowid
                if operation != 'create' and (args.get('title') is not None or args.get('description') is not None):
                    current = self._summary(c, bid) if c.execute('SELECT 1 FROM batch_members WHERE batch_id=?', (bid,)).fetchone() else {}
                    title = args.get('title') if args.get('title') is not None else current.get('title')
                    description = args.get('description') if args.get('description') is not None else current.get('description')
                    metadata(title, description)
                    c.execute('UPDATE batches SET title=?,description=? WHERE id=?', (title, description, bid))
                for pid in pids:
                    c.execute('UPDATE batch_members SET batch_id=? WHERE prompt_id=?', (bid, pid))
                for source in sources:
                    c.execute('UPDATE batches SET updated_at=? WHERE id=?', (now(), source))
                c.execute('UPDATE batches SET updated_at=? WHERE id=?', (now(), bid))
                result = self._show(c, bid)
            elif operation == 'edit':
                count = c.execute('SELECT count(*) FROM batch_members WHERE batch_id=?', (bid,)).fetchone()[0]
                if count == 1 and args.get('title') is not None:
                    raise ValueError('singleton title inherited exactly from Pn')
                row = self._summary(c, bid)
                title = args.get('title') if args.get('title') is not None else row['title']
                description = args.get('description') if args.get('description') is not None else row['description']
                metadata(title if count > 1 else 'Singleton', description)
                c.execute('UPDATE batches SET title=?,description=?,updated_at=? WHERE id=?', (title if count > 1 else None, description, now(), bid))
                result = self._show(c, bid)
            elif operation == 'dependencies':
                edges = args['edges']
                if len({tuple(e) for e in edges}) != len(edges):
                    raise ValueError('duplicate precedence')
                c.execute('DELETE FROM batch_dependencies WHERE batch_id=?', (bid,))
                for before, after in edges:
                    c.execute('INSERT INTO batch_dependencies VALUES(?,?,?)', (bid, identifier(before), identifier(after)))
                c.execute('UPDATE batches SET updated_at=? WHERE id=?', (now(), bid))
                result = self._show(c, bid)
            elif operation == 'delete':
                members = c.execute('''SELECT p.id,p.launched_at FROM prompt_codex p JOIN batch_members m
                    ON m.prompt_id=p.id WHERE m.batch_id=? ORDER BY p.id''', (bid,)).fetchall()
                if not members:
                    raise ValueError('unknown batch')
                pids = {r['id'] for r in members}
                # Preserve the existing parent cancellation guard across batches.
                for pid in pids:
                    children = c.execute('''WITH RECURSIVE children(id) AS (
                        SELECT id FROM prompt_codex WHERE parent_prompt_id=? UNION
                        SELECT p.id FROM prompt_codex p JOIN children d ON p.parent_prompt_id=d.id)
                        SELECT p.id FROM prompt_codex p JOIN children d ON p.id=d.id WHERE p.status<>'cancelled' ''', (pid,)).fetchall()
                    if any(r[0] not in pids for r in children):
                        raise ValueError('non-cancelled descendants outside batch; cancellation refused')
                cancelled = ['P'+str(r['id']) for r in members]
                active = ['P'+str(r['id']) for r in members if r['launched_at'] is not None]
                c.execute('INSERT INTO batch_deletions VALUES(?,?,?,?)', (bid, now(), json.dumps(cancelled), json.dumps(active)))
                for pid in sorted(pids, reverse=True):
                    c.execute("UPDATE prompt_codex SET status='cancelled',updated_at=? WHERE id=?", (now(), pid))
                    self.registry._sync(c, self.registry._effective(c, c.execute('SELECT * FROM prompt_codex WHERE id=?', (pid,)).fetchone()))
                result = {'deleted_batch': 'B'+str(bid), 'cancelled_prompts': cancelled,
                          'potentially_active_workers': active, 'worker_stop_verified': False}
            else:
                raise ValueError('unknown batch operation')
            validate(c)
            c.execute('INSERT INTO batch_requests VALUES(?,?,?,?)', (request_key, request, json.dumps(result, ensure_ascii=False, sort_keys=True), now()))
            return result


def dispatch(args, db_path):
    if not args or args[0] != 'batch':
        return None
    from .prompt_codex import Registry
    parser = argparse.ArgumentParser(prog='megavault batch', description='Batch metadata; launch work with prompt launch, never with a batch executor.')
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('list', 'queue', 'migrate'):
        sub.add_parser(name)
    for name in ('show', 'plan'):
        sub.add_parser(name).add_argument('batch')
    for name in ('create', 'edit', 'move', 'dependencies', 'delete', 'reconcile'):
        p = sub.add_parser(name)
        if name in ('edit', 'dependencies', 'delete'):
            p.add_argument('batch')
        else:
            p.add_argument('--batch', help='destination Bn; omit for new singleton on move')
            p.add_argument('--prompts', nargs='+', required=True)
        p.add_argument('--request-key', required=True)
        p.add_argument('--expect', action='append', default=[], metavar='Bn=UPDATED_AT', help='required for every affected existing batch')
        if name in ('create', 'edit', 'move', 'reconcile'):
            p.add_argument('--title', required=name == 'create')
            p.add_argument('--description', required=name == 'create')
        if name == 'dependencies':
            p.add_argument('--edge', action='append', default=[], metavar='Pn:Pn', help='complete replacement set, before:after; omit to clear')
        if name == 'reconcile':
            p.add_argument('--review', required=True, help='review_sha256 from batch queue/list; explicit grouping only, never cancellation')
    ns = parser.parse_args(args[1:])
    service = Batches(Registry(db_path))
    try:
        if ns.command == 'migrate':
            result = service.registry.migrate()
        elif ns.command in ('list', 'queue'):
            result = service.catalog(queued=ns.command == 'queue')
        elif ns.command in ('show', 'plan'):
            result = service.show(ns.batch)
        else:
            values = vars(ns).copy()
            operation = values.pop('command')
            expectations = values.pop('expect')
            expected = dict(item.split('=', 1) for item in expectations)
            if len(expected) != len(expectations):
                raise ValueError('duplicate expected batch')
            if operation == 'dependencies':
                values['edges'] = [item.split(':') for item in values.pop('edge')]
                if any(len(e) != 2 for e in values['edges']):
                    raise ValueError('expected Pn:Pn edge')
            result = service.mutate(operation, expected=expected, **values)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (ValueError, sqlite3.Error, OSError, TypeError) as exc:
        print(json.dumps({'VALID': False, 'error': str(exc)}))
        return 2
