"""Explicit recovery of existing published NV history through the canonical writer.

This reconstructs receipts observed now, never original PR/release approvals or
historical timestamps. It changes neither Git, commands nor runtime state.
"""
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import uuid

from . import git_purity_store as store
from .git_observe import gh_api, norm
from .project_nv import parse_nv

BACKUP_ROOT = Path.home() / '.local/state/megavault/git-purity-backups'
RECEIPT_SOURCE = 'recovery:verified-published-nv'


def _git(root, *args, binary=False):
    result = subprocess.run(['git', '--no-optional-locks', '--no-replace-objects',
                             '-C', str(root), *args], capture_output=True,
                            env={**os.environ, 'GIT_GRAFT_FILE': os.devnull})
    if result.returncode:
        raise ValueError('Git lineage evidence unavailable')
    return result.stdout if binary else result.stdout.decode().strip()


def _ancestor(root, older, newer):
    return subprocess.run(['git', '--no-optional-locks', '--no-replace-objects',
                           '-C', str(root), 'merge-base', '--is-ancestor', older, newer],
                          capture_output=True, env={**os.environ, 'GIT_GRAFT_FILE': os.devnull}).returncode == 0


def _snapshot(connection, project_id, repository_id):
    project = connection.execute('SELECT versione,git_version_source FROM projects WHERE project_id=?',
                                 (project_id,)).fetchone()
    repository = connection.execute('SELECT * FROM repositories WHERE repository_id=? AND project_id=?',
                                    (repository_id, project_id)).fetchone()
    canonical = [r[0] for r in connection.execute(
        'SELECT repository_id FROM repositories WHERE project_id=? AND canonical=1 ORDER BY repository_id',
        (project_id,))]
    if project is None or repository is None or canonical != [repository_id]:
        raise ValueError('unambiguous canonical repository required')
    if repository['status'] != 'active' or project['git_version_source'] != 'NV.txt':
        raise ValueError('active adopted NV source required')
    receipts = [dict(r) for r in connection.execute(
        'SELECT * FROM git_version_events WHERE project_id=? ORDER BY sha', (project_id,))]
    return {'repository': dict(repository), 'version': project['versione'],
            'version_source': project['git_version_source'], 'receipts': receipts}


def _checkout(root):
    return {'head': _git(root, 'rev-parse', 'HEAD'),
            'branch': _git(root, 'branch', '--show-current'),
            'origin': norm(_git(root, 'remote', 'get-url', 'origin')),
            'dirty': bool(_git(root, 'status', '--porcelain'))}


def _remote(target):
    key = target['repository']
    metadata = gh_api('repos/' + key)
    if (not metadata or metadata['id'] != target['github_id']
            or (metadata.get('full_name') or '').lower() != key or metadata['private'] != target['private']
            or metadata['default_branch'] != target['branch']
            or not metadata.get('permissions', {}).get('admin')):
        raise ValueError('published repository identity/lineage changed')
    branch = gh_api('repos/' + key + '/branches/' + target['branch'])
    if not branch or branch['commit']['sha'] != target['head']:
        raise ValueError('published HEAD changed')


def make_plan(path, project_id, repository_id, verification_repo, branch, head, version, approval_prompt_id=None, *, decision_ref=None):
    with store.connect(path, True) as connection:
        before = _snapshot(connection, project_id, repository_id)
    key = norm(before['repository']['remote_url'])
    metadata = gh_api('repos/' + key) if key else None
    if not metadata or (metadata.get('full_name') or '').lower() != key:
        raise ValueError('canonical remote unverified')
    plan = {'project_id': project_id, 'before': before,
            'target': {'repository': key, 'github_id': metadata['id'],
                       'branch': branch, 'head': head, 'version': version,
                       'private': metadata['private']},
            'verification_repo': str(Path(verification_repo).resolve(strict=True)),
            'local_checkout': _checkout(before['repository']['worktree_path'] or before['repository']['location']),
            'approval_prompt_id': approval_prompt_id}
    if decision_ref is not None:
        plan["decision_ref"] = decision_ref
    _proof(plan)
    return plan


def _nv(root, sha):
    if _git(root, 'ls-tree', '--name-only', sha, '--', 'version.txt'):
        raise ValueError('competing version.txt in published history')
    return parse_nv(_git(root, 'show', sha + ':NV.txt', binary=True))


def _decision_valid(plan):
    legacy = plan.get('approval_prompt_id')
    native = plan.get('decision_ref')
    if native is not None:
        return legacy is None and isinstance(native, str) and bool(re.fullmatch(
            r'codex://threads/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', native))
    return type(legacy) is int and legacy > 0


def _proof(plan):
    if not isinstance(plan, dict) or set(plan) - {'decision_ref'} != {'project_id', 'before', 'target', 'verification_repo',
                     'local_checkout', 'approval_prompt_id'}:
        raise ValueError('invalid recovery plan fields')
    before, target = plan['before'], plan['target']
    if (not isinstance(before, dict) or set(before) != {'repository', 'version', 'version_source', 'receipts'}
            or not isinstance(target, dict) or set(target) != {'repository', 'github_id', 'branch', 'head', 'version', 'private'}
            or not isinstance(before['repository'], dict) or not isinstance(before['receipts'], list)
            or type(before['version']) is not int or before['version'] < 1
            or type(target['github_id']) is not int or target['github_id'] < 1
            or type(target['private']) is not bool
            or not all(isinstance(target[k], str) for k in ('repository', 'branch', 'head'))):
        raise ValueError('invalid recovery identity/version fields')
    if (type(plan['project_id']) is not int or not _decision_valid(plan)
            or type(target['version']) is not int
            or target['version'] <= before['version']
            or not re.fullmatch('[0-9a-f]{40}', target['head'])
            or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._/-]*', target['branch'])
            or norm(before['repository']['remote_url']) != target['repository']
            or before['version_source'] != 'NV.txt'):
        raise ValueError('explicit forward NV lineage binding required')
    root = Path(plan['verification_repo']).resolve(strict=True)
    if (_git(root, 'rev-parse', '--show-toplevel') != str(root)
            or norm(_git(root, 'remote', 'get-url', 'origin')) != target['repository']):
        raise ValueError('verification repository origin changed')
    _remote(target)
    if _nv(root, target['head']) != target['version']:
        raise ValueError('published target NV mismatch')
    if not _ancestor(root, before['repository']['head'], target['head']):
        raise ValueError('registered HEAD is not an ancestor of selected history')
    if any(r['version'] > before['version'] for r in before['receipts']):
        raise ValueError('existing receipt exceeds registered NV')
    chain = _git(root, 'rev-list', '--first-parent', target['head']).splitlines()
    anchors = [r['sha'] for r in before['receipts']
               if r['version'] == before['version'] and r['sha'] in chain
               and _nv(root, r['sha']) == before['version']]
    if not anchors:
        raise ValueError('verified registered NV receipt anchor required')
    anchor = min(anchors, key=chain.index)
    events = []
    previous = before['version']
    for sha in reversed(chain[:chain.index(anchor)]):
        nv = _nv(root, sha)
        if nv not in (previous, previous + 1):
            raise ValueError('published NV history has a gap or regression')
        if nv != previous:
            existing = next((r for r in before['receipts'] if r['sha'] == sha), None)
            if existing and existing['version'] != nv:
                raise ValueError('existing SHA/NV receipt conflict')
            events.append({'sha': sha, 'version': nv})
        previous = nv
    if previous != target['version'] or not events:
        raise ValueError('complete published NV advancement required')
    local = before['repository']['worktree_path'] or before['repository']['location']
    if (_checkout(local) != plan['local_checkout']
            or plan['local_checkout'].get('origin') != target['repository']):
        raise ValueError('preserved checkout changed')
    return events


def _cas(connection, plan, expected):
    observed = _snapshot(connection, plan['project_id'], plan['before']['repository']['repository_id'])
    if observed != expected:
        raise ValueError('canonical state or receipts changed')
    if plan.get('decision_ref') is not None:
        return
    if connection.execute('SELECT id FROM prompt_codex WHERE id=?',
                          (plan['approval_prompt_id'],)).fetchone() is None:
        raise ValueError('registered decision prompt required for audit')


def _backup(path):
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    if BACKUP_ROOT.is_symlink() or BACKUP_ROOT.stat().st_uid != os.getuid() or BACKUP_ROOT.stat().st_mode & 0o077:
        raise ValueError('private owner backup custody required')
    backup = BACKUP_ROOT / ('nv-recovery-' + uuid.uuid4().hex + '.sqlite')
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    with store.connect(path, True) as source, sqlite3.connect(backup, factory=store.ClosingConnection) as dest:
        source.backup(dest)
        if dest.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or dest.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('owner backup verification failed')
    return str(backup)


def private_json(path, data=None):
    path = Path(path)
    if data is None:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError('private recovery file custody required')
            return json.load(stream)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        if private_json(path) != data:
            raise ValueError('recovery receipt conflict')
        return
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(data, stream, sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    try:
        try:
            os.link(temporary, path)
        except FileExistsError:
            if private_json(path) != data:
                raise ValueError('recovery receipt conflict')
    finally:
        temporary.unlink()


def execute(path, plan, *, apply=False, receipt_path=None, expected_digest=None):
    digest = store.digest(plan)
    if apply and expected_digest != digest:
        raise ValueError('exact reviewed recovery plan digest required')
    if apply and receipt_path is None:
        raise ValueError('private recovery receipt required')
    events = _proof(plan)
    event_id = 'nv-history-recovery:' + digest
    with store.connect(path, True) as connection:
        prior = connection.execute('SELECT command_json FROM git_history WHERE event_id=?', (event_id,)).fetchone()
        if prior:
            committed = json.loads(prior[0])
            _cas(connection, plan, committed['after'])
            if apply and receipt_path is not None:
                private_json(receipt_path, committed)
            return {**committed, 'idempotent': True, 'writes': 0}
        _cas(connection, plan, plan['before'])
    if not apply:
        return {'status': 'PREPARED', 'writes': 0, 'plan_sha256': digest,
                'before_version': plan['before']['version'], 'version': plan['target']['version'],
                'reconstructed_events': events, 'classification': RECEIPT_SOURCE,
                'original_PR_approvals_or_release_dates_asserted': False,
                'local_checkout_preserved': True}
    # Refuse an unrelated existing receipt before any canonical write.
    if Path(receipt_path).exists():
        old = private_json(receipt_path)
        if old.get('plan_sha256') != digest:
            raise ValueError('recovery receipt conflict')
    with store.writer(path) as connection:
        # Another exact execution may have completed while this caller waited.
        prior = connection.execute('SELECT command_json FROM git_history WHERE event_id=?', (event_id,)).fetchone()
        if prior:
            committed = json.loads(prior[0]); _cas(connection, plan, committed['after'])
            idempotent = True
        else:
            _cas(connection, plan, plan['before'])
            backup = _backup(path)
            if _proof(plan) != events:
                raise ValueError('published lineage changed during recovery')
            stamp = store.utc()
            before = plan['before']
            repository = {**before['repository'], 'branch': plan['target']['branch'], 'head': plan['target']['head']}
            receipts = list(before['receipts'])
            for event in events:
                if any(r['sha'] == event['sha'] for r in receipts):
                    raise ValueError('reconstructed receipt already present unexpectedly')
                row = {'project_id': plan['project_id'], **event,
                       'source': RECEIPT_SOURCE, 'observed_at': stamp}
                connection.execute('INSERT INTO git_version_events(project_id,sha,version,source,observed_at) VALUES(?,?,?,?,?)',
                                   tuple(row[k] for k in ('project_id','sha','version','source','observed_at')))
                receipts.append(row)
            after = {'repository': repository, 'version': plan['target']['version'],
                     'version_source': 'NV.txt', 'receipts': sorted(receipts, key=lambda r: r['sha'])}
            connection.execute('UPDATE repositories SET branch=?,head=? WHERE repository_id=? AND project_id=?',
                               (repository['branch'], repository['head'], repository['repository_id'], plan['project_id']))
            connection.execute('UPDATE projects SET versione=?,purificato=NULL,git_checked_at=NULL,git_fingerprint=NULL WHERE project_id=?',
                               (after['version'], plan['project_id']))
            _cas(connection, plan, after)
            committed = {'status': 'RECONCILED', 'event_id': event_id, 'plan_sha256': digest,
                         'project_id': plan['project_id'], 'repository_id': repository['repository_id'],
                         'before': before, 'after': after, 'reconstructed_events': events,
                         'backup': backup, 'observed_at': stamp, 'approval_prompt_id': plan['approval_prompt_id'],
                         'decision_ref': plan.get('decision_ref'),
                         'classification': RECEIPT_SOURCE,
                         'original_PR_approvals_or_release_dates_asserted': False,
                         'local_checkout_preserved': plan['local_checkout']}
            connection.execute('''INSERT INTO git_history(event_id,timestamp_utc,project_id,repository_id,actor,prompt_id,
                command_json,exit_code,initial_head,final_head,initial_branch,final_branch,origin,coverage)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (event_id, stamp, plan['project_id'], repository['repository_id'], 'nv-history-recovery',
                 plan['approval_prompt_id'], json.dumps(committed, sort_keys=True), 0,
                 before['repository']['head'], repository['head'], before['repository']['branch'],
                 repository['branch'], 'version-history-recovery', 'verified-existing-published-lineage'))
            idempotent = False
    private_json(receipt_path, committed)
    return {**committed, 'idempotent': idempotent, 'writes': 0 if idempotent else len(events) + 3}
