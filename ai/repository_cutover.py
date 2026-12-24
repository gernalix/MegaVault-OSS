"""Explicit, compare-and-swap canonical source replacement under the existing writer.

This never renames repositories, changes visibility, pushes code, deploys runtime,
or rewires an existing Git checkout. Plans and receipts belong in private custody.
"""
from __future__ import annotations
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import uuid

from . import git_purity_store as store
from .command_catalog import load_manifest
from .git_observe import gh_api


def _git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True, check=True)
    return result.stdout.decode().strip()


def _private_pr_merge(plan, root, key, metadata, refs):
    """A plan supplies bindings only; fresh authenticated GitHub owns the proof.

    Open PRs require the current private server-owned merge ref. After an exact
    fast-forward, a retained historical object instead requires fresh merged PR
    evidence and the GitHub-signed object with the same base/head and tree. This
    identity check grants no publication or routing authorization.
    """
    binding = plan.get('github_generated_pr_merge')
    fields = {'repository_id', 'repository', 'pull_number', 'ref', 'head_ref',
              'head_sha', 'base_ref', 'base_sha', 'merge_sha'}
    if not isinstance(binding, dict) or set(binding) != fields:
        raise ValueError('explicit GitHub PR merge binding required')
    number = binding['pull_number']
    if (type(number) is not int or number < 1
            or type(binding['repository_id']) is not int or binding['repository_id'] < 1
            or any(not isinstance(binding[k], str) for k in fields - {'repository_id', 'pull_number'})
            or any(
            not isinstance(binding[k], str) or not re.fullmatch('[0-9a-f]{40}', binding[k])
            for k in ('head_sha', 'base_sha', 'merge_sha'))):
        raise ValueError('invalid GitHub PR merge binding')
    expected = {**binding, 'repository_id': plan['after']['github_id'],
                'repository': key, 'ref': f'refs/pull/{number}/merge',
                'base_ref': plan['after']['branch']}
    visibility = metadata.get('private')
    if (binding != expected or type(visibility) is not bool
            or metadata.get('full_name') != key
            or any(ref in refs and refs[ref] != sha for ref, sha in (
                (binding['ref'], binding['merge_sha']),
                (f'refs/pull/{number}/head', binding['head_sha']),
                ('refs/heads/' + binding['head_ref'], binding['head_sha'])))):
        raise ValueError('private GitHub PR merge context changed')

    def snapshot():
        # Deliberately project fields in RAM: do not retain API response bodies
        # (which can contain temp_clone_token or personal profile fields).
        pull = gh_api(f'repos/{key}/pulls/{number}')
        try:
            for side in ('head', 'base'):
                repo = pull[side]['repo']
                if (repo['id'] != binding['repository_id'] or repo['full_name'] != key
                        or repo['private'] is not visibility):
                    raise ValueError('PR repository identity changed')
            actual = {'repository_id': pull['base']['repo']['id'], 'repository': key,
                      'pull_number': pull['number'], 'ref': f'refs/pull/{number}/merge',
                      'head_ref': pull['head']['ref'], 'head_sha': pull['head']['sha'],
                      'base_ref': pull['base']['ref'], 'base_sha': pull['base']['sha'],
                      'merge_sha': binding['merge_sha']}
            if actual != binding:
                raise ValueError('GitHub PR merge proof changed or unavailable')
            if pull['state'] == 'open' and pull['merged'] is False:
                if not visibility:
                    raise ValueError('private GitHub PR merge context changed')
                if (pull['mergeable'] is not True
                        or pull['merge_commit_sha'] != binding['merge_sha']
                        or binding['base_sha'] != plan['after']['head']
                        or any(refs.get(ref) != sha for ref, sha in (
                            (binding['ref'], binding['merge_sha']),
                            (f'refs/pull/{number}/head', binding['head_sha']),
                            ('refs/heads/' + binding['head_ref'], binding['head_sha'])))):
                    raise ValueError('GitHub PR merge proof changed or unavailable')
                return ('open', actual)
            if (pull['state'] != 'closed' or pull['merged'] is not True
                    or not pull.get('merged_at')
                    or pull['merge_commit_sha'] != binding['head_sha']
                    or plan['after']['head'] != binding['head_sha']):
                raise ValueError('GitHub merged PR fast-forward proof unavailable')
            return ('merged', actual, pull['merged_at'])
        except (KeyError, TypeError):
            raise ValueError('GitHub PR merge proof unavailable') from None

    initial = snapshot()
    historical = initial[0] == 'merged'
    merge = binding['merge_sha']
    commit = gh_api(f'repos/{key}/commits/{merge}')
    generator = gh_api('users/web-flow')
    try:
        raw = commit['commit']
        account = metadata['owner']
        login = account['login']
        actor = commit['author']
        committer = commit['committer']
        author = raw['author']
        noreply = {login + '@users.noreply.github.com',
                   f"{account['id']}+{login}@users.noreply.github.com"}
        if (commit['sha'] != merge or [p['sha'] for p in commit['parents']]
                != [binding['base_sha'], binding['head_sha']]
                or raw['message'] != f"Merge {binding['head_sha']} into {binding['base_sha']}"
                or raw['verification']['verified'] is not True
                or raw['verification']['reason'] != 'valid'
                or not raw['verification']['signature'] or not raw['verification']['payload']
                or account['type'] != 'User' or type(account['id']) is not int
                or login != key.split('/')[0]
                or actor['id'] != account['id'] or actor['login'] != login
                or author['name'] != login or author['email'] not in noreply
                or generator['login'] != 'web-flow' or type(generator['id']) is not int
                or committer['id'] != generator['id'] or committer['login'] != 'web-flow'
                or raw['committer']['name'] != 'GitHub'
                or not isinstance(raw['committer']['email'], str)
                or raw['committer']['email'].partition('@') != ('noreply', '@', 'github.com')):
            raise ValueError('GitHub generated merge identity/provenance rejected')
        allowed = tuple(raw[r][f] for r in ('author', 'committer') for f in ('name', 'email'))
    except (KeyError, TypeError):
        raise ValueError('GitHub generated merge identity/provenance unavailable') from None
    if historical:
        # No reliance on an advertised merge ref or a stored caller attestation:
        # GitHub must still serve and verify the exact signed immutable object.
        # Its parents bind the fresh merged PR; its tree must be exactly the
        # reviewed head now integrated as main, not a separate synthetic change.
        if (raw.get('tree', {}).get('sha') != plan['after']['tree']
                or _git(root, 'rev-parse', merge + '^{tree}') != plan['after']['tree']
                or _git(root, 'rev-parse', binding['ref']) != merge):
            raise ValueError('historical GitHub merge tree/ref binding changed')
        status = subprocess.run(['git', '-C', str(root), 'merge-base', '--is-ancestor',
                                 binding['base_sha'], binding['head_sha']], capture_output=True).returncode
        if status != 0:
            raise ValueError('historical GitHub merge requires exact fast-forward ancestry')
    # The exception is metadata only, never a commit in a source branch.
    source_heads = {sha for ref, sha in refs.items() if ref.startswith('refs/heads/')}
    local_refs = _git(root, 'for-each-ref', '--format=%(refname) %(objectname)')
    source_heads.update(line.split()[1] for line in local_refs.splitlines()
                        if line.split()[0].startswith(('refs/heads/', 'refs/remotes/')))
    for head in source_heads:
        status = subprocess.run(['git', '-C', str(root), 'merge-base', '--is-ancestor', merge, head],
                                capture_output=True).returncode
        if status != 1:
            raise ValueError('generated metadata reachable from source or ancestry unavailable')

    def fence():
        current = gh_api('repos/' + key)
        if (not current or current.get('id') != binding['repository_id']
                or current.get('full_name') != key or current.get('private') is not visibility
                or current.get('default_branch') != binding['base_ref']
                or current.get('owner', {}).get('id') != account['id']
                or current.get('owner', {}).get('login') != login
                or not current.get('permissions', {}).get('admin')):
            raise ValueError('GitHub PR merge repository proof changed')
        if snapshot() != initial:
            raise ValueError('GitHub PR lifecycle proof changed during verification')
        observed = dict(line.split()[::-1] for line in _git(root, 'ls-remote', '--refs', 'origin').splitlines())
        if observed != refs:
            raise ValueError('GitHub PR merge refs changed during verification')
        if (_git(root, 'for-each-ref', '--format=%(refname) %(objectname)') != local_refs
                or _git(root, 'remote', 'get-url', 'origin').removesuffix('.git').rstrip('/')
                != plan['after']['remote_url'].removesuffix('.git').rstrip('/')
                or _git(root, 'rev-parse', 'HEAD') != plan['after']['head']
                or _git(root, 'rev-parse', 'HEAD^{tree}') != plan['after']['tree']
                or sorted(line.split()[0] for line in _git(
                    root, 'rev-list', '--objects', '--all').splitlines()) != plan['clean_object_ids']
                or _git(root, 'status', '--porcelain')):
            raise ValueError('GitHub PR merge local proof changed')
    return merge, allowed, fence, historical


def verify_target(plan):
    """Verify actual independent Git/GitHub identities, not caller assertions."""
    target = plan['after']
    root = Path(target['worktree_path']).resolve(strict=True)
    remote = target['remote_url'].removesuffix('.git').rstrip('/')
    if not remote.startswith('https://github.com/') or remote == plan['before']['remote_url'].removesuffix('.git').rstrip('/'):
        raise ValueError('distinct GitHub target required')
    key = remote.removeprefix('https://github.com/')
    metadata = gh_api('repos/' + key)
    if not metadata or metadata['id'] != target['github_id'] or metadata['fork'] or metadata['is_template']:
        raise ValueError('target identity mismatch')
    if not metadata.get('permissions', {}).get('admin'):
        raise ValueError('target admin permission required')
    for prior in plan['preservation']:
        original = gh_api('repos/' + prior['repo'])
        if not original or original['id'] != prior['github_id'] or not original['private']:
            raise ValueError('original preservation identity/privacy changed')
        if prior.get('read_only') and not original['archived']:
            raise ValueError('preservation archive must remain read-only')
    original_branch=gh_api('repos/'+plan['preservation'][0]['repo']+'/branches/'+plan['before']['branch'])
    if not original_branch or original_branch['commit']['sha']!=plan['source_main']:
        raise ValueError('original main advanced; preserve the delta before cutover')
    branch = metadata['default_branch']
    if branch != target['branch']:
        raise ValueError('target default branch changed')
    branch_state = gh_api('repos/' + key + '/branches/' + branch)
    if not branch_state or branch_state['commit']['sha'] != target['head']:
        raise ValueError('target HEAD changed')
    if _git(root, 'remote', 'get-url', 'origin').removesuffix('.git').rstrip('/') != remote:
        raise ValueError('checkout origin mismatch')
    if _git(root, 'rev-parse', 'HEAD') != target['head'] or _git(root, 'rev-parse', 'HEAD^{tree}') != target['tree']:
        raise ValueError('checkout HEAD/tree mismatch')
    if _git(root, 'status', '--porcelain') or _git(root, 'branch', '--show-current') != branch:
        raise ValueError('clean default-branch checkout required')
    common = Path(_git(root, 'rev-parse', '--git-common-dir'))
    common = (root / common).resolve() if not common.is_absolute() else common.resolve()
    if common != (root / '.git').resolve() or (common / 'objects/info/alternates').exists():
        raise ValueError('independent checkout required')
    if _git(root, 'rev-parse', '--abbrev-ref', '@{u}') != 'origin/' + branch:
        raise ValueError('upstream mismatch')
    refs = dict(line.split()[::-1] for line in _git(root, 'ls-remote', '--refs', 'origin').splitlines())
    if refs != target['advertised_refs']:
        raise ValueError('target ref set changed')
    objects = sorted(line.split()[0] for line in _git(root, 'rev-list', '--objects', '--all').splitlines())
    if objects != plan['clean_object_ids']:
        raise ValueError('independent checkout object set changed')
    generated = None
    if 'github_generated_pr_merge' in plan:
        generated = _private_pr_merge(plan, root, key, metadata, refs)
    redacted = ('Source review', 'release@example.invalid') * 2
    for line in _git(root, 'log', '--all', '--format=%H%x00%an%x00%ae%x00%cn%x00%ce').splitlines():
        sha, *identity = line.split('\0')
        if tuple(identity) != redacted and not (
                generated and sha == generated[0] and tuple(identity) == generated[1]):
            raise ValueError('public Git identity changed')
    raw_nv = (root / 'NV.txt').read_bytes()
    if raw_nv != (str(plan['version']) + '\n').encode():
        raise ValueError('NV must be preserved exactly')
    manifest = load_manifest(Path(plan['private_manifest']))
    if manifest['project_id'] != plan['project_id']:
        raise ValueError('private command binding project mismatch')
    if generated:
        generated[2]()
    return {'private': metadata['private'], 'head': target['head'], 'manifest': manifest,
            'identity_verification': ('github-generated-merged-pr-metadata-v1' if generated[3]
                                      else 'github-generated-private-pr-merge-v1') if generated else 'redacted-source-v1'}


def _check_state(conn, plan):
    before = plan['before']
    row = conn.execute('SELECT * FROM repositories WHERE repository_id=? AND project_id=?',
                       (before['repository_id'], plan['project_id'])).fetchone()
    if row is None or dict(row) != before:
        raise ValueError('canonical repository state changed')
    others = conn.execute('SELECT repository_id FROM repositories WHERE project_id=? AND canonical=1',
                          (plan['project_id'],)).fetchall()
    if [r[0] for r in others] != [before['repository_id']]:
        raise ValueError('canonical identity ambiguous')
    project = conn.execute('SELECT versione,git_version_source FROM projects WHERE project_id=?',
                           (plan['project_id'],)).fetchone()
    if tuple(project) != (plan['version'], 'NV.txt'):
        raise ValueError('version source/value changed')


def execute(path, plan, *, apply=False, receipt_path=None):
    verified = verify_target(plan)
    if not apply:
        with store.connect(path, True) as conn:
            _check_state(conn, plan)
            for command in verified['manifest']['commands']:
                row=conn.execute('SELECT source_digest FROM project_operations WHERE project_id=? AND operation=?',(plan['project_id'],command['key'])).fetchone()
                if row is None or row[0]!=command['source_digest']:
                    raise ValueError('private command binding definition changed')
        return {'status': 'PREPARED', 'writes': 0, 'target_private': verified['private'], 'version': plan['version'],
                'identity_verification': verified.get('identity_verification', 'redacted-source-v1')}
    if verified['private']:
        raise ValueError('publication approval and public target required before routing activation')
    if receipt_path is None:
        raise ValueError('private receipt path required')
    receipt_path = Path(receipt_path).expanduser().resolve()
    if receipt_path.exists():
        prior = json.loads(receipt_path.read_text())
        if prior.get('plan') != plan:
            raise ValueError('cutover receipt conflict')
        with store.connect(path, True) as conn:
            row = conn.execute('SELECT * FROM repositories WHERE repository_id=?', (plan['before']['repository_id'],)).fetchone()
            if prior.get('state') in ('prepared', 'committed') and dict(row) == prior['after']:
                prior['state'] = 'committed'
                _receipt(receipt_path, prior)
                return prior
        raise ValueError('existing receipt requires reconciliation')
    with store.writer(path) as conn:
        _check_state(conn, plan)
        # Provider/checkout checks are repeated under the short canonical lock,
        # fencing changes between the read-only plan and activation.
        verified = verify_target(plan)
        if verified['private']:
            raise ValueError('target visibility changed')
        for command in verified['manifest']['commands']:
            row = conn.execute('SELECT source_digest FROM project_operations WHERE project_id=? AND operation=?',
                               (plan['project_id'], command['key'])).fetchone()
            if row is None or row[0] != command['source_digest']:
                raise ValueError('private command binding definition changed')
        receipt_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup = receipt_path.with_suffix('.before.sqlite')
        fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        # The writer lock excludes all canonical owners. Use a separate read
        # connection for SQLite online backup to avoid backing up a write txn.
        with sqlite3.connect('file:' + str(Path(path).resolve()) + '?mode=ro', uri=True, factory=store.ClosingConnection) as source, sqlite3.connect(backup, factory=store.ClosingConnection) as dest:
            source.backup(dest)
            if dest.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or dest.execute('PRAGMA foreign_key_check').fetchone():
                raise ValueError('cutover backup failed')
        before = plan['before']
        target = plan['after']
        after = {**before, 'location': target['worktree_path'], 'kind': 'local', 'branch': target['branch'],
                 'head': target['head'], 'status': 'active', 'repository_kind': 'local_worktree',
                 'worktree_path': target['worktree_path'], 'remote_url': target['remote_url']}
        operations_before=[dict(r) for r in conn.execute('SELECT operation_id,workdir,source_ref,source_digest,execution_allowed,enabled_status FROM project_operations WHERE project_id=?',(plan['project_id'],))]
        receipt = {'operations_before':operations_before,'state': 'prepared', 'plan': plan, 'after': after, 'backup': str(backup),
                   'event_id': str(uuid.uuid4()), 'timestamp': store.utc(), 'version_unchanged': plan['version']}
        _receipt(receipt_path, receipt)
        conn.execute('''UPDATE repositories SET location=?,kind=?,branch=?,head=?,status=?,repository_kind=?,worktree_path=?,remote_url=?
                        WHERE repository_id=? AND project_id=?''',
                     tuple(after[k] for k in ['location','kind','branch','head','status','repository_kind','worktree_path','remote_url']) +
                     (before['repository_id'], plan['project_id']))
        # Rebind only exact old absolute workdirs; keep IDs, digests and every
        # execution permission unchanged. Relative command cwd uses the new row.
        conn.execute('UPDATE project_operations SET workdir=? WHERE project_id=? AND workdir=?',
                     (target['worktree_path'], plan['project_id'], before['worktree_path']))
        for command in verified['manifest']['commands']:
            conn.execute('UPDATE project_operations SET source_ref=? WHERE project_id=? AND operation=?',
                         (plan['private_manifest'], plan['project_id'], command['key']))
        conn.execute('''INSERT INTO git_history(event_id,timestamp_utc,project_id,repository_id,actor,command_json,
                        exit_code,initial_head,final_head,origin,coverage) VALUES(?,?,?,?,?,?,0,?,?,?,?)''',
                     (receipt['event_id'],receipt['timestamp'],plan['project_id'],before['repository_id'],
                      'canonical-owner',json.dumps({'operation':'canonical-repository-cutover','receipt':str(receipt_path)}),
                      plan['source_main'],target['head'],'canonical-repository-cutover','verified-source-cutover;not-a-release'))
        if conn.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('cutover foreign key failure')
        receipt['operations_after']=[dict(r) for r in conn.execute('SELECT operation_id,workdir,source_ref,source_digest,execution_allowed,enabled_status FROM project_operations WHERE project_id=?',(plan['project_id'],))]
        _receipt(receipt_path,receipt)
        assert dict(conn.execute('SELECT * FROM repositories WHERE repository_id=?',(before['repository_id'],)).fetchone()) == after
    receipt['state'] = 'committed'
    _receipt(receipt_path, receipt)
    return receipt


def _receipt(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(value, handle, indent=2)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def rollback(path, receipt_path):
    """Restore only an unchanged source binding, never an old database snapshot."""
    receipt_path=Path(receipt_path)
    receipt=json.loads(receipt_path.read_text())
    plan=receipt['plan']
    verify_target(plan)
    with store.writer(path) as conn:
        row=dict(conn.execute('SELECT * FROM repositories WHERE repository_id=?',(plan['before']['repository_id'],)).fetchone())
        if receipt['state']=='rolled_back' and row==plan['before']:
            return receipt
        if row!=receipt['after']:
            raise ValueError('rollback source binding changed')
        project=conn.execute('SELECT versione FROM projects WHERE project_id=?',(plan['project_id'],)).fetchone()
        if project[0]!=plan['version']:
            raise ValueError('rollback cannot undo a subsequent release')
        operations=[dict(r) for r in conn.execute('SELECT operation_id,workdir,source_ref,source_digest,execution_allowed,enabled_status FROM project_operations WHERE project_id=?',(plan['project_id'],))]
        if operations!=receipt['operations_after']:
            raise ValueError('rollback command bindings changed')
        original=gh_api('repos/'+plan['preservation'][0]['repo'])
        if not original or not original['private'] or original['id']!=plan['preservation'][0]['github_id']:
            raise ValueError('rollback original identity/privacy changed')
        # Verify the new canonical target has not advanced since activation.
        branch=gh_api('repos/'+plan['after']['remote_url'].removeprefix('https://github.com/').removesuffix('.git')+'/branches/'+plan['after']['branch'])
        if not branch or branch['commit']['sha']!=plan['after']['head']:
            raise ValueError('rollback target advanced; preserve and reconcile')
        before=plan['before']
        fields=['location','kind','branch','head','status','repository_kind','worktree_path','remote_url']
        conn.execute('UPDATE repositories SET '+','.join(k+'=?' for k in fields)+' WHERE repository_id=?',tuple(before[k] for k in fields)+(before['repository_id'],))
        for op in receipt['operations_before']:
            conn.execute('UPDATE project_operations SET workdir=?,source_ref=? WHERE operation_id=?',(op['workdir'],op['source_ref'],op['operation_id']))
        conn.execute("""INSERT INTO git_history(event_id,timestamp_utc,project_id,repository_id,actor,command_json,exit_code,initial_head,final_head,origin,coverage)
            VALUES(?,?,?,?,?,?,0,?,?,?,?)""",(str(uuid.uuid4()),store.utc(),plan['project_id'],before['repository_id'],'canonical-owner',json.dumps({'operation':'rollback-canonical-repository-cutover','receipt':str(receipt_path)}),plan['after']['head'],plan['source_main'],'canonical-repository-cutover','verified-source-rollback;not-a-release'))
        if conn.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('rollback foreign key failure')
    receipt['state']='rolled_back'
    _receipt(receipt_path,receipt)
    return receipt
