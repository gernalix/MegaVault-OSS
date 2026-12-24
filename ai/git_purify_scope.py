"""Purification adapters for the canonical project-scope owner, never a selector copy."""
import inspect
from pathlib import Path

from . import git_purity_store as store
from .git_observe import git, norm
from .project_scope import (
    ScopeError, _local_git_check, active_status, build_scope, historical_registration,
)


def selected_projects(path, projects=None):
    scope = build_scope(Path(path))
    allowed = {p['project_id'] for p in scope['projects']}
    if projects is not None:
        allowed &= {p['project_id'] for p in projects}
    with store.connect(path, True) as conn:
        rows = [dict(p) for p in conn.execute('SELECT * FROM projects ORDER BY project_id')
                if p['project_id'] in allowed]
    return rows, scope


class WriteScope:
    """Bind a repository ID to its observed host/root/origin and recheck before writes.

    Explicit IDs use project-scope's explicit policy. Bulk writes additionally
    require continued membership of its default allowlist. No archive exception.
    """
    def __init__(self, path, project_id, repository_id=None, *, bulk=False):
        self.path = Path(path)
        self.project_id = project_id
        self.bulk = bulk
        scope = build_scope(self.path, project_ids=(project_id,))
        ids = [r['repository_id'] for r in scope['repositories'] if not historical_registration(r)]
        if repository_id is None:
            if len(ids) != 1:
                raise ScopeError('multiple/missing repositories: explicit --repository-id required')
            repository_id = ids[0]
        if repository_id not in ids:
            raise ScopeError('repository/project identity mismatch')
        self.repository_id = repository_id
        self.expected = self._row()
        row = self.expected
        if row['host_name'] != 'fedora' or not row['worktree_path'] or not norm(row['remote_url']):
            raise ScopeError('repository '+repository_id+': verified Fedora root and GitHub origin required; remote/legacy target unsupported')
        self.repo = Path(row['worktree_path']).expanduser().resolve()
        self.slug = norm(row['remote_url'])

    def _row(self):
        with store.connect(self.path, True) as conn:
            project = conn.execute('SELECT legacy_status FROM codex_project_index WHERE project_id=?',
                                   (self.project_id,)).fetchone()
            if project is None or not active_status(project['legacy_status']):
                raise ScopeError('inactive project or unverified lifecycle: purification is restricted to active projects')
            rows = [dict(r) for r in conn.execute('''SELECT r.repository_id,r.project_id,
                r.host_id,r.worktree_path,r.remote_url,r.repository_kind,r.canonical,
                h.name AS host_name FROM repositories r LEFT JOIN hosts h USING(host_id)
                WHERE repository_id=?''', (self.repository_id,))]
        if len(rows) != 1 or rows[0]['project_id'] != self.project_id:
            raise ScopeError('repository identity missing or changed')
        row=rows[0]
        if row['worktree_path']:
            root=Path(row['worktree_path']).expanduser().resolve()
            with store.connect(self.path,True) as conn:
                peers=conn.execute('SELECT repository_id,worktree_path FROM repositories WHERE host_id=?',(row['host_id'],)).fetchall()
            if any(p['repository_id']!=self.repository_id and p['worktree_path'] and Path(p['worktree_path']).expanduser().resolve()==root for p in peers):
                raise ScopeError('ambiguous repository IDs on the same host/root')
        return row

    def __call__(self, repo=None, slug=None):
        if self.bulk:
            scope = build_scope(self.path)
            if self.repository_id not in {r['repository_id'] for r in scope['repositories']}:
                raise ScopeError('repository no longer in default project-scope')
        # This is the canonical live root/origin + archive preflight, not a cache.
        build_scope(self.path, operation='modify', repository_ids=(self.repository_id,))
        if self._row() != self.expected:
            raise ScopeError('registered repository identity/host/root/origin changed')
        if repo is not None and Path(repo).resolve() != self.repo:
            raise ScopeError('write target root differs from authorized repository')
        if slug is not None and slug.lower() != self.slug:
            raise ScopeError('write target origin differs from authorized repository')

    def delegate(self, function, *args, **kwargs):
        return self._delegate(function, self, *args, **kwargs)

    def delegate_terminal_cleanup(self, function, task_repo, *args, **kwargs):
        """Bind cleanup to the terminal owner's directory in the same Git repository."""
        bound = Path(task_repo).expanduser().resolve()

        def check(repo=None, slug=None):
            if repo is None or Path(repo).resolve() == self.repo:
                self(repo, slug)
                return
            self(slug=slug)
            if Path(repo).resolve() != bound or not _local_git_check(str(bound), self.expected['remote_url']):
                raise ScopeError('terminal cleanup worktree identity changed')
            args = ('rev-parse', '--path-format=absolute', '--git-common-dir')
            source_status, source_common, _ = git(self.repo, *args)
            bound_status, bound_common, _ = git(bound, *args)
            listing_status, listing, _ = git(self.repo, 'worktree', 'list', '--porcelain', '-z')
            if (source_status or bound_status or listing_status or not source_common
                    or not bound_common or Path(source_common).resolve() != Path(bound_common).resolve()
                    or f'worktree {bound}' not in listing.split('\0')):
                raise ScopeError('terminal cleanup requires a linked worktree of the authorized repository')

        return self._delegate(function, check, *args, **kwargs)

    @staticmethod
    def _delegate(function, guard, *args, **kwargs):
        # Preflight must run inside the owner's lock.
        if 'scope_guard' not in inspect.signature(function).parameters:
            raise ScopeError('installed owner lacks scope_guard under its lock; delegated mutation blocked')
        return function(*args, scope_guard=guard, **kwargs)
