"""Live, project-scoped mechanical purification through the existing Git owner.

No AI calls, lifecycle storage, background work or protected-branch integration.
Unknown ownership is a blocker, not a semantic conflict or permission to delete.

# Project-scoped Git purification

`mv-git-purify` is the existing entrypoint; no additional worker or timer is used.

- `--project-id ID --plan --json` reads live remote default/heads, local refs,
  all registered Git worktrees (index, working tree, untracked and ignored
  artifacts), existing single-writer ownership and open PRs. It does not rely
  on a cached SQLite cleanliness flag. GitHub access failures are errors.
- `--project-id ID --apply-safe --json` repeats that inventory under the existing
  owner lock, performs clean default-branch fast-forwards and delegates
  collection of proved-integrated **terminal** task branches to the owner GC.
  Clean integrated terminal worktrees are privately archived with originals,
  verified contents and a Git bundle before their registrations are retired.
  Historical task branches are pending work until removed, never a PASS exception.
  Different local/remote tips of a terminal task require the owner's exact
  original remote receipt and verified private preservation of the later local
  source, with both tips independently integrated. Unexpected remote tips block.
  Stale queued owners can be recovered only from an exact already-merged PR
  receipt, matching clean source HEAD, current canonical history and catalog.
  Archival requires the actual --chat-id (or native CODEX_THREAD_ID).
  Scoped Web finalization uses the exact registered locally merged Web task
  ID instead; it cannot archive any peer and reports project state separately.
  Missing remote objects are fetched without changing refs or working files.
  The installed GC must advertise its ignored-artifact preservation safeguard.
  It does not mark active tasks terminal to permit cleanup. Remote collection
  uses the existing owner's compare-and-delete, never history rewriting.
- Work in an open PR stays with the existing integration pipeline. Active or
  unknown ownership, detached worktrees, dirty files, ignored artifacts in
  removable trees, sequencers and changed remote refs block mutation. Explicit `--archive-review` inputs bind the exact file/index fingerprints and
  current canonical revision before the owner preserves and retires an inactive
  checkout; an actual chat UUID is required. Historical lifecycle databases stay
  frozen; only reviewed terminal integrated Git checkouts may be archived. A
  retired C2 checkout additionally requires `retirement_sha256`, live inactive
  execution units, integrated history and no unpublished local changes; its
  original files and Git history are privately preserved without C3 DB writes.
  Ordinary unowned branch refs whose exact commits are ancestors of the live
  default branch can be deleted after explicit inactivity review with
  `--apply-safe --delete-integrated-branch BRANCH=SHA` (repeat per branch).
  No private bundle or chat UUID is needed: the canonical history retains
  every commit. The owner lock, exact ref deletion lease, absence of a task
  owner, checkout and open PR, and live readback are mandatory. Unknown
  ownership is never an automatic deletion permission. Archive reviews
  remain available for unique history, original files and recovery refs.
  A reviewed squash merge can use `merged_pr_number` to prove publication
  of the exact source tip and tree through the provider's merged PR record.
  A distinct rebased source also requires `merged_pr_head_sha` and proof
  that its patches are contained in the recorded merge. An unpublished
  branch reissued with different commit metadata uses `reissued_local_commit`
  and requires a matching single parent and tree, with no remote branch.
  Registered branches continue through their existing owner cleanup. An explicit
  archive review with `artifact` may preserve an ignored, unused project-local
  Python environment. Its exact HEAD/files and complete registered user-service
  inventory are checked twice; running consumers must use global Python.
  The complete original directory is relocated privately, never deleted, and
  services are neither restarted nor reconfigured. Only an
  actual unmerged index is labelled as requiring semantic AI resolution.
  Unknown/binary/secret/runtime artifact classification still needs explicit
  owner review; no artifact is implicitly selected for publication.
- The two explicitly registered Oracle Git roots use the existing bounded
  observer. A clean, fully verified deployment can PASS without a local write
  owner; any difference still requires the explicit remote alignment review.
- Explicit retirement-marker-bound `superseded` reviews can preserve the old
  Codex Roadmap control-plane sources through the owner's narrowly scoped
  verifier. These preserve history without manufacturing merged task states.
  All original data/bundles, open-PR checks and exact ref deletion leases remain.
- Native Codex turn-diff tree refs are retained application recovery metadata.
  Historical archive refs can be retained only with exact object/disposition/
  reason/evidence entries in `.github/git-history-review.json`, read from the
  live remote canonical commit or from the private SQLite record it pins.
  The document is reviewed historical evidence,
  not a lifecycle registry or cleanup permission. Unknown or changed refs still
  block. No capture, tag or archive ref is deleted by this classification.
- Rebasing can leave an equivalent original task tip. Cleanup still requires
  terminal ownership and the GC owner's exact private archival receipt, original
  directory and verified Git bundle; equivalence alone never authorizes it.
- `--reconcile --task-id ID --include REVIEWED_PATH` retains its
  private original snapshots and deterministic text reconciliation in an owned
  task tree. Add `--publish --test-command '["python3","-m","unittest",...]'`
  to execute reviewed targeted test argv and pass them to the existing single
  writer for validation on the combined candidate.
  No shell is used. Failing tests, changes made by tests to reviewed inputs,
  new unreviewed files or changed HEAD/index prevent publication. Source dirty
  files remain preserved in place; publication alone is not purification.
  A failed test can be retried with --resume-reconcile PROVENANCE_JSON only
  while the preserved source, index, task HEAD and prepared files still match.
  After integration, a clean source index with tracked working files exactly
  equal to the published tree can acknowledge that tree in the index and
  fast-forward normally; unpublished or staged contributions remain blockers.

The existing `--all` mode consumes project-scope's maintained/unarchived
allowlist and checks every repository independently with the same live engine.
Use --exclude-project SLUG for explicit exclusions. A blocked repository does
not prevent independent repositories from being handled. Every --apply-safe
refreshes the selected project's SQLite observations and checks the metadata.
Explicit targets
use that owner's explicit policy, without an archive exception. Multi-repository
projects require `--repository-id`; remote hosts and legacy origins fail closed.
Every mutation rechecks `operation=modify` plus the bound ID/host/root/origin
under the existing owner lock. Delegated GC/archive/reconciliation require an
owner API accepting `scope_guard`; older installations block before writing.
Automatic goal reservation is eligible only for observed conflicts, never for
standard dirty/upstream/fast-forward work. Apply
project-scoped operations to the selected repository; no global filesystem scan
or blanket reconciliation is implied. Status codes: 0 PASS/plan without pending
work, 3 BLOCKED, 4 PARTIAL or queued, 5 reconciliation needs semantic resolution,
2 invalid request or failed observation. A project is PASS only after the final
live inventory proves canonical local default = tracking ref = server SHA, clean
checkouts, no extra branch work, no unowned worktree and no open PR. No APK or NV
change is part of Git purification.
"""
from contextlib import closing
import hashlib
import importlib
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
from . import git_writer_owner, private_storage
from .runtime_db import RUNTIME_DB


def run(*args, cwd=None):
    p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=90,
                       env=dict(os.environ, GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0'))
    if p.returncode:
        raise ValueError('purification command failed: ' + args[0])
    return p.stdout.rstrip('\n')


def git(repo, *args):
    return run('git', '-C', str(repo), *args)


def owner():
    return git_writer_owner.load_writer()


def remote(repo):
    lines = git(repo, 'ls-remote', '--symref', 'origin', 'HEAD', 'refs/heads/*').splitlines()
    heads = {}; default = None
    for line in lines:
        fields = line.split()
        if fields[:1] == ['ref:'] and fields[-1] == 'HEAD':
            default = fields[1].removeprefix('refs/heads/')
        elif len(fields) == 2 and fields[1].startswith('refs/heads/'):
            heads[fields[1].removeprefix('refs/heads/')] = fields[0]
    if not default or default not in heads:
        raise ValueError('live remote default branch unavailable')
    return default, heads


def ancestry(repo, tip, base):
    p = subprocess.run(['git', '-C', str(repo), 'merge-base', '--is-ancestor', tip, base],
                       capture_output=True, timeout=30)
    if p.returncode not in (0, 1):
        return None
    return p.returncode == 0


def tree_state(path):
    path = Path(path)
    status = git(path, 'status', '--porcelain=v1', '-z', '--untracked-files=all')
    ignored = git(path, 'ls-files', '--others', '--ignored', '--exclude-standard', '-z')
    names = ('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge',
             'rebase-apply', 'sequencer', 'index.lock')
    path_args = []
    for name in names:
        path_args.extend(('--git-path', name))
    metadata = git(path, 'rev-parse', *path_args, '--verify', 'HEAD').split('\n')
    if len(metadata) == len(names) + 1:
        *locations, head = metadata
    else:
        # A Git directory containing a newline has an ambiguous batch response.
        locations = [git(path, 'rev-parse', '--git-path', name) for name in names]
        head = git(path, 'rev-parse', 'HEAD')
    operation = []
    for name, raw_location in zip(names, locations):
        location = Path(raw_location)
        if not location.is_absolute():
            location = path / location
        if location.exists():
            operation.append(name)
    # Names, never file contents, are included in reports. Ignored artifacts veto GC.
    return {'path': str(path), 'head': head,
            'status': status.split('\0') if status else [],
            'ignored_count': len([x for x in ignored.split('\0') if x]),
            'ignored_sample': [x for x in ignored.split('\0') if x][:20],
            'operation': operation}


def published_working_tree_match(path,state,remote_sha):
    # A clean index and a tracked working copy already equal to the published
    # tree can be acknowledged in the index before a normal fast-forward.
    # No working files are rewritten to reconcile the source checkout.
    if state['operation'] or any(s and s[:2]!='??' and s[0]!=' ' for s in state['status']):
        return False
    # Hidden index flags can make diff suppress a local contribution.
    if any(item and not item.startswith('H ') for item in git(path,'ls-files','-v','-z').split('\0')):
        return False
    # New local files may already have been published by reviewed reconciliation.
    # Verify exact blob and mode before acknowledging them in the index.
    published_new=list(filter(None,git(path,'ls-files','--others','--exclude-standard','-z').split('\0')))
    for name in published_new:
        original=Path(path)/name
        if original.is_symlink() or not original.is_file():return False
        entry=git(path,'ls-tree',remote_sha,'--',name).split()
        if len(entry)<3 or entry[1]!='blob':return False
        if git(path,'hash-object','--',name)!=entry[2]:return False
        if bool(original.stat().st_mode&0o111)!=(entry[0]=='100755'):return False
    for args in (('diff','--cached','--quiet','HEAD','--'),('diff','--quiet',remote_sha,'--','.',*[':(literal,exclude)'+n for n in published_new])):
        result=subprocess.run(['git','-C',str(path),*args],capture_output=True,
                              env=dict(os.environ,GIT_OPTIONAL_LOCKS='0'),timeout=90)
        if result.returncode:return False
    return True



REF_PRESERVATION_ROOT=Path.home()/'.local/state/megavault/preserved-git-refs'


def verify_reviewed_merged_pr(slug, number, branch, sha, default, replacement):
    """Verify the exact same-repository source and its integrated replacement."""
    pr = json.loads(run('gh', 'api', f'repos/{slug}/pulls/{number}'))
    head = pr['head']
    base = pr['base']
    if (pr['number'] != int(number) or pr['state'] != 'closed' or pr['merged'] is not True
            or (branch is not None and head['ref'] != branch) or head['sha'] != sha
            or (head['repo'] or {}).get('full_name', '').lower() != slug.lower()
            or base['ref'] != default
            or (base['repo'] or {}).get('full_name', '').lower() != slug.lower()
            or pr['merge_commit_sha'] != replacement):
        raise ValueError('exact merged PR receipt required for the reviewed branch and replacement')


def archive_reviewed_ref(repo,review_file,*,scope_guard):
    """Retire an exact duplicate commit ref after verified private preservation."""
    import uuid
    review_file=Path(review_file)
    if review_file.is_symlink():raise ValueError('owned review file required')
    raw=review_file.read_bytes();review=json.loads(raw)
    required={'repository','ref','expected_sha','replacement_commit','canonical_sha','chat_id','reason'}
    retired='retirement_sha256' in review
    if retired:required|={'retirement_sha256','disposition'}
    merged_pr=review.get('merged_pr_number')
    pr_head=review.get('merged_pr_head_sha')
    reissued=review.get('reissued_local_commit')
    required.update(review.keys() & {'merged_pr_number','merged_pr_head_sha','reissued_local_commit'})
    if set(review)!=required or not all(isinstance(x,str) and x.strip() for x in review.values()):
        raise ValueError('complete ref review required')
    uuid.UUID(review['chat_id'])
    repo=Path(repo).resolve();ref=review['ref'];sha=review['expected_sha']
    if Path(review['repository']).resolve()!=repo:raise ValueError('ref review repository mismatch')
    if not re.fullmatch(r'refs/(backup|codex/snapshots|heads|remotes/origin)/[A-Za-z0-9._/-]+',ref) and not (retired and ref in {'refs/c2-read/main','refs/stash'}):
        raise ValueError('only reviewed recovery commit refs may be retired')
    is_branch=ref.startswith(('refs/heads/','refs/remotes/origin/'))
    if merged_pr and (retired or not is_branch or not re.fullmatch(r'[1-9][0-9]{0,9}',merged_pr)):
        raise ValueError('merged PR review requires a valid PR number and a branch ref')
    if pr_head and (not merged_pr or pr_head==sha or not re.fullmatch(r'[0-9a-f]{40}',pr_head)):
        raise ValueError('a rebased source review requires the distinct exact merged PR head SHA')
    if reissued and (reissued!='true' or retired or merged_pr or not ref.startswith('refs/heads/')):
        raise ValueError('reissued commit review requires an exclusively local branch ref')
    git(repo,'check-ref-format',ref)
    for key in ['expected_sha','replacement_commit','canonical_sha']:
        if not re.fullmatch(r'[0-9a-f]{40}',review[key]):raise ValueError('exact commit IDs required')
    writer=owner();root=REF_PRESERVATION_ROOT/hashlib.sha256(raw).hexdigest()
    with writer.RepoLock(scope_guard.slug):
        scope_guard(repo,scope_guard.slug)
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
            raise ValueError('private ref preservation root required')
        if root==repo or repo in root.resolve().parents:raise ValueError('preservation must be outside repository')
        bundle=root/'commits.bundle';receipt=root/'receipt.json'
        current=subprocess.run(['git','-C',str(repo),'show-ref','--verify','--hash',ref],capture_output=True,text=True)
        if current.returncode and receipt.exists():
            saved=json.loads(receipt.read_text())
            if saved.get('status')=='retired' and saved.get('review_sha256')==root.name:
                git(repo,'bundle','verify',str(bundle))
                if git(repo,'bundle','list-heads',str(bundle),ref).split()==[sha,ref]:return saved
        if current.returncode or current.stdout.strip()!=sha:raise ValueError('reviewed ref changed or absent')
        default,heads=remote(repo)
        if heads[default]!=review['canonical_sha']:raise ValueError('canonical changed since ref review')
        replacement=review['replacement_commit']
        verifier=None
        if retired:
            import importlib
            verifier=getattr(importlib.import_module('repo_gc'),'verify_retired_source',None)
            if verifier is None:raise ValueError('installed owner lacks explicit retired-source verification')
            if replacement!=review['canonical_sha']:raise ValueError('retired source replacement must be current canonical')
            verifier(repo,review,scope_guard)
        if git(repo,'cat-file','-t',sha)!='commit' or ancestry(repo,replacement,heads[default]) is not True:
            raise ValueError('reviewed replacement is not integrated')
        if not retired and git(repo,'rev-parse',sha+'^{tree}')!=git(repo,'rev-parse',replacement+'^{tree}'):
            raise ValueError('ref has unpublished contents; integrate them first')
        branch=ref.removeprefix('refs/heads/').removeprefix('refs/remotes/origin/')
        if merged_pr:
            verify_reviewed_merged_pr(scope_guard.slug,merged_pr,None if pr_head else branch,
                                      pr_head or sha,default,replacement)
            if pr_head:
                patches=git(repo,'cherry',replacement,sha).splitlines()
                if not patches or any(not patch.startswith('- ') for patch in patches):
                    raise ValueError('reviewed source is not patch-equivalent to the merged PR')
        if reissued:
            original_parents=git(repo,'show','-s','--format=%P',sha).split()
            published_parents=git(repo,'show','-s','--format=%P',replacement).split()
            if branch in heads or len(original_parents)!=1 or original_parents!=published_parents:
                raise ValueError('local reissue requires one identical parent and no remote branch')
        scope_guard(repo,scope_guard.slug)
        if not bundle.exists():git(repo,'bundle','create',str(bundle),ref)
        bundle.chmod(0o600);git(repo,'bundle','verify',str(bundle))
        if git(repo,'bundle','list-heads',str(bundle),ref).split()!=[sha,ref]:raise ValueError('bundle head mismatch')
        for name,data in [('review.json',raw)]:
            with (root/name).open('wb') as stream:
                os.chmod(root/name,0o600);stream.write(data)
        scope_guard(repo,scope_guard.slug)
        live_heads=remote(repo)[1]
        if live_heads[default]!=review['canonical_sha']:raise ValueError('canonical advanced before ref retirement')
        if reissued and branch in live_heads:raise ValueError('reissued source branch appeared on the remote')
        if is_branch:
            if branch==default:raise ValueError('canonical branch cannot be retired')
            if writer._task_by_branch(scope_guard.slug,branch) and not retired:
                raise ValueError('registered branch must use existing owner cleanup')
            if 'branch refs/heads/'+branch+'\n' in git(repo,'worktree','list','--porcelain')+'\n':
                raise ValueError('checked-out branch cannot be retired')
            if not (retired or merged_pr or reissued) and ancestry(repo,sha,review['canonical_sha']) is not True:
                raise ValueError('branch commits are not integrated')
            if retired:verifier(repo,review,scope_guard,branch=branch)
            if any(p['head']['ref']==branch for p in read_prs(scope_guard.slug)):
                raise ValueError('branch still has an open PR')
        if retired:verifier(repo,review,scope_guard)
        if ref.startswith('refs/remotes/origin/'):
            branch=ref.removeprefix('refs/remotes/origin/')
            default,heads=remote(repo)
            if branch==default or heads.get(branch)!=sha:raise ValueError('reviewed remote branch changed')
            scope_guard(repo,scope_guard.slug)
            # Exact deletion lease protects a concurrently updated remote tip;
            # no surviving branch history is rewritten.
            git(repo,'push','--force-with-lease=refs/heads/'+branch+':'+sha,'origin',':refs/heads/'+branch)
            if branch in remote(repo)[1]:raise ValueError('remote branch deletion not verified')
        remaining=subprocess.run(['git','-C',str(repo),'show-ref','--verify','--hash',ref],capture_output=True,text=True)
        if remaining.returncode==0:
            if remaining.stdout.strip()!=sha:raise ValueError('reviewed local ref changed')
            git(repo,'update-ref','-d',ref,sha)
        result={'status':'retired','ref':ref,'head':sha,'replacement_commit':replacement,
                'preservation':str(root),'review_sha256':root.name}
        if merged_pr:
            result['merged_pr_number']=int(merged_pr)
        if pr_head:
            result['merged_pr_head_sha']=pr_head
        if reissued:
            result['reissued_local_commit']=True
        with receipt.open('w') as stream:
            os.chmod(receipt,0o600);json.dump(result,stream,sort_keys=True)
        return result


def read_prs(slug):
    pages=json.loads(run('gh','api','--paginate','--slurp',
                         'repos/'+slug+'/pulls?state=open&per_page=100'))
    if not isinstance(pages,list) or any(not isinstance(page,list) for page in pages):
        raise ValueError('PR coverage unavailable')
    return [p for page in pages for p in page]


def _read_private_history_review(pointer, slug, path):
    revision = pointer.get('revision')
    expected_hash = pointer.get('sha256')
    if (set(pointer) != {'version', 'repository', 'revision', 'sha256'}
            or pointer.get('repository') != slug
            or not isinstance(revision, str) or not re.fullmatch('[0-9a-f]{40}', revision)
            or not isinstance(expected_hash, str) or not re.fullmatch('[0-9a-f]{64}', expected_hash)):
        raise ValueError('invalid private historical ref review pointer')
    try:
        database = private_storage.private_file(RUNTIME_DB)
        private_storage.private_dir(database.parent)
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('PRAGMA trusted_schema = OFF')
            row = db.execute(
                'SELECT sha256, content FROM historical_git_record WHERE revision = ? AND source_path = ?',
                (revision, path),
            ).fetchone()
    except (OSError, sqlite3.Error, ValueError):
        raise ValueError('private historical ref review unavailable') from None
    if not row or not isinstance(row[1], bytes) or (
            row[0] != bytes.fromhex(expected_hash) or hashlib.sha256(row[1]).hexdigest() != expected_hash):
        raise ValueError('private historical ref review content mismatch')
    try:
        return json.loads(row[1])
    except (UnicodeError, ValueError):
        raise ValueError('invalid private historical ref review content') from None


def retained_refs(repo, slug, canonical, refs):
    """Keep native snapshots and exact, canonically reviewed historical refs.

    Review data is read from the live remote commit, never a dirty worktree.
    This is historical evidence, not permission to alter a ref or task state.
    """
    path='.github/git-history-review.json';review={}
    if git(repo,'ls-tree',canonical,'--',path):
        document=json.loads(git(repo,'show',canonical+':'+path))
        if isinstance(document, dict) and document.get('version') == 2:
            document = _read_private_history_review(document, slug, path)
        if not isinstance(document, dict) or document.get('version') != 1 or document.get('repository') != slug:
            raise ValueError('historical ref review identity/schema mismatch')
        review=document.get('refs')
        if not isinstance(review,dict):raise ValueError('invalid historical ref review')
        for name, entry in review.items():
            if (not isinstance(entry, dict)
                    or set(entry) != {'object', 'disposition', 'evidence', 'reason'}
                    or not all(isinstance(value, str) and value.strip() for value in entry.values())
                    or not re.fullmatch('[0-9a-f]{40,64}', entry['object'])
                    or entry['disposition'] not in {
                        'already_integrated', 'obsolete', 'archive_only', 'superseded',
                        'completed_checkpoint',
                    }):
                raise ValueError('incomplete historical ref review')
            if name.startswith(('refs/archive/', 'refs/tags/archive/')):
                continue
            # Keep the publisher's documented quarantine in place. These
            # references may contain unpublished material and are never GC targets.
            from .installation import profile
            if (slug.lower() == profile().get('history_repository') and entry['disposition'] == 'archive_only'
                    and (name == 'refs/archive-quarantine/' + entry['object'][:12]
                         or re.fullmatch(r'refs/kuma-backups/publisher-quarantine-[0-9]{8}', name))):
                continue
            raise ValueError('incomplete historical ref review')
    retained={};types={}
    uuid=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    capture=r'refs/codex/turn-diffs/captures/[0-9]+/'+uuid+r'/base'
    checkpoint=r'refs/codex/turn-diffs/checkpoints/[0-9a-f]{32}/[0-9a-f]{32}/[0-9]+/'+uuid
    for name,tip in refs.items():
        entry=review.get(name)
        if entry and entry['object']==tip:
            retained[name]={'ref':name,'object':tip,'reason':entry['reason'],'evidence':entry['evidence']}
        elif re.fullmatch(capture,name) or re.fullmatch(checkpoint,name):
            if tip not in types:types[tip]=git(repo,'cat-file','-t',tip)
            if types[tip]=='tree':
                retained[name]={'ref':name,'object':tip,'reason':'native Codex recovery snapshot; retained, never collected'}
    return retained


def inventory(repo, slug, writer=None, prs=None):
    repo = Path(repo).resolve(); writer = writer or owner()
    # GitHub names are case insensitive, the existing owner's filesystem keys are not.
    actual_slug = writer._repo_slug(repo) if hasattr(writer, '_repo_slug') else slug
    if actual_slug.lower() != slug.lower():
        raise ValueError('single-writer repository identity mismatch')
    slug = actual_slug
    default, heads = remote(repo)
    live_prs=prs is None
    if live_prs:
        prs=read_prs(slug)
    if not isinstance(prs, list):
        raise ValueError('PR coverage unavailable')
    records={}
    if hasattr(writer,'_task_dir_for_slug'):
        for record in writer._task_dir_for_slug(slug).glob('*.json'):
            value=json.loads(record.read_text())
            records.setdefault(str(value.get('worktree') or ''),[]).append(value)
    trees = []
    worktree_listing = git(repo, 'worktree', 'list', '--porcelain', '-z')
    if len(worktree_listing.split('\0\0')) > 500:
        raise ValueError('worktree coverage exceeds bounded inventory')
    for block in worktree_listing.split('\0\0'):
        fields = dict(line.partition(' ')[::2] for line in block.split('\0') if line)
        if 'worktree' not in fields:
            continue
        state = tree_state(fields['worktree'])
        state['branch'] = fields.get('branch', '').removeprefix('refs/heads/')
        state['locked'] = 'locked' in fields
        owners=records.get(state['path'],[])
        state['owner_status']=owners[0].get('status') if len(owners)==1 else None
        state['frozen_history']=bool(len(owners)==1 and owners[0].get('roadmap_prompt_id'))
        state['head_integrated']=ancestry(repo,state['head'],heads[default])
        if state['path']==str(repo) and state['branch']==default and state['status']:
            state['published_working_tree_match']=published_working_tree_match(repo,state,heads[default])
        trees.append(state)
    refs = {}
    ref_listing = git(repo, 'for-each-ref', '--format=%(refname) %(objectname)')
    for line in ref_listing.splitlines():
        name, sha = line.split(' ', 1); refs[name] = sha
    history=retained_refs(repo,slug,heads[default],refs)
    branches = []
    names = set(heads) | {name.removeprefix('refs/heads/') for name in refs if name.startswith('refs/heads/')}
    for branch in sorted(names - {default}):
        found = writer._task_by_branch(slug, branch)
        payload = found[1] if found else None
        local = refs.get('refs/heads/' + branch)
        tip = local or heads.get(branch)
        tips = set(filter(None, (local, heads.get(branch))))
        integrated = [ancestry(repo, sha, heads[default]) for sha in tips]
        preserved=False
        if payload and payload.get('status')=='merged' and hasattr(writer,'_repo_slug') and not all(integrated):
            gc=importlib.import_module('repo_gc')
            if hasattr(gc,'preserved_patch_equivalent'):
                preserved=gc.preserved_patch_equivalent(payload,tip,heads[default])
                if preserved:
                    preserved=all(sha==tip or ancestry(repo,sha,heads[default]) is True for sha in tips)
        split_preserved=False
        if payload and local and heads.get(branch) and hasattr(writer,'_repo_slug'):
            gc=importlib.import_module('repo_gc')
            if hasattr(gc,'preserved_integrated_split_tips'):
                split_preserved=gc.preserved_integrated_split_tips(payload,local,heads[branch],heads[default])
        branches.append({'branch': branch, 'local_sha': local, 'remote_sha': heads.get(branch),
                         'integrated': all(integrated) if None not in integrated else None,
                         'preserved_patch_equivalent':preserved,
                         'preserved_integrated_split_tips':split_preserved,
                         'task_status': payload.get('status') if payload else None,
                         'task_id': payload.get('task_id') if payload else None,
                         'terminal_evidence':bool(payload and payload.get('terminal_evidence')),
                         'frozen_history':bool(payload and payload.get('roadmap_prompt_id')),
                         'tip': tip})
    state = {'repository': str(repo), 'identity': slug, 'default_branch': default,
             'remote_sha': heads[default], 'remote_heads': heads, 'refs': refs,
             'reviewed_history':history,
             'canonical_upstream':git(repo,'for-each-ref','--format=%(upstream)','refs/heads/'+default),
             'worktrees': trees, 'branches': branches,
             'open_prs': [{'number': p['number'], 'head': p.get('head', {}).get('ref'),
                           'base': p.get('base', {}).get('ref'),
                           'url': p.get('html_url')} for p in prs]}
    if (remote(repo) != (default, heads) or
            git(repo,'for-each-ref','--format=%(refname) %(objectname)') != ref_listing or
            git(repo,'worktree','list','--porcelain','-z') != worktree_listing):
        raise ValueError('Git inventory changed during scan; retry from new evidence')
    if live_prs and read_prs(slug) != prs:
        raise ValueError('PR state changed during inventory')
    for original in trees:
        checked=tree_state(original['path'])
        if any(checked[k] != original[k] for k in checked):
            raise ValueError('worktree changed during scan; no completion evidence')
    state['fingerprint'] = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    return state


def classify(state):
    blockers = []; actions = []; semantic = []; retained = []
    repo = state['repository']; default = state['default_branch']; remote_sha = state['remote_sha']
    branches = {b['branch']: b for b in state['branches']}
    canonical = next((w for w in state['worktrees'] if w['path'] == repo), None)
    for w in state['worktrees']:
        b = branches.get(w['branch'])
        if w['operation']:
            blockers.append({'path': w['path'], 'reason': 'Git operation or index lock', 'markers': w['operation']})
            if any(s[:2] in ('DD', 'AU', 'UD', 'UA', 'DU', 'AA', 'UU') for s in w['status']):
                semantic.append({'path': w['path'], 'reason': 'unmerged index requires semantic resolution'})
        if w['status'] and not (w['path']==repo and w.get('published_working_tree_match')
                                and w.get('head_integrated') is True):
            blockers.append({'path': w['path'], 'reason': 'recoverable staged/unstaged/untracked work; preserve and review'})
        if w['locked']:
            blockers.append({'path': w['path'], 'reason': 'locked worktree'})
        terminal=(b and (b['task_status']=='merged' or
                          (b['task_status']=='superseded' and b.get('terminal_evidence'))))
        if w['path'] != repo and w.get('owner_status')!='merged' and not terminal:
            blockers.append({'path': w['path'], 'reason': 'active or unattributed worktree',
                             'task_status': b['task_status'] if b else None})
        archivable = (w['path'] != repo and (w.get('owner_status')=='merged' or terminal)
                      and w.get('head_integrated') is True
                      and not w['status'] and not w['operation'] and not w['locked'])
        if archivable:
            actions.append({'action':'archive_integrated_worktree','path':w['path'],
                            'expected_sha':w['head']})
        elif w['path'] != repo and w['ignored_count']:
            blockers.append({'path': w['path'], 'reason': 'ignored artifacts preserved; GC unsafe', 'count': w['ignored_count']})
    for name,tip in state['refs'].items():
        if name.startswith(('refs/heads/','refs/remotes/')):
            continue
        if name in state.get('reviewed_history',{}):
            retained.append(state['reviewed_history'][name])
            continue
        if not name.startswith('refs/tags/') or ancestry(repo,tip,remote_sha) is not True:
            blockers.append({'ref':name,'reason':'extra recovery ref or unintegrated tag preserved for owner review'})
    for pr in state['open_prs']:
        blockers.append({'pr': pr['number'], 'reason': 'open PR remains owned by existing integration pipeline'})
    for b in branches.values():
        if b['task_status'] not in {'merged','superseded'} or (b['task_status']=='superseded' and not b.get('terminal_evidence')):
            blockers.append({'branch': b['branch'], 'reason': 'active or unknown branch owner', 'task_status': b['task_status']})
        elif b['integrated'] is not True and not b.get('preserved_patch_equivalent'):
            blockers.append({'branch': b['branch'], 'reason': 'terminal record without proved integration'})
        elif b['remote_sha'] and b['local_sha'] and b['remote_sha'] != b['local_sha'] and not (b.get('preserved_patch_equivalent') or b.get('preserved_integrated_split_tips')):
            blockers.append({'branch': b['branch'], 'reason': 'local and remote task tips differ'})
        else:
            actions.append({'action': 'owner_cleanup', 'branch': b['branch'], 'expected_sha': b['tip']})
    if not canonical or canonical['branch'] != default:
        blockers.append({'path': repo, 'reason': 'canonical checkout is not on live default branch'})
    elif canonical['head'] != remote_sha:
        if ancestry(repo, canonical['head'], remote_sha) is True:
            actions.append({'action': 'fast_forward', 'expected_sha': canonical['head'], 'target_sha': remote_sha})
        else:
            blockers.append({'path': repo, 'reason': 'canonical divergence or missing objects; preserve local commits'})
    elif state['refs'].get('refs/remotes/origin/' + default) != remote_sha:
        actions.append({'action': 'fetch_default', 'target_sha': remote_sha})
    if canonical and canonical['branch']==default:
        upstream=state['canonical_upstream']
        if not upstream:
            actions.append({'action':'set_default_upstream'})
        elif upstream != 'refs/remotes/origin/'+default:
            blockers.append({'path':repo,'reason':'unexpected canonical upstream; ownership review required'})
    return {'status': 'BLOCKED' if blockers else 'PARTIAL' if actions else 'PASS',
            'blockers': blockers, 'actions': actions, 'requires_ai': semantic, 'retained_history':retained,
            'next_action': 'Resolve listed ownership/concurrency/artifact blockers' if blockers else
                           'Run --apply-safe through existing owner' if actions else 'None',
            'inventory': state}



def delete_reviewed_integrated_branches(repo, slug, reviews, *, scope_guard, writer=None, prs=None):
    """Delete explicitly reviewed ordinary refs; preserve all canonical history.

    The caller has reviewed inactivity and approved the exact branch tips.
    Registered tasks remain with their native owner; unknown branches are
    never selected by a general --apply-safe. No checkout or archive is removed.
    """
    if scope_guard is None:
        raise ValueError('repository scope_guard required for branch deletion')
    writer = writer or owner()
    repo = Path(repo).resolve()
    selected = {}
    if not reviews or len(reviews) > 100:
        raise ValueError('one to 100 explicit branch=SHA reviews required')
    for review in reviews:
        branch, sep, sha = review.rpartition('=')
        if (not sep or not branch or not re.fullmatch(r'[0-9a-f]{40}', sha)
                or branch in selected or branch.startswith(('archive/', 'checkpoint/', 'recovery/'))):
            raise ValueError('unique ordinary branch=exact SHA required')
        git(repo, 'check-ref-format', 'refs/heads/' + branch)
        selected[branch] = sha

    def check(state, *, remote_deleted=False):
        if state['default_branch'] in selected:
            raise ValueError('canonical branch cannot be deleted')
        for branch, sha in selected.items():
            local = state['refs'].get('refs/heads/' + branch)
            remote_tip = state['remote_heads'].get(branch)
            tracking = state['refs'].get('refs/remotes/origin/' + branch)
            if (writer._task_by_branch(state['identity'], branch)
                    or any(w['branch'] == branch or (not w['branch'] and w['head'] == sha)
                           for w in state['worktrees'])
                    or any(branch in (p['head'], p.get('base')) for p in state['open_prs'])):
                raise ValueError('branch has an owner, checkout or open PR: ' + branch)
            if (local not in (None, sha) or remote_tip not in (None, sha)
                    or tracking not in (None, sha)
                    or (not remote_deleted and local is None and remote_tip is None)
                    or (remote_deleted and remote_tip is not None)):
                raise ValueError('reviewed branch missing or changed: ' + branch)
            if ancestry(repo, sha, state['remote_sha']) is not True:
                raise ValueError('branch commits not integrated: ' + branch)

    with writer.RepoLock(slug):
        scope_guard(repo, slug)
        initial = inventory(repo, slug, writer, prs)
        check(initial)
        current = inventory(repo, slug, writer, prs)
        if current['fingerprint'] != initial['fingerprint']:
            raise ValueError('repository changed before reviewed branch deletion')
        check(current)
        remote_branches = {b: sha for b, sha in selected.items()
                           if b in current['remote_heads']}
        if remote_branches:
            scope_guard(repo, slug)
            # Atomic exact leases delete only the reviewed remote refs, never
            # rewrite surviving history or force a changed branch tip.
            git(repo, 'push', '--atomic',
                *('--force-with-lease=refs/heads/' + b + ':' + sha
                  for b, sha in remote_branches.items()),
                'origin', *(':refs/heads/' + b for b in remote_branches))
        after = inventory(repo, slug, writer, prs)
        if after['remote_sha'] != current['remote_sha']:
            raise ValueError('canonical changed during reviewed branch deletion; preserve local refs')
        check(after, remote_deleted=True)
        for branch, sha in selected.items():
            ref = 'refs/heads/' + branch
            tracking = 'refs/remotes/origin/' + branch
            if ref in after['refs'] and ref not in current['refs']:
                raise ValueError('local branch appeared during deletion: ' + branch)
            if ref in after['refs'] or tracking in after['refs']:
                scope_guard(repo, slug)
                if (writer._task_by_branch(after['identity'], branch)
                        or 'branch ' + ref + '\n' in git(repo, 'worktree', 'list', '--porcelain') + '\n'):
                    raise ValueError('branch acquired an owner or checkout: ' + branch)
                if ref in after['refs']:
                    git(repo, 'update-ref', '-d', ref, sha)
                if tracking in after['refs']:
                    git(repo, 'update-ref', '-d', tracking, sha)
        final = inventory(repo, slug, writer, prs)
        check(final, remote_deleted=True)
        if any(prefix + b in final['refs'] for b in selected
               for prefix in ('refs/heads/', 'refs/remotes/origin/')):
            raise ValueError('reviewed local branch deletion not verified')
        result = classify(final)
        result['performed'] = [{'delete_integrated_branch': b, 'head': sha,
                                'canonical_sha': final['remote_sha']}
                               for b, sha in selected.items()]
        return result


def finalize_web_task(repo, slug, task_id, *, scope_guard, writer=None, prs=None):
    """Use the existing owner for exactly one Web task; never collect a peer."""
    import inspect
    import tempfile
    if not isinstance(task_id,str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,80}',task_id):
        raise ValueError('exact registered Web task ID required')
    if scope_guard is None:
        raise ValueError('repository scope_guard required for task finalization')
    writer=writer or owner()
    repo=Path(repo).resolve()
    actual=writer._repo_slug(repo)
    if actual.lower()!=slug.lower():
        raise ValueError('single-writer repository identity mismatch')
    slug=actual
    gc=importlib.import_module('repo_gc')
    if (not hasattr(gc,'verify_integrated_web_task') or
            'task_id' not in inspect.signature(gc.archive_reviewed_worktree).parameters or
            'preservation_task_id' not in inspect.signature(writer.cleanup_terminal_task).parameters):
        raise ValueError('installed owner lacks scoped Web task archival capability')
    branch='task/'+task_id
    performed=[]
    def check():
        scope_guard(repo,slug)
        default,heads=remote(repo)
        found=writer._task_by_branch(slug,branch)
        if not found:raise ValueError('Web task owner not found')
        task=found[1];tip=task.get('integrated_head')
        canonical=heads[default]
        task=gc.verify_integrated_web_task(repo,slug,task_id,tip,canonical)
        open_prs=read_prs(slug) if prs is None else prs
        if not isinstance(open_prs,list) or any(p.get('head',{}).get('ref')==branch for p in open_prs):
            raise ValueError('open PR or unavailable PR coverage for Web task')
        local=writer._git(repo,'rev-parse','--verify','refs/heads/'+branch)
        if (local.returncode==0 and local.stdout.strip()!=tip) or heads.get(branch,tip)!=tip:
            raise ValueError('Web task ref changed')
        return task,tip,canonical,local.returncode==0,branch in heads
    with writer.RepoLock(slug):
        task,tip,canonical,local,remote_ref=check()
        path=Path(task['worktree'])
        if path.exists():
            state=tree_state(path)
            if state['head']!=tip or state['status'] or state['operation']:
                raise ValueError('Web task checkout changed or contains unpublished work')
            review={'worktree':str(path),'expected_head':tip,'canonical_sha':canonical,
                    'replacement_commit':tip,'disposition':'integrated','task_id':task_id,
                    'inactive_confirmation':'Exact registered Web task locally integrated; terminal clean checkout',
                    'status_sha256':hashlib.sha256(git(path,'status','--porcelain=v1','-z','--untracked-files=all').encode()).hexdigest(),
                    'index_sha256':hashlib.sha256(git(path,'diff','--cached','--binary','--full-index','HEAD').encode()).hexdigest(),
                    'worktree_fingerprint':hashlib.sha256(json.dumps(gc.worktree_snapshot(path),sort_keys=True).encode()).hexdigest()}
        else:
            review=None
    if review:
        with tempfile.TemporaryDirectory(prefix='mv-web-task-review-') as td:
            review_path=Path(td)/'review.json'
            review_path.write_text(json.dumps(review,sort_keys=True));review_path.chmod(0o600)
            receipt=scope_guard.delegate(gc.archive_reviewed_worktree,repo,review_path,
                                         allow_integrated_history=True,task_id=task_id)
        if receipt.get('status')!='archived' or path.exists():
            raise ValueError('Web task archival readback failed')
        performed.append({'archive_integrated_worktree':str(path),'receipt':receipt})
    with writer.RepoLock(slug):
        task,tip,canonical,local,remote_ref=check()
        if Path(task['worktree']).exists():
            raise ValueError('Web task checkout still exists')
    if local or remote_ref:
        receipt=scope_guard.delegate(writer.cleanup_terminal_task,slug,branch,expected_head=tip,
                                     canonical_sha=canonical,preservation_task_id=task_id)
        performed.append({'owner_cleanup':branch,'receipt':receipt})
    with writer.RepoLock(slug):
        task,tip,canonical,local,remote_ref=check()
        if Path(task['worktree']).exists() or local or remote_ref:
            raise ValueError('Web task cleanup incomplete; preserve remaining source')
    # Project cleanliness is still an independently observed property, not a
    # claim that unrelated tasks are finalized. Nothing else is mutated here.
    try:
        result=classify(inventory(repo,slug,writer,prs))
    except (ValueError,RuntimeError,OSError,subprocess.TimeoutExpired) as error:
        result={'status':'BLOCKED','blockers':[{'reason':'project readback unavailable: '+str(error)}],'actions':[]}
    return {**result,'performed':performed,'task_finalization':{'task_id':task_id,'head':tip,'status':'PASS_LOCAL'}}


def execute(repo, slug, *, apply=False, writer=None, prs=None, scope_guard=None, chat_id=None):
    writer = writer or owner()
    if apply and scope_guard is None:
        raise ValueError('repository scope_guard required for mutation')
    # All Git mutations, including object-only fetch, belong under the owner lock.
    # Read-only plans keep the existing live inventory path without lock writes.
    if not apply:
        return classify(inventory(repo, slug, writer, prs))
    performed = []
    with writer.RepoLock(slug):
        scope_guard(repo, slug)
        default, heads = remote(repo)
        missing=[name for name,sha in heads.items() if ancestry(repo,sha,sha) is None]
        if len(missing)>100:
            raise ValueError('remote object coverage exceeds bounded fetch')
        if missing:
            scope_guard(repo, slug)
            git(repo,'fetch','--no-tags','--no-write-fetch-head','--refmap=','origin',
                *('refs/heads/'+name for name in missing))
    # Preserve complete, positively terminal integrated checkouts before GC.
    # Each archival rechecks its own review and scope inside the owner's lock;
    # active/dirty/unintegrated trees elsewhere are never selected.
    initial = inventory(repo, slug, writer, prs)
    if hasattr(writer,'recover_merged_task'):
        opened={p.get('head') for p in initial['open_prs']}
        recovered=False
        for branch in initial['branches']:
            if branch['task_status']!='queued' or branch['branch'] in opened:
                continue
            receipt=scope_guard.delegate(writer.recover_merged_task,slug,branch['branch'])
            if receipt.get('status')=='merged':
                performed.append({'recover_merged_task':branch['branch'],'receipt':receipt})
                recovered=True
        if recovered:initial=inventory(repo,slug,writer,prs)
    initial_result=classify(initial)
    if not initial_result['actions']:
        return {**initial_result,'performed':performed}
    archives = [a for a in initial_result['actions']
                if a['action']=='archive_integrated_worktree']
    if archives:
        import inspect, tempfile
        if not chat_id:
            return {**classify(initial),'status':'BLOCKED','performed':[],
                    'blockers':[{'reason':'integrated archival requires the actual chat UUID (--chat-id)'}]}
        __import__('uuid').UUID(chat_id)
        gc = importlib.import_module('repo_gc')
        if 'allow_integrated_history' not in inspect.signature(gc.archive_reviewed_worktree).parameters:
            return {**classify(initial),'status':'BLOCKED','performed':[],
                    'blockers':[{'reason':'installed owner lacks preservation of integrated historical worktrees'}]}
        for action in archives:
            current=inventory(repo,slug,writer,prs)
            candidates=classify(current)['actions']
            if action not in candidates:
                return {**classify(current),'status':'BLOCKED','performed':performed,
                        'blockers':[{'reason':'integrated worktree changed before preservation'}]}
            path=Path(action['path'])
            review={'worktree':str(path),'expected_head':action['expected_sha'],
                    'canonical_sha':current['remote_sha'],'replacement_commit':action['expected_sha'],
                    'disposition':'integrated','chat_id':chat_id,
                    'inactive_confirmation':'Existing owner has positive terminal evidence; exact HEAD integrated; clean stable checkout',
                    'status_sha256':hashlib.sha256(git(path,'status','--porcelain=v1','-z','--untracked-files=all').encode()).hexdigest(),
                    'index_sha256':hashlib.sha256(git(path,'diff','--cached','--binary','--full-index','HEAD').encode()).hexdigest(),
                    'worktree_fingerprint':hashlib.sha256(json.dumps(gc.worktree_snapshot(path),sort_keys=True).encode()).hexdigest()}
            with tempfile.TemporaryDirectory(prefix='mv-purify-review-') as td:
                review_path=Path(td)/'review.json';review_path.write_text(json.dumps(review,sort_keys=True))
                review_path.chmod(0o600)
                receipt=scope_guard.delegate(gc.archive_reviewed_worktree,repo,review_path,
                                             allow_integrated_history=True)
            performed.append({'archive_integrated_worktree':str(path),'receipt':receipt})
    with writer.RepoLock(slug):
        scope_guard(repo, slug)
        before = inventory(repo, slug, writer, prs)
        result = classify(before)
        if result['blockers'] and not any(a['action']=='owner_cleanup' for a in result['actions']):
            return {**result,'performed':performed}
        slug = before['identity']
        current = inventory(repo, slug, writer, prs)
        if current['fingerprint'] != before['fingerprint']:
            return {**classify(current), 'status': 'BLOCKED',
                    'blockers': [{'reason': 'repository or remote advanced; rerun from fresh inventory'}], 'performed': []}
        default = before['default_branch']
        if not result['blockers'] and any(a['action'] in ('fast_forward', 'fetch_default', 'set_default_upstream') for a in result['actions']):
            scope_guard(repo, slug)
            git(repo, 'fetch', '--no-tags', 'origin', 'refs/heads/' + default + ':refs/remotes/origin/' + default)
            if remote(repo)[1][default] != before['remote_sha'] or git(repo, 'rev-parse', 'origin/' + default) != before['remote_sha']:
                return {**result, 'status': 'BLOCKED', 'blockers': [{'reason': 'remote advanced during fetch'}], 'performed': []}
            if any(a['action'] == 'fast_forward' for a in result['actions']):
                original = next(w for w in before['worktrees'] if w['path'] == str(Path(repo).resolve()))
                checked = tree_state(repo)
                if any(checked[k] != original[k] for k in checked):
                    raise ValueError('canonical checkout changed; no fast-forward')
                if original.get('published_working_tree_match') and not published_working_tree_match(repo,checked,before['remote_sha']):
                    raise ValueError('published local contribution changed before fast-forward')
                scope_guard(repo, slug)
                if original.get('published_working_tree_match'):
                    # Git refuses an unstaged overlapping edit even when its
                    # bytes are already published. Advance only the clean index
                    # to that verified tree, leaving every working file intact.
                    git(repo, 'read-tree', before['remote_sha'])
                    try:
                        git(repo, 'diff', '--cached', '--quiet', before['remote_sha'], '--')
                        git(repo, 'diff', '--quiet', '--')
                        git(repo, 'merge', '--ff-only', 'refs/remotes/origin/' + default)
                    except Exception:
                        if git(repo, 'rev-parse', 'HEAD') == original['head']:
                            git(repo, 'read-tree', original['head'])
                        raise
                    performed.append('acknowledge_already_published_content')
                else:
                    git(repo, 'merge', '--ff-only', 'refs/remotes/origin/' + default)
                performed.append('fast_forward')
            elif any(a['action']=='fetch_default' for a in result['actions']):
                performed.append('fetch_default')
            if any(a['action']=='set_default_upstream' for a in result['actions']):
                scope_guard(repo, slug)
                git(repo,'branch','--set-upstream-to=origin/'+default,default)
                performed.append('set_default_upstream')
    # Delegated cleanup must recheck scope INSIDE the GC owner's own lock.
    for action in result['actions']:
        if action['action'] != 'owner_cleanup':
            continue
        fresh = inventory(repo, slug, writer, prs)
        item = next((b for b in fresh['branches'] if b['branch'] == action['branch']), None)
        if not item or item['task_status'] not in {'merged','superseded'} or item['tip'] != action['expected_sha']:
            return {**classify(fresh), 'status': 'BLOCKED', 'performed': performed,
                    'blockers': [{'reason': 'ownership or repository changed before cleanup'}]}
        paths={w['path'] for w in fresh['worktrees'] if w['branch']==action['branch']}
        if (any(p.get('head')==action['branch'] for p in fresh['open_prs']) or
            any(b.get('branch')==action['branch'] or b.get('path') in paths
                for b in classify(fresh)['blockers'])):
            continue
        if hasattr(writer, '_repo_slug'):
            gc = importlib.import_module('repo_gc')
            if getattr(gc, 'PURIFY_GC_CAPABILITY', None) not in {'ignored-artifacts-v1','reviewed-archive-v1'}:
                return {**classify(fresh), 'status':'BLOCKED', 'performed':performed,
                        'blockers':[{'reason':'installed owner lacks ignored-artifact GC safeguard'}]}
        try:
            if hasattr(writer,'cleanup_terminal_task'):
                import inspect
                preservation=({'preservation_chat_id':chat_id} if chat_id and
                              'preservation_chat_id' in inspect.signature(writer.cleanup_terminal_task).parameters else {})
                cleanup = writer.cleanup_terminal_task
                owner_record = writer._task_by_branch(slug, action['branch'])
                task_repo = owner_record[1].get('repo_path') if owner_record else None
                if task_repo and Path(task_repo).resolve() != Path(repo).resolve():
                    receipt = scope_guard.delegate_terminal_cleanup(
                        cleanup, task_repo, slug, action['branch'], expected_head=action['expected_sha'],
                        canonical_sha=fresh['remote_sha'], **preservation,
                    )
                else:
                    receipt = scope_guard.delegate(
                        cleanup, slug, action['branch'], expected_head=action['expected_sha'],
                        canonical_sha=fresh['remote_sha'], **preservation,
                    )
            elif item['task_status']=='superseded':
                raise ValueError('installed owner cannot preserve superseded status during cleanup')
            else:
                receipt=scope_guard.delegate(writer.cleanup_task_after_merge,slug,action['branch'],expected_head=action['expected_sha'],merge_sha=fresh['remote_sha'])
        except ValueError as error:
            return {**classify(fresh),'status':'BLOCKED','performed':performed,
                    'blockers':[{'reason':str(error)}]}
        performed.append({'owner_cleanup': action['branch'], 'receipt': receipt})
    final = classify(inventory(repo, slug, writer, prs))
    final['performed'] = performed
    return final


def finish_prepared(result, target, source, task_id, test_commands, scope_guard=None, writer=None):
    """Run reviewed argv tests and delegate candidate validation to the owner.

    Tests are caller-selected project commands, not an AI request or a shell string.
    Revalidation prevents test-created files from being swept into owner's checkpoint.
    """
    if result['status'] != 'IN INTEGRAZIONE':
        return result
    writer = writer or owner()
    import inspect
    from .local_workflow import actions_setting
    owner_parameters = inspect.signature(writer.finish_task).parameters
    if scope_guard is None or not {'scope_guard', 'test_commands'}.issubset(owner_parameters):
        return {**result,'status':'BLOCCATA','reason':'installed owner lacks guarded candidate validation; no mutation started'}
    if not test_commands:
        return {**result, 'status': 'BLOCCATA', 'reason': 'publication requires targeted test argv'}
    with writer.RepoLock(scope_guard.slug):
        scope_guard(source,scope_guard.slug)
        target = Path(target)
        reviewed = {e['path'] for e in result['entries'] if e['status'] == 'PREPARATA'}
        if git(target,'symbolic-ref','--short','HEAD') != 'task/'+task_id:
            raise ValueError('publication requires the exact owned task branch')
        head=git(target,'rev-parse','HEAD')
        content={name:hashlib.sha256((target/name).read_bytes()).digest() if (target/name).is_file() else None for name in reviewed}
        if Path(git(target,'rev-parse','--path-format=absolute','--git-common-dir')).resolve() != Path(git(source,'rev-parse','--path-format=absolute','--git-common-dir')).resolve():
            raise ValueError('publication task belongs to another repository')
        scope_guard(source,scope_guard.slug)
        index=git(target,'write-tree')
        for command in test_commands:
            if not isinstance(command, list) or not command or any(not isinstance(x, str) or not x for x in command):
                raise ValueError('--test-command requires a nonempty JSON argv array')
            p = subprocess.run(command, cwd=target, capture_output=True, timeout=600,
                               env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
            if p.returncode:
                # Output can contain secrets; keep only outcome in the public receipt.
                return {**result, 'status': 'BLOCCATA', 'reason': 'targeted test failed', 'test_exit_code': p.returncode}
        if not isinstance(actions_setting(scope_guard.slug).get('enabled'), bool):
            return {**result, 'status':'BLOCCATA', 'reason':'GitHub Actions setting could not be verified'}
        scope_guard(source,scope_guard.slug)
        if git(target,'rev-parse','HEAD') != head or git(target,'write-tree') != index or any(
                (hashlib.sha256((target/name).read_bytes()).digest() if (target/name).is_file() else None) != value
                for name,value in content.items()):
            return {**result, 'status':'BLOCCATA', 'reason':'test or concurrent writer changed reviewed content/index/HEAD'}
        changed=set()
        for args in (('diff','--name-only','-z','HEAD'),('ls-files','--others','--exclude-standard','-z')):
            changed.update(filter(None,git(target,*args).split('\0')))
        if not changed.issubset(reviewed):
            return {**result, 'status': 'BLOCCATA', 'reason': 'test or concurrent writer created unreviewed changes'}
        if changed:
            scope_guard(source,scope_guard.slug)
            git(target,'add','--',*sorted(changed))
            scope_guard(source,scope_guard.slug)
            git(target,'commit','-m',f'{task_id}: reconcile reviewed changes')
    receipt=scope_guard.delegate(writer.finish_task,Path(source),task_id,test_commands=test_commands)
    catalog = receipt.get('catalog') or {}
    return {**result, 'publication': {'status':receipt.get('status'),'pr_url':receipt.get('pr_url'),
                                    'head_sha':receipt.get('head_sha'),
                                    'candidate_sha':receipt.get('candidate_sha'),
                                    'merge_sha':receipt.get('merge_sha'),
                                    'reason':receipt.get('integration_reason'),
                                    'catalog_status':catalog.get('status'),
                                    'catalog_reason':catalog.get('reason')},
            'tests_passed':len(test_commands),
            'status':'IN INTEGRAZIONE',
            'next_action':'Verify the live canonical ref and any required catalog receipt before scoped cleanup'}
