"""SQLite-only overview and bounded project-scoped sync/purification commands."""
import argparse
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import sqlite3
import re
import tempfile
from . import git_purity_store as store
from .git_purify_scope import WriteScope, selected_projects
from .git_observe import collect_repository, import_historical, gh_api, git, norm
from .project_scope import _local_git_check, historical_registration

TTL_SECONDS=7200


class PublishedHeadChanged(ValueError):
    """The observed revision is no longer the published default-branch HEAD."""


def overview(path,projects,goals=False,at=None):
    now=at or datetime.now(timezone.utc); result=[]
    with store.connect(path,True) as c:
        if not store.schema_ready(c):raise ValueError('Git purity schema missing; run git-purity migrate')
        for selected in projects:
            p=dict(c.execute('SELECT * FROM projects WHERE project_id=?',(selected['project_id'],)).fetchone())
            pid=p['project_id']; checked=p['git_checked_at']
            stale=not checked or (now-datetime.fromisoformat(checked)).total_seconds()>TTL_SECONDS
            anomalies=[f for f in store.FLAGS if f!='unverifiable' and p['git_'+f]==1]
            obs=[dict(r) for r in c.execute('SELECT * FROM git_observations WHERE project_id=? AND kind<>\'historical\' ORDER BY repository_id,kind,observation_key',(pid,))]
            item={'project_id':pid,'slug':p['slug'],'purificato':None if stale else p['purificato'],
                  'versione':p['versione'],'version_source':p['git_version_source'],'checked_at':checked,
                  'stale':stale,'coverage':json.loads(p['git_coverage'] or '{}'),'anomalies':anomalies,
                  'priority':'high' if 'conflicts' in anomalies else 'medium' if anomalies else 'unknown' if stale or p['purificato'] is None else 'none',
                  'fingerprint':p['git_fingerprint'],'evidence':[{'repository_id':o['repository_id'],'kind':o['kind'],'key':o['observation_key'],'checked_at':o['checked_at'],'source':o['source'],'verified':bool(o['verified']),'sha':o['sha'],'details':json.loads(o['evidence_json'])} for o in obs]}
            if goals:item['goal_preview']=goal_preview(item)
            item['reconciliation']=reconciliation_state(item)
            result.append(item)
    return result


def goal_preview(item):
    anomalies=item['anomalies']
    if item['stale'] or not anomalies:return None
    repo_evidence=[o for o in item['evidence'] if o['kind']=='repository']
    active_prs=[p for o in repo_evidence for p in o['details'].get('open_prs',[])]
    signature=[{'repository_id':o['repository_id'],'kind':o['kind'],'key':o['key'],'sha':o['sha'] if o['kind']=='branch' else None,'details':o['details']} for o in item['evidence'] if o['kind'] in ('branch','worktree')]
    fingerprint=store.digest({'project_id':item['project_id'],'anomalies':sorted(anomalies),'evidence':signature})
    request_key='git-purity:'+str(item['project_id'])+':'+fingerprint
    # Unknown remote coverage cannot justify declaring absence of active work.
    covered=bool(repo_evidence) and all(o['verified'] and 'open_prs' in o['details'] for o in repo_evidence)
    return {'request_key':request_key,'fingerprint':fingerprint,'title':'Git purity: '+item['slug'],
            'project_id':item['project_id'],'anomalies':anomalies,'requires_judgment':'conflicts' in anomalies,
            'eligible':covered and 'conflicts' in anomalies and not active_prs,
            'deferred_reason':'active PR/work' if active_prs else 'remote/work coverage incomplete' if not covered else 'standard Git work: use deterministic project purification' if 'conflicts' not in anomalies else None,
            'human_description':f"Controlla le anomalie Git del progetto {item['slug']} e applica solo le correzioni autorizzate, preservando dati e lavoro in corso.",
            'body':f"Task — Git purity: {item['slug']}\nProject_id={item['project_id']}. Resolve identity from canonical MegaVault SQLite.\nConfirmed anomalies: {', '.join(anomalies)}. Fingerprint={fingerprint}.\nRead the repository AGENTS.md and only relevant MV2.2 specialist safety. Recheck ONLY this project before acting. Purification means preserve and integrate ALL legitimate modifications, including staged/untracked changes and both sides of conflicts. Inventory and privately preserve originals before reconciliation; classify runtime/generated/credential artifacts with an explicit local disposition, never silently discard or publish them. Use the existing Git owner with an internal native task ID and an isolated worktree; no Pn/Batch. Prepare simple text reconciliation there; AI must resolve text/logical/API conflicts by incorporating both changes. SQLite requires consistent backup and its canonical semantic writer, never byte merging or restoring an old DB. Publish through the existing single writer with local candidate checks and remote SHA readback. Verify Actions are disabled before any push. No reset, clean, arbitrary ours/theirs, force-push or loss of features/data. Report IN INTEGRAZIONE, RICHIEDE AI or BLOCCATA with reason until complete verification proves PULITA. Verify touched project, canonical DB and remote receipts. Do not allocate Pn/Batch or run a global scan. Report tested facts and remaining blockers succinctly.\n"}


def sync(path,projects,refresh=False,state_dir=None,offline=False,*,defer_busy_versions=False):
    if offline:
        # No local observation, Git access or DB write in an explicit offline run.
        return {'offline':True,'deltas':[],'reason':'Fedora unavailable; local Git observations not collected'}
    root=Path(state_dir or Path.home()/'.local/state/megavault/git-purity')
    root.mkdir(parents=True,exist_ok=True,mode=0o700)
    observations=[]; repository_count=0
    with store.connect(path,True) as c:
        if not store.schema_ready(c):raise ValueError('Git purity migration required')
        rows=[]
        for p in projects:
            rows.extend(dict(r) for r in c.execute('''SELECT r.*,h.name AS host_name,p.archived AS project_archived
              FROM repositories r LEFT JOIN hosts h USING(host_id) JOIN projects p USING(project_id)
              WHERE r.project_id=? ORDER BY r.repository_id''',(p['project_id'],)))
    historical_ids=[r['repository_id'] for r in rows if historical_registration(r)]
    rows=[r for r in rows if r['repository_id'] not in historical_ids]
    for r in rows:
        repository_count+=1
        cp=root/(store.digest(r['repository_id'])+'.json')
        try:cache=json.loads(cp.read_text()) if not refresh else {}
        except (FileNotFoundError,ValueError):cache={}
        observations.extend(collect_repository(r,r['host_name'],cache))
        tmp=cp.with_suffix('.tmp');tmp.write_text(json.dumps(cache));tmp.chmod(0o600);os.replace(tmp,cp)
    # The timer can commit fresh observations before publishing version receipts.
    # A competing writer should leave only the remaining version receipts deferred.
    deltas = None
    if defer_busy_versions:
        deltas = store.save_observations(path, projects, observations, lock_timeout=60)
    heads = {item['repository_id']: item['evidence']['remote_head'] for item in observations
             if item['kind'] == 'repository' and item['verified'] and item['evidence'].get('remote_head')}
    version_rows = [row for row in rows if row.get('canonical') and row['repository_id'] in heads]
    deferred = []
    for index, row in enumerate(version_rows):
        try:
            reconcile_version(path, row, heads[row['repository_id']])
        except store.WriterBusy:
            if not defer_busy_versions:
                raise
            deferred = [pending['repository_id'] for pending in version_rows[index:]]
            break
    if deltas is None:
        deltas = store.save_observations(path, projects, observations)
    result = {'offline':False,'repositories_checked':repository_count,'historical_repository_ids':historical_ids,'deltas':deltas,'automatic_commit':False,'cloud_run':None}
    if defer_busy_versions:
        result['deferred_version_repositories'] = deferred
    return result


def plan(items):
    actions=[]
    for p in items:
        if p['stale']:continue
        clean=not any(x in p['anomalies'] for x in ('dirty','conflicts','dirty_worktrees'))
        for o in p['evidence']:
            if o['kind']!='repository' or not o['verified']:continue
            ev=o['details'];default=ev.get('default_branch');head=ev.get('remote_head')
            if clean and 'upstream_missing' in p['anomalies'] and default and head and not ev.get('open_prs'):
                actions.append({'id':o['repository_id']+':upstream','project_id':p['project_id'],'repository_id':o['repository_id'],
                                'action':'set_equal_default_upstream','branch':default,'expected_sha':head,
                                'dependencies':['fresh-scan:'+str(p['project_id'])],'parallel_group':o['repository_id']})
    return {'actions':actions,'dag':{'before':'fresh-scan','independent':'distinct repositories','after':'verify touched projects only'},'requires_judgment':[p['project_id'] for p in items if 'conflicts' in p['anomalies']],
            'reconciliation':[{'project_id':p['project_id'],**reconciliation_state(p)} for p in items]}


def reconciliation_state(item):
    repos=[o for o in item['evidence'] if o['kind']=='repository']
    if item['stale'] or not repos or any(not o['verified'] for o in item['evidence']):
        return {'state':'BLOCCATA','reason':'fresh authoritative coverage required'}
    if any(o['details'].get('open_prs') for o in repos):
        return {'state':'IN INTEGRAZIONE','reason':'existing PRs require their owner review; unresolved local changes still require review'}
    if 'conflicts' in item['anomalies']:
        return {'state':'RICHIEDE AI','reason':'unmerged index requires semantic reconciliation; preserve every conflict stage'}
    if item['anomalies'] or item['purificato']!=1:
        return {'state':'BLOCCATA','reason':'live ownership/inventory needed; standard Git operations do not require AI',
                'steps':['run project-scoped --plan for fresh deterministic inventory',
                         'review and preserve unattributed recoverable changes',
                         'use --reconcile --include with targeted --test-command and --publish',
                         'read back existing writer integration then --apply-safe']}
    if not gate_reasons(item):return {'state':'PULITA','reason':'fresh complete verification'}
    return {'state':'BLOCCATA','reason':'; '.join(gate_reasons(item))}


def reconcile_project(path,projects,ns):
    """Reconcile via existing Git writer; never require or create Pn/Batch."""
    if len(projects)!=1:
        raise ValueError("reconciliation requires exactly one project")
    guard=WriteScope(path,projects[0]['project_id'],getattr(ns,'repository_id',None))
    from .git_purify_engine import owner
    import inspect, hashlib
    writer=owner()
    if 'scope_guard' not in inspect.signature(writer.start_task).parameters:
        raise ValueError("installed owner lacks guarded task startup")
    with store.connect(path,True) as c:
        rows=[dict(r) for r in c.execute("""SELECT r.*,h.name AS host_name FROM repositories r
            LEFT JOIN hosts h USING(host_id) WHERE repository_id=?""",(guard.repository_id,))]
    if len(rows)!=1 or rows[0]['host_name']!='fedora' or projects[0]['archived']:
        raise ValueError("verified active local canonical repository required")
    source=guard.repo
    if getattr(ns,'source_worktree',None):
        candidate=ns.source_worktree.resolve()
        common=lambda p:git(p,'rev-parse','--path-format=absolute','--git-common-dir')[1].strip()
        if common(candidate)!=common(guard.repo):raise ValueError('source worktree belongs to another repository')
        worktrees=git(guard.repo,'worktree','list','--porcelain')[1]
        if 'worktree '+str(candidate)+'\n' not in worktrees:raise ValueError('source is not a registered worktree')
        source=candidate
    # Stable exact work fingerprint permits safe retry without a user-facing ID.
    marker=json.dumps([guard.repository_id,git(source,'rev-parse','HEAD')[1].strip(),
                       sorted(ns.include),sorted(ns.keep_local)],sort_keys=True)
    task_id=ns.task_id or 'gitrec-'+hashlib.sha256(marker.encode()).hexdigest()[:16]
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,100}',task_id):
        raise ValueError("invalid native task ID")
    guard(guard.repo,guard.slug)
    target=Path(guard.delegate(writer.start_task,guard.repo,task_id,actor='codex')['worktree'])
    guard(guard.repo,guard.slug)
    dispositions={}
    for value in ns.keep_local:
        name,sep,reason=value.partition('=')
        if not sep or not reason or name in dispositions:
            raise ValueError("--keep-local requires unique PATH=REASON")
        dispositions[name]=reason
    from .git_reconcile import prepare,resume
    with writer.RepoLock(guard.slug):
        guard(guard.repo,guard.slug)
        if getattr(ns,'resume_reconcile',None):
            result=resume(source,target,ns.resume_reconcile,dispositions)
            if ns.include and set(ns.include)!={e['path'] for e in result['entries'] if e['status']=='PREPARATA'}:
                raise ValueError('resume selection differs from reviewed paths')
        else:
            result=prepare(source,target,ns.preservation_dir or Path.home()/'.local/state/megavault/git-reconcile'/task_id,
                           ns.include,dispositions)
    result['task_id']=task_id
    if getattr(ns,'publish',False):
        from .git_purify_engine import finish_prepared
        commands=[json.loads(value) for value in ns.test_command]
        result=finish_prepared(result,target,guard.repo,task_id,commands,scope_guard=guard,writer=writer)
    return result

def refresh_purification_metadata(path, project, result):
    try:
        result['metadata_sync']=sync(path,[project],refresh=True)
    except (ValueError,TimeoutError,sqlite3.Error,OSError,subprocess.TimeoutExpired) as error:
        with store.writer(path) as conn:
            conn.execute('UPDATE projects SET purificato=NULL,git_checked_at=NULL,git_fingerprint=NULL WHERE project_id=?',
                         (project['project_id'],))
        result['metadata_sync']={'status':'UNKNOWN','reason':type(error).__name__}
    item=overview(path,[project])[0]
    result['metadata']={k:item[k] for k in ('purificato','checked_at','stale','coverage')}
    if result['status']=='PASS' and (item['purificato']!=1 or item['stale']):
        result['status']='PARTIAL'
        result.setdefault('blockers',[]).append({'reason':'final metadata verification incomplete'})


def purify_project(path, projects, apply=False, archive_reviews=(), archive_chat_id=None, repository_id=None, bulk=False, recover_ci=False, web_task_id=None, delete_integrated_branches=()):
    """Resolve only the selected project's live canonical local repository."""
    if recover_ci:
        raise ValueError('GitHub Actions recovery is disabled')
    from .git_purify_engine import execute, finalize_web_task, delete_reviewed_integrated_branches
    if delete_integrated_branches and (not apply or bulk or len(projects) != 1
            or archive_reviews or archive_chat_id or web_task_id):
        raise ValueError('explicit branch deletion requires single-project --apply-safe without other reviews')
    if web_task_id is not None and (not apply or archive_reviews or archive_chat_id):
        raise ValueError("Web task finalization requires a single explicit task, not chat/archive review mode")
    results=[]
    for project in projects:
        from .git_remote_roots import reviewed_roots, verify
        if repository_id and repository_id in reviewed_roots():
            if web_task_id is not None:raise ValueError("Web task finalization requires a local repository")
            if archive_reviews or delete_integrated_branches:
                raise ValueError('local branch/archive reviews cannot target a remote deployment')
            result=verify(path,repository_id,project['project_id'])
            if apply:refresh_purification_metadata(path,project,result)
            result['project_id']=project['project_id'];results.append(result)
            continue
        try:
            guard=WriteScope(path,project['project_id'],repository_id,bulk=bulk)
        except ValueError as error:
            results.append({'project_id':project['project_id'],'status':'BLOCKED',
                            'blockers':[{'reason':str(error)}]})
            continue
        repo=guard.repo;slug=guard.slug
        archives=[]
        if archive_reviews:
            from .git_purify_engine import owner
            import importlib
            owner()
            gc=importlib.import_module('repo_gc')
            if not hasattr(gc,'archive_reviewed_worktree'):raise ValueError('installed owner lacks reviewed archival capability')
            for review in archive_reviews:
                if json.loads(Path(review).read_text()).get('chat_id')!=archive_chat_id:raise ValueError('archive review chat mismatch')
                reviewed=json.loads(Path(review).read_text())
                if 'artifact' in reviewed:
                    from .git_local_artifacts import preserve_reviewed_environment
                    archives.append(guard.delegate(preserve_reviewed_environment,repo,review))
                    continue
                if reviewed.get('closed_pr_retirement') is True:
                    function=getattr(owner(),'retire_integrated_closed_task',None)
                    if function is None:raise ValueError('installed owner lacks closed integrated source retirement')
                    archives.append(guard.delegate(function,owner()._repo_slug(repo),reviewed['branch'],expected_head=reviewed['expected_head'],
                        canonical_sha=reviewed['canonical_sha'],chat_id=archive_chat_id,reason=reviewed['reason']))
                    continue
                if 'ref' in json.loads(Path(review).read_text()):
                    from .git_purify_engine import archive_reviewed_ref
                    archives.append(guard.delegate(archive_reviewed_ref,repo,review))
                    continue
                import inspect
                if 'allow_reviewed_terminal_history' not in inspect.signature(gc.archive_reviewed_worktree).parameters:
                    raise ValueError('installed owner lacks explicit terminal-history review capability')
                reviewed_path=Path(reviewed['worktree']).resolve()
                records=[json.loads(p.read_text()) for p in owner()._task_dir_for_slug(owner()._repo_slug(repo)).glob('*.json')]
                owned=any(Path(r.get('worktree') or '/').resolve()==reviewed_path for r in records)
                archival_options={'allow_reviewed_terminal_history':owned}
                if 'retirement_sha256' in reviewed:
                    if 'allow_reviewed_retired_history' not in inspect.signature(gc.archive_reviewed_worktree).parameters:
                        raise ValueError('installed owner lacks explicit retired-history review capability')
                    archival_options['allow_reviewed_retired_history']=True
                archives.append(guard.delegate(gc.archive_reviewed_worktree,repo,review,
                                               **archival_options))
        if delete_integrated_branches:
            result=delete_reviewed_integrated_branches(repo,slug,delete_integrated_branches,scope_guard=guard)
        else:
            result=(finalize_web_task(repo,slug,web_task_id,scope_guard=guard) if web_task_id is not None
                    else execute(repo,slug,apply=apply,scope_guard=guard,chat_id=archive_chat_id))
        if archives:result['archives']=archives
        if apply:refresh_purification_metadata(path,project,result)
        result['project_id']=project['project_id'];results.append(result)
    return results[0] if len(results)==1 else {'projects':results}


def apply_safe(path,projects,planned,refresh_after=True,scope_guards=None):
    touched=set();applied=[];used_guards={}
    with store.connect(path,True) as c:
        for a in planned['actions']:
            if a['project_id'] not in {p['project_id'] for p in projects}:raise ValueError('action outside selected projects')
            if scope_guards is not None and a['repository_id'] not in scope_guards:
                raise ValueError('action outside observed repository scope')
            guard=scope_guards[a['repository_id']] if scope_guards is not None else WriteScope(path,a['project_id'],a['repository_id'])
            used_guards[a['repository_id']]=guard
            r=dict(c.execute('SELECT * FROM repositories WHERE repository_id=? AND project_id=?',(a['repository_id'],a['project_id'])).fetchone())
            wp=r['worktree_path'] or r['location']
            rc,status,_=git(wp,'status','--porcelain=v1')
            rc2,sha,_=git(wp,'rev-parse','HEAD');rc3,branch,_=git(wp,'symbolic-ref','--short','HEAD')
            rc4,up,_=git(wp,'rev-parse','--abbrev-ref','@{upstream}')
            remote=norm(r.get('remote_url'))
            live=gh_api('repos/'+remote+'/branches/'+__import__('urllib.parse',fromlist=['quote']).quote(a['branch'],safe='')) if remote else None
            _,track,_=git(wp,'rev-parse','refs/remotes/origin/'+a['branch'])
            if rc or status or rc2 or rc3 or sha!=a['expected_sha'] or branch!=a['branch'] or rc4==0 or track!=sha or not live or live['commit']['sha']!=sha:
                applied.append({'id':a['id'],'applied':False,'reason':'precondition changed/unsupported; no mutation'});continue
            from .git_purify_engine import owner
            writer=owner()
            with writer.RepoLock(guard.slug):
                guard(wp,remote)
                # Recheck the Git preconditions within the same owner lock.
                if (git(wp,'status','--porcelain=v1')[:2] != (0,'') or
                        git(wp,'rev-parse','HEAD')[:2] != (0,sha) or
                        git(wp,'symbolic-ref','--short','HEAD')[:2] != (0,branch) or
                        git(wp,'rev-parse','--abbrev-ref','@{upstream}')[0] == 0):
                    raise ValueError('upstream preconditions changed under owner lock')
                guard(wp,remote)
                rc,_,_=git(wp,'branch','--set-upstream-to=origin/'+branch,branch)
            if rc:raise ValueError('safe upstream change failed')
            touched.add(a['project_id']);applied.append({'id':a['id'],'applied':True})
    if touched and refresh_after:
        for guard in used_guards.values():
            if guard.project_id in touched:
                with writer.RepoLock(guard.slug):
                    guard()
                    sync(path,[p for p in projects if p['project_id']==guard.project_id],refresh=True)
    return applied


def megavault_first(path,projects):
    with store.connect(path,True) as c:
        owner=store.resolve(c,'megavault')[0]
        repos=c.execute('SELECT remote_url FROM repositories WHERE project_id=? AND canonical=1',
                        (owner['project_id'],)).fetchall()
        from .installation import repository_slug
        expected = repository_slug(c)
    if not expected or owner['archived'] or len(repos)!=1 or norm(repos[0]['remote_url'])!=expected.lower():
        raise ValueError('canonical MegaVault identity unavailable/ambiguous')
    projects,_=selected_projects(path,projects)
    if owner['project_id'] not in {p['project_id'] for p in projects}:
        raise ValueError('MegaVault-first owner outside authorized project-scope')
    return [owner]+sorted((p for p in projects if p['project_id']!=owner['project_id']),
                          key=lambda p:(p['slug'],p['project_id']))


def fresh_items(path,projects):
    # Observe the real inventory, but persist evidence only in an owner-only
    # disposable snapshot. Verification must not dirty versioned MegaVault SQLite.
    with tempfile.TemporaryDirectory(prefix='mv-git-verify-') as td:
        snapshot=Path(td)/'vault.sqlite'
        with store.connect(path,True) as source, store.ClosingConnection(snapshot) as dest:
            source.backup(dest)
        snapshot.chmod(0o600)
        observations=[]
        with store.connect(snapshot,True) as c:
            rows=[dict(r) for p in projects for r in c.execute('''SELECT r.*,h.name AS host_name,
                p.archived AS project_archived FROM repositories r LEFT JOIN hosts h USING(host_id)
                JOIN projects p USING(project_id) WHERE r.project_id=? ORDER BY r.repository_id''',
                (p['project_id'],))]
        for r in rows:
            observations.extend(collect_repository(r,r['host_name'],{}))
        with store.writer(snapshot) as c:
            for p in projects:
                c.execute('UPDATE projects SET git_fingerprint=NULL WHERE project_id=?',(p['project_id'],))
        store.save_observations(snapshot,projects,observations)
        return overview(snapshot,projects,True)


def gate_reasons(item):
    reasons=[]
    if item['stale']:reasons.append('stale evidence')
    if item['purificato']!=1:reasons.append('purificato is not verified 1')
    if not item['coverage'].get('complete'):reasons.append('incomplete coverage')
    reasons.extend('anomaly: '+a for a in item['anomalies'])
    evidence=item['evidence'];repos=[o for o in evidence if o['kind']=='repository']
    if not repos or any(not o['verified'] for o in evidence):reasons.append('unverified evidence')
    if any('open_prs' not in o['details'] for o in repos):reasons.append('PR coverage unavailable')
    if any(o['details'].get('open_prs') for o in repos):reasons.append('active PR work')
    if any(o['details'].get('retired') for o in repos):reasons.append('retired repository')
    for o in repos:
        policy=o['details'].get('purification',{})
        if policy.get('status') in ('BLOCKED','PARTIAL','UNKNOWN'):
            reasons.append('live purification inventory: '+policy['status'])
    if any(o['details'].get('status_counts') for o in evidence if o['kind']=='worktree'):
        reasons.append('dirty worktree evidence')
    if len([o for o in evidence if o['kind']=='worktree'])>len(repos):reasons.append('concurrent worktrees')
    return reasons


def build_plan_scope(path,projects):
    _,scope=selected_projects(path,projects)
    ids={p['project_id'] for p in projects}
    return {**scope,'projects':[p for p in scope['projects'] if p['project_id'] in ids],
            'repositories':[r for r in scope['repositories'] if r['project_id'] in ids]}


def mass_plan(path,projects,exclude=()):
    return mass_operation(path,projects,exclude=exclude)


def mass_apply(path,projects,chat_id=None,exclude=(),recover_ci=False,web_task_id=None,web_repository_id=None):
    options={"web_task_id":web_task_id} if web_task_id is not None else {}
    if web_repository_id is not None: options["web_repository_id"]=web_repository_id
    return mass_operation(path,projects,apply=True,chat_id=chat_id,exclude=exclude,recover_ci=recover_ci,**options)


def mass_operation(path,projects,*,apply=False,chat_id=None,exclude=(),recover_ci=False,web_task_id=None,web_repository_id=None):
    if recover_ci:
        raise ValueError('GitHub Actions recovery is disabled')
    selected,scope=selected_projects(path,projects)
    excluded=set(exclude)
    selected=[p for p in selected if p['slug'] not in excluded]
    selected.sort(key=lambda p:(p['slug']!='megavault',p['slug'],p['project_id']))
    ids={p['project_id'] for p in selected}
    scope={**scope,'projects':[p for p in scope['projects'] if p['project_id'] in ids],
           'repositories':[r for r in scope['repositories'] if r['project_id'] in ids]}
    targets = [row for row in scope['repositories'] if not historical_registration(row)]
    omitted=[]
    if web_repository_id is not None and web_task_id is None:
        raise ValueError('explicit repository is restricted to Web task mode')
    if web_task_id is not None:
        if not apply or len(selected)!=1 or chat_id:
            raise ValueError('Web task mode requires one explicit project and no chat UUID')
        if web_repository_id is not None:
            matches=[r for r in targets if r['repository_id']==web_repository_id]
            if len(matches)!=1:
                raise ValueError('Web task repository is outside the selected active project scope')
            omitted=sorted(r['repository_id'] for r in targets if r['repository_id']!=web_repository_id)
            targets=matches
        elif len(targets)!=1:
            raise ValueError('multiple/missing repositories: explicit --repository-id required for Web task')
    phases=[]
    for n,p in enumerate(selected):
        phase={'phase':n+1,'project_id':p['project_id'],'slug':p['slug'],
               'repositories':[],'blocks':[],'plan':{'actions':[]}}
        phases.append(phase)
        for r in targets:
            if r['project_id']!=p['project_id']:continue
            try:
                result=purify_project(path,[p],apply=apply,repository_id=r['repository_id'],
                                      archive_chat_id=chat_id,bulk=True,recover_ci=recover_ci,
                                      **({"web_task_id":web_task_id} if web_task_id is not None else {}))
            except (ValueError,RuntimeError,TimeoutError,sqlite3.Error,OSError,subprocess.TimeoutExpired) as error:
                result={'status':'ERROR','blockers':[{'reason':str(error)}]}
            phase['repositories'].append({'repository_id':r['repository_id'],**result})
            phase['blocks'].extend(b['reason'] for b in result.get('blockers',[]))
            phase['plan']['actions'].extend({'repository_id':r['repository_id'],**a}
                                           for a in result.get('actions',[]))
        statuses=[r['status'] for r in phase['repositories']]
        phase['status']=('PASS' if statuses and all(s=='PASS' for s in statuses) else
                         'PARTIAL' if any(s in ('PASS','PARTIAL') for s in statuses) else 'BLOCKED')
        if omitted:
            phase['unverified_repository_ids']=omitted
            phase['blocks'].append('project-wide finalization not attested: other repositories outside task scope')
            if phase['status']=='PASS':phase['status']='PARTIAL'
    clean=sum(p['status']=='PASS' for p in phases)
    return {'status':('PLAN' if not apply else 'PASS' if clean==len(phases) else
                      'PARTIAL' if clean or (omitted and phases[0]['status']=='PARTIAL') else 'BLOCKED'),
            'phases':phases,'read_only':not apply,'scope':scope,'excluded':sorted(excluded),
            'counts':{'projects':len(phases),'clean':clean,'pending':len(phases)-clean,
                      'repositories':len(targets)}}


def render_mass(result):
    lines=['Mass purification: '+result['status']]
    for p in result['phases']:
        lines.append(f"Phase {p['phase']} — {p['slug']} ({p['project_id']}): {p.get('status','PLAN')}")
        lines.extend('  Requires: '+r for r in p.get('prerequisites',[]))
        lines.extend('  Block: '+r for r in p.get('blocks',p.get('reasons',[])))
        for repo in p.get('repositories',[]):
            proof=repo.get('task_finalization')
            if proof:lines.append('  Task '+proof['task_id']+': '+proof['status']+' ('+proof['head']+')')
        lines.extend('  Action: '+a['action'] for a in p.get('plan',{}).get('actions',[]))
        if not p.get('plan',{}).get('actions'):lines.append('  No safe actions')
    if result.get('phase2'):lines.append('Phase 2: '+result['phase2'])
    return '\n'.join(lines)


def verify_legacy_nv_consumers(key, sha, nv, previous_nv):
    """Verify every reviewed consumer before changing a project version source."""
    import base64
    from . import installation
    expected = installation.profile().get('legacy_repository')
    if not expected or key.lower() != expected.lower() or nv != previous_nv:
        raise ValueError('legacy migration requires supported consumers and unchanged NV')
    consumers = {}
    for entry in installation.local_rows('private_version_consumer'):
        if entry['repository'].lower() != key.lower():
            continue
        name, text = entry['source_path'], entry['required_text']
        if (not name or name.startswith('/') or '..' in name.split('/') or not text
                or not re.fullmatch(r'[A-Za-z0-9._/-]+', name)):
            raise ValueError('invalid consumer policy')
        consumers.setdefault(name, []).append(text)
    if not consumers:
        raise ValueError('legacy consumer policy unavailable')
    for filename, required in consumers.items():
        data = gh_api('repos/'+key+'/contents/'+filename+'?ref='+sha)
        if not data or data.get('type') != 'file' or data.get('encoding') != 'base64':
            raise ValueError('published legacy consumer unavailable: '+filename)
        try:
            text = base64.b64decode(data['content']).decode('utf-8')
        except (KeyError, ValueError, UnicodeError):
            raise ValueError('published legacy consumer invalid: '+filename)
        if 'version.txt' in text or not all(token in text for token in required):
            raise ValueError('published legacy consumer not migrated: '+filename)
    return True


def verify_integrated_version(path,project_id,sha,adopt_nv=False):
    with store.connect(path,True) as c:
        p=store.resolve(c,project_id=project_id)[0]
        repos=[dict(r) for r in c.execute('SELECT * FROM repositories WHERE project_id=? AND canonical=1',(project_id,))]
    sources=[r for r in repos if r.get('repository_kind')=='local_worktree' and r.get('host_id')=='H0001']
    if len(sources)==1:
        r=sources[0]
    elif len(repos)==1:
        r=repos[0]
    else:
        raise ValueError('version event requires unambiguous canonical source repository')
    key=norm(r.get('remote_url'))
    meta=gh_api('repos/'+key) if key else None
    if not meta:raise ValueError('canonical remote unverified')
    # The integrated HEAD receipt is authoritative; arbitrary caller SHAs are refused.
    branch=gh_api('repos/'+key+'/branches/'+meta['default_branch'])
    if not branch:raise ValueError('canonical branch unverified')
    if branch['commit']['sha']!=sha:raise PublishedHeadChanged('SHA not current integrated canonical revision')
    nv=None; legacy_verified=False
    if p['git_version_source']=='NV.txt' or adopt_nv:
        nv=published_nv(key,sha)
        with store.connect(path,True) as c:
            previous=c.execute("""SELECT sha FROM (
                SELECT sha,observed_at AS stamp FROM git_version_events WHERE project_id=?
                UNION ALL SELECT final_head,timestamp_utc FROM git_history WHERE project_id=?
                  AND origin='canonical-repository-cutover' AND exit_code=0
                ) ORDER BY stamp DESC LIMIT 1""",(project_id,project_id)).fetchone()
        if previous and previous[0]!=sha:
            # Only ancestry status is needed: full pagination can exceed the API timeout.
            compare=gh_api('repos/'+key+'/compare/'+previous[0]+'...'+sha+'?per_page=1',paginate=False)
            if not isinstance(compare,dict):
                # GitHub can refuse to generate a large diff even for the first page.
                # The two exact, published SHAs can still be checked in their Fedora checkout.
                worktree = r.get('worktree_path')
                if (len(sources) != 1
                        or not all(re.fullmatch('[0-9a-f]{40}', ref) for ref in (previous[0], sha))
                        or not _local_git_check(worktree, r.get('remote_url'))):
                    raise ValueError('published NV history comparison unavailable')
                rc, grafts, _ = git(worktree, 'rev-parse', '--path-format=absolute', '--git-path', 'info/grafts')
                if rc or not grafts or Path(grafts).exists():
                    raise ValueError('published NV history comparison unavailable')
                rc, _, _ = git(worktree, '--no-replace-objects', 'merge-base', '--is-ancestor', previous[0], sha)
                if rc:
                    raise ValueError('published NV history comparison unavailable')
            elif compare.get('status') not in ('ahead','identical'):
                raise ValueError('published NV history is not a verified fast-forward')
    elif p['git_version_source']=='version.txt':
        rc,text,_=git(r['worktree_path'] or r['location'],'show',sha+':version.txt')
        if rc:raise ValueError('application NV source unavailable')
        match=re.search(r'(?:versionCode\s*[=:]\s*)?(\d+)',text)
        if not match:raise ValueError('application NV invalid')
        nv=int(match[1])
    if adopt_nv and p['git_version_source']=='version.txt':
        legacy_verified=verify_legacy_nv_consumers(key,sha,nv,p['versione'])
    return store.version_event(path,project_id,sha,'github:integrated-head',nv,adopt_nv,legacy_verified=legacy_verified)


def parser(command):
    p=argparse.ArgumentParser(prog=command)
    p.add_argument('--db',type=Path,default=store.CANONICAL)
    if command=='git-purity':
        p.add_argument('operation',choices=('migrate','import-history','version-event','monitor-config','repository-cutover','version-recovery-plan','version-recovery'))
        p.add_argument('--rollback-receipt',type=Path);p.add_argument('--cutover-plan',type=Path);p.add_argument('--apply',action='store_true');p.add_argument('--receipt',type=Path)
        p.add_argument('--snapshot',type=Path);p.add_argument('--project-id',type=int);p.add_argument('--sha');p.add_argument('--adopt-nv',action='store_true')
        p.add_argument('--recovery-plan',type=Path);p.add_argument('--expect-plan-sha256')
        p.add_argument('--repository-id');p.add_argument('--verification-repo',type=Path)
        p.add_argument('--branch');p.add_argument('--version',type=int);p.add_argument('--approval-prompt-id',type=int);p.add_argument('--decision-ref')
        return p
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--all',action='store_true');group.add_argument('--project');group.add_argument('--project-id',type=int)
    if command=='mv-git-purify':group.add_argument('--repository-id')
    p.add_argument('--json',action='store_true')
    if command=='mv-git-sync':
        p.add_argument('--refresh',action='store_true');p.add_argument('--offline',action='store_true');p.add_argument('--state-dir',type=Path)
    if command=='mv-git-overview':p.add_argument('--goals',action='store_true')
    if command=='mv-git-purify':
        mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--plan',action='store_true');mode.add_argument('--apply-safe',action='store_true')
        mode.add_argument('--reconcile',action='store_true')
        p.add_argument('--exclude-project',action='append',default=[],metavar='SLUG')
        p.add_argument('--recover-ci',action='store_true',help='retired; GitHub Actions recovery is disabled')
        p.add_argument('--task-id');p.add_argument('--chat-id');p.add_argument('--include',action='append',default=[])
        p.add_argument('--keep-local',action='append',default=[],metavar='PATH=REASON')
        p.add_argument('--preservation-dir',type=Path)
        p.add_argument('--source-worktree',type=Path,help='review local changes in another registered worktree of the same repository')
        p.add_argument('--resume-reconcile',type=Path,metavar='PROVENANCE_JSON')
        p.add_argument('--remote-align-review',type=Path,help='explicit Oracle Git-only alignment review; requires --apply-safe and repository/chat IDs')
        p.add_argument('--delete-integrated-branch',action='append',default=[],metavar='BRANCH=SHA',help='explicitly reviewed inactive unowned branch; delete exact fully integrated refs without a redundant archive')
        p.add_argument('--archive-review',action='append',type=Path,default=[],help='explicit inactive-worktree review; requires single-project --apply-safe, task ID and chat UUID')
        p.add_argument('--publish',action='store_true',help='after reviewed reconciliation, test and queue the existing single writer')
        p.add_argument('--test-command',action='append',default=[],metavar='JSON_ARGV',help='targeted test argv, required with --publish')
    return p


def dispatch(args,db_path=None):
    if not args or args[0] not in ('git-purity','mv-git-sync','mv-git-overview','mv-git-purify'):return None
    command=args[0];ns=parser(command).parse_args(args[1:]);path=ns.db
    try:
        if command=='git-purity':
            if ns.operation=='migrate':result=store.migrate(path)
            elif ns.operation=='import-history':
                if not ns.snapshot:raise ValueError('--snapshot required')
                with store.writer(path) as c:result={'historical_observations':import_historical(c,ns.snapshot)}
            elif ns.operation=='repository-cutover':
                from .repository_cutover import execute, rollback
                if ns.rollback_receipt:
                    if ns.cutover_plan or ns.apply:raise ValueError('rollback is a separate operation')
                    result=rollback(path,ns.rollback_receipt)
                else:
                    if ns.cutover_plan is None:raise ValueError('--cutover-plan required')
                    result=execute(path,json.loads(ns.cutover_plan.read_text()),apply=ns.apply,receipt_path=ns.receipt)
            elif ns.operation=='version-event':result={'versione':verify_integrated_version(path,ns.project_id,ns.sha,ns.adopt_nv)}
            elif ns.operation in ('version-recovery-plan','version-recovery'):
                from . import nv_recovery
                if ns.recovery_plan is None:raise ValueError('--recovery-plan required')
                if ns.operation=='version-recovery-plan':
                    if ns.apply:raise ValueError('plan creation cannot apply recovery')
                    if any(v is None for v in (ns.project_id,ns.repository_id,ns.verification_repo,ns.branch,ns.sha,ns.version)):
                        raise ValueError('project, repository, verification repo, branch, SHA, version and decision reference required')
                    recovery=nv_recovery.make_plan(path,ns.project_id,ns.repository_id,ns.verification_repo,ns.branch,ns.sha,ns.version,ns.approval_prompt_id,decision_ref=ns.decision_ref)
                    result=nv_recovery.execute(path,recovery)
                    nv_recovery.private_json(ns.recovery_plan,recovery)
                else:
                    result=nv_recovery.execute(path,nv_recovery.private_json(ns.recovery_plan),apply=ns.apply,
                                               receipt_path=ns.receipt,expected_digest=ns.expect_plan_sha256)
                    # Detailed state and the backup locator remain in the private receipt.
                    result={k:v for k,v in result.items() if k not in ('before','after','backup','local_checkout_preserved')}
            else:result={'chatgpt_monitor_active':None,'status_semantics':'configuration template; hosted registration/run receipts must be checked separately','frequency':'hourly','integration':'hosted ChatGPT Scheduled Task required; no local heartbeat substitute',
                         'prompt':'Read only mv-git-overview --all --goals --json summary/deltas when Fedora is available. Stay quiet on unchanged state. Do not attempt local access when Fedora is offline. Independently inspect GitHub cloud evidence; never assume CLEAN or update unavailable SQLite. Report fresh confirmed anomalies via native issue/task when warranted; never create Pn/Batch. Never execute goals or mass purification.','local_timer':'mv-git-sync.timer','cloud_workflow':'git-purity.yml'}
        else:
            if command in {'mv-git-purify','mv-git-sync'} and ns.all and not getattr(ns,'offline',False):
                projects,_=selected_projects(path)
            elif command=='mv-git-purify' and ns.repository_id:
                from .project_scope import build_scope
                scope=build_scope(Path(path),repository_ids=(ns.repository_id,))
                with store.connect(path,True) as c:projects=store.resolve(c,project_id=scope['projects'][0]['project_id'])
            else:
                with store.connect(path,True) as c:projects=store.resolve(c,ns.project,ns.project_id,ns.all)
            if command=='mv-git-sync':result=sync(path,projects,ns.refresh,ns.state_dir,ns.offline)
            elif command=='mv-git-overview':result=overview(path,projects,ns.goals)
            else:
                if ns.delete_integrated_branch and (not ns.apply_safe or ns.all
                        or ns.archive_review or ns.chat_id or ns.task_id or ns.remote_align_review):
                    raise ValueError('--delete-integrated-branch requires single-project --apply-safe without other reviews')
                if ns.archive_review and (not ns.apply_safe or ns.all):
                    raise ValueError('--archive-review requires a single-project --apply-safe')
                if (ns.publish or ns.test_command) and not ns.reconcile:
                    raise ValueError('--publish/--test-command require --reconcile')
                if ns.recover_ci:
                    raise ValueError('GitHub Actions recovery is disabled')
                if ns.resume_reconcile and not ns.reconcile:
                    raise ValueError('--resume-reconcile requires --reconcile')
                if ns.publish and not ns.test_command:
                    raise ValueError('--publish requires targeted --test-command JSON argv')
                if ns.remote_align_review:
                    if not ns.apply_safe or ns.all or not ns.repository_id or not ns.chat_id:
                        raise ValueError('--remote-align-review requires explicit --apply-safe repository/chat IDs')
                    from .git_remote_roots import align
                    receipt=align(path,ns.repository_id,ns.remote_align_review,ns.chat_id)
                    result={'status':'PARTIAL','alignment':receipt,'metadata_sync':sync(path,projects,refresh=True)}
                    item=overview(path,projects)[0]
                    result['metadata']={k:item[k] for k in ('purificato','checked_at','stale','coverage')}
                    if item['purificato']==1 and not item['stale']:result['status']='PASS'
                    print(json.dumps(result,ensure_ascii=False,sort_keys=True));return 0 if result['status']=='PASS' else 4
                if ns.reconcile:
                    if ns.all:raise ValueError('--reconcile is a separate single-project operation')
                    result=reconcile_project(path,projects,ns)
                    print(json.dumps(result,ensure_ascii=False,sort_keys=True))
                    return 5 if result['status']=='RICHIEDE AI' else 3 if result['status']=='BLOCCATA' else 4
                if ns.all:
                    result=(mass_apply(path,projects,ns.chat_id or os.environ.get('CODEX_THREAD_ID'),ns.exclude_project,ns.recover_ci)
                            if ns.apply_safe else mass_plan(path,projects,ns.exclude_project))
                else:
                    if ns.delete_integrated_branch:
                        result=purify_project(path,projects,apply=True,repository_id=ns.repository_id,
                                              delete_integrated_branches=ns.delete_integrated_branch)
                    elif ns.archive_review:
                        if not ns.chat_id:raise ValueError('--archive-review requires actual chat UUID')
                        result=purify_project(path,projects,apply=True,archive_reviews=ns.archive_review,archive_chat_id=ns.chat_id,repository_id=ns.repository_id)
                    else:
                        result=purify_project(path,projects,apply=ns.apply_safe,repository_id=ns.repository_id,
                                              archive_chat_id=ns.chat_id or os.environ.get('CODEX_THREAD_ID'),recover_ci=ns.recover_ci)
        mass=command=='mv-git-purify' and ns.all
        print(render_mass(result) if mass and not ns.json else json.dumps(result,ensure_ascii=False,sort_keys=True))
        if command=='mv-git-purify':return {'BLOCKED':3,'PARTIAL':4}.get(result.get('status'),0)
        return 0
    except (ValueError,TimeoutError,sqlite3.Error,OSError,subprocess.TimeoutExpired) as error:
        print('Git purity: '+str(error),file=sys.stderr);return 2


def published_nv(key,sha):
    import base64
    from .project_nv import parse_nv
    data=gh_api('repos/'+key+'/contents/NV.txt?ref='+sha)
    if not data or data.get('encoding')!='base64' or data.get('type')!='file':
        raise ValueError('published NV.txt unavailable')
    # Check the complete root listing to distinguish absence from failed access.
    root=gh_api('repos/'+key+'/contents?ref='+sha)
    if not isinstance(root,list):raise ValueError('published source inventory unavailable')
    if any(f.get('name')=='version.txt' for f in root):
        raise ValueError('conflicting legacy version.txt source')
    try:return parse_nv(base64.b64decode(data['content'],validate=False))
    except (KeyError,ValueError):raise ValueError('invalid published NV.txt')


def reconcile_version(path,row,sha):
    """Idempotent integrated revisions; baseline/scans/runtime DB writes do not bump."""
    if not row.get('canonical') or not sha:return None
    pid=row['project_id'];rid=row['repository_id'];key=norm(row.get('remote_url'))
    with store.connect(path,True) as c:
        p=dict(c.execute('SELECT * FROM projects WHERE project_id=?',(pid,)).fetchone())
        old=c.execute('SELECT sha FROM git_version_events WHERE project_id=? AND source IN (?,?) ORDER BY observed_at DESC LIMIT 1',(pid,'baseline:'+rid,'github:'+rid)).fetchone()
        if c.execute('SELECT 1 FROM git_version_events WHERE project_id=? AND sha=?',(pid,sha)).fetchone():return p['versione']
    if p['git_version_source']=='NV.txt':
        # Reuse the integrated-head gate; ordinary commits retain the published NV.
        try:return verify_integrated_version(path,pid,sha)
        except PublishedHeadChanged:
            # A concurrent integration invalidates this observation, not the scan.
            # Leave the NV receipt untouched until a fresh observation reconciles it.
            return None
    if p['git_version_source']=='integrated_sha':
        # Historical counters are preserved until explicit NV adoption. A scan
        # cannot infer a release from changed source files (including NV.txt).
        # In particular, it must not race the Git -> adoption receipt cutover.
        return p['versione']
    nv=None
    if p['git_version_source']=='version.txt':
        import base64,re
        data=gh_api('repos/'+key+'/contents/version.txt?ref='+sha) if key else None
        if not data or data.get('encoding')!='base64':return None
        text=base64.b64decode(data['content']).decode()
        match=re.search(r'(?m)^\s*(?:versionCode\s*[=:]\s*)?(\d+)\s*$',text)
        if not match:return None
        nv=int(match[1])
    if old is None:
        with store.writer(path) as c:
            current=c.execute('SELECT versione FROM projects WHERE project_id=?',(pid,)).fetchone()[0]
            new=nv if nv is not None and nv>=current else current
            c.execute('INSERT OR IGNORE INTO git_version_events VALUES(?,?,?,?,?)',(pid,sha,new,'baseline:'+rid,store.utc()))
            if nv is not None:c.execute('UPDATE projects SET versione=? WHERE project_id=?',(new,pid))
        return new
    compared=gh_api('repos/'+key+'/compare/'+old[0]+'...'+sha) if key else None
    if not compared or compared.get('status') not in ('ahead','identical'):return None
    files=compared.get('files')
    if files is None:return None
    substantive=any(f['filename']!='megavault.sqlite' and not f['filename'].startswith(('reports/','.github/prompt-id-')) and not f['filename'].endswith(('.tmp','.log','.pyc')) for f in files)
    if substantive:return store.version_event(path,pid,sha,'github:'+rid,nv)
    with store.writer(path) as c:
        version=c.execute('SELECT versione FROM projects WHERE project_id=?',(pid,)).fetchone()[0]
        c.execute('INSERT OR IGNORE INTO git_version_events VALUES(?,?,?,?,?)',(pid,sha,version,'github:'+rid,store.utc()))
    return version
