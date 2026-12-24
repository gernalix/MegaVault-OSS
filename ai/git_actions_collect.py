"""Bounded collector used by the existing hourly Git observation cycle.

Only metadata and GitHub billing annotations are projected; no logs or secrets.
No workflow dispatch, rerun, merge, status publication or billing mutation.
"""
from datetime import datetime, timezone, timedelta
import hashlib
import json
import re
import subprocess
import time
from urllib.parse import quote

from .git_actions import connect, dump, import_snapshot, now, registry, writer


def api(endpoint):
    try:
        proc = subprocess.run(['gh', 'api', endpoint], capture_output=True, text=True, timeout=40)
    except subprocess.TimeoutExpired:
        return {'error': 'timeout', 'endpoint': endpoint}
    if proc.returncode:
        return {'error': 'api_unavailable', 'endpoint': endpoint,
            'http': next((code for code in ('403', '404', '429', '500', '502') if code in proc.stderr), 'unknown')}
    return json.loads(proc.stdout)


def pages(endpoint, key=None, deadline=None):
    result = []
    for page in range(1, 11):
        if deadline is not None and time.monotonic() >= deadline:
            return {'error':'time_budget','endpoint':endpoint}
        body = api(endpoint+('&' if '?' in endpoint else '?')+f'per_page=100&page={page}')
        if isinstance(body, dict) and 'error' in body:
            return body
        rows = body[key] if key else body
        result.extend(rows)
        if len(rows) < 100:
            return result
    return {'error': 'pagination_limit', 'endpoint': endpoint}


def fields(value, names):
    return {k: value.get(k) for k in names.split()}


RUN_FIELDS = 'id workflow_id name path status conclusion html_url head_sha head_branch event run_attempt created_at updated_at check_suite_id'
JOB_FIELDS = 'id run_id name status conclusion html_url runner_name runner_group_name labels started_at completed_at steps'
CHECK_FIELDS = 'id name status conclusion html_url head_sha app started_at completed_at'


def snapshot_token(value):
    selected = {}
    for key in ('workflow_files', 'workflows', 'prs', 'latest_runs', 'active_runs'):
        items = value.get(key)
        if key in ('latest_runs', 'active_runs') and isinstance(items, list):
            items = [fields(item, RUN_FIELDS) for item in items]
        selected[key] = sorted(items, key=lambda r: dump(r)) if isinstance(items, list) else items
    return hashlib.sha256(dump(selected).encode()).hexdigest()


def collect(repo, previous=None, deadline=None):
    base = 'repos/'+repo['full_name']
    result = {'repo': repo, 'observed_at': now(), 'coverage_errors': []}
    def direct(endpoint):
        if deadline is not None and time.monotonic() >= deadline:
            return {'error':'time_budget','endpoint':endpoint}
        return api(endpoint)
    def get(endpoint, key=None):
        if deadline is not None and time.monotonic() >= deadline:
            body = {'error': 'time_budget', 'endpoint': endpoint}
        else:
            body = pages(endpoint, key, deadline)
        if isinstance(body, dict) and 'error' in body:
            result['coverage_errors'].append(body)
        return body
    result['workflow_files'] = get(base+'/contents/.github/workflows')
    if isinstance(result['workflow_files'], list):
        result['workflow_files'] = [fields(x, 'name path html_url sha') for x in result['workflow_files']]
    elif result['workflow_files'].get('http') == '404':
        result['coverage_errors'].remove(result['workflow_files'])
        result['workflow_files'] = []
    result['workflows'] = get(base+'/actions/workflows', 'workflows')
    result['prs'] = get(base+'/pulls?state=open')
    result['protection'] = direct(base+'/branches/'+quote(repo['default_branch'], safe='')+'/protection')
    result['rulesets'] = pages(base+'/rulesets?includes_parents=true', deadline=deadline)
    result['latest_runs'] = []; result['active_runs'] = []; result['pr_runs'] = []
    for workflow in result['workflows'] if isinstance(result['workflows'], list) else []:
        if deadline and time.monotonic() >= deadline:
            result['coverage_errors'].append({'error': 'time_budget'}); break
        runs = direct(base+f"/actions/workflows/{workflow['id']}/runs?per_page=1")
        if 'workflow_runs' in runs:
            result['latest_runs'].extend(fields(a, RUN_FIELDS) for a in runs['workflow_runs'])
        else:
            result['coverage_errors'].append(runs)
    for status in ('queued', 'in_progress', 'waiting', 'pending', 'requested'):
        runs = get(base+'/actions/runs?status='+status, 'workflow_runs')
        if isinstance(runs, list):
            result['active_runs'].extend(fields(a, RUN_FIELDS) for a in runs)
    # Reuse only complete, terminal snapshots with identical workflow/PR/run fingerprints.
    if isinstance(result['prs'], list):
        result['prs'] = [fields(p, 'id number html_url draft state updated_at') | {'head_sha': p['head']['sha'], 'base': p['base']['ref']} for p in result['prs']]
    shas = {a['head_sha'] for a in result['latest_runs']+result['active_runs']}
    if isinstance(result['prs'], list):
        shas.update(p['head_sha'] for p in result['prs'])
    result['checks'] = []; result['jobs'] = []; result['credit_evidence'] = []; result['commit_statuses'] = []
    for sha in sorted(shas):
        checks = get(base+'/commits/'+sha+'/check-runs', 'check_runs')
        if isinstance(checks, list):
            result['checks'].extend(fields(check, CHECK_FIELDS) for check in checks)
        statuses = get(base+'/commits/'+sha+'/statuses')
        if isinstance(statuses, list):
            result['commit_statuses'].extend(fields(s, 'id context state target_url updated_at') | {'sha':sha} for s in statuses)
    same_controls = lambda key: sorted(result[key],key=lambda r:r['id']) == sorted(previous.get(key,[]),key=lambda r:r['id'])
    if previous and not result['active_runs'] and not result['coverage_errors'] and not previous.get('coverage_errors') and snapshot_token(result) == previous.get('snapshot_token') and same_controls('checks') and same_controls('commit_statuses'):
        for key in ('jobs','credit_evidence','pr_runs'):
            result[key] = previous.get(key, [])
        result['delta'] = 'terminal_fingerprint_unchanged'
        return result
    for check in result['checks']:
            if check.get('conclusion') in ('failure', 'action_required', 'startup_failure'):
                annotations = get(base+f"/check-runs/{check['id']}/annotations")
                for annotation in annotations if isinstance(annotations, list) else []:
                    message = annotation.get('message', '').lower()
                    # Explicit GitHub job-start billing language, never an arbitrary build mentioning billing.
                    denied = ('not started' in message or 'unable to start' in message)
                    billing = any(s in message for s in ('spending limit', 'payments have failed', 'billing', 'included minutes', 'usage limit'))
                    if denied and billing:
                        result['credit_evidence'].append({'check_id': check['id'], 'sha': check['head_sha'], 'url': check['html_url'],
                            'reason': 'GitHub annotation: billing/spending/usage limit prevented job start',
                            'annotation_api': 'https://api.github.com/'+base+f"/check-runs/{check['id']}/annotations"})
    runs = {a['id']: a for a in result['latest_runs']+result['active_runs']}
    for check in result['checks']:
        match = re.search(r'/actions/runs/(\d+)', check.get('html_url') or '')
        if match and int(match[1]) not in runs:
            run = direct(base+f'/actions/runs/{match[1]}')
            if 'id' in run:
                runs[run['id']] = fields(run, RUN_FIELDS)
                result['pr_runs'].append(fields(run, RUN_FIELDS))
            else:
                result['coverage_errors'].append(run)
    for rid in runs:
        jobs = get(base+f'/actions/runs/{rid}/jobs', 'jobs')
        if isinstance(jobs, list):
            result['jobs'].extend(fields(j, JOB_FIELDS) for j in jobs)
    return result


def previous_snapshot(path, rid):
    with connect(path, True) as c:
        repository = c.execute('SELECT * FROM git_actions_repositories WHERE repo_id=?', (rid,)).fetchone()
        if not repository:
            return None
        metadata = json.loads(repository['metadata_json'])
        result = {k: metadata.get(k) for k in ('workflow_files','protection','rulesets','coverage_errors')}
        result['snapshot_token'] = metadata.get('snapshot_token')
        for name in ('workflows', 'latest_runs', 'active_runs', 'pr_runs', 'checks', 'jobs', 'commit_statuses', 'credit_evidence'):
            result[name] = []
        for row in c.execute('SELECT * FROM git_actions WHERE repo_id=? AND observed_at=?', (rid, repository['observed_at'])):
            data = json.loads(row['details_json'])
            target = {'workflow':'workflows','run':'latest_runs' if row['github_id'] in metadata.get('latest_run_ids',[]) else 'pr_runs','check':'checks','job':'jobs','commit_status':'commit_statuses'}[row['kind']]
            result[target].append(data)
            if row['credit_blocked'] and row['kind'] == 'check':
                result['credit_evidence'].append({'check_id':row['github_id'],'sha':row['head_sha'],'url':row['url'],'annotation_api':row['evidence_url']})
        result['prs'] = [dict(r) for r in c.execute('SELECT * FROM git_actions_prs WHERE repo_id=?', (rid,))]
        return result


def refresh(path, *, limit=12):
    if not 1 <= limit <= 65:
        raise ValueError('refresh_limit_out_of_range')
    deadline = time.monotonic()+240
    rate = api('rate_limit')
    if 'resources' not in rate or rate['resources']['core']['remaining'] < 300:
        return {'status':'unknown','reason':'rate_limit_or_access','refreshed':0}
    mapping = registry(path)
    with connect(path, True) as c:
        discovery = c.execute('SELECT * FROM git_actions_refresh WHERE singleton=1').fetchone()
        previous = {r['repo_id']: dict(r) for r in c.execute('SELECT * FROM git_actions_repositories')}
    if not discovery or datetime.now(timezone.utc)-datetime.fromisoformat(discovery['discovered_at']) > timedelta(hours=24):
        user = api('user')
        if 'login' not in user:
            return {'status':'unknown','reason':'account_unavailable','refreshed':0}
        owned = pages('user/repos?affiliation=owner')
        if not isinstance(owned, list):
            return {'status':'unknown','reason':'inventory_unavailable','refreshed':0}
        owned = [fields(r, 'id full_name archived private default_branch html_url updated_at') for r in owned]
        with writer(path) as c:
            c.execute('INSERT OR REPLACE INTO git_actions_refresh VALUES(1,?,?,1,?)', (now(), user['login'], dump({'repositories':owned})))
    else:
        owned = json.loads(discovery['metadata_json'])['repositories']
    owned_names = {r['full_name'].lower() for r in owned}
    owned_ids = {r['id'] for r in owned}
    with writer(path) as c:
        # A complete inventory that loses visibility is new negative coverage.
        # Preserve the last observations and their billing evidence, expire certainty now.
        for rid in previous.keys()-owned_ids:
            c.execute("UPDATE git_actions_repositories SET coverage='unknown' WHERE repo_id=?", (rid,))
        for name, links in mapping.items():
            if name not in owned_names:
                for key in links:
                    c.execute('INSERT OR REPLACE INTO git_actions_inventory_gaps VALUES(?,?,?,?)',
                        (key, now(), 'https://github.com/'+name, 'not_in_owned_inventory; remote availability unverified'))
    # Active repositories get half the budget; oldest observations cannot starve.
    active = [r for r in owned if previous.get(r['id'],{}).get('summary') == 'running']
    oldest = sorted(owned, key=lambda r: previous.get(r['id'],{}).get('observed_at',''))
    selected = list({r['id']:r for r in active[:limit//2]+oldest}.values())[:limit]
    results = []
    for repo in selected:
        if time.monotonic() >= deadline:
            break
        snapshot = collect(repo, previous_snapshot(path, repo['id']), deadline)
        results.append(import_snapshot(path, snapshot, mapping.get(repo['full_name'].lower(), {})))
    return {'status':'observed','refreshed':len(results),'limit':limit,'results':results,'coverage':'bounded_oldest_first'}
