"""Read back exact successful GitHub Actions artifacts with provenance and age."""
from datetime import datetime,timezone
import io
import json
import subprocess
import zipfile
from .git_observe import gh_api,observation


def latest():
    from . import installation
    slug = installation.repository_slug()
    if not slug:
        return None
    meta = gh_api('repos/' + slug)
    if not meta or meta.get('visibility') != 'public' or meta.get('private') is not False:
        return None
    branch = meta.get('default_branch')
    if not branch:
        return None
    runs=gh_api('repos/'+slug+'/actions/workflows/git-purity.yml/runs?status=success&per_page=1')
    if not runs or not runs.get('workflow_runs'):return None
    run=runs['workflow_runs'][0]
    if run['path']!='.github/workflows/git-purity.yml' or run['head_branch']!=branch:return None
    artifacts=gh_api('repos/'+slug+'/actions/runs/'+str(run['id'])+'/artifacts')
    if not artifacts:return None
    matching=[a for a in artifacts.get('artifacts',[]) if a['name']=='git-purity-cloud' and not a['expired']]
    if len(matching)!=1:return None
    p=subprocess.run(['gh','api','repos/'+slug+'/actions/artifacts/'+str(matching[0]['id'])+'/zip'],capture_output=True,timeout=30)
    if p.returncode or len(p.stdout)>4*1024*1024:return None
    with zipfile.ZipFile(io.BytesIO(p.stdout)) as archive:
        names=archive.namelist()
        if names!=['git-purity-cloud.json'] or archive.getinfo(names[0]).file_size>2*1024*1024:return None
        data=json.loads(archive.read(names[0]))
    stamp=datetime.fromisoformat(data['checked_at'])
    if stamp.tzinfo is None or not 0<=(datetime.now(timezone.utc)-stamp).total_seconds()<7200:return None
    data['run_url']=run['html_url'];data['run_sha']=run['head_sha'];return data


def reconcile(rows,artifact):
    from .git_observe import norm
    if artifact is None:return []
    byid={r['repository_id']:r for r in rows};obs=[]
    for ev in artifact['repositories']:
        r=byid.get(ev['repository_id'])
        if not r or norm(r.get('remote_url'))!=ev['identity']:continue
        # Cloud coverage is supplemental; it cannot assert local purity or absence.
        obs.append(observation(r,'cloud',artifact['run_url'],
                               {'identity':ev['identity'],'heads':ev['heads'],'prs':ev['prs'],'run_url':artifact['run_url'],'run_sha':artifact['run_sha'],'reason':ev.get('reason')},
                               {},ev['verified'],ev['heads'].get(ev['default']),artifact['checked_at'],'github-actions:artifact'))
    return obs
