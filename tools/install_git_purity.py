#!/usr/bin/python3
"""Install only after code integration and verified canonical migration."""
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ai.git_purity_store import CANONICAL,connect,schema_ready,writer


def register_service(connection,project_id,host_id,repo):
    existing=connection.execute("SELECT * FROM services WHERE service_id='mv-git-sync'").fetchone()
    if existing and (existing['project_id']!=project_id or existing['host_id']!=host_id):raise ValueError('service ownership conflict')
    payload=('mv-git-sync',project_id,host_id,'MegaVault Git observations','user','mv-git-sync.timer',str(repo/'tools/git_purity_cycle.py'),'enabled','Bounded hourly Git observations; no automatic commits/goals','tools/install_git_purity.py')
    connection.execute('''INSERT INTO services(service_id,project_id,host_id,name,scope,unit,runtime_path,state,purpose,source_ref)
      VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(service_id) DO UPDATE SET
      project_id=excluded.project_id,host_id=excluded.host_id,name=excluded.name,scope=excluded.scope,
      unit=excluded.unit,runtime_path=excluded.runtime_path,state=excluded.state,purpose=excluded.purpose,
      source_ref=excluded.source_ref''',payload)


def main():
    repo=Path(__file__).resolve().parents[1]
    if repo!=CANONICAL.parent:raise SystemExit('install from integrated canonical checkout only')
    with connect(CANONICAL,True) as c:
        if not schema_ready(c):raise SystemExit('canonical migration required first')
        host=c.execute("SELECT host_id FROM hosts WHERE name='fedora'").fetchone()
        project=c.execute("SELECT project_id FROM projects WHERE slug='megavault'").fetchone()
        if not host or not project:raise SystemExit('canonical Fedora/MegaVault identity missing')
    binroot=Path.home()/'.local/bin';binroot.mkdir(parents=True,exist_ok=True)
    targets={name:repo/'tools/mv-git' for name in ('mv-git-sync','mv-git-overview','mv-git-purify')}
    targets['mv-git-finalize']=repo/'tools/mv-git-finalize'
    targets['git']=repo/'tools/git-trace'
    for name,target in targets.items():
        path=binroot/name
        if path.exists() or path.is_symlink():
            if not path.is_symlink() or path.resolve()!=target:raise SystemExit('existing executable ownership conflict: '+name)
        else:path.symlink_to(target)
    units=Path.home()/'.config/systemd/user';units.mkdir(parents=True,exist_ok=True)
    for name in ('mv-git-sync.service','mv-git-sync.timer'):
        target=units/name;content=(repo/'tools/systemd'/name).read_bytes()
        if target.exists() and target.read_bytes()!=content:raise SystemExit('existing systemd ownership conflict: '+name)
        target.write_bytes(content)
    subprocess.run(['systemd-analyze','--user','verify',str(units/'mv-git-sync.service'),str(units/'mv-git-sync.timer')],check=True)
    with writer(CANONICAL) as c:
        register_service(c,project[0],host[0],repo)
    subprocess.run(['systemctl','--user','daemon-reload'],check=True)
    subprocess.run(['systemctl','--user','enable','--now','mv-git-sync.timer'],check=True)
    print(json.dumps({'installed':True,'trace_coverage':'PATH ~/.local/bin/git only; absolute Git/libgit/GitHub API excluded','timer':'mv-git-sync.timer'}))

if __name__=='__main__':main()
