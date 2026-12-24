"""Idempotent Kuma transitions in the existing incident registry."""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from .git_purity_store import writer
from .megavault_core import create_incident


def record(path, event, project_id, incident_id=None):
    monitor = int(event['monitor_id'])
    heartbeat = int(event['heartbeat_id'])
    status = int(event['status'])
    if monitor < 1 or heartbeat < 1 or status not in (0, 1) or not event['active']:
        raise ValueError('active DOWN/UP event required')
    stamp = datetime.fromisoformat(event['time']).replace(tzinfo=timezone.utc).isoformat()
    source = f'kuma:INT0002:{monitor}:{heartbeat}'
    name = re.sub(r'[\x00-\x1f\x7f]+', ' ', str(event['monitor_name'])).strip()[:120]
    state = 'open' if status == 0 else 'resolved'
    with writer(path) as conn:
        prior = conn.execute('select incident_id from incident_events where source=?', (source,)).fetchone()
        if prior:
            return int(prior[0])
        if incident_id is None:
            # Retry after a crash between the canonical commit and collector checkpoint.
            existing = conn.execute('select incident_id from incidents where source_ref=?', (source,)).fetchone()
            if existing:
                incident_id = int(existing[0])
            elif status == 0:
                incident_id = create_incident(conn, title=f'Kuma DOWN: {name} (#{monitor})',
                    status=state, project_id=project_id, first_seen_utc=stamp,
                    last_seen_utc=stamp, systems=f'INT0002:{monitor}', source_ref=source,
                    tags=['monitor'])
            else:
                raise ValueError('UP requires known incident')
        incident = conn.execute('select project_id,systems from incidents where incident_id=?', (incident_id,)).fetchone()
        if incident is None or incident[0] != project_id or incident[1] != f'INT0002:{monitor}':
            raise ValueError('incident identity mismatch')
        conn.execute('update incidents set status=?,last_seen_utc=? where incident_id=?', (state,stamp,incident_id))
        conn.execute('insert into incident_events(incident_id,event_time_utc,status,source,detail) values(?,?,?,?,?)',
            (incident_id,stamp,state,source,json.dumps({'monitor_id':monitor,'heartbeat_id':heartbeat})))
    return incident_id


def dispatch(args, db_path):
    if not args or args[0] != 'kuma-event':
        return None
    parser = argparse.ArgumentParser(prog='kuma-event')
    parser.add_argument('--project-id', type=int, required=True)
    parser.add_argument('--incident-id', type=int)
    options = parser.parse_args(args[1:])
    try:
        event = json.loads(sys.stdin.read(16384))
        incident = record(db_path,event,options.project_id,options.incident_id)
    except (ValueError, KeyError, TypeError):
        print(json.dumps({'status':'REJECTED','reason':'invalid_kuma_transition'}))
        return 2
    print(json.dumps({'status':'RECORDED','incident_id':incident}))
    return 0
