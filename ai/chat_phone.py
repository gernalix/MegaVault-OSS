"""Read-only SMS/MMS acquisition from the explicitly enrolled Android device.

The content-provider bridge preserves multiline/Unicode text as JSON; no parsing
of `content query`'s ambiguous human output. No APK, grants, root, UI or message
state changes. RCS and application-specific encrypted chats are outside scope.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

from . import chat_people as people

from .installation import input_path

CONFIG = input_path("phone_configuration", optional=True) or Path.home() / ".config/megavault/phone.json"
ADB = Path.home()/'Android/Sdk/platform-tools/adb'


def adb(serial, *args, timeout=45):
    result = subprocess.run([str(ADB), '-s', serial, *args], capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Phone read command failed')
    return result.stdout


def fingerprint(serial):
    # IDs stay in memory; only their digest is persisted or compared.
    identity = [adb(serial, 'shell', 'getprop', name).strip() for name in
                ('ro.serialno', 'ro.product.manufacturer', 'ro.product.model')]
    if not identity[0] or any(not value for value in identity):
        raise RuntimeError('Phone identity unavailable')
    return hashlib.sha256(b'\0'.join(identity)).hexdigest()


def enroll(serial, config=CONFIG):
    if serial.startswith('emulator-'):
        raise ValueError('A physical phone must be explicitly selected')
    from .installation import profile
    model = profile().get('phone_model')
    if not model or adb(serial, 'shell', 'getprop', 'ro.product.model').strip() != model.encode():
        raise ValueError('Unexpected physical device')
    if adb(serial, 'shell', 'am', 'get-current-user').strip() != b'0':
        raise ValueError('Unexpected Android profile')
    payload = dict(fingerprint=fingerprint(serial), user=0, model=model)
    config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(payload, out)
    return {'enrolled': True, 'model': payload['model'], 'user': 0}


def find_phone(config=CONFIG):
    expected = json.loads(config.read_text())
    listing = subprocess.run([str(ADB), 'devices'], capture_output=True, text=True, timeout=10)
    matches = []
    for line in listing.stdout.splitlines()[1:]:
        fields = line.split()
        if len(fields) != 2 or fields[1] != 'device' or fields[0].startswith('emulator-'):
            continue
        serial = fields[0]
        if fingerprint(serial) == expected['fingerprint']:
            matches.append(serial)
    if len(matches) != 1:
        raise RuntimeError('Enrolled phone is unavailable or ambiguous')
    if adb(matches[0], 'shell', 'am', 'get-current-user').strip() != str(expected['user']).encode():
        raise RuntimeError('Android profile changed')
    return matches[0], expected['fingerprint']


def normalize(snapshot, account):
    chats = {}
    def target(external, label):
        return chats.setdefault(external, dict(platform='sms', account=account, external=external,
                                               label=label, coverage='partial', messages=[]))
    for row in snapshot['sms']:
        if str(row.get('type')) not in {'1', '2'}:
            continue  # no unsent drafts/outbox
        if not row.get('address') or not str(row['_id']).isdecimal():
            raise ValueError('SMS identity missing')
        target(row['address'], row['address'])['messages'].append(dict(
            id='sms:'+str(row['_id']), at=people.timestamp(int(row['date']), milliseconds=True),
            sender='Tu' if str(row['type']) == '2' else row['address'],
            text=row.get('body') or '', kind='sms', media=[]))
    for row in snapshot['mms']:
        if str(row.get('msg_box')) not in {'1', '2'}:
            continue
        addresses = [r for r in row['addresses'] if r.get('address') not in {None, '', 'insert-address-token'}]
        recipients = sorted({r['address'] for r in addresses if str(r['type']) in {'129','130','151'}})
        senders = sorted({r['address'] for r in addresses if str(r['type']) == '137'})
        outgoing = str(row['msg_box']) == '2'
        participants = recipients if outgoing else senders
        if not participants or not str(row['_id']).isdecimal():
            raise ValueError('MMS participants unavailable')
        group = len(recipients) > 1 or len(participants) > 1
        external = 'group:'+json.dumps(sorted(set(recipients+senders))) if group else participants[0]
        label = 'Gruppo MMS (' + str(len(set(recipients+senders))) + ' partecipanti)' if group else participants[0]
        parts = row['parts']
        media = [dict(part_id=str(p['_id']), kind=p['ct'], status='pending') for p in parts
                 if p['ct'] not in {'text/plain', 'application/smil'}]
        target(external, label)['messages'].append(dict(
            id='mms:'+str(row['_id']), at=people.timestamp(int(row['date'])), sender='Tu' if outgoing else ', '.join(senders),
            text='\n'.join(p['text'] for p in parts if p['ct']=='text/plain' and p.get('text')) or row.get('sub') or '',
            kind='mms', media=media))
    return list(chats.values())


def collect_phone(jar, root=people.ROOT, *, config=CONFIG):
    serial, identity = find_phone(config)
    jar = Path(jar)
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    remote = '/data/local/tmp/chat-people-reader-'+digest[:16]+'.jar'
    adb(serial, 'push', str(jar), remote)
    command = shlex.join(['env', 'CLASSPATH='+remote, 'app_process', '/system/bin', 'ChatPhoneReader', 'snapshot'])
    body = adb(serial, 'exec-out', command, timeout=120)
    snapshot = json.loads(body)
    chats = normalize(snapshot, 'android:'+identity+':user0')
    media_root = Path(root)/'media'
    media_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    with closing(people.connect(root)) as db:
        cached = {(r['chat_id'],r['id']): json.loads(r['media_json']) for r in db.execute(
            "SELECT m.* FROM messages m JOIN chats c ON c.id=m.chat_id WHERE c.platform='sms' AND c.account=?", ('android:'+identity+':user0',))}
    downloaded = failed = 0
    for chat in chats:
        for message in chat['messages']:
            for part in message['media']:
                if not re.fullmatch(r'[0-9]+', part['part_id']):
                    raise ValueError('MMS part identity invalid')
                # Content-addressed bytes remain in private storage; never in Git.
                try:
                    previous = next((p for p in cached.get((people.key('sms',chat['account'],chat['external']),message['id']), [])
                                     if p.get('part_id')==part['part_id'] and p.get('status')=='available'), None)
                    if previous:
                        saved = media_root/previous.get('sha256', '')
                        if saved.is_file() and hashlib.sha256(saved.read_bytes()).hexdigest()==previous['sha256']:
                            part.update(previous)
                            downloaded += 1
                            continue
                    data = adb(serial, 'exec-out', shlex.join(['content','read','--user','0','--uri','content://mms/part/'+part['part_id']]), timeout=45)
                    if not data or data.startswith(b'Error while'):
                        raise ValueError('MMS part unavailable')
                    sha = hashlib.sha256(data).hexdigest()
                    path = media_root/sha
                    if not path.exists():
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd,'wb') as out:
                            out.write(data)
                    part.update(status='available', sha256=sha, local_path=str(path))
                    downloaded += 1
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                    failed += 1
    with closing(people.connect(root)) as db, db:
        people.ingest(db, chats)
        db.execute('INSERT OR REPLACE INTO sources VALUES(?,?,?)', ('sms', 'available' if not failed else 'partial', int(time.time())))
        db.execute('INSERT OR REPLACE INTO collection_runs VALUES(?,?,?)', ('sms', 'success' if not failed else 'partial', int(time.time())))
    return dict(chats=len(chats), messages=sum(len(c['messages']) for c in chats), attachments=downloaded, pending_attachments=failed)
