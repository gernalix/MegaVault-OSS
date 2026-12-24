"""Owner-curated cross-platform chat archive. Sources are always read-only.

Names are labels, never cross-platform identity evidence. Only the authenticated
owner can attach/detach chats; each edit uses optimistic concurrency and audit.
No acquisition, browser, Telegram poller or secret belongs to this adapter.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import time
import uuid
from zoneinfo import ZoneInfo

from .telegram_command_webapp import WebAppError

from . import installation
ROOT = installation.input_path("chat_directory", optional=True) or Path.home() / ".local/share/megavault/people"
PROFILE_PLATFORM = installation.adapters()["profile_platform"]
PLATFORMS = ('whatsapp', 'telegram', 'sms', PROFILE_PLATFORM)


def key(platform, account, external):
    return hashlib.sha256(json.dumps([platform, account, external], separators=(',', ':')).encode()).hexdigest()


def timestamp(value, *, milliseconds=False, local_zone=None):
    if value is None or value == '':
        return None
    try:
        if isinstance(value, (int, float)):
            if not math.isfinite(value):
                return None
            instant = datetime.fromtimestamp(value / (1000 if milliseconds else 1), timezone.utc)
        else:
            instant = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
            if instant.tzinfo is None:
                if len(str(value)) == 10:
                    return instant.date().isoformat()  # date-only evidence retains its precision
                if not local_zone:
                    return None  # do not invent the source timezone/time
                zone = ZoneInfo(local_zone)
                early, late = instant.replace(tzinfo=zone, fold=0), instant.replace(tzinfo=zone, fold=1)
                if early.utcoffset() != late.utcoffset():
                    return None  # ambiguous/nonexistent local DST time
                instant = early
        return instant.astimezone(timezone.utc).isoformat(timespec='milliseconds')
    except (ValueError, OverflowError, OSError):
        return None


def source_db(path):
    conn = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=3)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA query_only=ON')
    conn.execute('BEGIN')
    return conn


def whatsapp(path):
    with closing(source_db(path)) as db:
        for chat, in db.execute('SELECT DISTINCT chat FROM records ORDER BY chat'):
            messages = [dict(id=r['stable_key'], at=timestamp(r['timestamp_iso'], local_zone='Europe/Copenhagen'), sender=r['sender'],
                             text=r['text'], kind=r['kind'], media=[{'kind': m.get('kind', 'attachment')}
                                  for m in json.loads(r['media_json'])])
                        for r in db.execute('SELECT * FROM records WHERE chat=?', (chat,))]
            yield dict(platform='whatsapp', account='dedicated-profile', external=chat, label=chat,
                       coverage='partial', messages=messages)


def telegram(path):
    """Reuse the already running personal-chat archiver, never its session."""
    with closing(source_db(path)) as db:
        owners = [str(r[0]) for r in db.execute('SELECT DISTINCT sender_id FROM messages '
                                              'WHERE peer_id>0 AND sender_id>0 AND sender_id!=peer_id')]
        account = 'telegram:' + owners[0] if len(owners) == 1 else 'local-archive'
        for peer, in db.execute('SELECT DISTINCT peer_id FROM messages'):
            if peer <= 0:
                continue  # groups/channels are not one person's direct chat
            relationship = db.execute('SELECT peer_name FROM relationship_state WHERE peer_id=?', (peer,)).fetchone()
            messages = [dict(id=str(r['message_id']), at=timestamp(r['date_utc']),
                             sender=r['sender_name'] or str(r['sender_id'] or ''), text=r['text'],
                             kind='deleted' if r['deleted_at_utc'] else 'message',
                             media=[{'kind': r['media_kind']}] if r['media_kind'] else [])
                        for r in db.execute('SELECT * FROM messages WHERE peer_id=?', (peer,))]
            yield dict(platform='telegram', account=account, external=str(peer),
                       label=relationship[0] if relationship and relationship[0] else 'Chat ' + str(peer),
                       coverage='partial', messages=messages)


def profile_chat(path):
    with closing(source_db(path)) as db:
        for r in db.execute('SELECT c.*,a.alias FROM chat_conversations c LEFT JOIN profile_aliases a USING(profile_id)'):
            # Native IDs avoid positional renumbering when older DOM pages arrive.
            messages = []
            for m in db.execute('SELECT * FROM chat_native_messages WHERE account_id=? AND conversation_id=?',
                                (r['account_id'], r['conversation_id'])):
                body = m['payload_json']
                if hashlib.sha256(body.encode()).hexdigest() != m['payload_sha256']:
                    raise ValueError('source_integrity')
                item = json.loads(body)
                if item.get('nativeConversationId') != r['conversation_id']:
                    raise ValueError('source_identity')
                messages.append(dict(id=m['native_id'], at=timestamp(m['native_timestamp'], milliseconds=True),
                                     sender='Tu' if str(item.get('nativeSenderId', '')) == r['account_id'] else 'Interlocutore', text=item.get('text', ''),
                                     kind='message', media=[{'kind': k, 'count': len(item.get(k, []))}
                                                          for k in ('images', 'videos', 'audios') if item.get(k)]))
            latest = db.execute('SELECT snapshot_json FROM profile_snapshots WHERE profile_id=? '
                                'ORDER BY observed_ms DESC LIMIT 1', (r['profile_id'],)).fetchone()
            display = json.loads(latest[0]).get('displayName') if latest else None
            yield dict(platform=PROFILE_PLATFORM, account=r['account_id'], external=r['conversation_id'],
                       label=r['alias'] or display or 'Profilo ' + r['profile_id'], coverage=r['status'], messages=messages)


def connect(root=ROOT):
    root = Path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = root / 'people.sqlite3'
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.executescript('''
      CREATE TABLE IF NOT EXISTS people(id TEXT PRIMARY KEY,name TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS chats(
        id TEXT PRIMARY KEY,platform TEXT NOT NULL,account TEXT NOT NULL,external TEXT NOT NULL,
        label TEXT NOT NULL,coverage TEXT NOT NULL,person_id TEXT REFERENCES people(id),
        revision INTEGER NOT NULL DEFAULT 0,refreshed_at INTEGER NOT NULL,
        UNIQUE(platform,account,external));
      CREATE TABLE IF NOT EXISTS messages(
        chat_id TEXT NOT NULL REFERENCES chats(id),id TEXT NOT NULL,at TEXT,sender TEXT,
        text TEXT NOT NULL,kind TEXT NOT NULL,media_json TEXT NOT NULL,
        PRIMARY KEY(chat_id,id));
      CREATE INDEX IF NOT EXISTS timeline ON messages(at,chat_id,id);
      CREATE TABLE IF NOT EXISTS message_revisions(
        chat_id TEXT NOT NULL,id TEXT NOT NULL,digest TEXT NOT NULL,payload_json TEXT NOT NULL,
        observed_at INTEGER NOT NULL,PRIMARY KEY(chat_id,id,digest));
      CREATE TABLE IF NOT EXISTS edits(
        id INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,chat_id TEXT NOT NULL,
        old_person TEXT,new_person TEXT,revision INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS sources(platform TEXT PRIMARY KEY,status TEXT NOT NULL,checked_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS collection_state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS collection_runs(platform TEXT PRIMARY KEY,status TEXT NOT NULL,checked_at INTEGER NOT NULL);
    ''')
    return db


def ingest(db, chats, *, update=True):
    """Add/update source content without ever changing an owner decision."""
    count = 0
    for chat in chats:
        platform, account, external = chat['platform'], str(chat['account']), str(chat['external'])
        if platform not in PLATFORMS or not account or not external:
            raise ValueError('source_identity')
        cid = key(platform, account, external)
        db.execute('''INSERT INTO chats(id,platform,account,external,label,coverage,refreshed_at)
          VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET label=excluded.label,
          coverage=excluded.coverage,refreshed_at=excluded.refreshed_at''',
                   (cid, platform, account, external, chat['label'], chat['coverage'], int(time.time())))
        for msg in chat['messages']:
            packed = json.dumps(msg, sort_keys=True, ensure_ascii=False)
            db.execute('INSERT OR IGNORE INTO message_revisions VALUES(?,?,?,?,?)',
                       (cid, str(msg['id']), hashlib.sha256(packed.encode()).hexdigest(), packed, int(time.time())))
            conflict = '''DO UPDATE SET at=excluded.at,sender=excluded.sender,text=excluded.text,
              kind=excluded.kind,media_json=excluded.media_json''' if update else 'DO NOTHING'
            db.execute('INSERT INTO messages VALUES(?,?,?,?,?,?,?) ON CONFLICT(chat_id,id) ' + conflict,
                       (cid, str(msg['id']), msg['at'], msg['sender'], msg['text'], msg['kind'],
                        json.dumps(msg.get('media', []), ensure_ascii=False)))
        count += 1
    return count


def refresh(root=ROOT, *, wa=None, gr=None, tg=None):
    result = {}
    with closing(connect(root)) as db:
        for platform, reader, path in [('whatsapp', whatsapp, wa), (PROFILE_PLATFORM, profile_chat, gr), ('telegram', telegram, tg)]:
            try:
                with db:
                    if path is None:
                        path = installation.input_path('chat_' + platform)
                    count = ingest(db, reader(path), update=platform != 'telegram')
                    db.execute('INSERT OR REPLACE INTO sources VALUES(?,?,?)', (platform, 'available', int(time.time())))
                result[platform] = {'status': 'available', 'chats': count}
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                # Rollback this source and retain every previous archive/link.
                with db:
                    db.execute('INSERT OR REPLACE INTO sources VALUES(?,?,?)', (platform, 'unavailable', int(time.time())))
                result[platform] = {'status': 'unavailable'}
    return result


def overview(root=ROOT):
    with closing(connect(root)) as db:
        sources = {r['platform']: dict(r) for r in db.execute('SELECT * FROM sources')}
        return {'people': [dict(r) for r in db.execute('SELECT * FROM people ORDER BY name,id')],
                'chats': [dict(r) for r in db.execute('''SELECT c.*,count(m.id) message_count,
                  (SELECT substr(text,1,120) FROM messages WHERE chat_id=c.id
                    ORDER BY at IS NULL,at DESC,id DESC LIMIT 1) latest_text,
                  max(m.at) latest_at FROM chats c
                  LEFT JOIN messages m ON m.chat_id=c.id GROUP BY c.id ORDER BY c.platform,c.label,c.id''')],
                'sources': [sources.get(p, {'platform': p, 'status': 'not_connected', 'checked_at': None}) for p in PLATFORMS],
                'acquisition': [dict(r) for r in db.execute('SELECT * FROM collection_runs')]}


def assign(payload, actor, root=ROOT):
    """Atomically attach many selected chats or detach; stale tabs cannot overwrite."""
    choices = payload.get('chats')
    if not isinstance(choices, list) or not 1 <= len(choices) <= 200:
        raise WebAppError('Seleziona da 1 a 200 chat.')
    if any(not isinstance(c, dict) or set(c) != {'id', 'revision'} or
           not isinstance(c['id'], str) or type(c['revision']) is not int for c in choices):
        raise WebAppError('Selezione non valida.')
    if len({c['id'] for c in choices}) != len(choices):
        raise WebAppError('Selezione duplicata.')
    person, name = payload.get('person_id'), payload.get('name')
    detach = payload.get('detach') is True
    if person is not None and not isinstance(person, str):
        raise WebAppError('Persona non valida.')
    if name is not None and not isinstance(name, str):
        raise WebAppError('Nome non valido.')
    if sum([detach, bool(person), bool(name)]) != 1:
        raise WebAppError('Scegli una persona oppure un nuovo nome.')
    if name and (not isinstance(name, str) or not 1 <= len(name.strip()) <= 100):
        raise WebAppError('Il nome deve avere da 1 a 100 caratteri.')
    with closing(connect(root)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        for c in choices:
            row = db.execute('SELECT revision FROM chats WHERE id=?', (c['id'],)).fetchone()
            if row is None or row[0] != c['revision']:
                raise WebAppError('Le chat sono cambiate. Ricarica e riprova.', 409)
            group = db.execute("SELECT 1 FROM chats WHERE id=? AND platform='sms' AND external LIKE 'group:%'", (c['id'],)).fetchone()
            if group:
                raise WebAppError('Una conversazione di gruppo non appartiene a una sola persona.')
        if person and (not isinstance(person, str) or not db.execute('SELECT 1 FROM people WHERE id=?', (person,)).fetchone()):
            raise WebAppError('Persona non trovata.', 404)
        if name:
            person = uuid.uuid4().hex
            db.execute('INSERT INTO people VALUES(?,?)', (person, name.strip()))
        if detach:
            person = None
        for c in choices:
            old = db.execute('SELECT person_id FROM chats WHERE id=?', (c['id'],)).fetchone()[0]
            if old == person:
                continue
            db.execute('UPDATE chats SET person_id=?,revision=revision+1 WHERE id=?', (person, c['id']))
            db.execute('INSERT INTO edits(at,actor,chat_id,old_person,new_person,revision) VALUES(?,?,?,?,?,?)',
                       (int(time.time()), str(actor), c['id'], old, person, c['revision'] + 1))
        return {'person_id': person, 'changed': db.total_changes}


def timeline(person, offset=0, root=ROOT):
    if not isinstance(person, str) or type(offset) is not int or not 0 <= offset <= 1000000:
        raise WebAppError('Richiesta non valida.')
    with closing(connect(root)) as db:
        if not db.execute('SELECT 1 FROM people WHERE id=?', (person,)).fetchone():
            raise WebAppError('Persona non trovata.', 404)
        rows = [dict(r) for r in db.execute('''SELECT m.*,c.platform,c.label FROM messages m
          JOIN chats c ON c.id=m.chat_id WHERE c.person_id=?
          ORDER BY m.at IS NULL,m.at DESC,m.chat_id,m.id LIMIT 101 OFFSET ?''', (person, offset))]
        return {'messages': rows[:100], 'next_offset': offset + 100 if len(rows) > 100 else None}


def handle(payload, actor, root=ROOT):
    action = payload.get('action')
    if action == 'refresh':
        return {'sources': refresh(root)}
    if action == 'assign':
        return assign(payload, actor, root)
    if action == 'timeline':
        return timeline(payload.get('person_id'), payload.get('offset', 0), root)
    raise WebAppError('Azione non valida.')
