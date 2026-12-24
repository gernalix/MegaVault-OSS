"""Bounded acquisition adapters; one private writer lock, no interactive input.

Telegram reuses the existing history session under its existing lock, requests no
updates and never sends/marks messages read. API fields arrive only from the
scoped op-credential launcher. Only owner-associated personal chats are fetched;
dialog discovery populates the selection catalog without inferring any person.
"""
from contextlib import closing, contextmanager
from datetime import timezone
import fcntl
import os
from pathlib import Path
import time

from . import chat_people as people


@contextmanager
def lock(path):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with path.open('a') as handle:
        os.chmod(path, 0o600)
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def collect_telegram(root=people.ROOT, *, client_factory=None, session_path=None):
    if client_factory is None:
        from telethon.sync import TelegramClient
        client_factory = TelegramClient
    # Same session and lock as telegram-notification-history.service; no copy.
    from . import installation
    session = session_path or installation.input_path("telegram_session")
    if not session.is_file():
        raise RuntimeError('Telegram session is not available')
    api_id, api_hash = os.environ.get('TELEGRAM_API_ID', ''), os.environ.get('TELEGRAM_API_HASH', '')
    if not api_id.isdecimal() or not api_hash:
        raise RuntimeError('Telegram API credentials unavailable from 1Password')
    lock_path = (session.with_suffix(".lock") if session_path is not None
                 else installation.input_path("telegram_lock"))
    with lock(lock_path):
        client = client_factory(str(session), int(api_id), api_hash, receive_updates=False,
                                catch_up=False, flood_sleep_threshold=0, request_retries=1,
                                connection_retries=1, retry_delay=1, timeout=15)
        try:
            client.connect()
            if not client.is_user_authorized():
                raise RuntimeError('Telegram session needs owner login')
            me = client.get_me()
            account = 'telegram:' + str(me.id)
            discovered = 0
            catalog = []
            for dialog in client.iter_dialogs(limit=None):
                entity = dialog.entity
                if not dialog.is_user or getattr(entity, 'bot', False) or getattr(entity, 'is_self', False):
                    continue
                catalog.append(dict(platform='telegram', account=account, external=str(entity.id),
                                    label=dialog.name or 'Chat ' + str(entity.id), coverage='partial', messages=[]))
                discovered += 1
            with closing(people.connect(root)) as db:
                # Telegram API dialog labels/peer IDs establish only same-platform
                # identity, not a link with any WhatsApp/SMS/archive contact.
                with db:
                    people.ingest(db, catalog)
                assigned = db.execute("SELECT c.id,c.external,c.label FROM chats c LEFT JOIN collection_state s "
                                      "ON s.key='telegram-attempt:'||c.id WHERE platform='telegram' AND account=? "
                                      "AND (person_id IS NOT NULL OR EXISTS(SELECT 1 FROM messages WHERE chat_id=c.id)) "
                                      "ORDER BY coalesce(cast(s.value AS INTEGER),0),c.id LIMIT 12", (account,)).fetchall()
                saved = 0
                for chat in assigned:
                    cursor_key='telegram-cursor:'+chat['id']
                    checkpoint = db.execute('SELECT value FROM collection_state WHERE key=?', (cursor_key,)).fetchone()
                    last = int(checkpoint[0]) if checkpoint else 0
                    entity = client.get_entity(int(chat['external']))
                    messages = []
                    new_page = list(client.iter_messages(entity, min_id=int(last), reverse=True, limit=500))
                    # Revisit the newest window to retain edits without inferring
                    # deletions from a bounded or auto-deleted source window.
                    recent_page = list(client.iter_messages(entity, limit=50))
                    by_id = {m.id:m for m in new_page + recent_page}
                    for message in by_id.values():
                        if not message.date or not message.id:
                            continue
                        messages.append(dict(id=str(message.id), at=people.timestamp(message.date.astimezone(timezone.utc).isoformat()),
                                             sender='Tu' if message.out else (getattr(entity, 'first_name', None) or 'Interlocutore'),
                                             text=message.message or '', kind='message',
                                             media=[{'kind': 'attachment'}] if message.media else []))
                    with db:
                        people.ingest(db, [dict(platform='telegram', account=account, external=chat['external'],
                                               label=chat['label'],
                                               coverage='partial', messages=messages)])
                        if new_page:
                            db.execute('INSERT OR REPLACE INTO collection_state VALUES(?,?)',
                                       (cursor_key,str(max(m.id for m in new_page))))
                        db.execute('INSERT OR REPLACE INTO collection_state VALUES(?,?)',
                                   ('telegram-attempt:'+chat['id'],str(int(time.time()))))
                    saved += len(messages)
                with db:
                    db.execute('INSERT OR REPLACE INTO sources VALUES(?,?,?)', ('telegram', 'available', int(time.time())))
                    db.execute('INSERT OR REPLACE INTO collection_runs VALUES(?,?,?)', ('telegram', 'success', int(time.time())))
            return dict(discovered=discovered, selected=len(assigned), fetched=saved)
        finally:
            client.disconnect()
