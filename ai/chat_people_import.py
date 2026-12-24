"""Offline import of owner-selected Telegram Desktop JSON / SMS Backup XML.

No provider credentials, device automation or contact-name matching. The account
namespace is required so exports from two accounts cannot collide. Source files
stay private and untouched; repeated imports retain native IDs and owner links.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from .chat_people import timestamp


def telegram_json(path, account):
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    chats = data.get('chats', {}).get('list', []) if 'chats' in data else [data]
    for chat in chats:
        if chat.get('type') != 'personal_chat':
            continue
        if not isinstance(chat.get('id'), int) or not chat.get('name'):
            raise ValueError('Invalid Telegram direct chat identity')
        messages, seen = [], set()
        for row in chat.get('messages', []):
            mid = row.get('id')
            if type(mid) is not int or mid in seen:
                raise ValueError('Invalid/duplicate Telegram native message ID')
            seen.add(mid)
            text = row.get('text', '')
            if isinstance(text, list):
                text = ''.join(part if isinstance(part, str) else part['text'] for part in text)
            if not isinstance(text, str):
                raise ValueError('Invalid Telegram text')
            messages.append(dict(id=str(mid), at=timestamp(int(row['date_unixtime'])) if row.get('date_unixtime') else timestamp(row.get('date')),
                                 sender=str(row.get('from') or row.get('actor') or row.get('from_id') or ''),
                                 text=text or str(row.get('action') or ''), kind=row.get('type', 'message'),
                                 media=[{'kind': row.get('media_type', 'attachment')}] if row.get('file') or row.get('photo') else []))
        yield dict(platform='telegram', account=account, external=str(chat['id']), label=chat['name'],
                   coverage='partial', messages=messages)


def sms_xml(path, account):
    raw = Path(path).read_bytes()
    if len(raw) > 128 * 1024 * 1024:
        raise ValueError('XML export exceeds 128 MiB')
    text = raw.decode('utf-8-sig')
    if '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
        raise ValueError('XML declarations/entities are forbidden')
    root = ET.fromstring(text)
    if root.tag != 'smses':
        raise ValueError('Expected SMS Backup & Restore XML')
    # MMS/group addressing needs separate participant verification. Refuse a
    # mixed export rather than silently claiming to have imported every message.
    if root.find('mms') is not None:
        raise ValueError('MMS import requires verified participants; SMS-only export required')
    chats, occurrences = {}, Counter()
    for row in root:
        if row.tag != 'sms':
            raise ValueError('Unsupported SMS export record')
        address, date, kind = row.get('address'), row.get('date'), row.get('type')
        if not address or not date or kind not in {'1', '2'}:
            raise ValueError('Invalid SMS identity/type')
        body = row.get('body', '')
        # Preserve repeated equal messages with the same timestamp as separate
        # occurrences; delivery/read-status changes do not change identity.
        signature = hashlib.sha256(json.dumps([address, date, kind, body], ensure_ascii=False).encode()).hexdigest()
        occurrences[signature] += 1
        chat = chats.setdefault(address, dict(platform='sms', account=account, external=address,
                                             label=row.get('contact_name') if row.get('contact_name') not in {None, '', '(Unknown)'} else address,
                                             coverage='partial', messages=[]))
        chat['messages'].append(dict(id=f'{signature}:{occurrences[signature]}', at=timestamp(int(date), milliseconds=True),
                                     sender='Tu' if kind == '2' else address, text=body, kind='sms', media=[]))
    return chats.values()
