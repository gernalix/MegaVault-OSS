"""Post-hoc indexing of authentic user-authored numbered manual steers."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import sqlite3

from .prompt_analysis import Analysis, LocalSource, connection
from .prompt_codex import now


MANUAL_STEER = re.compile(r'\A([1-9][0-9]*)[ \t]+-[ \t]+')


def candidate(message):
    """Return the positive manual number only for an exact first-line prefix."""
    text = message.get('text')
    if not isinstance(text, str):
        return None
    match = MANUAL_STEER.match(text)
    if not match:
        return None
    timestamp = message.get('timestamp')
    if not isinstance(timestamp, str):
        raise ValueError('numbered manual steer timestamp unavailable')
    try:
        parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    except ValueError:
        raise ValueError('numbered manual steer timestamp invalid') from None
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError('numbered manual steer timestamp must be UTC')
    return {
        'steer_number': int(match.group(1)),
        'message_ref': message['ref'],
        'turn_id': message.get('turn_id'),
        'message_timestamp': timestamp,
        'text': text,
        'text_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
    }


class ManualSteers:
    def __init__(self, registry, source=None):
        self.registry = registry
        self.source = source or LocalSource()
        self.analysis = Analysis(registry, self.source)

    def _row(self, c, value):
        return self.analysis._row(c, value)

    @staticmethod
    def _issues(items):
        issues = []
        numbers = [item['steer_number'] for item in items]
        distinct = sorted(set(numbers))
        if distinct:
            missing = [number for number in range(1, distinct[-1] + 1) if number not in distinct]
            if missing:
                issues.append({'kind': 'gap', 'missing_numbers': missing})
        previous = None
        for item in items:
            number = item['steer_number']
            if previous is not None and number < previous:
                issues.append({
                    'kind': 'out_of_order', 'steer_number': number,
                    'after_number': previous, 'message_ref': item['message_ref'],
                })
            previous = number
        return issues

    def refresh(self, value):
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            row = self._row(c, value)
        source = self.source.read_user_messages(row)
        items = [item for message in source['messages'] if (item := candidate(message)) is not None]
        issues = self._issues(items)
        inserted = history_inserted = 0
        stamp = now()
        with self.registry.writer() as c:
            row = self._row(c, value)
            for item in items:
                old = c.execute(
                    'SELECT * FROM codex_manual_steers WHERE chat_id=? AND steer_number=?',
                    (row['id'], item['steer_number']),
                ).fetchone()
                if old is None:
                    status = 'canonical'
                elif all(old[field] == item[field] for field in (
                    'message_ref', 'turn_id', 'message_timestamp', 'text', 'text_sha256'
                )):
                    continue
                elif old['text_sha256'] == item['text_sha256'] and old['text'] == item['text']:
                    status = 'duplicate'
                else:
                    status = 'conflict'
                changed = c.execute('''INSERT OR IGNORE INTO codex_manual_steer_history(
                    chat_id,steer_number,message_ref,turn_id,message_timestamp,text,text_sha256,
                    source_sha256,observation_status,observed_at) VALUES(?,?,?,?,?,?,?,?,?,?)''', (
                    row['id'], item['steer_number'], item['message_ref'], item['turn_id'],
                    item['message_timestamp'], item['text'], item['text_sha256'],
                    source['source_sha256'], status, stamp,
                )).rowcount
                history_inserted += changed
                if status == 'canonical':
                    c.execute('''INSERT INTO codex_manual_steers(
                        chat_id,steer_number,message_ref,turn_id,message_timestamp,text,text_sha256,
                        source_sha256,discovered_at) VALUES(?,?,?,?,?,?,?,?,?)''', (
                        row['id'], item['steer_number'], item['message_ref'], item['turn_id'],
                        item['message_timestamp'], item['text'], item['text_sha256'],
                        source['source_sha256'], stamp,
                    ))
                    inserted += 1
                else:
                    issues.append({
                        'kind': status, 'steer_number': item['steer_number'],
                        'canonical_ref': old['message_ref'], 'message_ref': item['message_ref'],
                    })
            # Active chats are allowed, but a concurrent new user message must retry cleanly.
            if self.source.read_user_messages(row)['source_sha256'] != source['source_sha256']:
                raise ValueError('manual steer source changed during refresh')
            expected = [dict(r) for r in c.execute(
                'SELECT * FROM codex_manual_steers WHERE chat_id=? ORDER BY steer_number',
                (row['id'],),
            )]
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            actual = [dict(r) for r in c.execute(
                'SELECT * FROM codex_manual_steers WHERE chat_id=? ORDER BY steer_number',
                (row['id'],),
            )]
        if actual != expected:
            raise ValueError('manual steer refresh readback failed')
        return {
            'chat_id': row['id'], 'source_sha256': source['source_sha256'],
            'matched': len(items), 'inserted': inserted,
            'history_inserted': history_inserted,
            'idempotent': inserted == 0 and history_inserted == 0,
            'issues': issues, 'steers': [self._public(item) for item in actual],
        }

    @staticmethod
    def _public(item):
        result = dict(item)
        result['manual_steer_id'] = f"{result['chat_id']}.{result['steer_number']}"
        return result

    def show(self, value, steer_number):
        if type(steer_number) is not int or steer_number <= 0:
            raise ValueError('steer_number must be a positive integer')
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            row = self._row(c, value)
            steer = c.execute(
                'SELECT * FROM codex_manual_steers WHERE chat_id=? AND steer_number=?',
                (row['id'], steer_number),
            ).fetchone()
            if not steer:
                raise ValueError('unknown numbered manual steer')
            history = [dict(r) for r in c.execute(
                '''SELECT * FROM codex_manual_steer_history
                   WHERE chat_id=? AND steer_number=? ORDER BY observation_id''',
                (row['id'], steer_number),
            )]
        return {**self._public(dict(steer)), 'history': history}
