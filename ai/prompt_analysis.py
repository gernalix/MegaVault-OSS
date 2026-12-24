"""On-demand Pn analysis data/persistence; never evaluates qualitative findings."""
from __future__ import annotations
from datetime import datetime, timezone
from contextlib import contextmanager
from collections import Counter
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from .prompt_codex import connection, identifier, now

CATEGORIES = ('bottleneck', 'bug_warning', 'automation', 'improvement')
DISPOSITIONS = ('open', 'acknowledged', 'resolved', 'dismissed', 'superseded')
IMAGE_MEDIA = {
    'image/png': lambda data: data.startswith(b'\x89PNG\r\n\x1a\n'),
    'image/jpeg': lambda data: data.startswith(b'\xff\xd8\xff'),
    'image/gif': lambda data: data.startswith((b'GIF87a', b'GIF89a')),
    'image/webp': lambda data: len(data) >= 12 and data[:4] == b'RIFF' and data[8:12] == b'WEBP',
}
IMAGE_DETAILS = ('auto', 'low', 'high', 'original')
MAX_IMAGE_BYTES = 8 * 1024 * 1024
# Raw tool events do not contribute to the public export. Permit larger
# archives while bounding each allocation and the total parsing work.
MAX_ROLLOUT_BYTES = 128 * 1024 * 1024
# Compacted tool catalogs can exceed 8 MiB even in modest-size archives.
# Keep a finite allocation bound; public text/image limits remain separate.
MAX_ROLLOUT_EVENT_BYTES = 16 * 1024 * 1024
MAX_ROLLOUT_EVENTS = 100000
PROBE_TAIL_BYTES = 256 * 1024


@contextmanager
def bounded_rollout_lines(path):
    def lines(stream):
        consumed = 0
        for number in range(1, MAX_ROLLOUT_EVENTS + 2):
            line = stream.readline(MAX_ROLLOUT_EVENT_BYTES + 1)
            if not line:
                return
            consumed += len(line)
            if (number > MAX_ROLLOUT_EVENTS or len(line) > MAX_ROLLOUT_EVENT_BYTES
                    or consumed > MAX_ROLLOUT_BYTES):
                raise ValueError('target rollout exceeds bounded parsing budget')
            yield line.decode('utf-8')
    with path.open('rb') as stream:
        yield lines(stream)


COLUMNS = {
    'analizzato': 'INTEGER NOT NULL DEFAULT 0 CHECK(analizzato IN (0,1))',
    'analyzed_at': 'TEXT',
    'analysis_source_sha256': "TEXT CHECK(analysis_source_sha256 IS NULL OR (length(analysis_source_sha256)=64 AND analysis_source_sha256 NOT GLOB '*[^0-9a-f]*'))",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS prompt_codex_findings (
 finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
 source_prompt_id INTEGER NOT NULL REFERENCES prompt_codex(id),
 finding_key TEXT NOT NULL CHECK(length(trim(finding_key)) BETWEEN 1 AND 180),
 category TEXT NOT NULL CHECK(category IN ('bottleneck','bug_warning','automation','improvement')),
 severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
 description TEXT NOT NULL CHECK(length(trim(description))>0),
 recommended_action TEXT NOT NULL CHECK(length(trim(recommended_action))>0),
 evidence_ref TEXT NOT NULL,
 source_sha256 TEXT NOT NULL CHECK(length(source_sha256)=64),
 resolution_prompt_id INTEGER REFERENCES prompt_codex(id),
 disposition TEXT NOT NULL DEFAULT 'open' CHECK(disposition IN ('open','acknowledged','resolved','dismissed','superseded')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(source_prompt_id,finding_key),
 CHECK(resolution_prompt_id IS NULL OR resolution_prompt_id<>source_prompt_id)
);
CREATE INDEX IF NOT EXISTS prompt_codex_analysis_queue ON prompt_codex(analizzato,status,id);
CREATE INDEX IF NOT EXISTS prompt_codex_findings_source ON prompt_codex_findings(source_prompt_id,disposition);
CREATE INDEX IF NOT EXISTS prompt_codex_findings_resolution ON prompt_codex_findings(resolution_prompt_id);
CREATE INDEX IF NOT EXISTS prompt_codex_findings_state ON prompt_codex_findings(disposition,finding_id);
CREATE TRIGGER IF NOT EXISTS prompt_codex_analysis_consistency_insert BEFORE INSERT ON prompt_codex
 WHEN NOT ((NEW.analizzato=0 AND NEW.analyzed_at IS NULL AND NEW.analysis_source_sha256 IS NULL)
 OR (NEW.analizzato=1 AND NEW.analyzed_at IS NOT NULL AND NEW.analysis_source_sha256 IS NOT NULL))
 BEGIN SELECT RAISE(ABORT,'inconsistent analysis metadata'); END;
CREATE TRIGGER IF NOT EXISTS prompt_codex_analysis_consistency_update BEFORE UPDATE OF analizzato,analyzed_at,analysis_source_sha256 ON prompt_codex
 WHEN NOT ((NEW.analizzato=0 AND NEW.analyzed_at IS NULL AND NEW.analysis_source_sha256 IS NULL)
 OR (NEW.analizzato=1 AND NEW.analyzed_at IS NOT NULL AND NEW.analysis_source_sha256 IS NOT NULL))
 BEGIN SELECT RAISE(ABORT,'inconsistent analysis metadata'); END;
"""


def upgraded_table_sql(base):
    with connection(':memory:') as c:
        c.execute(base)
        for name, definition in COLUMNS.items():
            c.execute(f'ALTER TABLE prompt_codex ADD COLUMN {name} {definition}')
        from .prompt_chats import COLUMNS as CHAT_COLUMNS
        for name,definition in CHAT_COLUMNS.items():
            c.execute(f'ALTER TABLE prompt_codex ADD COLUMN {name} {definition}')
        return c.execute("SELECT sql FROM sqlite_master WHERE name='prompt_codex'").fetchone()[0]


def schema_errors(c):
    errors = []
    columns = {r[1] for r in c.execute('PRAGMA table_info(prompt_codex)')}
    if not set(COLUMNS) <= columns:
        return ['analysis schema missing; run prompt migrate']
    statement = ''
    normalize = lambda s: re.sub(r'\s+', ' ', s.replace('IF NOT EXISTS ', '')).strip().rstrip(';').lower()
    for line in SCHEMA.splitlines(True):
        statement += line
        if sqlite3.complete_statement(statement):
            name = re.search(r'CREATE (?:TABLE|INDEX|TRIGGER) IF NOT EXISTS (\w+)', statement)[1]
            actual = c.execute('SELECT sql FROM sqlite_master WHERE name=?', (name,)).fetchone()
            if not actual or normalize(actual[0]) != normalize(statement):
                errors.append('schema:' + name)
            statement = ''
    return errors


def ensure_schema(c):
    columns = {r[1] for r in c.execute('PRAGMA table_info(prompt_codex)')}
    for name, definition in COLUMNS.items():
        if name not in columns:
            c.execute(f'ALTER TABLE prompt_codex ADD COLUMN {name} {definition}')
    statement = ''
    for line in SCHEMA.splitlines(True):
        statement += line
        if sqlite3.complete_statement(statement):
            c.execute(statement)
            statement = ''
    errors = schema_errors(c)
    if errors:
        raise ValueError('; '.join(errors))


def backup_before_migration(path, c):
    from .prompt_chats import schema_errors as chat_errors
    from .prompt_codex import schema_errors as registration_errors
    from .batches import schema_errors as batch_errors
    if not schema_errors(c) and not chat_errors(c) and not registration_errors(c) and not batch_errors(c):
        return None
    directory = Path.home()/'.local/state/megavault/prompt-backups'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = directory/(hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16] + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f') + '.sqlite')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    with connection(f'file:{path}?mode=ro', uri=True) as source, connection(target) as dest:
        source.backup(dest)
        if dest.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or dest.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('backup integrity failed')
    return target


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()


# Reviewed prose is deliberately opt-in and narrower than credential detection.
# It cannot approve arbitrary values, equality assignments or technical key names.
PUBLIC_PROSE_WORDS = frozenset(('il', 'lo', 'la', 'i', 'gli', 'le', 'un', 'uno', 'una',
                                'per', 'con', 'senza', 'nel', 'nella', 'non', 'serve',
                                'occorre', 'preparo', 'triage'))
CREDENTIAL_ASSIGNMENT = re.compile(
    r'(?im)\b(?P<name>password|passwd|secret|token|access_token|refresh_token|api_key|authorization|credential)'
    r'\s*(?P<separator>[=:])\s*(?P<value>\S+)'
)


def validate_prose_reviews(reviews):
    """Validate trusted, explicit review decisions; never infer one from prose.

    Each record binds a single public word to its exact span and whole message.
    Review records are data, not secret-detector rules or regex overrides.
    """
    if not isinstance(reviews, (list, tuple)) or len(reviews) > 256:
        raise ValueError('invalid or excessive public prose reviews')
    fields = {'message_sha256', 'span_start', 'span_end', 'span_sha256',
              'public_word', 'evidence_ref', 'reason'}
    result = []
    for row in reviews:
        if (not isinstance(row, dict) or set(row) != fields
                or any(not isinstance(row[k], str) or not re.fullmatch(r'[0-9a-f]{64}', row[k])
                       for k in ('message_sha256', 'span_sha256'))
                or type(row['span_start']) is not int or type(row['span_end']) is not int
                or not 0 <= row['span_start'] < row['span_end'] <= 100000
                or not isinstance(row['public_word'], str)
                or row['public_word'] not in PUBLIC_PROSE_WORDS
                or row['reason'] != 'public_prose'
                or not isinstance(row['evidence_ref'], str)
                or not re.fullmatch(r'codex://threads/[A-Za-z0-9-]+#L[1-9][0-9]*', row['evidence_ref'])):
            raise ValueError('invalid public prose review')
        result.append(dict(row))
    return tuple(result)


def safe_text(text, *, reviewed_prose=()):
    # Default remains fail-closed. Review does not redact or change source text.
    from .megavault_core import SECRET_PATTERNS
    if not isinstance(text, str) or len(text) > 100000:
        raise ValueError('unsupported visible message')
    reviews = validate_prose_reviews(reviewed_prose)
    extra = (
        r'https?://[^\s/]+:[^\s/]+@',
        r'(?i)\bBearer\s+[A-Za-z0-9_.+/=-]{12,}',
        r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*',
    )
    if any(pattern.search(text) for _, pattern in SECRET_PATTERNS) or any(re.search(p, text) for p in extra):
        raise ValueError('credential-like material in visible source; export refused')
    for match in CREDENTIAL_ASSIGNMENT.finditer(text):
        eligible = (match['separator'] == ':'
                    and match['name'].lower() in ('password', 'secret', 'token')
                    and match['value'] in PUBLIC_PROSE_WORDS
                    and '\n' not in match[0] and '\r' not in match[0])
        approved = eligible and any(
            row['message_sha256'] == hashlib.sha256(text.encode()).hexdigest()
            and row['span_start'] == match.start() and row['span_end'] == match.end()
            and row['span_sha256'] == hashlib.sha256(match[0].encode()).hexdigest()
            and row['public_word'] == match['value']
            for row in reviews
        )
        if not approved:
            raise ValueError('credential-like material in visible source; export refused')
    return text


def safe_public_image(part, message_ref, part_index):
    """Return non-content provenance for one bounded public image attachment."""
    if not isinstance(part, dict) or set(part) not in ({'type', 'image_url'}, {'type', 'image_url', 'detail'}):
        raise ValueError('unsupported user attachment metadata')
    detail = part.get('detail', 'auto')
    if detail not in IMAGE_DETAILS:
        raise ValueError('unsupported user attachment detail')
    url = part.get('image_url')
    if not isinstance(url, str) or len(url) > (MAX_IMAGE_BYTES * 4 // 3 + 256):
        raise ValueError('unsupported user attachment')
    match = re.fullmatch(r'data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/]*={0,2})', url)
    if not match:
        raise ValueError('unsupported user attachment encoding')
    media_type, encoded = match.groups()
    try:
        data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError('unsupported user attachment encoding') from None
    if not data or len(data) > MAX_IMAGE_BYTES or not IMAGE_MEDIA[media_type](data):
        raise ValueError('unsupported user attachment content')
    return {
        'attachment_ref': f'{message_ref}:part-{part_index}',
        'type': 'input_image',
        'media_type': media_type,
        'byte_length': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'detail': detail,
    }


def safe_public_user_message(parts, message_ref, *, text_guard=safe_text):
    if not isinstance(parts, list) or not parts:
        raise ValueError('unsupported user message content')
    texts, attachments = [], []
    for index, part in enumerate(parts, 1):
        if not isinstance(part, dict):
            raise ValueError('unsupported user message content')
        if part.get('type') == 'input_text':
            if not isinstance(part.get('text'), str):
                raise ValueError('unsupported user message content')
            texts.append(part['text'])
        elif part.get('type') == 'input_image':
            attachments.append(safe_public_image(part, message_ref, index))
        else:
            raise ValueError('unsupported user message content')
    result = {'text': text_guard('\n'.join(texts))}
    if attachments:
        result['attachments'] = attachments
    return result


def accept_session_meta(payload, thread, seen_ids, allowed_ids, content_started):
    """Validate the primary rollout identity and a bounded inherited parent chain."""
    identity = payload.get('id')
    if content_started or identity not in allowed_ids or identity in seen_ids:
        raise ValueError('rollout thread identity mismatch')
    seen_ids.add(identity)
    allowed_ids.remove(identity)
    source = payload.get('source')
    if isinstance(source, dict):
        subagent = source.get('subagent')
        spawn = subagent.get('thread_spawn') if isinstance(subagent, dict) else None
        parent = spawn.get('parent_thread_id') if isinstance(spawn, dict) else None
        if isinstance(parent, str) and re.fullmatch(r'[0-9a-f-]{36}', parent):
            allowed_ids.add(parent)
    return thread in seen_ids


class LocalSource:
    """Resolve one exact thread via Codex's index; no full session-directory scan."""
    def __init__(self, home=None, archive_index=None, *, reviewed_prose=()):
        self.reviewed_prose = validate_prose_reviews(reviewed_prose)
        self.home = Path(home) if home else Path(os.environ.get('CODEX_HOME', Path.home()/'.codex'))
        from .codex_archive_refs import index_path
        self.archive_index = index_path(archive_index, optional=True)

    def _safe_text(self, text, message_ref):
        reviews = [row for row in self.reviewed_prose if row['evidence_ref'] == message_ref]
        return safe_text(text, reviewed_prose=reviews)

    def _user_message(self, parts, message_ref):
        return safe_public_user_message(
            parts, message_ref, text_guard=lambda text: self._safe_text(text, message_ref)
        )

    def _thread_rows(self, threads):
        indexes = sorted(self.home.glob('state_*.sqlite'), key=lambda p: int(re.search(r'state_(\d+)', p.name)[1]), reverse=True)
        if not indexes:
            raise ValueError('Codex local thread index unavailable')
        wanted = set(threads)
        with connection(f'file:{indexes[0]}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            columns = {r[1] for r in c.execute('PRAGMA table_info(threads)')}
            fields = 'id,rollout_path,updated_at' if 'updated_at' in columns else 'id,rollout_path'
            return {r['id']: dict(r) for r in c.execute(
                'SELECT ' + fields + ' FROM threads'
            ) if r['id'] in wanted}

    def _archive_rows(self, threads):
        if not self.archive_index or not self.archive_index.is_file():
            return {}
        wanted = set(threads)
        try:
            with connection(self.archive_index.as_uri() + '?mode=ro', uri=True) as c:
                c.row_factory = sqlite3.Row
                rows = [dict(r) for r in c.execute(
                    'SELECT session_id,source_path,source_sha256,source_size_bytes,status,'
                    'last_timestamp_utc,updated_at_utc FROM sessions'
                ) if r['session_id'] in wanted]
        except sqlite3.Error as exc:
            raise ValueError('unsupported Codex archive index') from exc
        result = {}
        for row in rows:
            result.setdefault(row['session_id'], []).append(row)
        return result

    @staticmethod
    def _tail_completion(path):
        """Prove only the latest visible completion from a bounded file tail."""
        size = path.stat().st_size
        with path.open('rb') as stream:
            start = max(0, size - PROBE_TAIL_BYTES)
            stream.seek(start)
            data = stream.read(PROBE_TAIL_BYTES + 1)
        if start:
            split = data.find(b'\n')
            if split < 0:
                return False, 'latest completion signal exceeds bounded probe'
            data = data[split + 1:]
        events = []
        for raw in data.splitlines():
            try:
                event = json.loads(raw)
            except (ValueError, TypeError, UnicodeDecodeError):
                return False, 'incomplete or malformed rollout tail'
            if not isinstance(event, dict) or not isinstance(event.get('payload', {}), dict):
                return False, 'malformed rollout event in tail'
            events.append(event)
        completed = None
        finals = set()
        current_turn = None
        for event in events:
            payload = event.get('payload', {})
            if event.get('type') == 'event_msg':
                kind = payload.get('type')
                if kind == 'task_started':
                    current_turn = payload.get('turn_id')
                    completed = None
                elif kind == 'task_complete':
                    completed = payload.get('turn_id')
                elif kind in ('task_interrupted', 'turn_aborted', 'user_message'):
                    completed = None
                elif kind == 'item_completed':
                    item = payload.get('item', {})
                    if (item.get('type') == 'AgentMessage'
                            and item.get('phase') in ('commentary', 'final_answer')
                            and not item.get('delivery') and not item.get('questions')):
                        if completed is not None:
                            completed = None
                        parts = item.get('content', [])
                        if (item.get('phase') == 'final_answer'
                                and isinstance(parts, list) and parts
                                and all(isinstance(p, dict) and p.get('type') == 'Text'
                                        and isinstance(p.get('text'), str) for p in parts)
                                and ''.join(p['text'] for p in parts).strip()):
                            finals.add(payload.get('turn_id'))
            elif event.get('type') == 'response_item':
                if payload.get('type') == 'message' and payload.get('role') == 'user':
                    completed = None
                elif (payload.get('type') == 'message' and payload.get('role') == 'assistant'
                      and payload.get('channel') in ('commentary', 'final')):
                    if completed is not None:
                        completed = None
                    parts = payload.get('content', [])
                    if (payload.get('channel') == 'final'
                            and isinstance(parts, list) and parts
                            and all(isinstance(p, dict) and p.get('type') == 'output_text'
                                    and isinstance(p.get('text'), str) for p in parts)
                            and ''.join(p['text'] for p in parts).strip()):
                        finals.add(current_turn)
        if completed and completed in finals:
            return True, None
        return False, 'latest turn is active, incomplete, or lacks a visible final'

    def probe_many(self, threads, analyzed):
        """Use owner metadata and a bounded tail; never materialize transcripts."""
        state = self._thread_rows(threads)
        archives = self._archive_rows(threads)
        result = {}
        for thread in threads:
            item = state.get(thread)
            if not item:
                result[thread] = {'concluded': False, 'reason': 'thread absent from local Codex index; connector/manual retrieval required'}
                continue
            path = Path(item['rollout_path']).resolve()
            if not path.is_relative_to(self.home.resolve()) or path.suffix != '.jsonl':
                result[thread] = {'concluded': False, 'reason': 'unsupported rollout location'}
                continue
            try:
                with self._rollout_path(thread) as probe_path:
                    stat = probe_path.stat()
                    concluded, reason = self._tail_completion(probe_path)
                    archived_fallback = probe_path != path
            except (OSError, ValueError) as exc:
                result[thread] = {'concluded': False, 'reason': f'unreadable local rollout: {exc}'}
                continue
            probe = {
                'concluded': concluded, 'reason': reason, 'path': path,
                'size_bytes': stat.st_size, 'tail_bytes': min(stat.st_size, PROBE_TAIL_BYTES),
                'archive_current': False,
            }
            if concluded and analyzed.get(thread) and not archived_fallback:
                candidates = [row for row in archives.get(thread, [])
                              if Path(row['source_path']).expanduser().resolve() == path
                              and row['source_size_bytes'] == stat.st_size]
                if candidates:
                    current_sha = hashlib.sha256()
                    try:
                        with path.open('rb') as stream:
                            for block in iter(lambda: stream.read(1024 * 1024), b''):
                                current_sha.update(block)
                    except OSError as exc:
                        probe.update(concluded=False, reason=f'unreadable local rollout: {exc.strerror or type(exc).__name__}')
                    else:
                        digest_now = current_sha.hexdigest()
                        probe['archive_current'] = any(
                            row['status'] == 'complete' and row['source_sha256'] == digest_now
                            for row in candidates
                        )
                        probe['hashed_bytes'] = stat.st_size
            result[thread] = probe
        return result

    def path(self, thread):
        indexes = sorted(self.home.glob('state_*.sqlite'), key=lambda p: int(re.search(r'state_(\d+)', p.name)[1]), reverse=True)
        if not indexes:
            raise ValueError('Codex local thread index unavailable')
        with connection(f'file:{indexes[0]}?mode=ro', uri=True) as c:
            row = c.execute('SELECT rollout_path FROM threads WHERE id=?', (thread,)).fetchone()
        if not row:
            raise ValueError('thread absent from local Codex index; connector/manual retrieval required')
        path = Path(row[0]).resolve()
        if not path.is_relative_to(self.home.resolve()) or path.suffix != '.jsonl':
            raise ValueError('unsupported rollout location')
        return path

    @contextmanager
    def _rollout_path(self, thread):
        path = self.path(thread)
        try:
            path.stat()
        except FileNotFoundError:
            from .codex_archive_refs import verified_rollout
            state = self._thread_rows([thread]).get(thread, {})
            if Path(state.get('rollout_path', '')).resolve() != path:
                raise ValueError('source changed while locating archived rollout')
            with verified_rollout(thread, path, state.get('updated_at'), self.archive_index,
                                  max_bytes=MAX_ROLLOUT_BYTES) as archived:
                yield archived
            # A restored/continued primary must be read on the next attempt.
            if path.exists() or self._thread_rows([thread]).get(thread, {}) != state:
                raise ValueError('source changed while reading archived rollout')
        else:
            yield path

    def read_user_messages(self, row):
        with self._rollout_path(self._thread_id(row)) as path:
            return self._read_user_messages_path(row, path)

    def read(self, row):
        with self._rollout_path(self._thread_id(row)) as path:
            return self._read_path(row, path)

    @staticmethod
    def _thread_id(row):
        link = row['codex_deeplink']
        if not link or not re.fullmatch(r'codex://threads/[A-Za-z0-9-]+', link):
            raise ValueError('codex_deeplink missing or invalid')
        return link.rsplit('/', 1)[1]

    def _read_user_messages_path(self, row, path):
        """Read authentic visible user messages without requiring chat completion."""
        link = row['codex_deeplink']
        if not link or not re.fullmatch(r'codex://threads/[A-Za-z0-9-]+', link):
            raise ValueError('codex_deeplink missing or invalid')
        thread = link.rsplit('/', 1)[1]
        before = path.stat()
        if before.st_size > MAX_ROLLOUT_BYTES:
            raise ValueError('target rollout exceeds bounded export size')
        users, event_users, started, meta = [], [], None, False
        seen_meta_ids, allowed_meta_ids, content_started = set(), {thread}, False
        with bounded_rollout_lines(path) as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                except (ValueError, TypeError):
                    raise ValueError('incomplete or malformed rollout') from None
                if not isinstance(event, dict) or not isinstance(event.get('payload', {}), dict):
                    raise ValueError('malformed rollout event')
                payload = event.get('payload', {})
                if event.get('type') == 'session_meta':
                    meta = accept_session_meta(
                        payload, thread, seen_meta_ids, allowed_meta_ids, content_started
                    )
                else:
                    content_started = True
                if event.get('type') == 'event_msg':
                    kind = payload.get('type')
                    if kind == 'task_started':
                        started = payload.get('turn_id')
                    elif kind == 'user_message':
                        event_users.append({
                            'ref': f'{link}#L{number}', 'turn_id': started,
                            'phase': 'user', 'timestamp': event.get('timestamp'),
                            'text': self._safe_text(payload.get('message'), f'{link}#L{number}'),
                        })
                elif event.get('type') == 'response_item' and payload.get('type') == 'message' and payload.get('role') == 'user':
                    ref = f'{link}#L{number}'
                    users.append({
                        'ref': ref, 'turn_id': started, 'phase': 'user',
                        'timestamp': event.get('timestamp'),
                        **self._user_message(payload.get('content', []), ref),
                    })
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError('source changed while reading manual steers')
        response_copies = {(m['turn_id'], m['text']) for m in users}
        users += [m for m in event_users if (m['turn_id'], m['text']) not in response_copies]
        users.sort(key=lambda m: int(m['ref'].rsplit('#L', 1)[1]))
        if not meta:
            raise ValueError('rollout thread identity unavailable')
        if len(users) > 1000:
            raise ValueError('visible user source exceeds bounded size')
        body = {'chat_id': thread, 'codex_deeplink': link, 'messages': users}
        return {**body, 'source_sha256': digest(body)}

    def _read_path(self, row, path):
        link = row['codex_deeplink']
        if not link or not re.fullmatch(r'codex://threads/[A-Za-z0-9-]+', link):
            raise ValueError('codex_deeplink missing or invalid')
        thread = link.rsplit('/', 1)[1]
        before = path.stat()
        if before.st_size > MAX_ROLLOUT_BYTES:
            raise ValueError('target rollout exceeds bounded export size')
        messages, fallback, users, event_users, started, completed = [], [], [], [], None, None
        meta = False
        seen_meta_ids, allowed_meta_ids, content_started = set(), {thread}, False
        with bounded_rollout_lines(path) as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                except (ValueError, TypeError):
                    raise ValueError('incomplete or malformed rollout') from None
                if not isinstance(event,dict) or not isinstance(event.get('payload',{}),dict):
                    raise ValueError('malformed rollout event')
                payload = event.get('payload', {})
                if event.get('type') == 'session_meta':
                    meta = accept_session_meta(
                        payload, thread, seen_meta_ids, allowed_meta_ids, content_started
                    )
                else:
                    content_started = True
                if event.get('type') == 'event_msg':
                    kind = payload.get('type')
                    if kind == 'task_started':
                        started = payload.get('turn_id')
                        completed = None
                    elif kind == 'task_complete':
                        if not started or payload.get('turn_id') != started:
                            raise ValueError('unmatched completion event')
                        completed = {'turn_id': started, 'ref': f'{link}#L{number}'}
                    elif kind in ('task_interrupted', 'turn_aborted'):
                        completed = None
                    elif kind=='user_message':
                        if completed is not None: completed=None
                        event_users.append({'ref':f'{link}#L{number}','turn_id':started,'phase':'user','text':self._safe_text(payload.get('message'), f'{link}#L{number}')})
                    elif kind == 'item_completed':
                        item = payload.get('item', {})
                        # Reasoning and tool payloads are neither inspected nor exported.
                        if item.get('type') != 'AgentMessage':
                            continue
                        if payload.get('thread_id') != thread:
                            raise ValueError('public message thread identity mismatch')
                        phase = item.get('phase')
                        if phase not in ('commentary', 'final_answer') or item.get('delivery') or item.get('questions'):
                            continue
                        parts = item.get('content', [])
                        if not isinstance(parts, list) or any(not isinstance(p,dict) or p.get('type') != 'Text' or not isinstance(p.get('text'),str) for p in parts):
                            raise ValueError('unsupported public message content')
                        text = self._safe_text('\n'.join(p['text'] for p in parts), f'{link}#L{number}')
                        messages.append({'ref': f'{link}#L{number}', 'turn_id': payload.get('turn_id'), 'phase': phase, 'text': text})
                elif event.get('type') == 'response_item':
                    if payload.get('type')=='message' and payload.get('role')=='user':
                        if completed is not None: completed=None
                        parts=payload.get('content',[])
                        ref=f'{link}#L{number}'
                        users.append({'ref':ref,'turn_id':started,'phase':'user',**self._user_message(parts,ref)})
                    if payload.get('type') == 'message' and payload.get('role') == 'assistant' and payload.get('channel') in ('commentary', 'final'):
                        parts = payload.get('content', [])
                        if not isinstance(parts,list) or any(not isinstance(p,dict) or p.get('type') != 'output_text' or not isinstance(p.get('text'),str) for p in parts):
                            raise ValueError('unsupported public response content')
                        fallback.append({'ref': f'{link}#L{number}', 'turn_id': started, 'phase': 'final_answer' if payload['channel']=='final' else 'commentary', 'text': self._safe_text('\n'.join(p['text'] for p in parts), f'{link}#L{number}')})
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError('source changed while exporting')
        event_copies=Counter((m['turn_id'],m['phase'],m['text']) for m in messages)
        for message in fallback:
            key=(message['turn_id'],message['phase'],message['text'])
            if event_copies[key]: event_copies[key]-=1
            else: messages.append(message)
        user_pairs={(m['turn_id'],m['text']) for m in users}
        users += [m for m in event_users if (m['turn_id'],m['text']) not in user_pairs]
        messages=sorted(messages+users,key=lambda m:int(m['ref'].rsplit('#L',1)[1]))
        if (not meta or not completed or not messages
                or messages[-1]['phase'] != 'final_answer'
                or not messages[-1]['text'].strip()
                or messages[-1]['turn_id'] != completed['turn_id']):
            raise ValueError('run not verifiably concluded with a visible final report')
        if int(messages[-1]['ref'].rsplit('#L',1)[1])>int(completed['ref'].rsplit('#L',1)[1]):
            raise ValueError('visible messages after completion; chat incomplete')
        if len(messages) > 1000:
            raise ValueError('visible source exceeds bounded export size')
        body = {'chat_id': thread, 'codex_deeplink': link, 'completion': completed, 'messages': messages}
        return {**body, 'source_sha256': digest(body)}


class Analysis:
    def __init__(self, registry, source=None):
        self.registry = registry
        self.source = source or LocalSource()

    def _row(self,c,value):
        from .prompt_chats import chat_id, chat_ids, schema_errors as chat_errors
        errors=schema_errors(c)+chat_errors(c)
        if errors: raise ValueError('; '.join(errors))
        if str(value).startswith('P'):
            prompt=c.execute('SELECT * FROM prompt_codex WHERE id=?',(identifier(value),)).fetchone()
            if not prompt or prompt['status']=='cancelled': raise ValueError('unknown or cancelled Pn')
            ids=chat_ids(c,prompt['id'])
            if len(ids)!=1: raise ValueError('Pn must resolve to exactly one chat; use explicit chat_id')
            cid=ids[0]
        else: cid=chat_id(value)
        row=c.execute('SELECT * FROM codex_chats WHERE chat_id=?',(cid,)).fetchone()
        if not row: raise ValueError('unknown chat')
        return {**dict(row),'id':cid,'codex_deeplink':'codex://threads/'+cid}

    def export(self,value):
        with connection(f'file:{self.registry.path}?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row
            row=self._row(c,value)
            result=self.source.read(row)
            result['findings']=[dict(r) for r in c.execute('SELECT * FROM codex_chat_findings WHERE chat_id=? ORDER BY finding_id',(row['id'],))]
            return result

    def queue(self):
        with connection(f'file:{self.registry.path}?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row
            from .prompt_chats import schema_errors as chat_errors
            errors=schema_errors(c)+chat_errors(c)
            if errors: raise ValueError('; '.join(errors))
            rows=[dict(r) for r in c.execute('SELECT * FROM codex_chats ORDER BY chat_id')]
        eligible,skipped=[],[]
        analyzed = {row['chat_id']: bool(row['analizzato']) for row in rows}
        probes = self.source.probe_many([row['chat_id'] for row in rows], analyzed)
        full_exports = 0
        bytes_probed = sum(p.get('tail_bytes', 0) for p in probes.values())
        bytes_hashed = sum(p.get('hashed_bytes', 0) for p in probes.values())
        unchanged = already_analyzed_version = 0
        for row in rows:
            cid=row['chat_id']
            probe = probes[cid]
            if not probe['concluded']:
                skipped.append({'chat_id':cid,'reason':probe['reason']})
                continue
            if not row['analizzato']:
                eligible.append({'chat_id':cid,'reason':'never_analyzed'})
                continue
            if probe['archive_current']:
                unchanged += 1
                continue
            try:
                exported=self.export(cid)
                full_exports += 1
                if not row['analizzato'] or row['analysis_source_sha256']!=exported['source_sha256']:
                    eligible.append({'chat_id':cid,'source_sha256':exported['source_sha256'],'reason':'concluded_source_changed'})
                else:
                    already_analyzed_version += 1
            except (ValueError,OSError,sqlite3.Error) as exc:
                skipped.append({'chat_id':cid,'reason':str(exc)})
        return {
            'eligible':eligible, 'skipped':skipped,
            'summary': {
                'chats_considered': len(rows), 'eligible': len(eligible),
                'skipped': len(skipped), 'unchanged_analyzed': unchanged,
                'already_analyzed_version': already_analyzed_version,
                'full_transcript_exports': full_exports,
                'probe_bytes': bytes_probed, 'hash_bytes': bytes_hashed,
            },
        }

    def backlog(self):
        """Return a compact, read-only view of current whole-chat findings."""
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            from .prompt_chats import schema_errors as chat_errors
            errors = schema_errors(c) + chat_errors(c)
            if errors:
                raise ValueError('; '.join(errors))
            rows = [dict(r) for r in c.execute('''
                SELECT f.chat_id,f.finding_id,f.category,f.severity,f.disposition,
                       f.resolution_prompt_id,p.status AS resolution_prompt_status
                FROM codex_chat_findings f
                LEFT JOIN prompt_codex p ON p.id=f.resolution_prompt_id
                WHERE f.disposition<>'superseded'
                ORDER BY f.chat_id,f.finding_id
            ''')]
        by_severity = Counter(row['severity'] for row in rows)
        by_category = Counter(row['category'] for row in rows)
        by_disposition = Counter(row['disposition'] for row in rows)
        grouped = {}
        for row in rows:
            chat = grouped.setdefault(row['chat_id'], {
                'chat_id': row['chat_id'], 'count': 0, 'by_severity': Counter(),
                'by_category': Counter(), 'by_disposition': Counter(),
                'resolution_prompts': {},
            })
            chat['count'] += 1
            chat['by_severity'][row['severity']] += 1
            chat['by_category'][row['category']] += 1
            chat['by_disposition'][row['disposition']] += 1
            if row['resolution_prompt_id'] is not None:
                chat['resolution_prompts']['P' + str(row['resolution_prompt_id'])] = row['resolution_prompt_status']
        chats = []
        for chat in grouped.values():
            chat['by_severity'] = dict(sorted(chat['by_severity'].items()))
            chat['by_category'] = dict(sorted(chat['by_category'].items()))
            chat['by_disposition'] = dict(sorted(chat['by_disposition'].items()))
            chat['resolution_prompts'] = [
                {'prompt_id': prompt_id, 'status': status}
                for prompt_id, status in sorted(chat['resolution_prompts'].items())
            ]
            chats.append(chat)
        chats.sort(key=lambda item: (-item['by_severity'].get('critical', 0),
                                    -item['by_severity'].get('high', 0),
                                    -item['count'], item['chat_id']))
        return {
            'totals': {
                'findings': len(rows), 'chats': len(chats),
                'resolution_links': sum(bool(row['resolution_prompt_id']) for row in rows),
                'by_severity': dict(sorted(by_severity.items())),
                'by_category': dict(sorted(by_category.items())),
                'by_disposition': dict(sorted(by_disposition.items())),
            },
            'chats': chats,
        }

    def _validate(self, payload, source):
        if not isinstance(payload, dict) or set(payload) != {'source_sha256', 'findings'} or payload['source_sha256'] != source['source_sha256']:
            raise ValueError('source hash changed or invalid findings envelope')
        if not isinstance(payload['findings'], list) or len(payload['findings']) > 1000:
            raise ValueError('findings must be a bounded list')
        refs = {m['ref'] for m in source['messages']}
        keys, findings = set(), []
        required = {'finding_key', 'category', 'severity', 'description', 'recommended_action', 'evidence_ref'}
        for item in payload['findings']:
            if not isinstance(item, dict) or set(item) != required:
                raise ValueError('invalid finding fields')
            if any(not isinstance(v, str) or not v.strip() for v in item.values()):
                raise ValueError('finding values must be nonempty strings')
            if item['category'] not in CATEGORIES or item['severity'] not in ('info','low','medium','high','critical'):
                raise ValueError('invalid category or severity')
            if item['evidence_ref'] not in refs:
                raise ValueError('evidence must reference an exported visible message')
            if len(item['finding_key']) > 180 or item['finding_key'] in keys:
                raise ValueError('duplicate or invalid finding key')
            keys.add(item['finding_key'])
            for value in item.values():
                safe_text(value)
            findings.append(dict(item))
        return sorted(findings, key=lambda f: f['finding_key'])

    def commit(self, pid, payload):
        with self.registry.writer() as c:
            row = self._row(c, pid)
            source = self.source.read(row)
            findings = self._validate(payload, source)
            existing = [dict(r) for r in c.execute("SELECT finding_key,category,severity,description,recommended_action,evidence_ref FROM codex_chat_findings WHERE chat_id=? AND source_sha256=? AND disposition<>'superseded' ORDER BY finding_key", (row['id'],source['source_sha256']))]
            retry = row['analizzato']==1 and row['analysis_source_sha256']==source['source_sha256']
            if retry and findings != existing:
                raise ValueError('same-source retry findings conflict')
            if not retry:
                stamp = now()
                encoded=json.dumps(findings,sort_keys=True)
                history=c.execute('SELECT findings_json FROM codex_chat_analysis_history WHERE chat_id=? AND source_sha256=?',(row['id'],source['source_sha256'])).fetchone()
                if history and history[0]!=encoded: raise ValueError('same-source historical findings conflict')
                c.execute('INSERT OR IGNORE INTO codex_chat_analysis_history VALUES(?,?,?,?)',(row['id'],source['source_sha256'],stamp,encoded))
                old_dispositions = {r['finding_key']:(r['retained_disposition'] if r['disposition']=='superseded' else r['disposition']) for r in c.execute('SELECT finding_key,disposition,retained_disposition FROM codex_chat_findings WHERE chat_id=?',(row['id'],))}
                c.execute("UPDATE codex_chat_findings SET retained_disposition=CASE WHEN disposition<>'superseded' THEN disposition ELSE retained_disposition END,disposition='superseded',updated_at=? WHERE chat_id=?", (stamp,row['id']))
                for item in findings:
                    c.execute('''INSERT INTO codex_chat_findings(chat_id,finding_key,category,severity,description,recommended_action,evidence_ref,source_sha256,disposition,created_at,updated_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(chat_id,finding_key) DO UPDATE SET
                        category=excluded.category,severity=excluded.severity,description=excluded.description,
                        recommended_action=excluded.recommended_action,evidence_ref=excluded.evidence_ref,
                        source_sha256=excluded.source_sha256,disposition=excluded.disposition,updated_at=excluded.updated_at''',
                        (row['id'],item['finding_key'],item['category'],item['severity'],item['description'],item['recommended_action'],item['evidence_ref'],source['source_sha256'],old_dispositions.get(item['finding_key'],'open') if old_dispositions.get(item['finding_key'])!='superseded' else 'open',stamp,stamp))
                c.execute('UPDATE codex_chats SET analizzato=1,analyzed_at=?,analysis_source_sha256=?,updated_at=? WHERE chat_id=?', (stamp,source['source_sha256'],stamp,row['id']))
            expected_rows = [dict(r) for r in c.execute('SELECT * FROM codex_chat_findings WHERE chat_id=? ORDER BY finding_id', (row['id'],))]
            # Re-read the actual source immediately before COMMIT. A growing/changed run fails closed.
            if self.source.read(row)['source_sha256'] != source['source_sha256']:
                raise ValueError('source changed during analysis commit')
        with connection(f'file:{self.registry.path}?mode=ro', uri=True) as c:
            c.row_factory = sqlite3.Row
            saved = self._row(c,pid)
            actual_rows = [dict(r) for r in c.execute('SELECT * FROM codex_chat_findings WHERE chat_id=? ORDER BY finding_id',(saved['id'],))]
            if not saved['analizzato'] or saved['analysis_source_sha256'] != source['source_sha256'] or actual_rows != expected_rows:
                raise ValueError('analysis commit readback failed')
        return {'chat_id':row['id'],'analizzato':1,'analyzed_at':saved['analyzed_at'],'source_sha256':source['source_sha256'],'idempotent':retry,'findings':actual_rows}

    def link(self, finding_id, resolution_pid):
        resolution = identifier(resolution_pid)
        with self.registry.writer() as c:
            target=c.execute('SELECT status FROM prompt_codex WHERE id=?',(resolution,)).fetchone()
            if not target or target['status']=='cancelled': raise ValueError('unknown or cancelled resolution Pn')
            row = c.execute('SELECT * FROM codex_chat_findings WHERE finding_id=?',(finding_id,)).fetchone()
            if not row:
                raise ValueError('unknown finding')
            if row['resolution_prompt_id'] not in (None,resolution):
                raise ValueError('refusing overwrite of resolution prompt')
            if row['resolution_prompt_id'] is None:
                c.execute('UPDATE codex_chat_findings SET resolution_prompt_id=?,updated_at=? WHERE finding_id=?',(resolution,now(),finding_id))
        with connection(f'file:{self.registry.path}?mode=ro',uri=True) as c:
            c.row_factory = sqlite3.Row
            saved = dict(c.execute('SELECT * FROM codex_chat_findings WHERE finding_id=?',(finding_id,)).fetchone())
            if saved['resolution_prompt_id'] != resolution:
                raise ValueError('resolution readback failed')
            return saved
