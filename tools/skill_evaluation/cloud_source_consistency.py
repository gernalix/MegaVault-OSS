"""Offline oracle for invented, complete source snapshots. No reader or registry access."""
from collections import Counter, defaultdict
from dataclasses import dataclass, replace


@dataclass(frozen=True, order=True)
class Event:
    position: int  # session-wide logical order, independent of delivery
    turn: str
    item: str
    kind: str
    operation: str = ''  # operation ID, not the command or its hash


@dataclass(frozen=True, order=True)
class Revision:
    source: str
    thread: str
    session: str  # explicit fixture link, never inferred from client, suffix or digest
    version: int  # fixture clock, NOT the opaque digest
    digest: str
    client: str
    events: tuple[Event, ...]

    @property
    def key(self):
        return self.source, self.thread


@dataclass(frozen=True)
class Ledger:
    """Projections of improvement_origin, runtime_observation and codex_review."""
    origins: tuple[tuple[str, str, str, str, str | None, int], ...]  # scan, signal, cid, rev, locator, n
    clients: tuple[tuple[str, str, int, int | None], ...]  # scan, client, conversations, operations
    reviews: tuple[tuple[str, str], ...]  # improvement_id, evidence_hash


def _text(value):
    return type(value) is str and bool(value.strip())


def _number(value, minimum=0):
    return type(value) is int and value >= minimum


def ledger_issues(expected: Ledger, observed: Ledger) -> tuple[str, ...]:
    """Compare full rows including multiplicity. Distinct material revisions may coexist."""
    issues = set()
    for name, width, key_size in (('origins', 6, 3), ('clients', 4, 2), ('reviews', 2, 2)):
        want, got = getattr(expected, name), getattr(observed, name)
        for reference, rows in ((True, want), (False, got)):
            for row in rows:
                if len(row) != width or not all(map(_text, row[:key_size])):
                    raise ValueError(name)
                if name == 'origins' and not (_text(row[3]) and (row[4] is None or _text(row[4]))
                                              and _number(row[5], 1)):
                    raise ValueError(name)
                if name == 'clients' and not (_number(row[2]) and (row[3] is None or _number(row[3]))):
                    raise ValueError(name)
            if len({r[:key_size] for r in rows}) != len(rows):
                if reference:
                    raise ValueError('duplicate reference key')
                issues.add(name + '_duplicate')
        if Counter(want) - Counter(got):
            issues.add(name + '_missing')
        if Counter(got) - Counter(want):
            issues.add(name + '_unexpected')
    return tuple(sorted(issues))


def _normalize(row):
    if (not all(map(_text, (*row.key, row.session, row.digest))) or ':' in row.source
            or row.client not in ('web', 'desktop', 'cli') or not _number(row.version, 1)):
        raise ValueError('invalid revision')
    for event in row.events:
        if (not _number(event.position) or not _text(event.turn) or not _text(event.item)
                or event.kind not in ('user', 'message', 'operation', 'final')
                or not (_text(event.operation) if event.kind == 'operation' else event.operation == '')):
            raise ValueError('invalid event')
    return replace(row, events=tuple(sorted(set(row.events))))


def _current(rows, issues):
    histories = defaultdict(set)
    duplicates = 0
    for row in rows:
        normalized = _normalize(row)
        versions = histories[row.key]
        duplicates += len(row.events) - len(normalized.events) + int(normalized in versions)
        versions.add(normalized)

    current = {}
    for key, versions in histories.items():
        previous = None
        digests = {}
        for row in sorted(versions, key=lambda r: (r.version, r)):
            if previous:
                if row.version == previous.version:
                    issues.add('conflicting_revision')
                if previous.session != row.session:
                    issues.add('session_changed')
                if row.events[:len(previous.events)] != previous.events:
                    issues.add('history_rewritten')
            if digests.setdefault(row.digest, row.events) != row.events:
                issues.add('digest_reused')
            previous = row
        current[key] = previous
    return current, duplicates


def _counts(rows, issues):
    streams = defaultdict(set)
    for row in rows:
        streams[row.session].update(row.events)
    turns, operations, events = set(), set(), set()
    for session, stream in streams.items():
        positions = set()
        last = None
        for event in sorted(stream):
            turn = session, event.turn
            key = *turn, event.item
            if key in events:
                issues.add('conflicting_event')
            if event.position in positions or (turn != last and turn in turns):
                issues.add('ambiguous_order')
            positions.add(event.position)
            events.add(key)
            turns.add(turn)
            last = turn
            if event.operation:
                operations.add((*turn, event.operation))
    return dict(conversations=len(streams), turns=len(turns), operations=len(operations),
                events=len(events), source_keys=len(rows), sources=len({r.source for r in rows}),
                clients=dict(sorted(Counter(r.client for r in rows).items())))


def _reference(reference):
    reference = tuple(reference)
    issues = set()
    expected, repeated = _current(reference, issues)
    _counts(expected.values(), issues)
    if not expected or len(expected) != len(reference) or repeated or issues:
        raise ValueError('invalid reference')
    return expected


def process_issues(reference, process) -> tuple[str, ...]:
    """Check the process-v2 projection, including per-client source totals, in memory."""
    rows = _reference(reference)
    issues = set()
    if process.get('recipe') != 'process-v2':
        issues.add('unsupported_recipe')
    if not _number(process.get('pending')) or process['pending']:
        issues.add('incomplete_import')
    cases = process['cases']
    if set(cases) != {':'.join(key) for key in rows}:
        issues.add('case_roster')
    clients = defaultdict(Counter)
    for key, row in rows.items():
        case = cases.get(':'.join(key), {})
        for field in ('source', 'digest', 'client'):
            if case.get(field) != getattr(row, field):
                issues.add(field + '_mismatch')
        clients[row.client]['conversations'] += 1
        clients[row.client]['operations'] += len({(e.turn, e.operation) for e in row.events if e.operation})
    reported = process.get('summary', {}).get('clients', {})
    if set(reported) != set(clients):
        issues.add('client_roster')
    for client, metrics in clients.items():
        for name, count in metrics.items():
            value = reported.get(client, {}).get(name)
            if not _number(value) or value != count:
                issues.add(name + '_mismatch')
    return tuple(sorted(issues))


def audit(reference, deliveries, *, pending):
    """Compare a frozen latest roster with unordered deliveries of full revisions."""
    expected = _reference(reference)
    issues = set()
    if not _number(pending) or pending:
        issues.add('incomplete_import')
    actual, duplicates = _current(deliveries, issues)
    counts = _counts(actual.values(), issues)
    if expected.keys() - actual.keys():
        issues.add('missing_source')
    if actual.keys() - expected.keys():
        issues.add('unexpected_source')
    for key in actual.keys() & expected.keys():
        want, got = expected[key], actual[key]
        if got.version != want.version:
            issues.add('stale_revision' if got.version < want.version else 'unexpected_revision')
        for field in ('session', 'digest', 'client'):
            if getattr(want, field) != getattr(got, field):
                issues.add(field + '_mismatch')
        wanted = {(e.turn, e.item): e for e in want.events}
        found = {(e.turn, e.item): e for e in got.events}
        if wanted.keys() - found.keys():
            issues.add('missing_event')
        if found.keys() - wanted.keys():
            issues.add('unexpected_event')
        for item in wanted.keys() & found.keys():
            if wanted[item].position != found[item].position:
                issues.add('order_mismatch')
            if wanted[item] != found[item]:
                issues.add('event_mismatch')
    return dict(issues=sorted(issues), counts=counts, duplicates=duplicates)
