"""Fixed-horizon synthetic comparisons only. No operational decisions or I/O."""
from dataclasses import dataclass
from fractions import Fraction

from .statistical_checks import Cost, token_total


@dataclass(frozen=True)
class Phase:
    key: str                   # one planned effort, including unsuccessful attempts
    start_ms: int | None       # common clock, half-open intervals
    end_ms: int | None
    tokens: int | None         # exclusive usage only
    token_key: str | None = None  # optional source receipt ID to detect reuse


@dataclass(frozen=True)
class Comparison:
    unit: str
    control_context: str
    candidate_context: str
    control_ms: int | None
    candidate_ms: tuple[int, int] | None  # fastest and slowest plausible completion
    quality_preserved: bool | None
    risk_acceptable: bool | None


def _natural(value):
    if type(value) is not int or value < 0:
        raise ValueError('expected nonnegative integer')
    return value


def _index(expected, rows, field):
    keys = tuple(expected)
    if not keys or len(set(keys)) != len(keys) or any(
            not isinstance(k, str) or not k.strip() or k.strip() != k for k in keys):
        raise ValueError('invalid roster')
    result = {}
    for row in rows:
        key = getattr(row, field)
        if key in result or key not in keys:
            raise ValueError('duplicate or unplanned observation')
        result[key] = row
    return keys, result


def _costs(expected, phases):
    keys, rows = _index(expected, phases, 'key')
    intervals = []
    for row in rows.values():
        for point in (row.start_ms, row.end_ms):
            if point is not None:
                _natural(point)
        if None not in (row.start_ms, row.end_ms):
            if row.end_ms < row.start_ms:
                raise ValueError('reversed interval')
            intervals.append((row.start_ms, row.end_ms))
    elapsed = end = 0
    for left, right in sorted(intervals):
        elapsed += max(0, right - max(left, end))
        end = max(end, right)
    # A missing receipt is an unknown expense, even if all *present* rows sum to zero.
    receipts = []
    for key in keys:
        row = rows.get(key)
        source = key if row is None or row.token_key is None else row.token_key
        receipts.append(Cost(source, (key,), row.tokens if row else None))
    tokens = token_total(receipts, keys)
    return dict(tokens, measured_ms=elapsed,
                total_ms=elapsed if len(intervals) == len(keys) else None,
                missing_phases=tuple(k for k in keys if k not in rows))


def compare(units, expected_phases, pairs, phases, *, max_ms, max_tokens):
    """Charge the full setup once to the planned serial workload. No extrapolation."""
    cost = _costs(expected_phases, phases)
    keys, rows = _index(units, pairs, 'unit')
    issues = []
    if cost['measured_ms'] > _natural(max_ms):
        issues.append('time_limit')
    if cost['measured_tokens'] > _natural(max_tokens):
        issues.append('token_limit')
    if cost['total_ms'] is None:
        issues.append('unknown_time')
    if cost['total_tokens'] is None:
        issues.append('unknown_tokens')
    if len(rows) != len(keys):
        issues.append('missing_units')
    low = high = 0
    for row in rows.values():
        if (not isinstance(row.control_context, str) or not row.control_context.strip()
                or row.control_context != row.candidate_context):
            issues.append('unmatched_context')
        for flag, name in ((row.quality_preserved, 'quality'), (row.risk_acceptable, 'risk')):
            if flag is None:
                issues.append('unknown_' + name)
            elif type(flag) is not bool:
                raise ValueError('invalid gate')
            elif not flag:
                issues.append(name)
        if row.control_ms is not None:
            _natural(row.control_ms)
        if row.candidate_ms is not None:
            fast, slow = row.candidate_ms
            if _natural(fast) > _natural(slow):
                raise ValueError('reversed bounds')
        if row.control_ms is None or row.candidate_ms is None:
            issues.append('unobserved_benefit')
            continue
        low += row.control_ms - slow
        high += row.control_ms - fast

    net = per_unit = None
    if {'quality', 'risk', 'time_limit', 'token_limit'}.intersection(issues):
        decision = 'stop'
    elif issues:
        decision = 'inconclusive'
    else:
        net = (low - cost['total_ms'], high - cost['total_ms'])
        per_unit = tuple(Fraction(value, len(keys)) for value in net)
        if net[1] <= 0:
            decision = 'stop_inefficient'
        elif net[0] > 0:
            decision = 'favorable_fixture'
        else:
            decision = 'inconclusive'
            issues.append('uncertain_gain')
    return dict(cost, decision=decision, issues=tuple(dict.fromkeys(issues)),
                planned=len(keys), observed=len(rows), net_ms=net, net_ms_per_unit=per_unit)
