"""Offline diagnostic for frozen, paired correctness comparisons. See statistical_checks.md.

No registry, activation or causal verdict. Inputs are explicit attestations, not
proof of random sampling. Use only opaque, canonical IDs. Times share one clock.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import json
from math import comb, expm1, isfinite, log, sqrt
from statistics import mean


@dataclass(frozen=True)
class Plan:
    units: tuple[str, ...]       # complete, prespecified final roster
    candidate: str
    start: int                  # inclusive, after freeze
    stop: int                   # exclusive
    family: int                 # all confirmatory contrasts, including discarded ones
    roster_sha256: str          # roster_digest of the planned design
    minimum: float = .05
    max_risk: float = .05       # probability of any regression per component
    alpha: float = .05
    independent_sample: bool = False


@dataclass(frozen=True)
class Pair:
    unit: str
    project: str
    links: tuple[str, ...]      # namespaced task, root, source, template, etc.
    control: bool
    candidate: bool
    contexts: tuple[str, str]   # matched pre-treatment block fingerprints
    first: str                  # control, candidate or offline (same immutable input)
    at: int                     # final outcome time
    n: int = 1                  # identical paired observations, never independent votes


@dataclass(frozen=True)
class Cost:
    key: str
    covers: tuple[str, ...]     # atomic expense IDs included, including nested phases
    tokens: int | None          # input (cached included once) + output


def _positive(n):
    return type(n) is int and n > 0


def _ids(values):
    return (isinstance(values, tuple) and bool(values)
            and all(isinstance(v, str) and v and v == v.strip() for v in values)
            and len(set(values)) == len(values))


def token_total(receipts, expected):
    """Sum a prespecified disjoint cover once. Never impute unknown usage as zero."""
    if not _ids(expected):
        raise ValueError('expected atomic expenses required')
    keys, covered, unknown = set(), set(), 0
    total = 0
    for row in receipts:
        if not _ids((row.key,)) or not _ids(row.covers):
            raise ValueError('invalid receipt')
        if row.key in keys or covered.intersection(row.covers):
            raise ValueError('duplicate or nested expense')
        covered.update(row.covers)
        keys.add(row.key)
        if row.tokens is None:
            unknown += 1
        elif type(row.tokens) is not int or row.tokens < 0:
            raise ValueError('invalid token count')
        else:
            total += row.tokens
    if covered != set(expected):
        raise ValueError('expense roster mismatch')
    return dict(measured_tokens=total, unknown_receipts=unknown,
                total_tokens=None if unknown else total)


def roster_digest(rows):
    """Freeze design before grading. Excludes scores and actual outcome time.

    Use placeholder booleans and time at planning. Preserve the digest externally.
    """
    design = sorted((r.unit, r.project, sorted(r.links), r.contexts, r.first, r.n)
                    for r in rows)
    return sha256(json.dumps(design, separators=(',', ':')).encode()).hexdigest()


def _components(rows):
    """Connected components of project and shared provenance, including bridges."""
    parent = {r.project: r.project for r in rows}

    def root(p):
        while parent[p] != p:
            parent[p] = parent[parent[p]]
            p = parent[p]
        return p

    owners = {}
    for r in rows:
        for link in r.links:
            other = owners.setdefault(link, r.project)
            parent[root(other)] = root(r.project)
    groups = defaultdict(list)
    for project in sorted(parent):
        groups[root(project)].append(project)
    return list(groups.values())


def _sign_p(values):
    up = sum(x > 0 for x in values)
    down = sum(x < 0 for x in values)
    n = up + down
    # Conditional two-sided sign test, excluding ties. Not a test of mean gain.
    return min(1., (2 * sum(comb(n, i) for i in range(min(up, down)+1))) / (1 << n))


def audit(plan, pairs, *, candidate, prior_projects, prior_links, looks, closed_at):
    """Audit a single final look. Supply prior exposure from ALL design/selection sets.

    Returns descriptive counts even on design failures. Bounds require independent
    components and a fixed sampling scheme. See the companion note for assumptions.
    """
    if not (_ids(plan.units) and _ids((plan.candidate,)) and _positive(plan.family)
            and all(type(t) is int for t in (plan.start, plan.stop, closed_at))
            and plan.start < plan.stop and _positive(looks)
            and all(type(x) in (float, int) and isfinite(x) and 0 < x < 1
                    for x in (plan.minimum, plan.alpha, plan.max_risk))
            and type(plan.independent_sample) is bool):
        raise ValueError('invalid frozen plan or look')
    if not isinstance(plan.roster_sha256, str) or len(plan.roster_sha256) != 64 or any(
            c not in '0123456789abcdef' for c in plan.roster_sha256):
        raise ValueError('invalid roster digest')
    if isinstance(prior_projects, str) or isinstance(prior_links, str):
        raise ValueError('supply collections of IDs')
    projects, links = tuple(prior_projects), tuple(prior_links)
    if (projects and not _ids(projects)) or (links and not _ids(links)):
        raise ValueError('invalid exposure sets')
    projects, links = set(projects), set(links)
    rows = list(pairs)
    if not rows:
        raise ValueError('empty evaluation')
    issues = set()
    if candidate != plan.candidate:
        issues.add('candidate_changed')
    if closed_at < plan.stop or looks != 1:
        issues.add('optional_stopping')
    if not plan.independent_sample:
        issues.add('independence_unverified')
    totals = defaultdict(Counter)
    orders = defaultdict(Counter)
    modes = set()
    for r in rows:
        if not (_ids((r.unit,)) and _ids((r.project,)) and _ids(r.links)
                and isinstance(r.contexts, tuple) and len(r.contexts) == 2
                and all(_ids((c,)) for c in r.contexts)
                and type(r.control) is type(r.candidate) is bool
                and _positive(r.n) and type(r.at) is int
                and r.first in ('control', 'candidate', 'offline')):
            raise ValueError('invalid paired observation')
        if r.project in projects or 'unit:' + r.unit in links or links.intersection(r.links):
            issues.add('prior_exposure')
        if not plan.start <= r.at < plan.stop:
            issues.add('outside_window')
        if r.contexts[0] != r.contexts[1]:
            issues.add('context_mismatch')
        modes.add(r.first == 'offline')
        if r.first != 'offline':
            orders[r.project, r.contexts[0]][r.first] += r.n
        outcome = 'tie' if r.control == r.candidate else 'loss' if r.control else 'win'
        totals[r.project][outcome] += r.n
    if Counter(r.unit for r in rows) != Counter(plan.units) or roster_digest(rows) != plan.roster_sha256:
        issues.add('roster_mismatch')
    if len(modes) > 1 or any(c['control'] != c['candidate'] for c in orders.values()):
        issues.add('order_imbalance')
    counts = Counter()
    effects = {}
    for project, c in totals.items():
        counts.update(c)
        # Exact cancellation matters when a connected component is a tie.
        effects[project] = Fraction(c['win'] - c['loss'], c.total())
    groups = _components(rows)
    deltas = [mean(effects[p] for p in group) for group in groups]
    k = len(groups)
    effect = float(mean(deltas))
    result = dict(status='descriptive', issues=sorted(issues), pairs=counts.total(),
                  wins=counts['win'], losses=counts['loss'], ties=counts['tie'],
                  projects=len(totals), components=k, largest_component=max(map(len, groups)),
                  pooled=(counts['win']-counts['loss'])/counts.total(),
                  project_mean=float(mean(effects.values())), component_mean=effect,
                  mean_interval=None, regression_upper=None, sign_p=None)
    if issues:
        return result
    # Allocate half the family error to each endpoint. Bounded cluster deltas
    # in [-1,1], and (only at zero events) an exact upper zero-event bound.
    log_tail = log(plan.alpha) - log(2 * plan.family)
    radius = sqrt(2 * (log(2) - log_tail) / k)
    lower = max(-1., effect - radius)
    upper = 1. if counts['loss'] else -expm1(log_tail / k)
    reasons = []
    if counts['loss']:
        reasons.append('observed_regression')
    if lower < plan.minimum:
        reasons.append('gain_uncertain')
    if upper > plan.max_risk:
        reasons.append('risk_uncertain')
    result.update(status='inconclusive' if reasons else 'predictive_only',
                  issues=reasons, mean_interval=[lower, min(1., effect + radius)],
                  regression_upper=upper, sign_p=_sign_p(deltas), endpoint_alpha=plan.alpha / 2 / plan.family)
    return result


def benchmark_pairs(trials, metadata):
    """Join benchmark trials by unit, never by order. Metadata supplies Pair fields
    except control and candidate. Recompute correctness from labels, not summaries.
    """
    arms = defaultdict(dict)
    for unit, arm, m in trials:
        if arm not in ('control', 'candidate') or arm in arms[unit]:
            raise ValueError('duplicate or unexpected arm')
        if 'error' in m:
            label, output = m['error'], m['predicted_error']
            if type(label) is not bool or type(output) is not bool:
                raise ValueError('invalid error flags')
            kind = m['kind']
        else:
            label, output, kind = m['expected'], m['observed'], m['stratum']
        if (label == output) is not m['correct']:
            raise ValueError('score inconsistent with labels')
        arms[unit][arm] = (kind, label, m['correct'])
    if arms.keys() != metadata.keys():
        raise ValueError('metadata mismatch')
    result = []
    for unit, scores in arms.items():
        if len(scores) != 2 or scores['control'][:2] != scores['candidate'][:2]:
            raise ValueError('missing arm or incompatible truth')
        result.append(Pair(unit, control=scores['control'][2], candidate=scores['candidate'][2],
                           **metadata[unit]))
    return result
