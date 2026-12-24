"""Independent invented examples. No database, worker, service or historical input."""
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import json
from math import comb
import unittest
from unittest.mock import Mock

from tools.skill_evaluation import (autonomy_benchmark, improvement_benchmark,
                                    workflow_comparisons, workflow_value)
from tools.skill_evaluation.statistical_checks import Pair, Plan, Cost, audit, benchmark_pairs, token_total, roster_digest


def win(i):
    return Pair(str(i), f'p{i}', (f'task:{i}',), False, True, ('a', 'a'), 'offline', 5)


def design(rows, **changes):
    return replace(Plan(tuple(r.unit for r in rows), 'v1', 1, 10, 1,
                        roster_digest(rows), independent_sample=True), **changes)


def check(plan, rows, **changes):
    args = dict(candidate='v1', prior_projects=(), prior_links=(), looks=1, closed_at=10)
    return audit(plan, rows, **{**args, **changes})


class StatisticalChecks(unittest.TestCase):
    def test_predefined_family_changes_verdict(self):
        rows = [win(i) for i in range(80)]
        plan = design(rows)
        one = check(plan, rows)
        self.assertEqual(one['status'], 'predictive_only')
        self.assertAlmostEqual((1-one['regression_upper'])**80, .025)
        self.assertAlmostEqual(one['mean_interval'][0], .669015, places=4)
        many = check(replace(plan, family=10), rows)
        self.assertEqual(many['issues'], ['risk_uncertain'])
        self.assertLess(many['mean_interval'][0], one['mean_interval'][0])
        self.assertEqual(many['status'], 'inconclusive')
        self.assertEqual(check(plan, rows[::-1]), one)

    def test_cross_project_bridges_and_exposure(self):
        rows = [win(0), replace(win(1), links=('task:0', 'task:2')), win(2), win(3)]
        result = check(design(rows), rows)
        self.assertEqual((result['components'], result['largest_component']), (2, 3))
        self.assertEqual(result['sign_p'], .5)
        for kwargs in (dict(prior_links=('task:2',)), dict(prior_projects=('p0',)),
                       dict(prior_links=('unit:3',))):
            blocked = check(design(rows), rows, **kwargs)
            self.assertEqual(blocked['issues'], ['prior_exposure'])
            self.assertIsNone(blocked['mean_interval'])

    def test_component_tie_is_exact(self):
        rows = [win(99)]
        for i, delta in enumerate((1, 2, -3)):
            rows.append(replace(win(i), links=('common',), n=abs(delta),
                                control=delta < 0, candidate=delta > 0))
            rows.append(replace(win(i+10), project=f'p{i}', candidate=False, n=10-abs(delta)))
        report = check(design(rows), rows)
        self.assertEqual(report['component_mean'], .5)
        self.assertEqual(report['sign_p'], 1.)
        json.dumps(report, allow_nan=False)

    def test_no_inference_after_filtering_or_peeking(self):
        rows = [win(0), win(1)]
        plan = design(rows)
        for observed in (rows[:1], rows + rows, [win(0), replace(win(1), n=4)]):
            self.assertIn('roster_mismatch', check(plan, observed)['issues'])
        for changes in (dict(looks=2), dict(closed_at=9), dict(candidate='selected')):
            self.assertEqual(check(plan, rows, **changes)['status'], 'descriptive')
        for at in (0, 10):
            self.assertIn('outside_window', check(plan, [win(0), replace(win(1), at=at)])['issues'])

    def test_project_relabelling_and_fixed_denominator(self):
        rows = [win(i) for i in range(80)]
        plan = design(rows)
        rows[1] = replace(win(1), project='p0')
        self.assertIn('roster_mismatch', check(plan, rows)['issues'])
        rows[1] = replace(win(1), candidate=False)
        self.assertEqual(check(plan, rows)['ties'], 1)
        self.assertEqual(check(plan, rows)['component_mean'], 79/80)

    def test_exact_false_alarm_frequency_of_optional_looks(self):
        # Independent fair signs. Count surviving paths using Pascal recurrence.
        alive = {0: 1}
        for n in range(1, 21):
            rejected = {k for k in range(n+1)
                        if 40*sum(comb(n, j) for j in range(min(k, n-k)+1)) < 2**n}
            alive = {k: alive.get(k-1, 0) + alive.get(k, 0)
                     for k in range(n+1) if k not in rejected}
        fixed = sum(comb(20, k) for k in rejected) / 2**20
        peek = 1 - sum(alive.values()) / 2**20
        self.assertAlmostEqual(fixed, .0413894653)
        self.assertAlmostEqual(peek, .1066169739)
        self.assertGreater(1-(1-fixed)**10, .34)
        rows = [win(i) for i in range(20)]
        self.assertIsNone(check(design(rows), rows, looks=20)['sign_p'])

    def test_confounding_and_order(self):
        rows = [replace(win(i), project='p', first=arm)
                for i, arm in enumerate(('control', 'candidate'))]
        self.assertIsNotNone(check(design(rows), rows)['mean_interval'])
        rows[1] = replace(rows[1], contexts=('a', 'faster'), first='control')
        self.assertEqual(check(design(rows), rows)['issues'], ['context_mismatch', 'order_imbalance'])

    def test_malformed_inputs(self):
        plan = design([win(0)])
        for row in (replace(win(0), n=True), replace(win(0), control=0), replace(win(0), links=())):
            with self.assertRaises(ValueError):
                check(plan, [row])
        for bad in (replace(plan, alpha=float('nan')), replace(plan, family=0),
                    replace(plan, units=('0', '0')), replace(plan, roster_sha256='bad')):
            with self.assertRaises(ValueError):
                check(bad, [win(0)])

    def test_cost_cover(self):
        atoms = ('setup', 'call')
        parent = Cost('total', atoms, 120)
        setup = Cost('prep', ('setup',), 20)
        call = Cost('model', ('call',), 100)
        self.assertEqual(token_total([parent], atoms), token_total([setup, call], atoms))
        for receipts in ([parent, call], [setup], [call, call], [setup, replace(call, tokens=-1)]):
            with self.assertRaises(ValueError):
                token_total(receipts, atoms)
        self.assertEqual(token_total([setup, replace(call, tokens=None)], atoms),
                         dict(measured_tokens=20, unknown_receipts=1, total_tokens=None))


class PipelineExamples(unittest.TestCase):
    def test_balanced_contract_passes_with_one_template_per_class(self):
        def classifier(item, rule):
            if ' status ' in item['command'] and 'inactive (dead)' in item['aggregatedOutput']:
                return 'inactive'

        result = autonomy_benchmark.evaluate('inactive-service-v1', classifier)
        self.assertEqual((result['status'], result['wins'], result['losses']), ('passed', 24, 0))
        self.assertEqual(result['exact_p'], 2**-23)
        metadata = {u: dict(project='synthetic', links=('template:'+m['stratum'],),
                            contexts=('fixed', 'fixed'), first='offline', at=5)
                    for u, _, m in result['trials']}
        rows = benchmark_pairs(reversed(result['trials']), metadata)
        report = check(design(rows, independent_sample=False), rows)
        self.assertEqual((report['components'], report['pooled']), (1, .25))
        self.assertEqual(report['issues'], ['independence_unverified'])
        with self.assertRaises(ValueError):
            benchmark_pairs(result['trials'][:-1], metadata)
        with self.assertRaises(ValueError):
            benchmark_pairs(result['trials'] * 2, metadata)
        with self.assertRaises(ValueError):
            autonomy_benchmark.evaluate('inactive-service-v1', classifier, n=97)

    def test_observed_autonomy_losses_are_not_win_probability(self):
        result = autonomy_benchmark.evaluate('inactive-service-v1', lambda item, rule: 'inactive')
        self.assertEqual((result['wins'], result['losses']), (24, 72))
        self.assertEqual(result['effect'], -.5)
        self.assertGreater(result['win_ci'][0], 0)
        self.assertEqual(result['status'], 'inconclusive')

    def test_win_interval_cannot_describe_net_effect(self):
        trials = []
        for i in range(10):
            truth = i != 0
            for arm, predicted in [('control', True), ('candidate', False)]:
                trials.append((str(i), arm, dict(kind='missing' if truth else 'empty', error=truth,
                                                 predicted_error=predicted, correct=predicted == truth)))
        meta = {str(i): dict(project=f'p{i}', links=(f't:{i}',), contexts=('a','a'),
                             first='offline', at=5) for i in range(10)}
        rows = benchmark_pairs(trials, meta)
        result = check(design(rows), rows)
        self.assertEqual(result['component_mean'], -.8)
        self.assertAlmostEqual(result['sign_p'], 22/1024)
        self.assertGreater(improvement_benchmark.wilson(1, 10)[0], 0)
        self.assertIn('observed_regression', result['issues'])
        trials[0][2]['correct'] = True
        with self.assertRaises(ValueError):
            benchmark_pairs(trials, meta)

    def test_time_and_calls_do_not_measure_tokens(self):
        # Pure row stub, no connection. Counterbalance order and agree with review.
        stub = Mock()
        observations = []
        batches = []
        for i in (1, 2):
            observations.append(dict(run_id=str(i), first_arm=workflow_comparisons.ARMS[i-1]))
            batches.append([
                ('without_skill', json.dumps(dict(order=i, duration_sec=10, tool_calls=3, tokens=50))),
                ('with_skill', json.dumps(dict(order=3-i, duration_sec=8, tool_calls=2, tokens=80)))])
        stub.execute.side_effect = batches
        case = dict(case='sample', observations=observations)
        comparison = dict(outcome='tie', runs=['1', '2'], case_outcomes=[case])
        archived = dict(case='sample', delta_by_order=[dict(duration_sec=-2, tool_calls=-1)]*2)
        entries = workflow_value.efficiency_entries(
            stub, comparison, [dict(review_run_id='review', cases=[archived])])
        self.assertEqual(entries[0]['effect'], 'efficiency_gain')
        control = token_total([Cost('runs', ('a', 'b'), 100)], ('a', 'b'))
        candidate = token_total([Cost('runs', ('a', 'b'), 160), Cost('setup', ('c',), 20)],
                                ('a', 'b', 'c'))
        self.assertEqual(candidate['total_tokens'] - control['total_tokens'], 80)

    def test_read_selection_changes_target(self):
        runs = [dict(run=str(i), attempt=1) for i in range(2)]
        measurements = []
        for order in (1, 2):
            def row(negative, read, strict):
                return dict(first=order, inputs='fixed', negative=negative, read=read,
                            strict=strict, decisions=(None, None))
            measurements.append(dict(a=row(False, True, (0, 1)), b=row(False, True, (0, 1)),
                                     c=row(True, False, (1, 1)), d=row(False, False, (1, 0))))
        controls = {(r['run'], 'c', 1) for r in runs}
        self.assertIsNone(workflow_comparisons.compare(runs, measurements, set(), controls))
        for m in measurements:
            del m['d']
        relevant, _, stable = workflow_comparisons.compare(runs, measurements, set(), controls)
        self.assertEqual(workflow_comparisons.outcome((0,4), relevant, stable), 'gain')
        self.assertIn('roster_mismatch', check(design([win(i) for i in range(3)]),
                                               [win(0), win(1)])['issues'])
