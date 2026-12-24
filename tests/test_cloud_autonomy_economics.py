"""Independent, fixed examples for the offline time comparison."""
from dataclasses import replace
from fractions import Fraction
from itertools import permutations
import unittest

from tools.skill_evaluation.cloud_autonomy_economics import Comparison, Phase, compare


A = Comparison('a', 'v1', 'v1', 100, (60, 70), True, True)
B = Comparison('b', 'v1', 'v1', 100, (90, 90), True, True)
WORK = (Phase('parent', 0, 20, 0), Phase('failed', 2, 12, 12),
        Phase('retry', 12, 25, 9), Phase('review', 30, 34, 0))


def audit(pairs=(A, B), phases=WORK, max_ms=29, max_tokens=21):
    return compare(('a', 'b'), ('parent', 'failed', 'retry', 'review'), pairs, phases,
                   max_ms=max_ms, max_tokens=max_tokens)


class Economics(unittest.TestCase):
    def test_inclusive_parent_partial_overlap_and_disjoint_review(self):
        for order in permutations(WORK):
            result = audit((B, A), order)
            self.assertEqual(result['decision'], 'favorable_fixture')
            self.assertEqual((result['total_ms'], result['total_tokens']), (29, 21))
            self.assertEqual(result['net_ms'], (11, 21))
            self.assertEqual(result['net_ms_per_unit'], (Fraction(11, 2), Fraction(21, 2)))

    def test_disjoint_failed_attempt_reverses_decision(self):
        expensive = (WORK[0], Phase('failed', 40, 62, 12), *WORK[2:])
        result = audit(phases=expensive, max_ms=100)
        self.assertEqual(result['total_ms'], 51)
        self.assertEqual(result['net_ms'], (-11, -1))
        self.assertEqual(result['decision'], 'stop_inefficient')

    def test_break_even_worse_and_uncertain(self):
        for bounds, net, verdict in (
                ((81, 81), (0, 0), 'stop_inefficient'),
                ((101, 105), (-24, -20), 'stop_inefficient'),
                ((79, 83), (-2, 2), 'inconclusive'),
                ((79, 81), (0, 2), 'inconclusive')):
            with self.subTest(bounds=bounds):
                result = audit((replace(A, candidate_ms=bounds), B))
                self.assertEqual((result['decision'], result['net_ms']), (verdict, net))

    def test_unobservable_or_incomparable_does_not_drop_the_unit(self):
        for changes, reason in ((dict(control_ms=None), 'unobserved_benefit'),
                                (dict(candidate_ms=None), 'unobserved_benefit'),
                                (dict(candidate_context='v2'), 'unmatched_context'),
                                (dict(quality_preserved=None), 'unknown_quality'),
                                (dict(risk_acceptable=None), 'unknown_risk')):
            result = audit((A, replace(B, **changes)))
            self.assertIn(reason, result['issues'])
            self.assertEqual(result['decision'], 'inconclusive')
            self.assertIsNone(result['net_ms_per_unit'])
        result = audit((A,))
        self.assertEqual((result['observed'], result['planned']), (1, 2))
        self.assertIn('missing_units', result['issues'])
        self.assertIsNone(result['net_ms'])

    def test_quality_and_risk_veto_and_limits_are_independent(self):
        for changes, reason in ((dict(quality_preserved=False), 'quality'),
                                (dict(risk_acceptable=False), 'risk')):
            result = audit((A, replace(B, **changes)))
            self.assertEqual((result['decision'], result['issues']), ('stop', (reason,)))
        self.assertEqual(audit(max_tokens=20)['issues'], ('token_limit',))
        self.assertEqual(audit(max_ms=28)['issues'], ('time_limit',))
        result = audit((A,), max_ms=28)
        self.assertEqual(result['decision'], 'stop')
        self.assertIsNone(result['net_ms'])

    def test_distinguish_zero_missing_row_and_unknown_field(self):
        result = audit(phases=WORK[:-1])
        self.assertEqual(result['missing_phases'], ('review',))
        self.assertEqual((result['measured_tokens'], result['measured_ms']), (21, 25))
        self.assertIsNone(result['total_tokens'])
        self.assertIsNone(result['total_ms'])
        self.assertEqual(result['decision'], 'inconclusive')
        for change, expected in ((dict(tokens=None), (None, 29)),
                                 (dict(start_ms=None), (21, None))):
            result = audit(phases=(*WORK[:-1], replace(WORK[-1], **change)))
            self.assertEqual((result['total_tokens'], result['total_ms']), expected)
            self.assertIsNone(result['net_ms'])
        self.assertEqual(audit(phases=WORK[:-1], max_tokens=20)['decision'], 'stop')

    def test_invalid_inputs_cannot_create_credit(self):
        for change in (dict(tokens=-1), dict(tokens=True), dict(start_ms=-1),
                       dict(end_ms=29), dict(end_ms=float('nan')), dict(key='other'),
                       dict(token_key='retry')):
            with self.assertRaises(ValueError):
                audit(phases=(*WORK[:-1], replace(WORK[-1], **change)))
        for change in (dict(unit='a'), dict(unit='c'), dict(candidate_ms=(2, 1)),
                       dict(control_ms=-1), dict(risk_acceptable=1)):
            with self.assertRaises(ValueError):
                audit((A, replace(B, **change)))
        with self.assertRaises(ValueError):
            audit(phases=WORK + WORK[:1])
        with self.assertRaises(ValueError):
            audit(max_ms=False)


if __name__ == '__main__':
    unittest.main()
