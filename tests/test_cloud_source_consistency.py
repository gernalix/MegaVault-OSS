"""Frozen answers for source identity, order, provenance and material decisions."""
from dataclasses import replace
from itertools import permutations
import unittest

from tools.skill_evaluation.cloud_source_consistency import Event, Ledger, Revision, audit, ledger_issues

START = Event(1, 'a', 'user', 'user')
RUN = Event(2, 'a', 'start', 'operation', 'x')
END = Event(3, 'a', 'end', 'operation', 'x')
RESUME = Event(4, 'b', 'user', 'user')
RETRY = Event(5, 'b', 'start', 'operation', 'x')
FIRST = Revision('codex-native-history', 't', 'linked', 1, 'z', 'cli', (START, RUN, END))
OPEN = replace(FIRST, version=2, digest='a', events=FIRST.events + (RESUME, RETRY))
FIXED = replace(OPEN, version=3, client='desktop')
MIRROR = Revision('web-fixture', 'other', 'linked', 1, 'mirror', 'web', FIRST.events)
SEPARATE = Revision('web-fixture', 't', 'independent', 1, 'z', 'web', FIRST.events)
CLI = replace(FIRST, thread='t:child', session='third')
ROSTER = (FIXED, MIRROR, SEPARATE, CLI)


def check(*rows):
    return audit(ROSTER, rows, pending=0)


class Consistency(unittest.TestCase):
    def test_all_delivery_orders_replay_and_client_correction(self):
        # Same session on two surfaces. Same suffix and same digest elsewhere are not links.
        expected = dict(conversations=3, turns=4, operations=4, events=11,
                        source_keys=4, sources=2, clients=dict(cli=1, desktop=1, web=2))
        for order in permutations((FIRST, OPEN, FIXED, MIRROR, SEPARATE, CLI)):
            self.assertEqual(check(*order), dict(counts=expected, issues=[], duplicates=0))
        replay = replace(FIXED, events=tuple(reversed(FIXED.events)) + (END,))
        self.assertEqual(check(*ROSTER, replay), dict(counts=expected, issues=[], duplicates=2))

    def test_incomplete_even_with_zero_pending(self):
        for pending in [1, -1, None, False]:
            self.assertEqual(audit(ROSTER, ROSTER, pending=pending)['issues'], ['incomplete_import'])
        self.assertEqual(check(*ROSTER[:-1])['issues'], ['missing_source'])
        partial = replace(FIXED, events=FIXED.events[:-1])
        self.assertEqual(check(partial, *ROSTER[1:])['issues'], ['missing_event'])

    def test_exact_identity_at_equal_totals(self):
        for changed, issues in (
            (replace(CLI, thread='substitute'), ['missing_source', 'unexpected_source']),
            (replace(CLI, session='elsewhere'), ['session_mismatch']),
            (replace(CLI, events=(START, replace(RUN, item='new'), END)), ['missing_event', 'unexpected_event']),
            (replace(CLI, digest='different'), ['digest_mismatch']),
            (replace(CLI, events=(START, replace(RUN, position=3), replace(END, position=2))),
             ['event_mismatch', 'order_mismatch']),
        ):
            actual = check(*ROSTER[:-1], changed)
            self.assertEqual(actual['counts'], check(*ROSTER)['counts'])
            self.assertEqual(actual['issues'], issues)
        swapped = check(replace(FIXED, client='cli'), MIRROR, SEPARATE, replace(CLI, client='desktop'))
        self.assertEqual(swapped['counts'], check(*ROSTER)['counts'])
        self.assertEqual(swapped['issues'], ['client_mismatch'])

    def test_revisions_are_ordered_by_clock_not_digest_or_arrival(self):
        self.assertEqual(check(OPEN, *ROSTER[1:])['issues'], ['client_mismatch', 'stale_revision'])
        self.assertIn('unexpected_revision', check(*ROSTER, replace(FIXED, version=4))['issues'])
        for bad, issue in (
            (replace(FIXED, client='cli'), 'conflicting_revision'),
            (replace(FIRST, session='elsewhere'), 'session_changed'),
            (replace(FIRST, digest='a'), 'digest_reused'),
            (replace(FIRST, events=(START, END)), 'history_rewritten'),
        ):
            self.assertIn(issue, check(*ROSTER, bad)['issues'])
            self.assertEqual(check(*ROSTER, bad), check(bad, *reversed(ROSTER)))

    def test_ambiguous_clocks_or_aliases(self):
        collision = replace(RUN, operation='other')
        for events, issue in (
            ((START, RUN, collision), 'conflicting_event'),
            ((START, collision), 'conflicting_event'),  # disagrees with the linked native view
            ((START, replace(RUN, position=1)), 'ambiguous_order'),
            ((START, replace(END, position=6)), 'ambiguous_order'),  # back into a closed turn
        ):
            self.assertIn(issue, check(FIXED, replace(MIRROR, events=events), SEPARATE, CLI)['issues'])

    def test_bad_inputs_do_not_certify_an_empty_or_ambiguous_reference(self):
        for bad in ((), (FIRST, FIRST), (FIXED, OPEN), (replace(FIRST, version=True),),
                    (replace(FIRST, client='unknown'),), (replace(FIRST, source='a:b'),),
                    (replace(FIRST, events=(replace(RUN, position=False),)),)):
            with self.assertRaises(ValueError):
                audit(bad, (), pending=0)

    def test_ledger_requires_every_origin_and_decision_exactly_once(self):
        origin = ('scan', 'guardrail:git:exit', 'web-fixture:t', 'z', 'start', 1)
        other = ('scan', 'guardrail:git:exit', 'codex-native-history:t', 'a', 'start', 1)
        client = ('scan', 'web', 1, None)
        first, later = ('git:exit', 'basis1'), ('git:exit', 'basis2')
        expected = Ledger((origin, other), (client,), (first, later))
        self.assertFalse(ledger_issues(expected, Ledger((other, origin), (client,), (later, first))))
        for i, value in enumerate(('previous', 'other', 'different:t', 'old', 'elsewhere', 2)):
            changed = origin[:i] + (value,) + origin[i+1:]
            self.assertEqual(ledger_issues(expected, replace(expected, origins=(other, changed))),
                             ('origins_missing', 'origins_unexpected'))
        wrong = Ledger((origin, origin), (('scan', 'web', 1, 0),), (first, first))
        self.assertEqual(ledger_issues(expected, wrong),
                         ('clients_missing', 'clients_unexpected', 'origins_duplicate', 'origins_missing',
                          'origins_unexpected', 'reviews_duplicate', 'reviews_missing', 'reviews_unexpected'))
        with self.assertRaises(ValueError):
            ledger_issues(expected, replace(expected, origins=(origin[:-1] + (True,),)))


if __name__ == '__main__':
    unittest.main()
