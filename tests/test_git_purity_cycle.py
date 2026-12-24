import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import git_purity_cycle as cycle


class LocalGitCycle(unittest.TestCase):
    def test_busy_version_receipt_is_reported_with_committed_observations(self):
        result = {'deltas': [{'changed': True}], 'deferred_version_repositories': ['R1']}
        with tempfile.TemporaryDirectory() as home, \
             patch.object(cycle.Path, 'home', return_value=Path(home)), \
             patch.object(cycle, 'connect'), \
             patch.object(cycle, 'resolve', return_value=[]), \
             patch.object(cycle, 'drain_spool', return_value={}), \
             patch.object(cycle, 'sync', return_value=result) as sync, \
             patch('builtins.print') as report:
            self.assertEqual(cycle.main(), 0)
            sync.assert_called_once_with(cycle.CANONICAL, [], defer_busy_versions=True)
            receipt = Path(home)/'.local/state/megavault/git-purity/delta.json'
            self.assertEqual(json.loads(receipt.read_text())['deferred_version_repositories'], ['R1'])
            self.assertEqual(json.loads(report.call_args.args[0])['deferred_versions'], 1)

    def test_git_failure_persists_local_result_without_actions_calls(self):
        with tempfile.TemporaryDirectory() as home, \
             patch.object(cycle.Path, 'home', return_value=Path(home)), \
             patch.object(cycle, 'connect'), \
             patch.object(cycle, 'resolve', return_value=[]), \
             patch.object(cycle, 'drain_spool', return_value={}), \
             patch.object(cycle, 'sync', side_effect=ValueError('NV release must advance once')), \
             patch('ai.git_actions_recovery.recover', return_value={'result':'idle'}) as recover, \
             patch('ai.git_actions_collect.refresh', return_value={'status':'observed','refreshed':12}) as refresh:
            with self.assertRaisesRegex(ValueError, 'NV release must advance once'):
                cycle.main()
            refresh.assert_not_called()
            recover.assert_not_called()
            receipt = Path(home)/'.local/state/megavault/git-purity/delta.json'
            result = json.loads(receipt.read_text())
            self.assertEqual(result['git_stage'], 'failed')
            self.assertEqual(result['actions'], {'status':'disabled','refreshed':0})
            self.assertEqual(result['actions_recovery'], {'result':'disabled'})
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
