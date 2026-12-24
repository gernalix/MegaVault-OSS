import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from ai.flow_check import archive_evidence, classify_unit, snapshot


class FlowCheckTests(unittest.TestCase):
    def test_inactive_oneshot_and_removed_unit_are_distinct(self):
        info = dict(LoadState="loaded", ActiveState="inactive", Result="success",
                    ExecMainStatus="0", ExecMainExitTimestamp="today")
        self.assertEqual(classify_unit(info), "LAST_RUN_OK")
        self.assertEqual(classify_unit(dict(info, LoadState="not-found")), "UNKNOWN")
        self.assertEqual(classify_unit(dict(info, Result="exit-code")), "ERROR")
        self.assertEqual(classify_unit(dict(info, ExecMainExitTimestamp="")), "UNKNOWN")

    def test_stale_or_missing_owner_cannot_be_healthy(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"health.json"
            now = datetime(2026, 11, 5, tzinfo=timezone.utc)
            self.assertEqual(archive_evidence(path, now)["status"], "UNKNOWN")
            required = ("first", "second")
            report = {"schema":"demo-health/v1", "checked_utc":now.isoformat(),
                      "sources":{key:{"status":"OK", "private":"never copy"} for key in required}}
            path.write_text(json.dumps(report))
            config = self.enterContext(patch("ai.installation.local_rows", return_value=[]))
            self.assertEqual(archive_evidence(path, now)["status"], "UNKNOWN")
            config.return_value = [dict(position=i, report_schema=report["schema"], source_name=key,
                                        source_revision="a"*40) for i,key in enumerate(required,1)]
            self.assertEqual(archive_evidence(path, now)["status"], "OK")
            self.assertNotIn("private", json.dumps(archive_evidence(path, now)))
            report["sources"]["first"]["status"] = "INCOMPLETE"
            path.write_text(json.dumps(report))
            self.assertEqual(archive_evidence(path, now)["status"], "DEGRADED")
            report["checked_utc"] = "2026-11-04T20:00:00+00:00"
            path.write_text(json.dumps(report))
            self.assertEqual(archive_evidence(path, now)["status"], "UNKNOWN")

    def test_probe_errors_produce_diagnostics_without_exception_or_success(self):
        with patch("ai.installation.local_rows", return_value=[dict(name="browser", port=8080, enabled=1)]), \
             patch("ai.flow_check.properties", side_effect=OSError), \
             patch("ai.flow_check.socket.create_connection", side_effect=OSError):
            report = snapshot("/missing/health.json")
        self.assertEqual(report["status"], "DEGRADED")
        self.assertEqual(report["browser_probe"], "UNAVAILABLE")
        self.assertTrue(all(v["status"] == "UNKNOWN" for v in report["units"].values()))
