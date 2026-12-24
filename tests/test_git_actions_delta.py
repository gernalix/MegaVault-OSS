from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ai.git_actions_delta import listing, log_summary, read_log, run_delta, register
import argparse


class DeltaTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        p = argparse.ArgumentParser()
        register(p.add_subparsers())
        self.args = p.parse_args(["delta", "--repo", "sample/project", "--sha", "a"*40,
                                  "--state-dir", str(self.root)])
        self.info = {"full_name":"sample/project","id":4,"archived":False,
                     "visibility":"public","private":False}
        self.workflow = {"id":5, "head_sha":"a"*40,"workflow_id":12,"run_attempt":1,
                    "event":"push","status":"completed","conclusion":"failure"}
        self.job = {"id":8, "run_id":5, "labels":["ubuntu-latest"],"head_sha":"a"*40,
                    "run_attempt":1,"status":"completed","conclusion":"failure"}
        self.workflows = [self.workflow]
        self.jobs = [self.job]
        self.calls = []
        self.logs = []
        self.clock = 900

    def fetch(self, path):
        self.calls.append(path)
        if path=="repos/sample/project":
            return self.info
        if "/jobs?" in path:
            self.assertIn(f"/attempts/{self.workflow['run_attempt']}/jobs?",path)
            return {"total_count":len(self.jobs), "jobs":self.jobs}
        if "/actions/runs?head_sha=" in path:
            return {"total_count":len(self.workflows),"workflow_runs":self.workflows}
        raise AssertionError(path)

    def download(self, path):
        self.logs.append(path)
        return b"\x1b[31mAssertionError: never-print-demo-private-string\x1b[0m\n"

    def delta(self):
        return run_delta(self.args,fetch=self.fetch,fetch_log=self.download,clock=lambda:self.clock)

    def test_terminal_reuse_and_attempt_change(self):
        first=self.delta()
        self.assertEqual((first["downloaded"],first["status"]),(1,"REVIEW"))
        self.assertEqual(first["changed"][0]["jobs"][0]["log"]["signals"],["test_failure"])
        same=self.delta()
        self.assertEqual((same["reused"],same["changed"]),(1,[]))
        self.assertEqual(len([s for s in self.calls if "/jobs?" in s]),1)
        self.workflow["run_attempt"]=self.job["run_attempt"]=2
        self.job["id"]=9
        self.assertEqual(self.delta()["downloaded"],1)
        self.assertEqual(len(self.logs),2)
        self.assertNotIn("never-print-demo",json.dumps(first))
        self.assertNotIn(b"never-print-demo",(self.root/"observations.sqlite").read_bytes())

    def test_live_and_event_changes(self):
        self.workflow.update(status="in_progress",conclusion=None)
        self.job.update(status="in_progress",conclusion=None)
        self.assertEqual(self.delta()["status"],"RUNNING")
        self.assertEqual(self.delta()["status"],"DEFERRED")
        self.clock+=5
        self.assertEqual(self.delta()["retry_after"],10)
        self.args.refresh=True
        self.job.update(status="completed",conclusion="failure")
        failed_job=self.delta()
        self.assertEqual(failed_job["downloaded"],1)
        self.assertEqual(failed_job["status"],"REVIEW")
        self.assertEqual(self.delta()["downloaded"],0)
        self.workflow.update(event="workflow_dispatch",status="completed",conclusion="failure")
        self.assertEqual(self.delta()["downloaded"],1)

    def test_visibility_membership_runner_and_skips(self):
        self.info["private"]=True
        with self.assertRaises(ValueError): self.delta()
        self.assertEqual(len(self.calls),1)
        self.info["private"]=False
        self.job["run_attempt"]=4
        with self.assertRaises(ValueError): self.delta()
        self.job["run_attempt"]=1
        self.job["head_sha"]="b"*40
        with self.assertRaises(ValueError): self.delta()
        self.job.update(head_sha="a"*40,labels=["self-hosted"])
        self.assertEqual(self.delta()["status"],"REVIEW")
        self.workflow.update(conclusion="success",run_attempt=2)
        self.job.update(labels=["ubuntu-latest"],conclusion="skipped",run_attempt=2)
        self.assertEqual(self.delta()["status"],"REVIEW")
        self.assertEqual(self.logs,[])

    def test_missing_and_failed_pages_never_become_success(self):
        self.jobs.clear()
        self.assertEqual(self.delta()["status"],"REVIEW")
        self.args.refresh=True
        self.workflows.clear()
        self.assertEqual(self.delta()["status"],"NO_RUNS")
        for payload in ({"error":"timeout"}, {"total_count":2,"jobs":[{"id":1}]},
                        {"total_count":2,"jobs":[{"id":1},{"id":1}]}):
            with self.assertRaises(ValueError):
                listing(lambda _:payload,"path","jobs")

    def test_failure_fetch_retries_and_sha_isolation(self):
        result=run_delta(self.args,fetch=self.fetch,fetch_log=lambda _:b"",clock=lambda:900)
        self.assertEqual(result["changed"][0]["jobs"][0]["log"]["status"],"UNAVAILABLE")
        self.assertEqual(self.delta()["downloaded"],1)
        self.args.sha="c"*40
        self.workflow["head_sha"]=self.job["head_sha"]=self.args.sha
        self.assertEqual(self.delta()["downloaded"],1)

    def test_explicit_success_logs_and_terminal_safety(self):
        self.job["conclusion"]=self.workflow["conclusion"]="success"
        self.assertEqual(self.delta()["status"],"OBSERVED_SUCCESS")
        self.assertFalse(self.logs)
        self.args.logs="all"
        self.assertEqual(self.delta()["downloaded"],1)
        self.assertFalse(self.delta()["changed"])
        with self.assertRaises(ValueError):
            log_summary(b"PK\x03\x04bad")
        with patch("ai.git_actions_delta.subprocess.run") as proc:
            proc.return_value.returncode=0
            proc.return_value.stdout=b"\x1b[34mtest\x1b[0m"
            data=read_log("repos/sample/project/actions/jobs/8/logs")
            self.assertTrue(proc.call_args.kwargs["capture_output"])
            self.assertNotIn("\x1b",json.dumps(log_summary(data)))

    def test_bad_path_and_invalid_arguments(self):
        link=self.root/"link"
        link.symlink_to(self.root)
        self.args.state_dir=link
        with self.assertRaises(ValueError): self.delta()
        self.args.repo="https://invalid.example/test"
        with self.assertRaises(ValueError): self.delta()
