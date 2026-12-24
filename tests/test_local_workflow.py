"""Worktree, capsule, and receipt regressions for Fedora workflow checks."""

import contextlib
import io
import json
import os
import sys
import time
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ai import local_workflow, workflow_publication
from ai.workflow_checks import preflight
from ai.project_scope import github_remote_name


class LocalWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "private")})
        env.start()
        self.addCleanup(env.stop)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "workflow fixture")
        self.git("config", "core.hooksPath", "/dev/null")
        self.manifest = self.repo / "project-capsule.json"
        self.manifest.write_text(json.dumps({
            "commands": {
                "test_targeted": {"argv": ["python3", "-c", "raise SystemExit(7)"]},
                "test_full": {"argv": ["python3", "-c", "pass"]},
            },
            "change_verification": [{"paths": ["*.py"], "commands": ["test_full"]}],
        }))
        (self.repo / "old.py").write_text("pass\n")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.head = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True)

    def cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = local_workflow.main([*args, "--repo", str(self.repo), "--json"])
        return status, json.loads(output.getvalue())

    def set_commands(self, **commands):
        data = json.loads(self.manifest.read_text())
        data["commands"].update({key: {"argv": argv} for key, argv in commands.items()})
        self.manifest.write_text(json.dumps(data))

    def test_preflight_validates_the_whole_selection_before_any_command(self):
        self.set_commands(test_full=["python3", "-B", "absent.py"], lint=["./absent"])
        with patch.object(local_workflow, "execute") as run:
            code, result = self.cli("check", "--select", "test_targeted", "--select", "test_full",
                                    "--select", "lint")
            run.assert_not_called()
        self.assertEqual((code, result["status"], result["checks"]), (2, "BLOCKED", []))
        self.assertEqual(result["not_run"], ["test_targeted", "test_full", "lint"])
        self.assertEqual([item["reason"] for item in result["preflight"]],
                         ["missing or unreadable script", "missing or non-executable command"])

    def test_preflight_is_static_and_cannot_issue_a_pass(self):
        script = self.repo / "example.py"
        script.write_text("raise AssertionError('not executed')\n")
        self.set_commands(test_full=[sys.executable, "-B", "example.py"])
        args = ("check", "--preflight", "--select", "test_full")
        with patch.object(local_workflow, "execute") as run:
            rc, report = self.cli(*args)
            self.assertEqual((rc, report["status"], report["checks"]), (0, "READY", []))
            self.assertEqual(self.cli(*args, "--receipt", str(self.root / "no.json"))[0], 2)
            self.assertFalse((self.root / "no.json").exists())
            script.write_text("if True\n")
            self.assertEqual(self.cli(*args)[1]["preflight"][0]["reason"], "invalid Python syntax")
            run.assert_not_called()

    def test_preflight_handles_modules_env_paths_and_opaque_arguments(self):
        missing = [sys.executable, "-B", "-m", "does_not_exist_47b3.sub"]
        self.assertEqual(preflight(missing, self.repo), "missing Python module: does_not_exist_47b3")
        code = [sys.executable, "-c"]
        self.assertIn("does_not_exist_47b3", preflight([*code, "import does_not_exist_47b3"], self.repo))
        optional = "try:\n    import does_not_exist_47b3\nexcept ImportError:\n    pass"
        self.assertIsNone(preflight([*code, optional], self.repo))
        subdir = self.repo / "lib"
        subdir.mkdir()
        (subdir / "does_not_exist_47b3.py").write_text("raise AssertionError('no imports')\n")
        self.assertIsNone(preflight(["env", "PYTHONPATH=lib", *missing[:-1], "does_not_exist_47b3"], self.repo))
        self.assertIsNone(preflight(["bash", "-ec", "exit 7"], self.repo))
        self.assertIsNone(preflight([sys.executable, "-m", "unittest"], self.repo))
        self.assertIsNone(preflight([sys.executable, "-c", "pass", "missing.py"], self.repo))
        self.assertEqual(preflight(["bash", "--", "missing.sh"], self.repo), "missing or unreadable script")
        self.assertIsNone(preflight([sys.executable, "does_not_exist_47b3.py"], subdir))

    def test_command_exit_124_is_distinct_from_supervisor_timeout(self):
        self.set_commands(test_full=[sys.executable, "-c", "raise SystemExit(124)"])
        code, result = self.cli("check", "--select", "test_full")
        row = result["checks"][0]
        self.assertEqual((code, row["exit_code"], row["reason"]), (2, 124, "command returned 124"))

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX process groups")
    def test_timeout_stops_a_term_resistant_child_without_retry(self):
        import fcntl
        marker = self.root / "child"
        program = """
import fcntl, os, signal, sys, time
if not os.fork():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    handle = open(sys.argv[1], "a")
    fcntl.flock(handle, fcntl.LOCK_EX)
    handle.write("started\\n")
    handle.flush()
time.sleep(15)
"""
        self.set_commands(test_full=[sys.executable, "-c", program, str(marker)])
        code, result = self.cli("check", "--timeout", "1", "--select", "test_full", "--select", "test_targeted")
        row = result["checks"][0]
        self.assertEqual((code, row["reason"], row["exit_code"], row["timeout_seconds"]), (2, "timeout", 124, 1))
        self.assertGreaterEqual(row["elapsed_seconds"], 1)
        self.assertEqual(result["not_run"], ["test_targeted"])
        with marker.open() as handle:
            for _ in range(50):
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.02)
            else:
                self.fail("the child survived its deadline")
            self.assertEqual(handle.read(), "started\n")

    def test_settings_reports_enabled_disabled_and_unknown_without_changing_remotes(self):
        self.git("remote", "add", "origin", "https://github.com/test/repo.git")
        for value, expected, code in ((True, "ENABLED", 0), (False, "DISABLED", 0),
                                      (None, "BLOCKED", 2), ("false", "BLOCKED", 2)):
            with self.subTest(value=value), patch.object(local_workflow, "registered", return_value=[]), \
                    patch.object(local_workflow, "actions_setting",
                                 return_value={"origin": "test/repo", "enabled": value}) as read:
                rc, result = self.cli("settings")
                self.assertEqual((rc, result["status"]), (code, expected))
                read.assert_called_once_with("test/repo")

    def test_settings_mixed_is_complete_only_with_all_repositories_verified(self):
        rows = [{"github_remote": name, "has_remote": True, "repository_id": str(i)}
                for i, name in enumerate(("test/a", "test/b", "test/a"))]
        def observe(remote):
            return {"origin": remote, "enabled": remote == "test/a"}
        for selected, status, code in ((rows, "MIXED", 0), ([], "BLOCKED", 2),
                                       (rows + [dict(rows[0], github_remote=None)], "BLOCKED", 2)):
            with self.subTest(status=status), patch.object(local_workflow, "registered", return_value=selected), \
                    patch.object(local_workflow, "actions_setting", side_effect=observe) as read:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = local_workflow.main(["settings", "--json"])
                self.assertEqual((rc, json.loads(buf.getvalue())["status"]), (code, status))
                self.assertEqual(read.call_count, 2 if selected else 0)

    def archive_dir(self):
        return self.root / "private/megavault/workflow-receipts/test/repo" / self.head

    def test_auto_lookup_preserves_live_checks_and_private_metadata(self):
        self.git("remote", "add", "origin", "git@github.com:Test/Repo.git")
        args = ("check", "--select", "test_full", "--expect-head", self.head)
        self.assertEqual(self.cli(*args)[0], 0)
        folder = self.archive_dir()
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        files = list(folder.iterdir())
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].stat().st_mode & 0o777, 0o600)
        raw = files[0].read_text()
        self.assertNotIn(str(self.root), raw)
        self.assertNotIn("python3", raw)
        self.assertNotIn('"argv"', raw)
        meta = {"full_name": "Test/Repo", "private": True, "visibility": "private", "default_branch": "main"}
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.head}}
        with patch.object(workflow_publication, "read_api", side_effect=[meta, ref]) as get:
            rc, proof = self.cli("verify", "--expect-head", self.head)
            self.assertEqual((rc, proof["status"], proof["receipt"]["source"]), (0, "VERIFIED", "archive"))
            self.assertEqual(get.call_count, 2)
        with patch.object(workflow_publication, "read_api",
                          side_effect=[meta, dict(ref, object=dict(type="commit", sha="e" * 40))]):
            self.assertEqual(self.cli("verify")[0], 2)
        with patch.object(workflow_publication, "read_api",
                          return_value=dict(meta, private=False, visibility="public")):
            self.assertEqual(self.cli("verify")[0], 2)
        self.git("remote", "set-url", "origin", "git@github.com:Other/Repo.git")
        self.assertEqual(self.cli("verify", "--history", self.head)[0], 2)

    def test_history_is_offline_and_import_checks_the_old_manifest(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        path = self.root / "cloud.json"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "other-host")}):
            rc, proof = self.cli("check", "--select", "test_full", "--environment", "cloud",
                                 "--receipt", str(path))
            self.assertEqual(rc, 0)
        self.set_commands(test_full=["python3", "-c", "raise SystemExit(99)"])
        self.git("commit", "-qam", "different test today")
        new = self.git("rev-parse", "HEAD").strip()
        args = ("verify", "--history", self.head)
        with patch.object(workflow_publication, "read_api") as api, patch.object(local_workflow, "execute") as run:
            self.assertEqual(self.cli(*args)[0], 2)
            self.assertEqual(self.cli(*args, "--receipt", str(path))[0], 0)
            rc, result = self.cli(*args, "--receipt", str(path))
            self.assertEqual((rc, result["status"], len(result["receipts"])), (0, "HISTORICAL", 1))
            self.assertEqual(result["receipts"][0]["status"], "PASS_CLOUD")
            self.assertEqual(result["receipts"][0]["source"], "import")
            self.assertEqual(self.cli(*args)[1], result)
            self.assertEqual(self.cli("verify", "--history", new)[0], 2)
            self.assertEqual(self.cli("verify", "--history", self.head[:12])[0], 2)
            self.assertEqual(self.cli(*args, "--expect-head", self.head)[0], 2)
            self.assertEqual(self.cli(*args, "--workflow", "ci.yml")[0], 2)
            path.write_text(json.dumps({**proof, "head": new}))
            self.assertEqual(self.cli("verify", "--history", new, "--receipt", str(path))[0], 2)
            api.assert_not_called()
            run.assert_not_called()
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), new)
        self.assertFalse(self.git("status", "--porcelain"))

    def test_legacy_import_requires_known_checkout_and_never_grants_live_credit(self):
        self.git("remote", "add", "origin", "https://github.com/test/repo.git")
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "other-host")}):
            _, receipt = self.cli("check", "--select", "test_full")
        receipt.pop("origin")
        path = self.root / "original.json"
        args = ("verify", "--history", self.head, "--receipt", str(path))
        for change in (dict(repo="/tmp/other"), dict(origin="test/other"), dict(dirty=True),
                       dict(status="BLOCKED"), dict(source_unchanged=False), dict(checks=[]),
                       dict(environment={"ID": "bad/path", "VERSION_ID": "1"})):
            path.write_text(json.dumps({**receipt, **change}))
            self.assertEqual(self.cli(*args)[0], 2)
        path.write_text(json.dumps(receipt))
        self.assertEqual(self.cli(*args)[1]["receipts"][0]["source"], "legacy")
        meta = {"full_name": "test/repo", "private": True, "visibility": "private", "default_branch": "main"}
        with patch.object(workflow_publication, "read_api", return_value=meta) as read:
            self.assertEqual(self.cli("verify")[0], 2)
            read.assert_called_once_with("repos/test/repo")

    def test_failed_attempt_supersedes_older_pass_and_cannot_be_hidden_by_reimport(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        path = self.root / "successful.json"
        self.assertEqual(self.cli("check", "--select", "test_full", "--receipt", str(path))[0], 0)
        self.assertEqual(self.cli("check", "--select", "test_targeted")[0], 2)
        rc, result = self.cli("verify", "--history", self.head, "--receipt", str(path))
        self.assertEqual(rc, 0)
        self.assertEqual(result["receipts"][0]["status"], "BLOCKED")
        with patch.object(workflow_publication, "read_api") as api:
            rc, error = self.cli("verify")
            self.assertEqual(rc, 2)
            self.assertIn("latest test", error["reason"])
            api.assert_not_called()

    def test_only_tests_on_an_unchanged_clean_tree_are_saved(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        self.set_commands(lint=["python3", "-c", "pass"])
        self.git("commit", "-qam", "add lint")
        self.head = self.git("rev-parse", "HEAD").strip()
        self.assertEqual(self.cli("check", "--select", "lint")[0], 0)
        self.assertFalse(self.archive_dir().exists())
        (self.repo / "work.txt").write_text("pending")
        self.assertEqual(self.cli("check", "--select", "test_full")[0], 0)
        self.assertFalse(self.archive_dir().exists())
        (self.repo / "work.txt").unlink()
        self.set_commands(test_full=["python3", "-c", "open('generated.txt', 'w').close()"])
        self.git("commit", "-qam", "test mutates checkout")
        self.head = self.git("rev-parse", "HEAD").strip()
        self.assertEqual(self.cli("check", "--select", "test_full")[0], 2)
        self.assertFalse(self.archive_dir().exists())

    def test_checksum_alone_does_not_authorize_inconsistent_metadata(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        self.assertEqual(self.cli("check", "--select", "test_full")[0], 0)
        path, = self.archive_dir().glob("*.json")
        item = json.loads(path.read_bytes())
        for change in (dict(execution="cloud"), dict(exit_codes=[False]), dict(recorded_ns=-1),
                       dict(checks=["lint"]), dict(extra="untrusted")):
            invalid = {**item, **change}
            file = path.with_name(local_workflow.archive.digest(invalid) + ".json")
            local_workflow.archive.save_receipt(file, invalid)
            self.assertEqual(self.cli("verify", "--history", self.head)[0], 2)
            file.unlink()
        self.assertEqual(self.cli("verify", "--history", self.head)[0], 0)

    def test_archive_rejects_tampering_links_and_unsafe_locations(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        self.assertEqual(self.cli("check", "--select", "test_full", "--preflight")[0], 0)
        self.assertFalse(self.archive_dir().exists())
        self.assertEqual(self.cli("check", "--select", "test_full")[0], 0)
        item, = self.archive_dir().glob("*.json")
        old = item.read_bytes()
        item.write_bytes(old.replace(b"PASS_LOCAL", b"PASS_CLOUD"))
        self.assertEqual(self.cli("verify", "--history", self.head)[0], 2)
        copy = self.root / "lookalike"
        item.rename(copy)
        item.symlink_to(copy)
        self.assertEqual(self.cli("verify", "--history", self.head)[0], 2)
        item.unlink()
        item.parent.rmdir()
        item.parent.symlink_to(self.root)
        self.assertEqual(self.cli("check", "--select", "test_full")[0], 2)
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.repo / "private")}):
            self.assertEqual(self.cli("check", "--select", "test_full")[0], 2)
            self.assertFalse((self.repo / "private").exists())

    def test_verify_private_receipt_requires_same_clean_commit_and_runs_no_actions(self):
        self.git("remote", "add", "origin", "https://github.com/test/repo.git")
        info = {"full_name": "test/repo", "private": True, "visibility": "private", "default_branch": "main"}
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.head}}
        path = self.root / "receipt.json"
        rc, receipt = self.cli("check", "--select", "test_full", "--receipt", str(path),
                               "--expect-head", self.head)
        self.assertEqual(rc, 0)
        with patch.object(workflow_publication, "read_api", side_effect=[info, ref]) as api:
            rc, proof = self.cli("verify", "--receipt", str(path), "--expect-head", self.head)
            self.assertEqual((rc, proof["status"], proof["receipt"]["status"]), (0, "VERIFIED", "PASS_LOCAL"))
            self.assertEqual([call.args[0] for call in api.call_args_list],
                             ["repos/test/repo", "repos/test/repo/git/ref/heads/main"])
        with patch.object(workflow_publication, "read_api", return_value=info) as api:
            self.assertEqual(self.cli("verify", "--workflow", "ci.yml")[0], 2)
            api.assert_called_once_with("repos/test/repo")
        with patch.object(workflow_publication, "read_api") as api:
            path.write_text(json.dumps({**receipt, "head": "a" * 40}))
            self.assertEqual(self.cli("verify", "--receipt", str(path))[0], 2)
            api.assert_not_called()

    def test_receipt_rejects_equivocal_evidence(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        rc, data = self.cli("check", "--select", "test_full", "--environment", "cloud")
        self.assertEqual(rc, 0)
        path = self.root / "receipt.json"
        commands = json.loads(self.manifest.read_text())["commands"]
        commands["lint"] = commands["test_full"]
        check = data["checks"][0]
        def validate(value):
            path.write_text(json.dumps(value))
            return workflow_publication.validate_receipt(path, self.repo, "test/repo", self.head,
                                                         data["source_fingerprint"], self.manifest.name, commands)
        self.assertEqual(validate(data)["status"], "PASS_CLOUD")
        for change in ({"dirty": True}, {"origin": "elsewhere/repo"}, {"status": "PASS_LOCAL"},
                       {"source_unchanged": False}, {"source_fingerprint": "old"}, {"checks": []},
                       {"not_run": ["test_targeted"]}, {"checks": [dict(check, check="lint")]},
                       {"checks": [dict(check, exit_code=False)]}, {"checks": [dict(check, exit_code=7)]},
                       {"checks": [dict(check, argv=["true"])]}, {"checks": [dict(check, cwd="other")]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate({**data, **change})

    def test_verify_public_push_checks_attempt_jobs_and_steps(self):
        self.git("remote", "add", "origin", "git@github.com:test/repo.git")
        meta = {"full_name": "test/repo", "private": False, "visibility": "public", "default_branch": "main"}
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.head}}
        success = {"status": "completed", "conclusion": "success"}
        identity = {"head_sha": self.head, "head_branch": "main", "run_attempt": 2}
        run = dict(success, **identity, id=22, event="push", repository=meta, head_repository=meta,
                   path=".github/workflows/ci.yml", html_url="https://github.com/test/repo/actions/runs/22")
        job = dict(success, **identity, id=36, run_id=22, name="tests", runner_group_name="GitHub Actions",
                   labels=["ubuntu-latest"], steps=[success])
        runs = {"total_count": 1, "workflow_runs": [run]}
        jobs = {"total_count": 1, "jobs": [job]}
        with patch.object(workflow_publication, "read_api", side_effect=[meta, ref, runs, jobs]) as api:
            rc, proof = self.cli("verify", "--workflow", "ci.yml")
            self.assertEqual((rc, proof["status"], proof["actions"][0]["url"]), (0, "VERIFIED", run["html_url"]))
            self.assertIn(f"head_sha={self.head}&event=push&branch=main", api.call_args_list[2].args[0])
            self.assertIn("/runs/22/attempts/2/jobs", api.call_args.args[0])
        with patch.object(workflow_publication, "read_api") as api:
            rc, history = self.cli("verify", "--history", self.head)
            self.assertEqual((rc, history["status"]), (0, "HISTORICAL"))
            observation, = history["receipts"]
            self.assertEqual((observation["source"], observation["job_ids"]), ("github", [36]))
            api.assert_not_called()
        with patch.object(workflow_publication, "read_api", side_effect=[meta, ref, dict(runs, workflow_runs=[])]):
            self.assertEqual(self.cli("verify", "--workflow", "ci.yml")[0], 2)
        def verify(*responses):
            with patch.object(workflow_publication, "read_api", side_effect=responses):
                return workflow_publication.publication("test/repo", self.head, ["ci.yml"], None)
        for change in ({"conclusion": "skipped"}, {"status": "in_progress"}, {"conclusion": "cancelled"},
                       {"steps": []}, {"steps": [dict(success, conclusion="skipped")]},
                       {"labels": ["self-hosted"]}, {"runner_group_name": "Other"}):
            with self.subTest(job=change):
                result = verify(meta, ref, runs, dict(jobs, jobs=[dict(job, **change)]))
                self.assertEqual(result["status"], "BLOCKED")
        pending = dict(run, id=23, status="queued", conclusion=None,
                       html_url="https://github.com/test/repo/actions/runs/23")
        self.assertEqual(verify(meta, ref, dict(total_count=2, workflow_runs=[pending, run]))["status"], "BLOCKED")
        for responses in (
                [dict(meta, visibility="unknown")], [dict(meta, full_name="other/repo")],
                [meta, dict(ref, object={"type": "commit", "sha": "1" * 40})],
                [meta, ref, dict(runs, workflow_runs=[dict(run, event="pull_request")])],
                [meta, ref, dict(runs, workflow_runs=[dict(run, head_sha="0" * 40)])],
                [meta, ref, dict(runs, workflow_runs=[dict(run, path=".github/workflows/other.yml")])],
                [meta, ref, dict(runs, total_count=2)], [meta, ref, runs, dict(jobs, total_count=2)],
                [meta, ref, runs, dict(jobs, jobs=[dict(job, run_attempt=1)])],
                [meta, ref, runs, dict(jobs, jobs=[dict(job, head_sha="a" * 40)])],
                [meta, ref, runs, {"jobs": [], "total_count": 0}]):
            with self.subTest(data=responses[-1]), self.assertRaises(ValueError):
                verify(*responses)

    def test_plan_keeps_rename_sides_and_untracked_gaps(self):
        self.git("mv", "old.py", "new.py")
        (self.repo / "notes.txt").write_text("fixture\n")
        code, plan = self.cli("plan")
        self.assertEqual(code, 0)
        self.assertEqual(plan["changed"], ["new.py", "notes.txt", "old.py"])
        self.assertEqual(plan["mapped"], ["test_full"])
        self.assertEqual(plan["unmapped"], ["notes.txt"])
        self.assertEqual(self.cli("check", "--mapped")[0], 2)

    def test_mapping_runs_once_and_writes_private_receipt(self):
        self.git("mv", "old.py", "new.py")
        receipt = self.root / "receipt.json"
        code, result = self.cli("check", "--mapped", "--receipt", str(receipt))
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS_LOCAL")
        self.assertEqual(result["head"], self.head)
        self.assertTrue(result["dirty"])
        self.assertEqual(len(result["checks"]), 1)
        self.assertEqual(json.loads(receipt.read_text()), result)
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.cli("check", "--mapped", "--receipt", str(receipt))[0], 2)

    def test_failure_stops_remaining_checks_and_preserves_exit_code(self):
        code, result = self.cli("check", "--select", "test_targeted", "--select", "test_full")
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["checks"][0]["exit_code"], 7)
        self.assertEqual(result["not_run"], ["test_full"])

    def test_cloud_receipt_requires_the_requested_clean_commit(self):
        args = ("check", "--select", "test_full", "--environment", "cloud",
                "--expect-head", self.head)
        code, result = self.cli(*args)
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS_CLOUD")
        self.assertEqual(result["head"], self.head)
        self.assertFalse(result["dirty"])
        self.assertEqual(result["checks"][0]["exit_code"], 0)
        (self.repo / "old.py").write_text("different\n")
        self.assertEqual(self.cli(*args)[0], 2)
        self.git("add", "old.py")
        self.git("commit", "-qm", "advance HEAD")
        code, result = self.cli(*args)
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertNotIn("checks", result)

    def test_working_tree_change_during_check_prevents_pass(self):
        capsule = json.loads(self.manifest.read_text())
        capsule["commands"]["test_full"]["argv"] = [
            "python3", "-c", "from pathlib import Path; Path('old.py').write_text('changed')",
        ]
        self.manifest.write_text(json.dumps(capsule))
        code, result = self.cli("check", "--select", "test_full")
        self.assertEqual(code, 2)
        self.assertEqual(result["checks"][0]["exit_code"], 0)
        self.assertFalse(result["source_unchanged"])

    def test_capsule_symlink_is_rejected_before_execution(self):
        self.manifest.rename(self.root / "external.json")
        self.manifest.symlink_to(self.root / "external.json")
        code, result = self.cli("check", "--select", "test_full")
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", result["reason"])

    def test_github_identity_discards_nonstandard_credentials_and_other_hosts(self):
        self.assertEqual(github_remote_name("git@github.com:owner/Repo.git"), "owner/Repo")
        self.assertEqual(github_remote_name("ssh://{}@github.com/owner/Repo.git".format("git")), "owner/Repo")
        self.assertIsNone(github_remote_name("https://{}@github.com/owner/Repo".format("userinfo")))
        self.assertIsNone(github_remote_name("https://other.invalid/owner/Repo"))


if __name__ == "__main__":
    unittest.main()
