import contextlib
import io
import json
import importlib.machinery
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "tools" / "mv-git-finalize"
loader = importlib.machinery.SourceFileLoader("mv_git_finalize", str(source))
spec = importlib.util.spec_from_loader(loader.name, loader)
command = importlib.util.module_from_spec(spec)
loader.exec_module(command)


class FinalizeTests(unittest.TestCase):
    def test_deduplicates_only_explicit_active_projects(self):
        projects = [{"slug": "one", "project_id": 1},
                    {"slug": "two", "project_id": 2}]
        with patch.object(command.git_purity, "selected_projects", return_value=(projects, {})), \
             patch.object(command.git_purity, "mass_apply", return_value={"status": "PASS"}) as apply:
            self.assertEqual(command.finalize(Path("/tmp/mock.sqlite"),
                              ["one", "two", "one"], "chat"), {"status": "PASS"})
            self.assertEqual([p["slug"] for p in apply.call_args.args[1]], ["one", "two"])
            self.assertEqual(apply.call_args.kwargs["chat_id"], "chat")

    def test_web_task_selects_only_one_explicit_project_without_codex_uuid(self):
        projects=[{"slug":"one","project_id":1},{"slug":"two","project_id":2}]
        with patch.object(command.git_purity,"selected_projects",return_value=(projects,{})), \
             patch.object(command.git_purity,"mass_apply",return_value={"status":"PASS"}) as apply:
            self.assertEqual(command.finalize(Path("/tmp/mock.sqlite"),["one"],task_id="web-task"),{"status":"PASS"})
            apply.assert_called_once_with(Path("/tmp/mock.sqlite"),[projects[0]],chat_id=None,web_task_id="web-task")
            with self.assertRaisesRegex(ValueError,"one project"):
                command.finalize(Path("/tmp/mock.sqlite"),["one","two"],task_id="web-task")
            with self.assertRaisesRegex(ValueError,"no chat UUID"):
                command.finalize(Path("/tmp/mock.sqlite"),["one"],chat_id="fake",task_id="web-task")

    def test_web_cli_does_not_inherit_codex_thread(self):
        import os
        result={"status":"PASS","counts":{"projects":1,"clean":1},
                "phases":[{"repositories":[{"task_finalization":{
                    "task_id":"web-task","head":"a"*40,"status":"PASS_LOCAL"}}]}]}
        with patch.dict(os.environ,{"CODEX_THREAD_ID":"unrelated"}), \
             patch.object(command,"finalize",return_value=result) as finalize, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(command.main(["--project","one","--task-id","web-task","--json"]),0)
            self.assertEqual(finalize.call_args.kwargs,{"chat_id":None,"task_id":"web-task"})

    def test_web_task_exit_is_scoped_but_global_status_is_not_changed(self):
        result = {"status": "BLOCKED", "counts": {"projects": 1, "clean": 0},
                  "phases": [{"repositories": [{"task_finalization": {
                      "task_id": "mine", "head": "b" * 40, "status": "PASS_LOCAL"},
                      "status": "BLOCKED", "blockers": [{"reason": "peer active"}]}]}]}
        output = io.StringIO()
        with patch.object(command, "finalize", return_value=result), contextlib.redirect_stdout(output):
            self.assertEqual(command.main(["--project", "one", "--task-id", "mine", "--json"]), 0)
        observed = json.loads(output.getvalue())
        self.assertEqual(observed["status"], "BLOCKED")
        self.assertEqual(observed["task_status"], "PASS_LOCAL")
        self.assertEqual(observed["exit_scope"], "task")
        self.assertNotIn("task_status", result)

    def test_web_task_missing_wrong_or_invalid_proof_never_passes(self):
        for proof in ({}, {"task_id": "peer", "head": "a" * 40, "status": "PASS_LOCAL"},
                      {"task_id": "mine", "head": "invalid", "status": "PASS_LOCAL"},
                      {"task_id": "mine", "head": "a" * 40, "status": "BLOCKED"}):
            result = {"status": "PASS", "counts": {"projects": 1, "clean": 1},
                      "phases": [{"repositories": [{"task_finalization": proof}]}]}
            with patch.object(command, "finalize", return_value=result), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(command.main(["--project", "one", "--task-id", "mine", "--json"]), 3)

    def test_repository_id_is_forwarded_only_in_explicit_task_mode(self):
        projects = [{"slug": "one", "project_id": 1}]
        with patch.object(command.git_purity, "selected_projects", return_value=(projects, {})), \
             patch.object(command.git_purity, "mass_apply", return_value={"status": "BLOCKED"}) as apply:
            command.finalize(Path("/tmp/mock.sqlite"), ["one"], task_id="mine", repository_id="R1")
            apply.assert_called_once_with(Path("/tmp/mock.sqlite"), projects, chat_id=None,
                                          web_task_id="mine", web_repository_id="R1")
            with self.assertRaisesRegex(ValueError, "requires --task-id"):
                command.finalize(Path("/tmp/mock.sqlite"), ["one"], repository_id="R1")

    def test_repository_id_mismatch_never_attests_task(self):
        result = {"status": "PARTIAL", "phases": [{"repositories": [{
            "repository_id": "R2", "task_finalization": {
                "task_id": "mine", "head": "b" * 40, "status": "PASS_LOCAL"}}]}]}
        self.assertEqual(command.scoped_task_status(result, "mine", "R1"), "BLOCKED")
        self.assertEqual(command.scoped_task_status(result, "mine", "R2"), "PASS_LOCAL")

    def test_archived_or_unknown_projects_fail_closed(self):
        with patch.object(command.git_purity, "selected_projects",
                          return_value=([{"slug": "active", "project_id": 1}], {})), \
             patch.object(command.git_purity, "mass_apply") as apply:
            with self.assertRaisesRegex(ValueError, "not in maintained active"):
                command.finalize(Path("/tmp/mock.sqlite"), ["active", "archived"])
            apply.assert_not_called()

    def test_partial_status_never_reports_success(self):
        result = {"status": "PARTIAL", "counts": {"projects": 2, "clean": 1},
                  "phases": []}
        with patch.object(command, "finalize", return_value=result), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(command.main(["--project", "one", "--project", "two"]), 4)

    def test_requires_at_least_one_explicit_project(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                command.main([])
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
