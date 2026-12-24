"""Focused guardrails for archived project selection and local write checks."""
import contextlib
from contextlib import closing
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import megavault  # noqa: E402
from ai import project_scope  # noqa: E402


class ProjectScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "projects.sqlite"
        self.local = self.root / "live"
        self.archived_local = self.root / "retired"
        for directory in (self.local, self.archived_local):
            directory.mkdir()
            subprocess.run(
                ["git", "init", "-q", str(directory)],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        subprocess.run(
            ["git", "-C", str(self.local), "remote", "add", "origin",
             "https://example.test/repo"],
            check=True,
        )
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE projects(
                  project_id INTEGER PRIMARY KEY, slug TEXT, archived INTEGER,
                  maintenance_status TEXT
                );
                CREATE TABLE codex_project_index(
                  project_id INTEGER, slug TEXT, legacy_status TEXT, maintenance_status TEXT,
                  project_status TEXT, archived INTEGER,
                  canonical_host TEXT, canonical_worktree TEXT,
                  runtime_host TEXT, runtime_path TEXT
                );
                CREATE TABLE repositories(
                  repository_id TEXT PRIMARY KEY,project_id INTEGER,
                  repository_kind TEXT,canonical INTEGER,host_id TEXT,
                  worktree_path TEXT,remote_url TEXT
                );
            """)
            projects = [
                (1, "maintained", "active", "maintained", "LOCAL", 0, str(self.local)),
                (2, "remote", "active", "maintained", "REMOTE_ONLY", 0, None),
                (3, "missing", "MISSING", "unknown", "MISSING", 0, None),
                (4, "retired", "retired_archived", "archived", "ARCHIVED", 1, str(self.archived_local)),
            ]
            conn.executemany(
                "INSERT INTO projects VALUES (?,?,?,?)",
                [(p_id, slug, archived, maintenance) for p_id, slug, _, maintenance, _, archived, _ in projects],
            )
            conn.executemany(
                "INSERT INTO codex_project_index VALUES (?,?,?,?,?,?,?,?,?,?)",
                [
                    (p_id, slug, legacy, maintenance, status, archived, None, path, None, None)
                    for p_id, slug, legacy, maintenance, status, archived, path in projects
                ],
            )
            conn.executemany(
                "INSERT INTO repositories VALUES (?,?,?,?,?,?,?)",
                [
                    ("R1", 1, "local_worktree", 1, "H1", str(self.local), "https://example.test/repo"),
                    ("R2", 2, "remote_repository", 1, "H2", None, "https://example.test/remote"),
                    ("R3", 3, "legacy", 1, "H1", None, None),
                    ("R4", 4, "local_worktree", 1, "H1", str(self.archived_local), None),
                ],
            )
            conn.commit()

    def invoke(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(megavault, "DB", self.db):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                exit_code = megavault.main(["project-scope", *args])
        return exit_code, output.getvalue(), errors.getvalue()

    def test_default_excludes_archived_and_does_not_infer_access(self):
        before = self.db.read_bytes()
        code, output, err = self.invoke()
        self.assertEqual((0, ""), (code, err))
        parsed = json.loads(output)
        self.assertEqual(
            {"projects_total": 4, "projects_selected": 2, "projects_archived_total": 1,
             "projects_maintained_total": 2, "projects_not_maintained_total": 0,
             "projects_maintenance_unknown_total": 1,
             "repositories_selected": 2, "local": 1, "remote_only": 1, "missing": 0, "archived": 0},
            parsed["counts"],
        )
        self.assertEqual(["R1", "R2"], [r["repository_id"] for r in parsed["repositories"]])
        self.assertTrue(all(r["local_git_verified"] is False for r in parsed["repositories"]))
        self.assertEqual(before, self.db.read_bytes())

    def test_repository_topology_groups_duplicate_remote_without_losing_rows(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executemany(
                "INSERT INTO repositories VALUES (?,?,?,?,?,?,?)",
                [
                    ("R1alias", 1, "remote_repository", 1, "H2", None,
                     "https://example.test/repo.git"),
                    ("R1legacy", 1, "legacy", 0, "H1", None, None),
                ],
            )
            conn.commit()
        before = self.db.read_bytes()
        code, output, err = self.invoke()
        self.assertEqual((0, ""), (code, err))
        data = json.loads(output)
        topology = data["repository_topology"]
        self.assertEqual(4, data["counts"]["repositories_selected"])
        self.assertEqual(2, topology["counts"]["distinct_registered_remotes"])
        self.assertEqual(1, topology["counts"]["projects_with_multiple_registrations"])
        self.assertEqual(0, topology["counts"]["projects_with_multiple_registered_remotes"])
        self.assertEqual(1, topology["counts"]["duplicate_remote_registration_rows"])
        self.assertEqual(1, topology["counts"]["historical_rows_without_remote"])
        self.assertEqual(0, topology["counts"]["projects_with_unresolved_repository_identity"])
        self.assertEqual([{
            "project_id": 1, "slug": "maintained",
            "classification": "one_registered_remote", "registered_rows": 3,
            "remote_groups": [{"remote": "https://example.test/repo",
                               "repository_ids": ["R1", "R1alias"]}],
            "historical_ids": ["R1legacy"], "unresolved_ids": [],
        }], topology["exceptions"])
        self.assertEqual(before, self.db.read_bytes())

    def test_repository_topology_marks_separate_remotes_as_exception(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(
                "INSERT INTO repositories VALUES (?,?,?,?,?,?,?)",
                ("R1other", 1, "remote_repository", 1, "H2", None,
                 "https://example.test/unrelated"),
            )
            conn.commit()
        code, output, err = self.invoke()
        self.assertEqual((0, ""), (code, err))
        topology = json.loads(output)["repository_topology"]
        self.assertEqual(1, topology["counts"]["projects_with_multiple_registered_remotes"])
        self.assertEqual("multiple_registered_remotes",
                         topology["exceptions"][0]["classification"])
        self.assertEqual(2, len(topology["exceptions"][0]["remote_groups"]))

    def test_repository_topology_detects_remote_shared_by_two_projects(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(
                "UPDATE repositories SET remote_url=? WHERE repository_id='R2'",
                ("https://example.test/repo.git",),
            )
            conn.commit()
        code, output, err = self.invoke()
        self.assertEqual((0, ""), (code, err))
        topology = json.loads(output)["repository_topology"]
        self.assertEqual(1, topology["counts"]["remotes_shared_across_projects"])
        self.assertEqual(
            [{"remote": "https://example.test/repo", "project_ids": [1, 2]}],
            topology["shared_remotes"],
        )

    def test_repository_topology_does_not_guess_unknown_remote(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(
                "INSERT INTO repositories VALUES (?,?,?,?,?,?,?)",
                ("R1unknown", 1, "local_worktree", 1, "H1", None, None),
            )
            conn.commit()
        code, output, err = self.invoke("--project-id", "1")
        self.assertEqual((0, ""), (code, err))
        topology = json.loads(output)["repository_topology"]
        self.assertEqual(1, topology["counts"]["projects_with_unresolved_repository_identity"])
        self.assertEqual("unverified", topology["exceptions"][0]["classification"])
        self.assertEqual(["R1unknown"], topology["exceptions"][0]["unresolved_ids"])

    def test_archive_exception_requires_reason(self):
        code, _, err = self.invoke("--include-archived")
        self.assertEqual(2, code)
        self.assertIn("requires a nonempty --reason", err)
        code, _, err = self.invoke("--project-id", "4")
        self.assertEqual(2, code)
        self.assertIn("archived", err)
        code, output, err = self.invoke(
            "--include-archived", "--reason", "security incident audit"
        )
        self.assertEqual((0, ""), (code, err))
        data = json.loads(output)
        self.assertEqual(4, data["counts"]["projects_selected"])
        self.assertEqual(1, data["counts"]["archived"])
        self.assertEqual("security incident audit", data["exception_reason"])

    def test_unknown_ids_and_conflicting_selectors_are_blocked(self):
        for args, message in (
            (("--project-id", "99"), "unknown project"),
            (("--repository-id", "absent"), "unknown repository"),
            (("--project-id", "1", "--repository-id", "R1"), "choose"),
        ):
            code, _, error = self.invoke(*args)
            self.assertEqual(2, code)
            self.assertIn(message, error)

    def test_modification_requires_explicit_repo_or_project(self):
        code, _, error = self.invoke("--operation", "modify")
        self.assertEqual(2, code)
        self.assertIn("requires explicit", error)

    def test_local_preflight_checks_live_git_root(self):
        code, output, err = self.invoke("--operation", "modify", "--repository-id", "R1")
        self.assertEqual((0, ""), (code, err))
        self.assertTrue(json.loads(output)["repositories"][0]["local_git_verified"])
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE repositories SET worktree_path=? WHERE repository_id='R1'",
                         (str(self.root),))
            conn.commit()
        code, _, err = self.invoke("--operation", "modify", "--repository-id", "R1")
        self.assertEqual(2, code)
        self.assertIn("local Git worktree or its origin unverified", err)

    def test_same_path_different_origin_is_blocked(self):
        subprocess.run(
            ["git", "-C", str(self.local), "remote", "set-url",
             "origin", "https://example.test/other"],
            check=True,
        )
        code, _, error = self.invoke("--operation", "modify", "--repository-id", "R1")
        self.assertEqual(2, code)
        self.assertIn("origin unverified", error)

    def test_remote_and_missing_repos_are_not_falsely_verified(self):
        for repo in ("R2", "R3"):
            code, _, err = self.invoke("--operation", "modify", "--repository-id", repo)
            self.assertEqual(2, code)
            self.assertIn("independent live access verification", err)

    def test_archived_mutation_requires_explicit_reason_and_actual_git(self):
        code, _, error = self.invoke("--operation", "modify", "--repository-id", "R4")
        self.assertEqual(2, code)
        self.assertIn("archived", error)
        code, out, err = self.invoke(
            "--operation", "modify", "--repository-id", "R4",
            "--include-archived", "--reason", "explicitly approved archived repair",
        )
        self.assertEqual((0, ""), (code, err))
        self.assertTrue(json.loads(out)["repositories"][0]["local_git_verified"])

    def test_project_scope_checks_all_its_repositories(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(
                "INSERT INTO repositories VALUES (?,?,?,?,?,?,?)",
                ("R1b", 1, "local_worktree", 0, "H1", str(self.root / "disconnected"), None),
            )
            conn.commit()
        code, _, err = self.invoke("--operation", "modify", "--project-id", "1")
        self.assertEqual(2, code)
        self.assertIn("R1b", err)
        code, out, err = self.invoke("--operation", "modify", "--repository-id", "R1")
        self.assertEqual((0, ""), (code, err))
        self.assertEqual(["R1"], [r["repository_id"] for r in json.loads(out)["repositories"]])

    def test_global_policy_rejects_removal_of_scope_gate(self):
        from ai.megavault_core import protocol_semantic_errors
        raw = (ROOT / "ai" / "META_INFRASTRUCTURE.md").read_text()
        marker = "scope_preflight=megavault.py_project-scope"
        self.assertIn(marker, raw)
        errors = protocol_semantic_errors(raw.replace(marker, "", 1))
        self.assertIn(
            "protocol_semantic_missing:cross_project_scope:" + marker, errors,
        )

    def test_inconsistent_index_fails_closed(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE codex_project_index SET archived=0 WHERE project_id=4")
            conn.commit()
        code, _, err = self.invoke()
        self.assertEqual(2, code)
        self.assertIn("archived flag and project index disagree", err)


if __name__ == "__main__":
    unittest.main()
