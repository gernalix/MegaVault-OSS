"""Isolated unit/CLI integration tests; no operational database is required.

Run: PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
or:  PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider

The frozen seed is migrated only in a temporary tracked-code checkout. Each
case starts from that migrated seed; project IDs/counts describe fixture data,
not the current Fedora inventory. CLI integration here also uses that checkout.
Live integration is an explicit separate operation. A runtime read-only smoke
check uses `python3 megavault.py validate --preserve-untracked` in the canonical
checkout; never run `migrate` or copy a fixture over its database for a smoke test.
"""

import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from ai import megavault_core  # noqa: E402
from ai.project_scope import build_scope  # noqa: E402
from ai import strict_tag_wrapper  # noqa: E402
import megavault  # noqa: E402

PROTOCOL = ROOT / "ai" / "META_INFRASTRUCTURE.md"
PROJECT_BOOTSTRAP = ROOT / "ai" / "PROJECT_POLICY.md"


from tools.synthetic_registry import build as build_fixture


def copy_test_repository(source_root, target_root):
    """Build an isolated CLI checkout from tracked code and a generated test database."""
    tracked = subprocess.check_output(
        ["git", "-C", str(source_root), "ls-files", "-z"], text=True,
    ).split("\0")
    tracked = [name for name in tracked if name]
    for name in tracked:
        source = source_root / name
        target = target_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    subprocess.run(["git", "init", "-q", str(target_root)], check=True)
    subprocess.run(["git", "-C", str(target_root), "add", "--", *tracked], check=True)
    db = target_root / "megavault.sqlite"
    build_fixture(db)
    return db


class MegaVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Copy only tracked inputs: never follow the checkout's runtime DB link
        # or include Fedora's reports/secrets/cache directories.
        cls.workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.root = Path(cls.workspace.name)
        cls.db = copy_test_repository(ROOT, cls.root)
        result = subprocess.run(
            [sys.executable, str(cls.root / "megavault.py"), "migrate"],
            cwd=cls.root, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True,
        )
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        cls.seed = cls.db.read_bytes()

    def setUp(self):
        self.db.write_bytes(self.seed)
        for module in (megavault_core, megavault, strict_tag_wrapper):
            for name, value in (("ROOT", self.root), ("DB", self.db),
                                ("PROTOCOL", self.root / "ai/META_INFRASTRUCTURE.md")):
                patch = mock.patch.object(module, name, value)
                patch.start()
                self.addCleanup(patch.stop)

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(self.root / "megavault.py"), *args],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_fixture_ignores_runtime_symlink_and_extra_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime.sqlite"
            runtime.write_bytes(b"runtime sentinel: must not be read as a fixture")
            self.db.unlink()
            self.db.symlink_to(runtime)
            self.addCleanup(self.db.unlink)
            for name in ("reports", "secrets", "__pycache__"):
                extra = self.root / name
                extra.mkdir()
                (extra / "keep.txt").write_text("preserve")
                self.addCleanup(shutil.rmtree, extra)
            isolated = root / "isolated"
            isolated.mkdir()
            fixture = copy_test_repository(self.root, isolated)
            self.assertFalse(fixture.is_symlink())
            self.assertEqual(fixture.read_bytes(),
                             build_fixture(root / "expected.sqlite").read_bytes())
            with self.assertRaises(FileExistsError):
                build_fixture(fixture)
            with closing(sqlite3.connect(fixture)) as generated:
                for table in ("events", "secret_refs", "capsule_registry", "database_inventory",
                              "knowledge_notes", "periodic_service_evidence", "kuma_monitors"):
                    self.assertEqual(generated.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
            self.assertEqual(runtime.read_bytes(),
                             b"runtime sentinel: must not be read as a fixture")
            for name in ("reports", "secrets", "__pycache__"):
                self.assertFalse((isolated / name).exists())
                self.assertEqual((self.root / name / "keep.txt").read_text(), "preserve")

    def test_explicit_validation_preserves_untracked_root(self):
        import contextlib
        import io
        tracked = megavault_core.git_tracked()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in self.root.iterdir():
                if path.name != ".git":
                    (root / path.name).symlink_to(path, target_is_directory=path.is_dir())
            for name in ("reports", "secrets", "__pycache__"):
                (root / name).mkdir()
                (root / name / "keep.txt").write_text("preserve")
            with (mock.patch.object(megavault_core, "ROOT", root),
                  mock.patch.object(megavault_core, "git_tracked", return_value=tracked),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(megavault_core.validate(), 1)
                self.assertEqual(megavault_core.validate(preserve_untracked=True), 0)
            for name in ("reports", "secrets", "__pycache__"):
                self.assertEqual((root / name / "keep.txt").read_text(), "preserve")

    def test_validate_passes(self):
        result = self.run_tool("validate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VALIDATE=PASS", result.stdout)

    def test_project_alias_resolves_from_database(self):
        result = self.run_tool("project", "places-app")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("project_id=", result.stdout)
        self.assertIn("slug=places", result.stdout)

    def test_project_id_is_integer_not_prefixed_text(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        value, storage_type = conn.execute(
            "select project_id, typeof(project_id) from projects where slug='places'"
        ).fetchone()
        self.assertIsInstance(value, int)
        self.assertEqual(storage_type, "integer")

    def test_protocol_semantic_guard_detects_critical_removal(self):
        text = PROTOCOL.read_text(encoding="utf-8")
        marker = "4. **Dati, privacy e consenso.**"
        self.assertIn(marker, text)
        broken = text.replace(marker, "", 1)
        errors = megavault.protocol_semantic_errors(broken)
        self.assertIn(
            "protocol_semantic_missing:minimal_mv22_contract:" + marker, errors
        )

    def test_demoapp_routes_to_single_global_contract(self):
        text = PROJECT_BOOTSTRAP.read_text(encoding="utf-8")
        self.assertIn("SOURCE=project_specific_bootstrap", text)
        self.assertIn("GLOBAL_FALLBACK=ai/META_INFRASTRUCTURE.md+ai/MEGAVAULT_PROTOCOL.md;latest_remote_relevant_sections_only", text)
        self.assertIn("no_Pn|Batch|master|prompt_transfer", text)
        self.assertIn("retired_runtime=C2|C3_frozen_archives", text)
        self.assertIn("capsules=non_obbligatorie", text)
        self.assertIn("version_goal=un_solo_incremento_NV", text)

    def test_policy_consistency_accepts_current_documents(self):
        self.assertEqual([], megavault_core.policy_consistency_errors())

    def test_policy_consistency_rejects_pinned_global_version(self):
        original = PROJECT_BOOTSTRAP.read_text(encoding="utf-8")
        broken = original.replace(
            "GLOBAL_FALLBACK=ai/META_INFRASTRUCTURE.md+"
            "ai/MEGAVAULT_PROTOCOL.md;latest_remote_relevant_sections_only",
            "GLOBAL_FALLBACK=MEGAVAULT_PROTOCOL@54+GLOBAL_INDEX@17",
            1,
        )
        errors = megavault_core.policy_consistency_errors(ph_raw=broken)
        self.assertIn("policy_consistency:PROJECT_pinned_global_version", errors)

    def test_policy_consistency_rejects_duplicate_PROJECT_rule(self):
        original = PROJECT_BOOTSTRAP.read_text(encoding="utf-8")
        broken = original.replace(
            "device_PASS=requires_live_device_evidence",
            "device_PASS=requires_live_device_evidence\n"
            "device_PASS=duplicate_rule",
            1,
        )
        errors = megavault_core.policy_consistency_errors(ph_raw=broken)
        self.assertIn(
            "policy_consistency:PROJECT_duplicate_key:PROJECT_ANDROID:device_PASS",
            errors,
        )

    def test_policy_consistency_rejects_retired_active_authority(self):
        original = PROTOCOL.read_text(encoding="utf-8")
        broken = original + "\nauthority_lifecycle=C3\n"
        errors = megavault_core.policy_consistency_errors(shared_raw=broken)
        self.assertIn(
            "policy_consistency:GLOBAL_retired_active:authority_lifecycle=C3",
            errors,
        )

    def test_policy_consistency_rejects_global_project_messages(self):
        specialist = (ROOT / "ai" / "MEGAVAULT_PROTOCOL.md").read_text()
        errors = megavault_core.policy_consistency_errors(
            specialist_raw=specialist + "\nSend Installazione demo completata after every install.\n"
        )
        self.assertIn("policy_consistency:GLOBAL_PROJECT_install_message", errors)

    def prompt_id_temp_db(self, tmp):
        tmp_db = Path(tmp) / "megavault-prompt-id.sqlite"
        source = sqlite3.connect(self.db)
        self.addCleanup(source.close)
        copy = sqlite3.connect(tmp_db)
        self.addCleanup(copy.close)
        source.backup(copy)
        copy.close()
        source.close()
        conn = sqlite3.connect(tmp_db)
        self.addCleanup(conn.close)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DROP TABLE IF EXISTS prompt_id_events")
        conn.execute("DROP TABLE IF EXISTS prompt_id_allocation_requests")
        conn.execute("DROP TABLE IF EXISTS prompt_id_registry")
        conn.execute("PRAGMA foreign_keys=ON")
        megavault.ensure_prompt_id_schema(conn)
        conn.commit()
        conn.close()
        return tmp_db

    def test_prompt_id_schema_migration_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = self.prompt_id_temp_db(tmp)
            conn = sqlite3.connect(tmp_db)
            self.addCleanup(conn.close)
            conn.execute("PRAGMA foreign_keys=ON")
            self.assertFalse(megavault.ensure_prompt_id_schema(conn))
            self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())
            trigger_count = conn.execute(
                "select count(*) from sqlite_master where type='trigger' and name like 'prompt_id_%'"
            ).fetchone()[0]
            self.assertEqual(10, trigger_count)
            self.assertEqual(
                1,
                conn.execute(
                    "select count(*) from sqlite_master where type='table' and name='prompt_id_allocation_requests'"
                ).fetchone()[0],
            )

    def test_secret_scan_has_zero_hits(self):
        self.assertEqual([], megavault.secret_scan_errors(megavault.git_tracked()))

    def test_tracked_markdown_allowlist_accepts_authoritative_docs(self):
        tracked_md = {
            "README.md",
            "ai/MEGAVAULT_PROTOCOL.md",
            "ai/PN_PROTOCOL.md",
            "ai/GLOBAL_INDEX.md",
            "ai/PROJECT_POLICY.md",
            "ai/PRIVATE_STORAGE.md",
        }
        extra_md = sorted(tracked_md - megavault.ALLOWED_TRACKED_MARKDOWN)
        self.assertEqual([], extra_md)

    def test_tracked_markdown_allowlist_rejects_unrelated_markdown(self):
        tracked_md = {
            "ai/MEGAVAULT_PROTOCOL.md",
            "ai/GLOBAL_INDEX.md",
            "ai/PROJECT_POLICY.md",
            "ai/unrelated.md",
        }
        extra_md = sorted(tracked_md - megavault.ALLOWED_TRACKED_MARKDOWN)
        self.assertEqual(["ai/unrelated.md"], extra_md)

    def test_sqlite_integrity_and_foreign_keys_pass(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        conn.execute("PRAGMA foreign_keys=ON")
        self.assertEqual("ok", conn.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())

    def test_codex_project_index_has_one_row_per_project(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        project_count = conn.execute("select count(*) from projects").fetchone()[0]
        index_count = conn.execute("select count(*) from codex_project_index").fetchone()[0]
        self.assertEqual(project_count, index_count)
        duplicates = conn.execute(
            """
            select project_id
            from codex_project_index
            group by project_id
            having count(*) <> 1
            """
        ).fetchall()
        self.assertEqual([], duplicates)

    def test_no_ambiguous_canonical_worktree(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        ambiguous = conn.execute(
            """
            select project_id
            from repositories
            where repository_kind='local_worktree' and canonical=1
            group by project_id
            having count(*) > 1
            """
        ).fetchall()
        self.assertEqual([], ambiguous)

    def test_codex_index_resolves_local_project(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        row = conn.execute(
            """
            select project_status, canonical_host, canonical_worktree,
                   repository_kind, canonical_branch, remote_url
            from codex_project_index
            where project_id=23
            """
        ).fetchone()
        self.assertEqual(
            (
                "LOCAL",
                "fedora",
                "/fixture/MegaVault",
                "local_worktree",
                "master",
                "https://github.com/demo-org/MegaVault",
            ),
            row,
        )

    def test_codex_index_resolves_remote_deploy(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        row = conn.execute(
            """
            select project_status, runtime_host, runtime_path
            from codex_project_index
            where project_id=42
            """
        ).fetchone()
        self.assertEqual(
            ("LOCAL", "demo-host", "/srv/example/bots/example_inbox"),
            row,
        )

    def test_codex_index_classifies_archived_and_legacy_missing(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        archived = conn.execute(
            "select project_status, repository_kind from codex_project_index where project_id=2"
        ).fetchone()
        missing = conn.execute(
            "select project_status, canonical_worktree from codex_project_index where project_id=5"
        ).fetchone()
        self.assertEqual(("ARCHIVED", "legacy"), archived)
        self.assertEqual(("MISSING", None), missing)

    def test_codex_index_uses_deterministic_project_statuses(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        statuses = {
            row[0]
            for row in conn.execute("select distinct project_status from codex_project_index")
        }
        self.assertLessEqual(statuses, {"LOCAL", "REMOTE_ONLY", "MISSING", "ARCHIVED"})
        generic = conn.execute(
            """
            select project_id
            from codex_project_index
            where project_status not in ('LOCAL', 'REMOTE_ONLY', 'MISSING', 'ARCHIVED')
            """
        ).fetchall()
        self.assertEqual([], generic)

    def test_codex_index_resolves_remote_only_projects(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        rows = conn.execute(
            """
            select project_id, project_status, canonical_host, canonical_worktree,
                   runtime_host, runtime_path, canonical_branch
            from codex_project_index
            where project_id in (31, 33, 44, 45)
            order by project_id
            """
        ).fetchall()
        self.assertEqual(
            [
                (
                    31,
                    "REMOTE_ONLY",
                    "demo-host",
                    None,
                    "demo-host",
                    "/fixture/web/config+/fixture/tunnel/config+/fixture/services/health",
                    None,
                ),
                (
                    33,
                    "REMOTE_ONLY",
                    "demo-host",
                    None,
                    "demo-host",
                    "/srv/example/bots/example_listener",
                    "main",
                ),
                (
                    44,
                    "REMOTE_ONLY",
                    "example-desktop",
                    None,
                    "example-desktop",
                    r"C:\Fixture\windows\system_logger",
                    None,
                ),
                (
                    45,
                    "REMOTE_ONLY",
                    "example-desktop",
                    None,
                    "example-desktop",
                    r"C:\Fixture\windows\maintenance",
                    None,
                ),
            ],
            rows,
        )

    def test_codex_retrieval_views_are_compact_and_status_scoped(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        expected = {
            "codex_work_queue": conn.execute(
                "select count(*) from codex_project_index where maintenance_status='maintained' and project_status in ('LOCAL', 'REMOTE_ONLY')"
            ).fetchone()[0],
            "codex_remote_projects": conn.execute(
                "select count(*) from codex_project_index where maintenance_status='maintained' and project_status='REMOTE_ONLY'"
            ).fetchone()[0],
            "codex_missing_projects": conn.execute(
                "select count(*) from codex_project_index where project_status='MISSING'"
            ).fetchone()[0],
            "codex_archived_projects": conn.execute(
                "select count(*) from codex_project_index where project_status='ARCHIVED'"
            ).fetchone()[0],
        }
        for view_name, count in expected.items():
            actual = conn.execute(f"select count(*) from {view_name}").fetchone()[0]
            self.assertEqual(count, actual, view_name)

        work_statuses = {
            row[0] for row in conn.execute("select distinct project_status from codex_work_queue")
        }
        self.assertEqual({"LOCAL"}, work_statuses)
        self.assertEqual(
            {"maintained"},
            {row[0] for row in conn.execute("select distinct maintenance_status from codex_work_queue")},
        )
        work_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(codex_work_queue)")
        ]
        self.assertEqual(
            [
                "project_id",
                "slug",
                "legacy_status",
                "maintenance_status",
                "project_status",
                "canonical_host",
                "canonical_worktree",
                "runtime_host",
                "runtime_path",
                "canonical_branch",
                "remote_url",
            ],
            work_columns,
        )

    def test_codex_project_context_schema_is_scoped_and_populated(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        component_counts = dict(
            conn.execute(
                """
                select project_id, count(*)
                from project_components
                group by project_id
                order by project_id
                """
            ).fetchall()
        )
        operation_counts = dict(
            conn.execute(
                """
                select project_id, count(*)
                from project_operations
                group by project_id
                order by project_id
                """
            ).fetchall()
        )
        self.assertEqual({8: 4, 23: 3, 49: 4}, component_counts)
        self.assertEqual({8: 4, 23: 4, 49: 3}, operation_counts)
        self.assertEqual(
            [],
            conn.execute(
                """
                select project_id from project_components where project_id not in (8, 23, 49)
                union
                select project_id from project_operations where project_id not in (8, 23, 49)
                """
            ).fetchall(),
        )

    def test_components_accept_registered_projects_without_changing_records(self):
        with closing(sqlite3.connect(self.db)) as conn:
            # The three defaults are required examples, not the whole registry.
            for archived in (0, 1):
                project_id = conn.execute(
                    "select project_id from projects where archived=? "
                    "and project_id not in (8, 23, 49) order by project_id limit 1",
                    (archived,),
                ).fetchone()[0]
                conn.execute(
                    "insert into project_components(project_id,component,type,path,purpose) "
                    "values (?, 'sample', 'source', 'src', 'fixture')", (project_id,),
                )
            conn.commit()
            before = conn.execute("select * from project_components order by component_id").fetchall()
            conn.execute("pragma query_only=ON")
            self.assertEqual([], megavault_core.schema_errors(conn))
            result = self.run_tool("validate", "--preserve-untracked")
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            self.assertEqual(
                before, conn.execute("select * from project_components order by component_id").fetchall()
            )

    def test_components_reject_unregistered_and_incomplete_rows(self):
        with closing(sqlite3.connect(self.db)) as conn:
            # A damaged/imported database can contain dangling keys even when
            # application writers normally enforce foreign keys.
            conn.execute("pragma foreign_keys=OFF")
            absent = conn.execute("select max(project_id)+1 from projects").fetchone()[0]
            valid = [23, "example", "source", "src", "fixture-only"]
            for field, value in [(0, absent), (0, -1), (1, " "), (2, ""), (3, "\t"), (4, b"binary")]:
                with self.subTest(field=field):
                    row = valid.copy()
                    row[field] = value
                    conn.execute(
                        "insert into project_components(project_id,component,type,path,purpose) "
                        "values (?, ?, ?, ?, ?)", row,
                    )
                    errors = megavault_core.schema_errors(conn)
                    conn.rollback()
                    self.assertTrue(any("project_components invalid" in s for s in errors), errors)
                    self.assertNotIn("fixture-only", str(errors))

    def test_component_defaults_uniqueness_and_inventory_boundary_remain_required(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("delete from project_components where project_id=8")
            self.assertIn("project_components missing project_id=8", megavault_core.schema_errors(conn))
            conn.rollback()
            sql = ("insert into project_components(project_id,component,type,path,purpose) "
                   "values (23, 'extra', 'SQLite database', 'sample.db', 'test')")
            conn.execute(sql)
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(sql)
            self.assertTrue(any(
                "database rows remain in project_components" in e
                for e in megavault_core.schema_errors(conn)
            ))

    def test_codex_project_context_view_combines_routing_components_and_operations(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        row = conn.execute(
            """
            select slug, canonical_worktree, components, operations
            from codex_project_context
            where project_id=49
            """
        ).fetchone()
        self.assertEqual("demoapp", row[0])
        self.assertEqual("/fixture/projects/DemoApp", row[1])
        self.assertIn("core_database_module:gradle_module:", row[2])
        self.assertIn("feature_modules:gradle_modules:", row[2])
        self.assertIn("assemble_debug:medium:fedora:", row[3])
        self.assertIn("./gradlew assembleDebug --no-configuration-cache", row[3])

    def test_codex_project_context_cli_returns_one_compact_row(self):
        result = self.run_tool("codex-project-context", "23")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.strip().splitlines()
        self.assertEqual(1, len(lines))
        self.assertTrue(lines[0].startswith("project_id=23;slug=megavault;"))
        self.assertIn("components=", lines[0])
        self.assertIn("operations=", lines[0])
        self.assertIn("project_context:low:fedora:/fixture/MegaVault:", lines[0])

    def test_project_retrieval_cli_commands(self):
        work_queue = self.run_tool("project-work-queue")
        self.assertEqual(work_queue.returncode, 0, work_queue.stderr)
        work_lines = work_queue.stdout.strip().splitlines()
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        expected_counts = {
            "work": conn.execute("select count(*) from codex_work_queue").fetchone()[0],
            "remote": conn.execute("select count(*) from codex_remote_projects").fetchone()[0],
            "missing": conn.execute("select count(*) from codex_missing_projects").fetchone()[0],
            "archived": conn.execute("select count(*) from codex_archived_projects").fetchone()[0],
        }
        conn.close()
        self.assertEqual(expected_counts["work"], len(work_lines))
        self.assertTrue(work_lines[0].startswith("project_id=1;slug=demo-lib;"))
        self.assertIn("project_status=LOCAL", work_lines[0])
        self.assertNotIn("project_status=MISSING", work_queue.stdout)
        self.assertNotIn("project_status=ARCHIVED", work_queue.stdout)

        remote = self.run_tool("project-remote")
        self.assertEqual(remote.returncode, 0, remote.stderr)
        remote_lines = remote.stdout.strip().splitlines()
        self.assertEqual(expected_counts["remote"], len(remote_lines))
        self.assertTrue(all("project_status=REMOTE_ONLY" in line for line in remote_lines))

        missing = self.run_tool("project-missing")
        self.assertEqual(missing.returncode, 0, missing.stderr)
        missing_lines = missing.stdout.strip().splitlines()
        self.assertEqual(expected_counts["missing"], len(missing_lines))
        self.assertEqual(
            "project_id=5;slug=demo-converter;project_status=MISSING",
            missing_lines[0],
        )

        archived = self.run_tool("project-archived")
        self.assertEqual(archived.returncode, 0, archived.stderr)
        archived_lines = archived.stdout.strip().splitlines()
        self.assertEqual(expected_counts["archived"], len(archived_lines))
        self.assertEqual("project_id=2;slug=android;project_status=ARCHIVED", archived_lines[0])

    def test_project_path_cli(self):
        resolved = self.run_tool("project-path", "23")
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual("/fixture/MegaVault", resolved.stdout.strip())

        missing = self.run_tool("project-path", "5")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("PROJECT_PATH=ABSENT", missing.stderr)

        remote = self.run_tool("project-path", "31")
        self.assertNotEqual(remote.returncode, 0)
        self.assertIn("PROJECT_PATH=ABSENT", remote.stderr)

    def test_project_path_status_cli(self):
        local = self.run_tool("project-path", "--status", "23")
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertEqual("LOCAL", local.stdout.strip())

        remote = self.run_tool("project-path", "--status", "31")
        self.assertEqual(remote.returncode, 0, remote.stderr)
        self.assertEqual("REMOTE_ONLY", remote.stdout.strip())

        missing = self.run_tool("project-path", "--status", "5")
        self.assertEqual(missing.returncode, 0, missing.stderr)
        self.assertEqual("MISSING", missing.stdout.strip())

        absent = self.run_tool("project-path", "--status", "99999")
        self.assertNotEqual(absent.returncode, 0)
        self.assertEqual("ABSENT", absent.stdout.strip())

    def test_register_github_repo_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "megavault.sqlite"
            tmp_db.write_bytes(self.db.read_bytes())
            worktree = Path(tmp) / "projects" / "example-new-repo"
            args = [
                "register-github-repo",
                "--owner",
                "demo-org",
                "--name",
                "example-new-repo",
                "--remote-url",
                "https://github.com/demo-org/example-new-repo",
                "--default-branch",
                "main",
                "--worktree",
                str(worktree),
            ]
            with (
                mock.patch.object(megavault, "DB", tmp_db),
                mock.patch.object(megavault_core, "DB", tmp_db),
                mock.patch.object(strict_tag_wrapper, "DB", tmp_db),
            ):
                first = megavault.main(args)
                second = megavault.main(args)
            conn = sqlite3.connect(tmp_db)
            self.addCleanup(conn.close)
            project_count = conn.execute("select count(*) from projects where slug='example-new-repo'").fetchone()[0]
            repo_count = conn.execute(
                "select count(*) from repositories where remote_url='https://github.com/demo-org/example-new-repo'"
            ).fetchone()[0]
            self.assertEqual(first, 0)
            self.assertEqual(second, 0)
            self.assertEqual(project_count, 1)
            self.assertEqual(repo_count, 1)
            self.assertIn("example-new-repo", {p["slug"] for p in build_scope(tmp_db)["projects"]})
            self.assertIsNone(conn.execute("SELECT 1 FROM sqlite_master WHERE name='permanent_ids'").fetchone())

    def test_register_local_repo_is_idempotent_without_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "megavault.sqlite"
            tmp_db.write_bytes(self.db.read_bytes())
            worktree = Path(tmp) / "projects" / "local-only"
            subprocess.run(["git", "init", "-q", str(worktree)], check=True)
            args = ["register-local-repo", "--worktree", str(worktree)]
            with (
                mock.patch.object(megavault, "DB", tmp_db),
                mock.patch.object(megavault_core, "DB", tmp_db),
                mock.patch.object(strict_tag_wrapper, "DB", tmp_db),
            ):
                first = megavault.main(args)
                second = megavault.main(args)
            conn = sqlite3.connect(tmp_db)
            self.addCleanup(conn.close)
            self.assertEqual(first, 0)
            self.assertEqual(second, 0)
            self.assertEqual(1, conn.execute("select count(*) from projects where slug='local-only'").fetchone()[0])
            self.assertEqual(1, conn.execute("select count(*) from repositories where worktree_path=?", (str(worktree.resolve()),)).fetchone()[0])
            self.assertIsNone(conn.execute("select remote_url from repositories where worktree_path=?", (str(worktree.resolve()),)).fetchone()[0])
            self.assertIn("local-only", {p["slug"] for p in build_scope(tmp_db)["projects"]})

    def test_explicit_first_source_preserves_project_and_requires_verified_identity(self):
        slug = "existing-tools"
        project = 10011
        origin = "https://github.com/demo-org/" + slug
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute(
                """insert into projects(project_id,slug,name,status,maintenance_status,archived,created_source)
                   values(?,?,?,'active','maintained',0,'manual')""", (project, slug, slug))
            conn.execute("insert into project_aliases(alias,project_id) values(?,?)", (slug, project))
            counts = tuple(conn.execute("select count(*) from " + t).fetchone()[0]
                           for t in ("projects", "project_aliases", "repositories", "git_version_events"))
        sources = tempfile.TemporaryDirectory()
        self.addCleanup(sources.cleanup)
        repo = Path(sources.name) / slug

        def git(*argv):
            return subprocess.check_output(["git", "-C", str(repo), *argv], text=True).strip()

        repo.mkdir()
        git("init", "-q", "-b", "main")
        git("-c", "user.name=Test", "-c", "user.email=fixture@example.invalid",
            "commit", "-q", "--allow-empty", "-m", "source")
        git("remote", "add", "origin", origin + ".git")
        head = git("rev-parse", "HEAD")
        local = ["register-local-repo", "--worktree", str(repo)]
        explicit = local + ["--link-project", str(project)]
        github = ["register-github-repo", "--owner", "demo-org", "--name", slug,
                  "--remote-url", origin, "--default-branch", "main", "--worktree", str(repo)]
        real = megavault_core.git_value
        tip = head

        def read(path, *args):
            if args == ("ls-remote", "--symref", "origin", "HEAD"):
                return f"ref: refs/heads/main\tHEAD\n{tip}\tHEAD" if tip else None
            self.assertNotIn("ls-remote", args)
            return real(path, *args)

        with (mock.patch.object(megavault_core.platform, "freedesktop_os_release", return_value={"ID": "fedora"}),
              mock.patch.object(megavault_core, "git_value", side_effect=read)):
            self.assertNotEqual(megavault.main(local), 0)
            self.assertNotEqual(megavault.main(github), 0)
            self.assertNotEqual(megavault.main(local + ["--link-project", "31"]), 0)
            self.assertNotEqual(megavault.main(explicit + ["--bind-local-host"]), 0)
            self.assertNotEqual(megavault.main(explicit + ["--link-runtime-project", "31"]), 0)
            git("remote", "set-url", "origin", "https://github.com/foreign/" + slug)
            self.assertNotEqual(megavault.main(explicit), 0)
            git("remote", "set-url", "origin", origin)
            for tip in (None, "f" * 40):
                self.assertNotEqual(megavault.main(explicit), 0)
            tip = head
            git("switch", "-qc", "other")
            self.assertNotEqual(megavault.main(explicit), 0)
            git("switch", "-q", "main")
            with closing(sqlite3.connect(self.db)) as conn, conn:
                conn.execute("insert into project_aliases(alias,project_id) values(?,31)", ("demo-org/" + slug,))
            self.assertNotEqual(megavault.main(explicit), 0)
            with closing(sqlite3.connect(self.db)) as conn, conn:
                conn.execute("delete from project_aliases where alias=? and project_id=31", ("demo-org/" + slug,))
            with closing(sqlite3.connect(self.db)) as conn, conn:
                conn.execute("update projects set maintenance_status='not_maintained' where project_id=?", (project,))
            self.assertNotEqual(megavault.main(explicit), 0)
            with closing(sqlite3.connect(self.db)) as conn, conn:
                self.assertFalse(conn.execute("select 1 from repositories where project_id=?", (project,)).fetchall())
                conn.execute("update projects set maintenance_status='maintained' where project_id=?", (project,))
            self.assertEqual(megavault.main(explicit), 0)
            self.assertEqual(megavault.main(explicit), 0)
            self.assertEqual(megavault.main(github), 0)
            self.assertEqual(megavault.main(local), 0)
            git("remote", "set-url", "origin", "https://github.com/foreign/" + slug)
            self.assertNotEqual(megavault.main(explicit), 0)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual([(str(repo), origin, "main", "H0001", "local_worktree", 1)],
                             conn.execute("""select worktree_path,remote_url,branch,host_id,repository_kind,canonical
                                               from repositories where project_id=?""", (project,)).fetchall())
            self.assertEqual((counts[0], counts[1], counts[2] + 1, counts[3]),
                             tuple(conn.execute("select count(*) from " + t).fetchone()[0]
                                   for t in ("projects", "project_aliases", "repositories", "git_version_events")))

    def test_registered_exact_local_repo_enriches_only_verified_missing_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.sqlite"
            db.write_bytes(self.db.read_bytes())
            repo = Path(tmp) / "new-local"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            args = ["register-local-repo", "--worktree", str(repo)]
            with mock.patch.object(megavault_core, "DB", db), mock.patch.object(megavault, "DB", db):
                self.assertEqual(megavault.main(args), 0)
                subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/test/new-local.git"], check=True)
                original = megavault_core.git_value
                def values(path, *command):
                    if command == ("ls-remote", "--symref", "origin", "HEAD"):
                        return "ref: refs/heads/main\tHEAD\n" + 'a'*40 + "\tHEAD"
                    return original(path, *command)
                def unavailable(path, *command):
                    return None if command == ("ls-remote", "--symref", "origin", "HEAD") else original(path, *command)
                with mock.patch.object(megavault_core, "git_value", side_effect=unavailable):
                    self.assertNotEqual(megavault.main(args), 0)
                with sqlite3.connect(db) as c:
                    self.assertIsNone(c.execute("select remote_url from repositories where worktree_path=?", (str(repo),)).fetchone()[0])
                with mock.patch.object(megavault_core, "git_value", side_effect=values):
                    self.assertEqual(megavault.main(args), 0)
                with sqlite3.connect(db) as c:
                    value = c.execute("select remote_url from repositories where worktree_path=?", (str(repo),)).fetchone()[0]
                    self.assertEqual(value, "https://github.com/test/new-local")
                # An established value is immutable through this enrichment path.
                subprocess.run(["git", "-C", str(repo), "remote", "set-url", "origin", "https://github.com/test/different.git"], check=True)
                self.assertEqual(megavault.main(args), 0)
                with sqlite3.connect(db) as c:
                    self.assertEqual(c.execute("select remote_url from repositories where worktree_path=?", (str(repo),)).fetchone()[0], value)

    def test_runtime_source_link_is_explicit_verified_idempotent_and_preserves_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.sqlite"
            db.write_bytes(self.db.read_bytes())
            repo = Path(tmp) / "example-health"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/demo-org/example-health.git"], check=True)
            with sqlite3.connect(db) as c:
                c.execute("update repositories set remote_url=null,branch=null where project_id=31")
                c.execute("update projects set status='REMOTE_ONLY',maintenance_status='unknown' where project_id=31")
                before = c.execute("select repository_id,location,kind,host_id,runtime_path,worktree_path from repositories where project_id=31").fetchall()
                counts = [c.execute(f"select count(*) from {t}").fetchone()[0] for t in ("projects", "repositories", "git_version_events")]
            base = ["register-local-repo", "--worktree", str(repo)]
            explicit = base + ["--link-runtime-project", "31"]
            original = megavault_core.git_value
            def values(path, *command):
                if command == ("ls-remote", "--symref", "origin", "HEAD"):
                    return "ref: refs/heads/main\tHEAD\n" + 'a'*40 + "\tHEAD"
                return original(path, *command)
            with mock.patch.object(megavault, "DB", db), mock.patch.object(megavault_core, "DB", db):
                self.assertEqual(megavault.main(base), 0)
                with sqlite3.connect(db) as c:
                    self.assertIsNone(c.execute("select remote_url from repositories where project_id=31").fetchone()[0])
                with mock.patch.object(megavault_core, "git_value", side_effect=lambda path, *cmd: None if cmd == ("ls-remote", "--symref", "origin", "HEAD") else original(path, *cmd)):
                    self.assertNotEqual(megavault.main(explicit), 0)
                with mock.patch.object(megavault_core, "git_value", side_effect=values):
                    self.assertEqual(megavault.main(explicit), 0)
                    self.assertEqual(megavault.main(explicit), 0)
                subprocess.run(["git", "-C", str(repo), "remote", "set-url", "origin", "https://github.com/different/example-health.git"], check=True)
                self.assertNotEqual(megavault.main(explicit), 0)
            with sqlite3.connect(db) as c:
                self.assertEqual(before, c.execute("select repository_id,location,kind,host_id,runtime_path,worktree_path from repositories where project_id=31 and repository_kind<>'local_worktree'").fetchall())
                after_counts = [c.execute(f"select count(*) from {t}").fetchone()[0] for t in ("projects", "repositories", "git_version_events")]
                self.assertEqual([counts[0], counts[1] + 1, counts[2]], after_counts)
                self.assertIn(31, {p["project_id"] for p in build_scope(db)["projects"]})
                self.assertEqual(("https://github.com/demo-org/example-health", "main"), c.execute("select remote_url,branch from repositories where project_id=31 and repository_kind<>'local_worktree'").fetchone())
                self.assertEqual(("H0001", str(repo)), c.execute("select host_id,worktree_path from repositories where project_id=31 and repository_kind='local_worktree'").fetchone())

    def test_runtime_source_link_rejects_wrong_identity_or_multiple_canonical_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.sqlite"
            db.write_bytes(self.db.read_bytes())
            repo = Path(tmp) / "example-health"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/demo-org/example-health.git"], check=True)
            with sqlite3.connect(db) as c:
                c.execute("update repositories set remote_url=null where project_id=31")
            base = ["register-local-repo", "--worktree", str(repo), "--link-runtime-project"]
            with mock.patch.object(megavault, "DB", db), mock.patch.object(megavault_core, "DB", db):
                self.assertNotEqual(megavault.main(base + ["33"]), 0)
                with sqlite3.connect(db) as c:
                    c.execute("insert into repositories(repository_id,project_id,location,kind,canonical,repository_kind,runtime_path) values('RTEST',31,'remote:test','remote',1,'runtime','/opt/test')")
                self.assertNotEqual(megavault.main(base + ["31"]), 0)
            with sqlite3.connect(db) as c:
                self.assertEqual(0, c.execute("select count(*) from repositories where project_id=31 and remote_url is not null").fetchone()[0])

    def test_runtime_source_link_adds_distinct_h0001_source_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.sqlite"
            db.write_bytes(self.db.read_bytes())
            repo = Path(tmp) / "example-importer"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/demo-org/example-importer.git"], check=True)
            with closing(sqlite3.connect(db)) as c, c:
                c.execute("update projects set maintenance_status='not_maintained' where project_id=94")
            original = megavault_core.git_value
            def values(path, *command):
                if command == ("ls-remote", "--symref", "origin", "HEAD"):
                    return "ref: refs/heads/main\tHEAD\n" + "b" * 40 + "\tHEAD"
                return original(path, *command)
            args = ["register-local-repo", "--worktree", str(repo), "--link-runtime-project", "94"]
            with mock.patch.object(megavault, "DB", db), mock.patch.object(megavault_core, "DB", db), mock.patch.object(megavault_core, "git_value", side_effect=values):
                self.assertEqual(0, megavault.main(args))
                self.assertEqual(0, megavault.main(args))
            with sqlite3.connect(db) as c:
                rows = c.execute(
                    "select repository_kind,host_id,worktree_path,runtime_path,remote_url from repositories where project_id=94 order by repository_kind"
                ).fetchall()
                self.assertEqual(2, len(rows))
                source = next(row for row in rows if row[0] == "local_worktree")
                runtime = next(row for row in rows if row[0] == "git")
                self.assertEqual(("local_worktree", "H0001", str(repo), None, "https://github.com/demo-org/example-importer"), source)
                self.assertEqual(("git", "H0002", "/fixture/services/importer", "/fixture/services/importer", "https://github.com/demo-org/example-importer"), runtime)
                self.assertEqual("active", c.execute("select status from projects where project_id=94").fetchone()[0])
                self.assertEqual("not_maintained", c.execute(
                    "select maintenance_status from projects where project_id=94").fetchone()[0])

    def test_bind_registered_local_host_is_explicit_verified_and_idempotent(self):
        self._exercise_local_host_binding()

    def test_bind_registered_local_host_refuses_wrong_os(self):
        self._exercise_local_host_binding(os_id="ubuntu", success=False)

    def test_bind_registered_local_host_refuses_unverified_remote(self):
        self._exercise_local_host_binding(remote_verified=False, success=False)

    def test_bind_registered_local_host_preserves_known_other_host(self):
        self._exercise_local_host_binding(known_other_host=True, success=False)

    def _exercise_local_host_binding(self, os_id="fedora", remote_verified=True,
                                     known_other_host=False, success=True):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.sqlite"
            db.write_bytes(self.db.read_bytes())
            repo = Path(tmp) / "host-binding-example"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin",
                            "https://github.com/test/host-binding-example.git"], check=True)
            args = ["register-local-repo", "--worktree", str(repo)]
            with mock.patch.object(megavault_core, "DB", db), mock.patch.object(megavault, "DB", db):
                self.assertEqual(megavault.main(args), 0)
                with sqlite3.connect(db) as c:
                    original = c.execute("select repository_id,host_id from repositories where worktree_path=?", (str(repo),)).fetchone()
                    self.assertIsNone(original[1])
                    if known_other_host:
                        c.execute("insert into hosts(host_id,name,kind) select 'H_TEST_OTHER','host-binding-other',kind from hosts limit 1")
                        c.execute("update repositories set host_id='H_TEST_OTHER' where repository_id=?", (original[0],))
                    before = c.execute("select repository_id,project_id,host_id,remote_url,worktree_path from repositories order by repository_id").fetchall()
                    projects = c.execute("select * from projects order by project_id").fetchall()
                original_git = megavault_core.git_value
                def values(path, *command):
                    if command == ("ls-remote", "--symref", "origin", "HEAD"):
                        return ("ref: refs/heads/main\tHEAD\n" + "a"*40 + "\tHEAD") if remote_verified else None
                    return original_git(path, *command)
                with (mock.patch.object(megavault_core.platform, "freedesktop_os_release", return_value={"ID":os_id}),
                      mock.patch.object(megavault_core, "git_value", side_effect=values)):
                    result = megavault.main(args + ["--bind-local-host"])
                    self.assertEqual(result == 0, success)
                    if success:
                        self.assertEqual(megavault.main(args + ["--bind-local-host"]), 0)
                with sqlite3.connect(db) as c:
                    after = c.execute("select repository_id,project_id,host_id,remote_url,worktree_path from repositories order by repository_id").fetchall()
                    self.assertEqual(projects, c.execute("select * from projects order by project_id").fetchall())
                    if success:
                        host = c.execute("select host_id from hosts where name='fedora'").fetchone()[0]
                        expected = [(row[0],row[1],host,row[3],row[4]) if row[0] == original[0] else row for row in before]
                        self.assertEqual(after, expected)
                    else:
                        self.assertEqual(after, before)

    def test_register_local_repo_reuses_registered_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "megavault.sqlite"
            tmp_db.write_bytes(self.db.read_bytes())
            worktree = Path(tmp) / "projects" / "another-checkout"
            subprocess.run(["git", "init", "-q", str(worktree)], check=True)
            subprocess.run(["git", "-C", str(worktree), "remote", "add", "origin", "https://github.com/demo-org/example-new-repo.git"], check=True)
            github_args = ["register-github-repo", "--owner", "demo-org", "--name", "example-new-repo", "--remote-url", "https://github.com/demo-org/example-new-repo", "--default-branch", "main", "--worktree", str(Path(tmp) / "original")]
            with (
                mock.patch.object(megavault, "DB", tmp_db),
                mock.patch.object(megavault_core, "DB", tmp_db),
                mock.patch.object(strict_tag_wrapper, "DB", tmp_db),
            ):
                self.assertEqual(0, megavault.main(github_args))
                self.assertEqual(0, megavault.main(["register-local-repo", "--worktree", str(worktree)]))
            conn = sqlite3.connect(tmp_db)
            self.addCleanup(conn.close)
            self.assertEqual(1, conn.execute("select count(*) from projects where slug='example-new-repo'").fetchone()[0])

    def test_register_local_repo_ambiguous_collision_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "megavault.sqlite"
            tmp_db.write_bytes(self.db.read_bytes())
            worktree = Path(tmp) / "projects" / "collision"
            subprocess.run(["git", "init", "-q", str(worktree)], check=True)
            conn = sqlite3.connect(tmp_db)
            self.addCleanup(conn.close)
            conn.execute("insert into projects(project_id, slug, name, status, archived, created_source) values(10001, 'collision', 'one', 'active', 0, 'test')")
            conn.execute("insert into projects(project_id, slug, name, status, archived, created_source) values(10002, 'collision-two', 'two', 'active', 0, 'test')")
            conn.execute("insert into project_aliases(alias, project_id) values('collision', 10002)")
            conn.commit()
            before = conn.execute("select count(*) from projects").fetchone()[0]
            with (
                mock.patch.object(megavault, "DB", tmp_db),
                mock.patch.object(megavault_core, "DB", tmp_db),
                mock.patch.object(strict_tag_wrapper, "DB", tmp_db),
            ):
                result = megavault.main(["register-local-repo", "--worktree", str(worktree)])
            self.assertNotEqual(result, 0)
            self.assertEqual(before, conn.execute("select count(*) from projects").fetchone()[0])

    def test_project_index_migration_is_idempotent_and_preserves_counts(self):
        source = sqlite3.connect(self.db)
        self.addCleanup(source.close)
        with tempfile.TemporaryDirectory() as tmp:
            copy_path = Path(tmp) / "megavault-copy.sqlite"
            copy = sqlite3.connect(copy_path)
            self.addCleanup(copy.close)
            source.backup(copy)
            copy.close()

            conn = sqlite3.connect(copy_path)
            self.addCleanup(conn.close)
            conn.execute("PRAGMA foreign_keys=ON")
            tables = (
                "projects",
                "project_aliases",
                "repositories",
                "hosts",
                "services",
                "data_assets",
                "incidents",
                "incident_events",
                "tags",
                "tag_aliases",
                "incident_tags",
                "events",
            )
            before = {
                table: conn.execute(f"select count(*) from {table}").fetchone()[0]
                for table in tables
            }
            megavault.migrate_project_index_schema(conn)
            megavault.ensure_project_context_schema(conn)
            after_first = {
                table: conn.execute(f"select count(*) from {table}").fetchone()[0]
                for table in tables
            }
            self.assertEqual(before, after_first)
            self.assertFalse(megavault.migrate_project_index_schema(conn))
            self.assertFalse(megavault.ensure_project_context_schema(conn))
            after_second = {
                table: conn.execute(f"select count(*) from {table}").fetchone()[0]
                for table in tables
            }
            self.assertEqual(before, after_second)
            self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())

    def test_megavault_tracked_database_never_stores_its_own_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy_path = Path(tmp) / "megavault-copy.sqlite"
            with sqlite3.connect(self.db) as source, sqlite3.connect(copy_path) as copy:
                source.backup(copy)
            with sqlite3.connect(copy_path) as conn, mock.patch.object(
                megavault_core, "ROOT", Path(tmp) / "isolated-task-worktree"
            ):
                conn.execute("""update repositories set head='stale-self-head', location=?
                    where project_id=(select project_id from projects where slug='megavault')
                    and canonical=1""", (str(Path(tmp) / "missing-megavault-checkout"),))
                self.assertTrue(megavault_core.refresh_repository_index_rows(conn))
                head = conn.execute("""select head from repositories
                    where project_id=(select project_id from projects where slug='megavault')
                    and canonical=1""").fetchone()[0]
                self.assertIsNone(head)
                self.assertFalse(megavault_core.refresh_repository_index_rows(conn))

    def test_current_incident_taxonomy_is_migrated(self):
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        incident_ids = [
            row[0] for row in conn.execute("select incident_id from incidents order by incident_id")
        ]
        self.assertEqual(list(range(1, len(incident_ids) + 1)), incident_ids)
        self.assertEqual(
            len(incident_ids),
            conn.execute(
                """
                select count(*)
                from incidents i
                where exists (
                  select 1 from incident_tags it where it.incident_id=i.incident_id
                )
                """
            ).fetchone()[0],
        )
        expected = {
            16: {"whatsapp", "notifications", "pixel", "metered"},
            17: {"whatsapp", "notifications", "pixel", "silent"},
            24: {"whatsapp", "notifications", "pixel", "silent"},
            33: {"whatsapp", "notifications", "pixel", "silent", "android", "bug"},
            34: {"security", "datasette", "oracle", "authentication"},
        }
        for incident_id, tags in expected.items():
            actual = {
                row[0]
                for row in conn.execute(
                    """
                    select t.name
                    from incident_tags it
                    join tags t on t.tag_id=it.tag_id
                    where it.incident_id=?
                    """,
                    (incident_id,),
                )
            }
            self.assertEqual(tags, actual)
        obsolete = {
            "com.whatsapp",
            "com.whatsapp 1.0",
            "AudioService",
            "NotificationManager",
            "Android demo",
            "Demo Device",
        }
        linked = {
            row[0]
            for row in conn.execute(
                """
                select distinct t.name
                from incident_tags it
                join tags t on t.tag_id=it.tag_id
                """
            )
        }
        self.assertTrue(obsolete.isdisjoint(linked))

    def test_cli_tag_lookup_and_incident_search(self):
        resolved = self.run_tool("tag", "resolve", "com.whatsapp")
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertIn("name=whatsapp", resolved.stdout)

        silent_alias = self.run_tool("tag", "silent_notification")
        self.assertEqual(silent_alias.returncode, 0, silent_alias.stderr)
        self.assertIn("name=silent", silent_alias.stdout)

        listed = self.run_tool("tag", "list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("name=whatsapp", listed.stdout)
        self.assertIn("name=notifications", listed.stdout)

        incident = self.run_tool("incident", "16")
        self.assertEqual(incident.returncode, 0, incident.stderr)
        self.assertIn("incident_id=16", incident.stdout)
        self.assertIn("tags=metered,notifications,pixel,whatsapp", incident.stdout)

        whatsapp_notifications = self.run_tool(
            "incident-search", "whatsapp", "notifications"
        )
        self.assertEqual(whatsapp_notifications.returncode, 0, whatsapp_notifications.stderr)
        self.assertIn("incident_id=16;", whatsapp_notifications.stdout)
        self.assertIn("incident_id=17;", whatsapp_notifications.stdout)
        self.assertIn("incident_id=24;", whatsapp_notifications.stdout)

        whatsapp_silent = self.run_tool(
            "incident-search", "whatsapp", "notifications", "silent"
        )
        self.assertEqual(whatsapp_silent.returncode, 0, whatsapp_silent.stderr)
        self.assertNotIn("incident_id=16;", whatsapp_silent.stdout)
        self.assertIn("incident_id=17;", whatsapp_silent.stdout)
        self.assertIn("incident_id=24;", whatsapp_silent.stdout)

    def legacy_incident_conn(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '2');
            CREATE TABLE projects (
              project_id INTEGER PRIMARY KEY,
              slug TEXT NOT NULL UNIQUE,
              name TEXT NOT NULL,
              status TEXT NOT NULL,
              archived INTEGER NOT NULL DEFAULT 0,
              created_source TEXT NOT NULL,
              notes TEXT
            );
            CREATE TABLE incidents (
              incident_id TEXT PRIMARY KEY,
              project_id INTEGER REFERENCES projects(project_id),
              title TEXT NOT NULL,
              first_seen_utc TEXT,
              last_seen_utc TEXT,
              occurrence_count TEXT,
              severity TEXT,
              status TEXT NOT NULL,
              root_cause TEXT,
              resolution_summary TEXT,
              systems TEXT,
              alerts TEXT,
              prompt_refs TEXT,
              commit_refs TEXT,
              notes TEXT,
              source_ref TEXT
            );
            CREATE TABLE incident_events (
              incident_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
              incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
              event_time_utc TEXT NOT NULL,
              severity TEXT,
              status TEXT,
              source TEXT,
              detail TEXT
            );
            INSERT INTO incidents(
              incident_id, title, occurrence_count, status, systems, alerts
            ) VALUES (
              'PIXEL_WHATSAPP_SILENT', 'Pixel WhatsApp silent notification', '1',
              'RESOLVED', 'Demo Device; Android demo; com.whatsapp',
              'silent_notification; notifications'
            );
            INSERT INTO incident_events(
              incident_id, event_time_utc, status, detail
            ) VALUES (
              'PIXEL_WHATSAPP_SILENT', '2026-08-02T02:16:17Z', 'RESOLVED',
              'legacy event'
            );
            """
        )
        return conn

    def migrated_incident_conn(self):
        conn = self.legacy_incident_conn()
        megavault.migrate_incident_schema(conn)
        conn.commit()
        conn.execute("PRAGMA foreign_keys=ON")
        self.assertEqual([], conn.execute("PRAGMA foreign_key_check").fetchall())
        return conn

    def register_tags(self, conn, *names):
        for name in names:
            megavault.create_tag(conn, name)

    def test_migration_preserves_data_and_is_repeatable(self):
        conn = self.migrated_incident_conn()
        row = conn.execute(
            "select incident_id, legacy_incident_key, legacy_occurrence_note from incidents"
        ).fetchone()
        self.assertIsInstance(row[0], int)
        self.assertEqual("PIXEL_WHATSAPP_SILENT", row[1])
        self.assertEqual("1", row[2])
        self.assertEqual(1, conn.execute("select count(*) from incident_events").fetchone()[0])
        before = conn.execute(
            "select count(*), (select count(*) from incident_tags) from incidents"
        ).fetchone()
        self.assertFalse(megavault.migrate_incident_schema(conn))
        after = conn.execute(
            "select count(*), (select count(*) from incident_tags) from incidents"
        ).fetchone()
        self.assertEqual(before, after)

    def test_identical_occurrences_get_distinct_ids(self):
        conn = self.migrated_incident_conn()
        self.register_tags(conn, "whatsapp", "notifications")
        first = megavault.create_incident(
            conn, title="same occurrence", status="OPEN", tags=["whatsapp", "notifications"]
        )
        second = megavault.create_incident(
            conn, title="same occurrence", status="OPEN", tags=["whatsapp", "notifications"]
        )
        self.assertNotEqual(first, second)

    def test_aliases_casing_conflicts_and_idempotent_links(self):
        conn = self.migrated_incident_conn()
        tag_id, canonical = megavault.create_tag(conn, "Silent")
        self.assertEqual((tag_id, canonical), megavault.resolve_or_create_tag(conn, "silent"))
        megavault.add_tag_alias(conn, "no_sound", "SILENT")
        self.assertEqual((tag_id, canonical), megavault.resolve_tag(conn, "NO_SOUND"))
        with self.assertRaises(megavault.TagConflictError):
            megavault.create_tag(conn, "no_SOUND")
        incident_id = megavault.create_incident(
            conn, title="link test", status="OPEN", tags=["no_sound"]
        )
        megavault.link_incident_tag(conn, incident_id, "SILENT")
        self.assertEqual(
            1,
            conn.execute(
                "select count(*) from incident_tags where incident_id=? and tag_id=?",
                (incident_id, tag_id),
            ).fetchone()[0],
        )

    def test_canonical_tag_format_rejects_free_text(self):
        conn = self.migrated_incident_conn()
        with self.assertRaises(ValueError):
            megavault.create_tag(conn, "silent notification")
        with self.assertRaises(ValueError):
            megavault.create_tag(conn, "audio.service")

    def test_multi_tag_search_uses_and_semantics(self):
        conn = self.migrated_incident_conn()
        self.register_tags(conn, "whatsapp", "notifications", "pixel", "silent")
        whatsapp = megavault.create_incident(
            conn, title="whatsapp only", status="OPEN", tags=["whatsapp"]
        )
        both = megavault.create_incident(
            conn,
            title="whatsapp notifications",
            status="OPEN",
            tags=["whatsapp", "notifications"],
        )
        pixel_silent = megavault.create_incident(
            conn, title="pixel silent", status="OPEN", tags=["pixel", "silent"]
        )
        results = megavault.search_incidents_by_tags(conn, ["WHATSAPP", "notifications"])
        ids = {row[0] for row in results}
        self.assertIn(both, ids)
        self.assertNotIn(whatsapp, ids)
        self.assertNotIn(pixel_silent, ids)
        megavault.add_tag_alias(conn, "muted", "silent")
        muted_pixel_ids = {
            row[0] for row in megavault.search_incidents_by_tags(conn, ["PIXEL", "MUTED"])
        }
        self.assertIn(pixel_silent, muted_pixel_ids)
        self.assertNotIn(whatsapp, muted_pixel_ids)
        self.assertNotIn(both, muted_pixel_ids)


if __name__ == "__main__":
    unittest.main()
