"""Build the v12 CLI test input from DDL and invented records, without a live registry."""
from contextlib import closing
from pathlib import Path
import sqlite3

SCHEMA = Path(__file__).resolve().parents[1] / "tests/fixtures/megavault_schema.sql"

# Public module names and CLI aliases are part of the routing contract under test.
# No runtime notes, messages, credentials, history, device or account data.
LOCAL = {
    1: ("demo-lib", "demo_lib"),
    8: ("example-metrics", "example-metrics"),
    23: ("megavault", "MegaVault"),
    42: ("example-inbox", "example_inbox"),
    49: ("demoapp", "DemoApp"),
    60: ("places", "places"),
}
REMOTE = {
    31: ("example-health", "/fixture/web/config+/fixture/tunnel/config+/fixture/services/health"),
    33: ("example-runtime", "/srv/example/bots/example_listener"),
    44: ("example-logger", r"C:\Fixture\windows\system_logger"),
    45: ("example-maintenance", r"C:\Fixture\windows\maintenance"),
    94: ("example-importer", "/fixture/services/importer"),
}


def _projects(db):
    db.executemany("INSERT INTO hosts(host_id,name,kind,os) VALUES (?,?,?,?)", [
        ("H0001", "fedora", "workstation", "Fedora"),
        ("H0002", "demo-host", "remote_server", "Linux"),
        ("H0003", "example-desktop", "workstation", "Windows"),
    ])
    for pid, (slug, name) in {**LOCAL, **REMOTE, 2: ("android", ""), 5: ("demo-converter", "")}.items():
        worktree = remote = runtime = host = branch = None
        if pid in LOCAL:
            status, kind, role, host = "active", "local", "local_worktree", "H0001"
            branch = "master" if pid == 23 else "main"
            worktree = "/fixture/MegaVault" if pid == 23 else "/fixture/projects/" + name
            remote = "https://github.com/demo-org/" + name
        elif pid in REMOTE:
            windows = pid in (44, 45)
            status, kind = "REMOTE_ONLY", "remote"
            host = "H0003" if windows else "H0002"
            role = "remote_host" if windows else "runtime"
            runtime = name
            if pid == 94:
                kind = role = "git"
                worktree = name
                remote = "https://github.com/demo-org/example-importer"
            if pid == 33:
                branch = "main"
        else:
            status = "superseded" if pid == 2 else "MISSING"
            kind = role = "legacy"
        db.execute("""INSERT INTO projects(project_id,slug,name,status,archived,created_source)
                      VALUES (?,?,?,?,?,'fixture')""", (pid, slug, "Demo " + str(pid), status, int(pid == 2)))
        db.execute("""INSERT INTO repositories(repository_id,project_id,location,kind,branch,status,
                        canonical,repository_kind,host_id,worktree_path,remote_url,runtime_path)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (f"R{pid:04}", pid, worktree or runtime or slug, kind, branch, status,
                    int(kind != "legacy"), role, host, worktree, remote, runtime))
    db.execute("INSERT INTO project_aliases(alias,project_id) VALUES ('places-app',60)")
    db.execute("""INSERT INTO services(service_id,project_id,host_id,name,runtime_path)
                  VALUES ('SAMPLE',42,'H0002','example','/srv/example/bots/example_inbox')""")
    db.execute("""INSERT INTO services(service_id,project_id,host_id,name,runtime_path)
                  VALUES ('SAMPLE2',94,'H0002','example runtime','/fixture/services/importer')""")


def _context(db):
    from ai import installation
    installation.create_tables(db)
    db.execute("""INSERT INTO private_installation
                  (singleton,github_owner,repository,branch,source_revision)
                  VALUES(1,'demo-org','MegaVault','main',?)""", ('0' * 40,))
    for project, functions, modules in (
        (8, ("info","report","show","describe"), ("app","main","reports","utils")),
        (23, ("check","verify","project_context","summary"), ("catalog","core","cli")),
        (49, ("assemble_debug","lint","unit_tests"), ("app","core_database_module","feature_modules","manifest")),
    ):
        db.execute("INSERT INTO private_required_context VALUES(?)",(project,))
        workdir = db.execute("SELECT worktree_path FROM repositories WHERE project_id=?",(project,)).fetchone()[0]
        for module in modules:
            kind = {"core_database_module":"gradle_module", "feature_modules":"gradle_modules"}.get(module,"demo")
            db.execute("""INSERT INTO project_components(project_id,component,type,path,purpose)
                          VALUES(?,?,?,?,?)""",(project,module,kind,workdir+"/"+module,"Sample component"))
        for operation in functions:
            build = operation == "assemble_debug"
            command = "./gradlew assembleDebug --no-configuration-cache" if build else "echo " + operation
            db.execute("""INSERT INTO project_operations(project_id,operation,command,scope,host,workdir,risk_level,notes)
                          VALUES(?,?,?,?,?,?,?,?)""",
                       (project,operation,command,"Fixture only","fedora",workdir,"medium" if build else "low","Sample"))
    db.execute("INSERT INTO project_aliases(alias,project_id) VALUES('demo_lib',1)")


def _taxonomy(db):
    # Synthetic test cases for alias lookup and AND semantics.
    cases = {
        16: "whatsapp notifications pixel metered",
        17: "whatsapp notifications pixel silent",
        24: "whatsapp notifications pixel silent",
        33: "whatsapp notifications pixel silent android bug",
        34: "security datasette oracle authentication",
    }
    for number in range(1, 35):
        db.execute("INSERT INTO incidents(incident_id,title,status) VALUES (?,?,'resolved')",
                   (number, f"Sample {number}"))
        for name in cases.get(number, "example").split():
            db.execute("INSERT OR IGNORE INTO tags(name,created_at_utc) VALUES (?, '2000-01-01')", (name,))
            db.execute("INSERT INTO incident_tags SELECT ?,tag_id FROM tags WHERE name=?", (number, name))
    for alias, name in (("com.whatsapp", "whatsapp"), ("silent_notification", "silent")):
        db.execute("INSERT INTO tag_aliases SELECT ?,tag_id FROM tags WHERE name=?", (alias, name))


def build(target):
    """Create a fresh file exclusively. Never follow or overwrite an existing database."""
    target = Path(target)
    target.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(target)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(SCHEMA.read_text(encoding="utf-8"))
        db.execute("INSERT INTO schema_meta(key,value) VALUES ('schema_version','12')")
        _projects(db)
        _context(db)
        _taxonomy(db)
        if db.execute("PRAGMA foreign_key_check").fetchone() or db.execute(
                "PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("Invalid synthetic test database")
    return target


if __name__ == "__main__":
    import sys
    sys.path.insert(0,str(SCHEMA.parents[2]))
    build(Path.cwd() / "megavault.sqlite")
