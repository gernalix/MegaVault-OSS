"""Register protected preservation references in the existing secret_refs owner.

No values, new tables, runtime fallback or consumer cutover are created here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from .prompt_codex import Registry

PRIVATE_ROOT = Path.home() / ".local/share/megavault/secrets"
from . import installation
STOP = installation.input_path("review_stop", optional=True) or Path.home() / ".local/state/megavault/STOP"
CORRECTION_MARKER = "\nCUSTODY_CORRECTION_V1="


def _guard() -> None:
    if STOP.exists():
        raise ValueError("safety_hold")


def _protected(path: Path, mode: int) -> None:
    details = path.lstat()
    if path.is_symlink() or details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != mode:
        raise ValueError("preservation_identity_or_mode_invalid")
    if any(name.startswith("system.posix_acl_") for name in os.listxattr(path, follow_symlinks=False)):
        raise ValueError("preservation_acl_requires_review")


def _verify_files(source: Path, backup: Path) -> tuple[str, str]:
    root = PRIVATE_ROOT
    if root.resolve(strict=True) != root:
        raise ValueError("private_root_identity_invalid")
    _protected(root.parent, 0o700)
    _protected(root, 0o700)
    for path in (source, backup):
        if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_relative_to(root):
            raise ValueError("preservation_path_outside_private_root")
        for parent in path.parents:
            if parent == root:
                break
            _protected(parent, 0o700)
        _protected(path, 0o600)
        if not path.is_file() or not 0 < path.stat().st_size <= 8192:
            raise ValueError("preservation_file_size_invalid")
    if source.samefile(backup):
        raise ValueError("independent_backup_required")
    # Values remain in process memory solely for equality verification.
    if source.read_bytes() != backup.read_bytes():
        raise ValueError("preservation_backup_mismatch")
    return str(source), str(backup)


def record_preservation(db_path: Path, project_id: int, source: Path, backup: Path) -> dict:
    _guard()
    source_text, backup_text = _verify_files(source, backup)
    key = hashlib.sha256(source_text.encode("utf-8")).hexdigest()[:24]
    reference = "SEC-PRESERVED-" + key
    name = f"preserved_project_{project_id}_{key}"
    expected = (reference, project_id, "H0001", name, "EXPOSED_HISTORICAL_PRESERVED",
                source_text, "private_preservation_reference", "historical_source_only;no_runtime_import",
                "protected_original_and_backup_byte_equal;provider_validity_unknown;no_consumer_cutover",
                "backup=" + backup_text + ";values_not_stored")
    with Registry(db_path).writer() as conn:
        _guard()
        _verify_files(source, backup)
        if not conn.execute("SELECT 1 FROM projects WHERE project_id=?", (project_id,)).fetchone():
            raise ValueError("project_not_registered")
        if not conn.execute("SELECT 1 FROM hosts WHERE host_id='H0001'").fetchone():
            raise ValueError("local_host_not_registered")
        rows = conn.execute("""SELECT secret_ref_id,project_id,host_id,name,classification,ref_path,
                     secret_type,consumers,validation,notes FROM secret_refs
                     WHERE secret_ref_id=? OR name=? OR ref_path=?""",
                            (reference, name, source_text)).fetchall()
        if rows:
            if len(rows) != 1 or tuple(rows[0]) != expected:
                raise ValueError("existing_reference_conflict")
            duplicate = True
        else:
            _guard()
            conn.execute("""INSERT INTO secret_refs(secret_ref_id,project_id,host_id,name,classification,
                         ref_path,secret_type,consumers,validation,notes,last_verified)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                         (*expected, datetime.now(timezone.utc).isoformat()))
            duplicate = False
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("foreign_key_check_failed")
        if tuple(conn.execute("""SELECT secret_ref_id,project_id,host_id,name,classification,ref_path,
                       secret_type,consumers,validation,notes FROM secret_refs WHERE secret_ref_id=?""",
                              (reference,)).fetchone()) != expected:
            raise ValueError("reference_readback_failed")
    return {"status": "PASS", "reference_id": reference, "project_id": project_id,
            "duplicate": duplicate, "values_stored": False, "consumer_cutover": False,
            "provider_validity": "UNKNOWN"}


def _native_env_contains(path: Path, value: bytes) -> bool:
    # Equality only. Never return, hash, log or copy provider values. Unknown
    # formats do not imply absence and cannot authorize a custody correction.
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("native_provider_identity_invalid")
    _protected(path, 0o600)
    if not path.is_file() or not 0 < path.stat().st_size <= 65536:
        raise ValueError("native_provider_size_invalid")
    if not value or b"\n" in value or b"\r" in value:
        raise ValueError("native_value_format_unsupported")
    expression = rb"\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*([\"']?)" + re.escape(value) + rb"\1\s*(?:#.*)?"
    return any(re.fullmatch(expression, line) for line in path.read_bytes().splitlines())


def supersede_preservation(db_path: Path, reference: str, native_reference: str) -> dict:
    """Append a verified correction, preserving IDs and every historical field.

    No copies are removed here. The receipt/readback is the prerequisite for
    separately authorized removal of the two exact redundant own-task files.
    After removal, retries report the historic comparison, not fresh equality.
    """
    _guard()
    if not re.fullmatch(r"SEC-PRESERVED-[0-9a-f]{24}", reference) or not re.fullmatch(r"SEC[0-9]{4}", native_reference):
        raise ValueError("reference_identity_invalid")
    correction = {"schema_version": 1, "superseded_by_native_reference_id": native_reference,
                  "reason": "native_provider_already_owns_value", "full_value_equality_verified_before_correction": True,
                  "consumer_cutover": False, "values_or_value_hashes_stored": False}
    marker = CORRECTION_MARKER + json.dumps(correction, sort_keys=True, separators=(",", ":"))
    with Registry(db_path).writer() as conn:
        _guard()
        source_row = conn.execute("SELECT * FROM secret_refs WHERE secret_ref_id=?", (reference,)).fetchone()
        native = conn.execute("SELECT * FROM secret_refs WHERE secret_ref_id=?", (native_reference,)).fetchone()
        if source_row is None or native is None:
            raise ValueError("reference_not_registered")
        original = dict(source_row)
        if (source_row["secret_type"] != "private_preservation_reference" or
                source_row["classification"] != "EXPOSED_HISTORICAL_PRESERVED" or
                source_row["consumers"] != "historical_source_only;no_runtime_import" or
                source_row["project_id"] != native["project_id"] or
                source_row["host_id"] != "H0001" or native["host_id"] != "H0001" or
                native["secret_type"] != "env"):
            raise ValueError("native_correction_scope_invalid")
        source = Path(source_row["ref_path"])
        if reference != "SEC-PRESERVED-" + hashlib.sha256(str(source).encode()).hexdigest()[:24]:
            raise ValueError("preservation_identity_conflict")
        original_notes = source_row["notes"] or ""
        base_notes, separator, existing = original_notes.partition(CORRECTION_MARKER)
        if not base_notes.startswith("backup=") or not base_notes.endswith(";values_not_stored"):
            raise ValueError("preservation_provenance_conflict")
        backup = Path(base_notes[len("backup="):-len(";values_not_stored")])
        if any(not p.is_absolute() or not p.is_relative_to(PRIVATE_ROOT) for p in (source, backup)) or source == backup:
            raise ValueError("preservation_provenance_conflict")
        duplicate = bool(separator)
        if duplicate:
            if original_notes != base_notes + marker:
                raise ValueError("existing_correction_conflict")
            # Existing canonical evidence survives removal. No false fresh
            # comparison is claimed when the duplicate files are now absent.
            native_path = Path(native["ref_path"])
            if not native_path.is_absolute() or native_path.resolve(strict=True) != native_path:
                raise ValueError("native_provider_identity_invalid")
            _protected(native_path, 0o600)
        else:
            _verify_files(source, backup)
            if not _native_env_contains(Path(native["ref_path"]), source.read_bytes()):
                raise ValueError("native_full_value_equality_not_verified")
            _guard()
            conn.execute("UPDATE secret_refs SET notes=? WHERE secret_ref_id=?", (base_notes + marker, reference))
        readback = dict(conn.execute("SELECT * FROM secret_refs WHERE secret_ref_id=?", (reference,)).fetchone())
        expected = {**original, "notes": base_notes + marker}
        if readback != expected or conn.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("canonical_correction_readback_failed")
    return {"status": "PASS", "reference_id": reference, "native_reference_id": native_reference,
            "canonical_correction_present": True, "duplicate": duplicate,
            "comparison": "historic_verified_at_correction" if duplicate else "verified_this_invocation",
            "source_path": str(source), "backup_path": str(backup),
            "copies_present": [source.exists(), backup.exists()], "files_removed": False,
            "historical_fields_preserved": True, "values_or_value_hashes_stored": False,
            "consumer_cutover": False, "provider_validity": "UNKNOWN"}


def dispatch(argv: list[str], *, db_path: Path) -> int | None:
    if not argv or argv[0] != "secret-ref":
        return None
    parser = argparse.ArgumentParser(prog="megavault.py secret-ref")
    sub = parser.add_subparsers(dest="action", required=True)
    record = sub.add_parser("record-preservation")
    record.add_argument("--project-id", type=int, required=True)
    record.add_argument("--path", type=Path, required=True)
    record.add_argument("--backup", type=Path, required=True)
    supersede = sub.add_parser("supersede-preservation")
    supersede.add_argument("--reference-id", required=True)
    supersede.add_argument("--native-reference-id", required=True)
    args = parser.parse_args(argv[1:])
    try:
        if args.action == "record-preservation":
            result = record_preservation(db_path, args.project_id, args.path, args.backup)
        else:
            result = supersede_preservation(db_path, args.reference_id, args.native_reference_id)
    except (ValueError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "protected_reference_unavailable"
        print(json.dumps({"status": "BLOCKED", "reason": reason}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0
