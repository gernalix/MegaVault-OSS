"""Inspect local Linux prerequisites only. Never invoke a shell or obtain privileges."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat

from ai.observation_cache import fingerprint

OPERATIONS = ("read", "write", "backup", "user-service", "system-change", "efi", "verify-file")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def session():
    info = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        name, _, val = line.partition(":")
        if name in {"NoNewPrivs", "CapEff", "Seccomp"}:
            info[name] = val.strip()
    uid = os.geteuid()
    identity = [uid, os.getegid(), os.getgroups(), os.getsid(0), info,
                Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                os.readlink("/proc/self/ns/mnt"), os.readlink("/proc/self/ns/user")]
    return {"uid": uid, "no_new_privs": {"0": False, "1": True}.get(info.get("NoNewPrivs")),
            "session": fingerprint(identity)[:20]}


def mount_info(path):
    """Match the exact mounted destination, including Linux bind mounts."""
    def decode(s):
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)

    matches = []
    for line in Path("/proc/self/mountinfo").read_text(errors="surrogateescape").splitlines():
        fields = line.split()
        if decode(fields[4]) == str(path):
            idx = fields.index("-")
            matches.append((fields[0], fields[2], decode(fields[idx+2]), fields[5].split(",")))
    if len(matches) != 1:
        return None
    return matches[0]


def safe_path(path):
    path = path.expanduser().absolute()
    if ".." in path.parts or path.resolve(strict=False) != path:
        raise ValueError("use_physical_paths")
    return path


def file_hash(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 64*1024**2:
            raise ValueError("invalid_verification_source")
        h = hashlib.sha256()
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
            if f.tell() > 64*1024**2:
                raise ValueError("verification_source_grew")
        after = os.fstat(fd)
        if (before.st_mtime_ns, before.st_size, before.st_ctime_ns) != (
                after.st_mtime_ns, after.st_size, after.st_ctime_ns) or not os.path.samestat(after, path.lstat()):
            raise ValueError("verification_source_changed")
        return h.hexdigest()


def inspect_path(path, write, reasons, scope, threshold=0):
    """Only existing regular files and directories. Check the directory for new files."""
    try:
        s = path.lstat()
        scope.append([str(path), s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_ctime_ns])
        directory = stat.S_ISDIR(s.st_mode)
        if not (directory or stat.S_ISREG(s.st_mode)):
            reasons.append("unsupported_resource")
            return False
        execute = os.X_OK if directory else 0
        readable = os.access(path, os.R_OK | execute, effective_ids=True)
        if not readable and not write:
            reasons.append("read_denied")
        if write:
            fs = os.statvfs(path)
            if fs.f_flag & os.ST_RDONLY:
                reasons.append("read_only_filesystem")
            if not os.access(path, os.W_OK | execute, effective_ids=True):
                reasons.append("write_denied")
            if threshold and fs.f_bavail * fs.f_frsize < threshold * 1024**2:
                reasons.append("insufficient_space")
        return readable
    except FileNotFoundError:
        reasons.append("resource_missing")
    except PermissionError:
        reasons.append("resource_inaccessible")
    return False


def run(args):
    op = args.operation
    if not args.check_only:
        raise ValueError("inspection_only")
    actor = session()
    privileged = op in {"system-change", "efi"}
    writable = op in {"write", "efi", "system-change", "backup"}
    if (args.min_free_mib < 0 or args.min_free_mib and not writable
            or bool(args.plan) != bool(args.revision)
            or (op == "verify-file") != bool(args.expected_sha256)
            or any(v is not None and not DIGEST.fullmatch(v)
                   for v in (args.revision, args.expected_sha256, args.previous))
            or args.device and not (args.mount or op == "efi")
            or op == "backup" and not args.mount
            or op == "user-service" and (args.path or args.mount)):
        raise ValueError("invalid_prerequisites")
    mount = args.mount or (Path("/boot/efi") if op == "efi" else None)
    if op != "user-service" and not args.path and op != "efi":
        raise ValueError("resource_required")
    scope = [op, actor, args.min_free_mib, args.device, args.expected_sha256, args.revision]
    problems = []
    file_checked = None
    if args.plan:
        try:
            actual = file_hash(safe_path(args.plan))
            scope.append(actual)
            if actual != args.revision:
                problems.append("plan_revision_changed")
        except OSError:
            problems.append("plan_unavailable")
    if op == "user-service":
        runtime = safe_path(Path(os.environ.get("XDG_RUNTIME_DIR", "/run/user/"+str(actor["uid"]))))
        try:
            bus = runtime/"bus"
            s = bus.lstat()
            scope.append([str(bus), s.st_dev, s.st_ino, s.st_uid, s.st_mode])
            readable = (runtime.stat().st_uid == actor["uid"] and stat.S_ISSOCK(s.st_mode)
                        and s.st_uid == actor["uid"] and os.access(bus, os.W_OK, effective_ids=True))
        except OSError:
            readable = False
        if not readable:
            problems.append("user_bus_unavailable")
    else:
        path = safe_path(args.path or mount)
        scope.append(str(path))
        readable = inspect_path(path, writable and op != "backup", problems, scope, args.min_free_mib)
        if mount:
            dest = safe_path(mount)
            scope.append(str(dest))
            info = mount_info(dest)
            scope.append(info)
            if info is None:
                problems.append("mount_missing_or_ambiguous")
            else:
                if args.device and args.device not in (info[1], info[2]):
                    problems.append("unexpected_device")
                if writable and "ro" in info[3]:
                    problems.append("mount_read_only")
                if op == "backup":
                    if not dest.is_dir():
                        problems.append("destination_not_directory")
                    if path.is_relative_to(dest) or dest.is_relative_to(path):
                        problems.append("backup_paths_overlap")
                    inspect_path(dest, True, problems, scope, args.min_free_mib)
                elif not path.is_relative_to(dest):
                    problems.append("resource_outside_mount")
                elif path.exists() and path.stat().st_dev != dest.stat().st_dev:
                    problems.append("nested_device")
        if op == "verify-file" and readable and not problems:
            file_checked = file_hash(path) == args.expected_sha256
            if not file_checked:
                problems.append("readback_mismatch")
    if privileged:
        # Even uid 0 inside a container is not proof of host authority.
        if actor["uid"] != 0 and actor["no_new_privs"] is True:
            problems.append("no_new_privileges")
        problems.append("external_authorization_required")
    signature = fingerprint([scope, readable, sorted(problems), file_checked])
    return dict(status="BLOCKED" if problems else "READY", operation=op, **actor,
                checks_passed=not problems, reasons=sorted(set(problems)), context=signature,
                unchanged=signature == args.previous if args.previous else None,
                read_available=readable, file_matches=file_checked, privilege_attempts=0,
                mutations=0, authorization_granted=False)


def register(sub):
    p = sub.add_parser("preflight-operazione", help="Inspect minimum local prerequisites only")
    p.add_argument("--check-only", action="store_true", required=True)
    p.add_argument("--operation", choices=OPERATIONS, required=True)
    p.add_argument("--path", type=Path, help="Existing path, or source for backup")
    p.add_argument("--mount", type=Path, help="Required exact mount, or backup destination")
    p.add_argument("--device", help="Expected mount source or major:minor")
    p.add_argument("--min-free-mib", type=int, default=0)
    p.add_argument("--plan", type=Path, help="Read-only plan file, paired with --revision")
    p.add_argument("--revision", help="Expected SHA-256 of plan file")
    p.add_argument("--expected-sha256", help="Expected SHA-256 for verify-file")
    p.add_argument("--previous", help="Earlier context hash for detecting identical blockers")
    p.set_defaults(handler=run)
