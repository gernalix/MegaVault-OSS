#!/usr/bin/env python3
"""Retrieve selected normative Git blobs; never update a checkout or a consumer."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
def configured_protocol():
    # Keep the standalone resolver usable under Python -IBS without importing
    # packages from a checkout whose origin has not been verified yet.
    from contextlib import closing
    import sqlite3
    import stat
    db = Path.home() / ".local/share/megavault/megavault.sqlite"
    fixture = ("https://github.com.invalid/fixture/MegaVault.git", "refs/heads/main")
    if not db.exists() and not db.is_symlink():
        return fixture
    for target, mode in ((db.parent,0o700),(db,0o600)):
        info = target.lstat()
        if (target.resolve() != target or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != mode):
            raise ValueError("untrusted private installation")
    if not db.is_file() or db.stat().st_nlink != 1:
        raise ValueError("untrusted installation file")
    with closing(sqlite3.connect(db.as_uri()+'?mode=ro', uri=True)) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_schema WHERE name='private_installation' AND type='table'").fetchone():
            return fixture
        items = conn.execute("SELECT github_owner,repository,branch FROM private_installation WHERE singleton=1").fetchall()
    if not items:
        return fixture
    if len(items) != 1:
        raise ValueError("ambiguous protocol source")
    owner,name,branch = items[0]
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}",owner)
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}",name)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",branch) or ".." in branch):
        raise ValueError("invalid protocol origin")
    return "https://github.com/" + owner + "/" + name + ".git", "refs/heads/" + branch


REMOTE, REF = configured_protocol()
DOCUMENTS = ('META_INFRASTRUCTURE.md', 'MEGAVAULT_PROTOCOL.md', 'PROJECT_POLICY.md')
LOGIN_SOURCE = 'MEGAVAULT_PROTOCOL.md'
LOGIN_SECTION = 'Segreti, credenziali e 1Password'
LOGIN_ENTRY = 'Ingresso operativo per ogni login'
LOGIN_ANCHOR = LOGIN_ENTRY.lower().replace(' ', '-')
LOGIN_URL = REMOTE.removesuffix('.git') + '/blob/' + REF.removeprefix('refs/heads/') + '/ai/' + LOGIN_SOURCE


class Blocked(RuntimeError):
    pass


def git(repo, *args, check=True):
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0')
    try:
        p = subprocess.run(['git', '-C', str(repo), *args], capture_output=True,
                           env=env, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Blocked('git_unavailable') from exc
    if check and p.returncode:
        # Do not echo remote/config values or Git stderr: they can contain secrets.
        raise Blocked('git_' + args[0] + '_failed')
    return p


def revision(repo, verified_sha=None):
    remote = git(repo, 'remote', 'get-url', 'origin').stdout.decode().strip()
    if remote.removesuffix('.git') != REMOTE.removesuffix('.git'):
        raise Blocked('unexpected_origin')
    if verified_sha is not None:
        if not re.fullmatch('[0-9a-f]{40}', verified_sha):
            raise Blocked('invalid_verified_sha')
        sha = verified_sha
    else:
        if REMOTE.startswith('https://github.com.invalid/'):
            raise Blocked('unconfigured_protocol_remote')
        lines = git(repo, 'ls-remote', 'origin', REF).stdout.decode().splitlines()
        if len(lines) != 1 or lines[0].split()[1:] != [REF]:
            raise Blocked('canonical_ref_unavailable')
        sha = lines[0].split()[0]
        if not re.fullmatch('[0-9a-f]{40}', sha):
            raise Blocked('invalid_remote_sha')
    if git(repo, 'cat-file', '-e', sha + '^{commit}', check=False).returncode:
        if verified_sha is not None:
            raise Blocked('verified_revision_missing')
        # Fetch the immutable commit only; no branch, index, DB or working tree writes.
        git(repo, 'fetch', '--no-tags', '--no-write-fetch-head', 'origin', sha)
    return sha


def blob(repo, sha, name):
    if name not in DOCUMENTS:
        raise Blocked('unsupported_document')
    try:
        return git(repo, 'show', sha + ':ai/' + name).stdout.decode('utf-8')
    except UnicodeError as exc:
        raise Blocked('invalid_utf8') from exc


def section(text, heading):
    if heading is None:
        # Only the routing preamble, not an accidental whole specialist document.
        return text.split('\n## ', 1)[0].rstrip() + '\n'
    lines = text.splitlines(keepends=True)
    matches = [(i, len(m[1])) for i, line in enumerate(lines)
               if (m := re.fullmatch(r'(#{1,6}) (.+?)\s*', line)) and m[2] == heading]
    if len(matches) != 1:
        raise Blocked('missing_or_ambiguous_heading')
    start, level = matches[0]
    end = len(lines)
    for i in range(start + 1, len(lines)):
        m = re.match(r'^(#{1,6}) ', lines[i])
        if m and len(m[1]) <= level:
            end = i
            break
    return ''.join(lines[start:end]).rstrip() + '\n'


def login_routes(text):
    """Resolve the entry table within one immutable blob, without following URLs."""
    guide = section(text, LOGIN_SECTION)
    entry = section(guide, LOGIN_ENTRY)
    titles = re.findall(r'^### (.+?) *$', guide, re.M)
    routes = {}
    for title in titles:
        # Simple headings keep the browser fragments and CLI selectors identical.
        anchor = title.lower().replace(' ', '-')
        if not re.fullmatch('[a-z0-9-]+', anchor) or anchor in routes:
            raise Blocked('login_anchor_ambiguous')
        body = section(text, title)
        steps = re.findall(r'^([0-9]+)\.(?:[ \t]+(.*))?$', body, re.M)
        if not steps or any(number != str(index) or not action.strip()
                            for index, (number, action) in enumerate(steps, start=1)):
            raise Blocked('login_steps_missing')
        routes[anchor] = title
    expected = {(title, anchor) for anchor, title in routes.items() if title != LOGIN_ENTRY}
    links = re.findall(r'\[([^\]]+)\]\(#([^)]+)\)', entry)
    if (routes.get(LOGIN_ANCHOR) != LOGIN_ENTRY or not expected
            or set(links) != expected or len(links) != len(expected)):
        raise Blocked('login_route_drift')
    return routes


def read(repo, selectors, verified_sha=None):
    sha = revision(repo, verified_sha)
    result = []
    for selector in selectors:
        name, sep, heading = selector.partition('#')
        if sep and name in (LOGIN_URL, 'ai/' + LOGIN_SOURCE):
            name = LOGIN_SOURCE
        source = blob(repo, sha, name)
        if name == LOGIN_SOURCE and sep and re.fullmatch('[a-z0-9-]+', heading):
            heading = login_routes(source).get(heading, heading)
        text = section(source, heading if sep else None)
        result.append(dict(path='ai/' + name, heading=heading if sep else None,
                           sha256=hashlib.sha256(text.encode()).hexdigest(), text=text))
    return dict(revision=sha, ref=REF, remote=REMOTE,
                remote_verified=verified_sha is None, sections=result)


def check(repo, verified_sha=None, consumer=None):
    sha = revision(repo, verified_sha)
    # Paths and routing anchors only. Content changes require no consumer rewrite.
    docs = {name: blob(repo, sha, name) for name in DOCUMENTS}
    if any(not body.strip() for body in docs.values()):
        raise Blocked('empty_document')
    section(docs['META_INFRASTRUCTURE.md'], 'Protocol resolution')
    routes = login_routes(docs[LOGIN_SOURCE])
    state = 'not_inspected'
    if consumer is not None:
        try:
            text = Path(consumer).read_text()
        except OSError as exc:
            raise Blocked('consumer_unavailable') from exc
        required = ('tools/protocol_resolver.py', *DOCUMENTS)
        if any(item not in text for item in required):
            raise Blocked('consumer_reference_drift')
        pointer = re.escape(LOGIN_URL + '#' + LOGIN_ANCHOR)
        if len(re.findall(r'(?:^|[\s(])' + pointer + r'(?=$|[\s)])', text)) != 1:
            raise Blocked('consumer_login_reference_drift')
        state = 'references_present'
    return dict(status='PASS', revision=sha, ref=REF, consumer=state,
                login_routes=len(routes) - 1, remote_verified=verified_sha is None,
                writes=0, browser='not_used')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, default=REPO, help='MegaVault checkout (default: containing checkout)')
    p.add_argument('--verified-sha', help='Reuse SHA already verified in this task/update; no fresh remote claim')
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('read')
    r.add_argument('selectors', nargs='+',
                   help='DOCUMENT.md#Exact heading, canonical login link, or DOCUMENT.md for preamble')
    c = sub.add_parser('check'); c.add_argument('--consumer', type=Path)
    args = p.parse_args()
    try:
        result = (read(args.repo, args.selectors, args.verified_sha) if args.command == 'read'
                  else check(args.repo, args.verified_sha, args.consumer))
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except Blocked as exc:
        print(json.dumps(dict(status='BLOCKED', reason=str(exc))))
        return 2


if __name__ == '__main__':
    sys.exit(main())
