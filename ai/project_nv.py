"""One tracked release number; display never changes its source."""
from pathlib import Path
import re
import sys


def parse_nv(raw):
    if isinstance(raw, str):
        raw = raw.encode('ascii')
    if not re.fullmatch(rb'[1-9][0-9]*\n', raw):
        raise ValueError('NV.txt must contain one positive decimal integer and LF')
    value = int(raw)
    if value > 9223372036854775807:
        raise ValueError('NV exceeds registry integer range')
    return value


def banner(root, args, stream=None):
    if stream is None:
        if not sys.stdout.isatty() or not sys.stderr.isatty():
            return
        stream = sys.stderr
    # JSON stays byte-for-byte valid even without an explicit --json flag.
    if not stream.isatty() or '--json' in args:
        return
    try:
        value = parse_nv((Path(root) / 'NV.txt').read_bytes())
        if (Path(root) / 'version.txt').exists():
            raise ValueError('conflicting legacy source')
        label = f'NV {value}'
    except (OSError, ValueError, UnicodeError):
        label = 'NV unavailable (missing or inconsistent source)'
    print(label, file=stream)
