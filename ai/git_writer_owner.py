"""Use the Git writer selected by the installed repo-task command.

The original regular shell launcher remains authoritative during staging.
An explicit symlink to MegaVault's entrypoint selects the bundled code. A
checkout, an environment variable or an upstream update cannot opt in.
"""
import importlib
from pathlib import Path
import sys


_MODULES = (
    'repo_single_writer', 'repo_gc', 'retired_git_sources',
    'command_catalog_bridge', 'github_credentials', 'private_bootstrap',
)


def entrypoint():
    home = Path.home()
    launcher = home / '.local/bin/repo-task'
    from . import installation
    original = installation.writer_layout().get(
        'legacy_entry', home / '.local/lib/megavault/git_writer/repo_single_writer.py')
    bundled = home / 'MegaVault/tools/git_writer/repo_single_writer.py'
    target = original
    if launcher.is_symlink():
        try:
            target = launcher.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError('repo-task link cannot be resolved') from exc
        if target not in (original, bundled):
            raise ValueError('unrecognized repo-task target')
    for name in _MODULES:
        path = target.parent / (name + '.py')
        if path.is_symlink() or not path.is_file():
            raise ValueError('incomplete Git writer installation')
    return target


def load_writer():
    """Keep the CLI, the owner and its lazily imported GC on the same revision."""
    root = entrypoint().parent
    for name in _MODULES:
        expected = root / (name + '.py')
        loaded = sys.modules.get(name)
        if loaded is not None and Path(getattr(loaded, '__file__', '') or '') != expected:
            raise ValueError('Git writer origin changed; restart this process')
    if not sys.path or sys.path[0] != str(root):
        if str(root) in sys.path:
            sys.path.remove(str(root))
        sys.path.insert(0, str(root))
    return importlib.import_module('repo_single_writer')
