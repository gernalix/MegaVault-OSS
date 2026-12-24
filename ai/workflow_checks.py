"""Static checks and bounded execution for already selected capsule commands."""

from __future__ import annotations

import ast
from importlib.machinery import PathFinder
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time


def _executable(name: str, cwd: Path, env: dict) -> Path | None:
    if "/" in name:
        target = cwd / name
        return target if target.is_file() and os.access(target, os.X_OK) else None
    search = os.pathsep.join(str(cwd / p) for p in os.get_exec_path(env))
    found = shutil.which(name, path=search)
    return Path(found) if found else None


def preflight(argv: list[str], cwd: Path) -> str | None:
    """Check direct inputs. Never evaluate shell text or import the target module."""
    env = dict(os.environ)
    program = _executable(argv[0], cwd, env)
    args = argv[1:]
    if program and program.name == "env":
        while args and re.match(r"^[A-Za-z_]\w*=", args[0]):
            key, value = args.pop(0).split("=", 1)
            env[key] = value
        if not args or args[0].startswith("-"):
            return None
        program = _executable(args.pop(0), cwd, env)
    if not program:
        return "missing or non-executable command"
    python = bool(re.fullmatch(r"python(?:3(?:\.\d+)?)?", program.name))
    if not python and program.name not in {"sh", "bash", "node"}:
        return None
    # Interpreter-specific options and wrappers may change the import path or
    # consume the next argument. Pass through anything we cannot resolve safely.
    native = (python and program.parent == Path(sys.executable).parent
              and program.samefile(sys.executable) and "PYTHONHOME" not in env)
    while args:
        token = args.pop(0)
        if token == "--":
            if not args:
                return None
            token = args.pop(0)
        elif token == "-m" and native and args:
            return _missing_module(args[0], cwd, cwd, env)
        elif token == "-c" and native and args:
            return _python_inputs(args[0], cwd, cwd, env)
        elif token.startswith("-"):
            if ((python and re.fullmatch(r"-[BbuOqv]+", token))
                    or (program.name in {"sh", "bash"} and re.fullmatch(r"-[euxn]+", token))):
                continue
            return None
        script = cwd / token
        if python and script.is_dir():
            script /= "__main__.py"
        if not script.is_file() or not os.access(script, os.R_OK):
            return "missing or unreadable script"
        if native and script.suffix == ".py" and script.stat().st_size <= 2**20:
            return _python_inputs(script.read_bytes(), script.resolve().parent, cwd, env)
        return None
    return None


def _missing_module(name: str, root: Path, cwd: Path, env: dict) -> str | None:
    module = name.split(".", 1)[0]
    paths = [str(root), *(str(cwd / p) for p in env.get("PYTHONPATH", "").split(os.pathsep)),
             *sys.path[1:]]
    if (module.isidentifier() and module not in (*sys.builtin_module_names, "__main__")
            and PathFinder.find_spec(module, paths) is None):
        return f"missing Python module: {module}"
    return None


def _python_inputs(source: bytes | str, root: Path, cwd: Path, env: dict) -> str | None:
    try:
        compile(source, "<capsule>", "exec", dont_inherit=True)
        tree = ast.parse(source, filename="<capsule>")
    except (SyntaxError, ValueError, OverflowError):
        return "invalid Python syntax"
    # Stop at executable code, which may adjust sys.path. Ignore conditional,
    # optional and relative imports. Only look up the top-level name.
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            modules = [node.module]
        else:
            break
        for name in modules:
            if issue := _missing_module(name, root, cwd, env):
                return issue
    return None


def _stop(process: subprocess.Popen) -> None:
    # Keep the group leader unreaped during the grace period so its PID cannot
    # be reused while a descendant ignores TERM.
    if process.returncode is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            time.sleep(0.3)
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def execute(argv: list[str], cwd: Path, timeout: int, show_output: bool) -> dict:
    start = time.monotonic()
    stream = sys.stderr if show_output else subprocess.DEVNULL
    reason = None
    try:
        process = subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, start_new_session=True,
        )
    except OSError:
        code, reason = 126, "execution failed"
    else:
        try:
            code = process.wait(timeout=timeout)
            if code == 124:
                reason = "command returned 124"
            elif code < 0:
                reason = f"signal {-code}"
        except subprocess.TimeoutExpired:
            _stop(process)
            code, reason = 124, "timeout"
        except BaseException:
            _stop(process)
            raise
    return {"exit_code": code, "reason": reason, "timeout_seconds": timeout,
            "elapsed_seconds": round(time.monotonic() - start, 3)}
