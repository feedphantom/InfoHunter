"""Resolve optional CLIs in this Python environment before inherited PATH."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import sysconfig


_WINDOWS = os.name == "nt"


def _script_directories() -> list[Path]:
    # Keep symlinks intact: resolving .venv/bin/python would select the base
    # interpreter's directory instead of this environment's scripts.
    directories = [Path(sys.executable).absolute().parent]
    configured = sysconfig.get_path("scripts")
    if configured:
        candidate = Path(configured).absolute()
        if candidate not in directories:
            directories.append(candidate)
    return directories


def resolve_tool(command: str) -> str | None:
    """Return an absolute CLI path without changing process environment state."""
    if not command or Path(command).name != command or any(char in command for char in ("/", "\\", "\x00")):
        raise ValueError("An optional tool must be specified by its command name.")
    names = (command + ".exe", command) if _WINDOWS else (command,)
    for directory in _script_directories():
        for name in names:
            candidate = directory / name
            if candidate.is_file() and (_WINDOWS or os.access(candidate, os.X_OK)):
                return str(candidate)
    found = shutil.which(command)
    return str(Path(found).absolute()) if found else None


def require_tool(command: str) -> str:
    """Resolve a tool or fail before launching an unrelated/bare command."""
    resolved = resolve_tool(command)
    if resolved is None:
        raise FileNotFoundError(f"{command} is not installed in this Python environment or on PATH.")
    return resolved
