"""Run fixed local Git reads with external diff, fetch and credential prompts disabled."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .localio import MAX_BYTES

GIT = shutil.which("git")


def local_git(root: Path, *args: str, timeout: int):
    if GIT is None:
        raise FileNotFoundError("Git is required for revision or diff checks")
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1",
               GIT_OPTIONAL_LOCKS="0", GIT_LITERAL_PATHSPECS="0")
    with tempfile.TemporaryFile() as output:
        completed = subprocess.run(
            [GIT, "--no-pager", "-c", "core.fsmonitor=false", "-C", str(root), *args],
            env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False,
        )
        output.seek(0)
        data = output.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Git output exceeds the audit input limit")
    return subprocess.CompletedProcess(completed.args, completed.returncode, data.decode("utf-8", "replace"), "")
