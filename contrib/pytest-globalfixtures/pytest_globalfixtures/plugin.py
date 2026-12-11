"""pytest plugin: run the fixture manager for one `pytest` invocation.

The main `pytest` process (the xdist controller, or the only process
without xdist) starts the manager in `pytest_sessionstart`, before
xdist spawns workers, and hands its socket to every test process
through `PYTEST_FIXTURE_MANAGER_SOCKET` in the inherited environment.
Every test process, including the main one when it runs tests itself,
connects as an ordinary client through the `fixture_manager` fixture.
"""

from __future__ import annotations

import json
import os
import selectors
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

import pytest

from .client import PREFIX_ENV, SOCKET_ENV, Client
from .registry import registered_modules

READY_TIMEOUT = 30
STOP_TIMEOUT = 10


@dataclass
class RunningManager:
    proc: subprocess.Popen
    log_path: Path


MANAGER = pytest.StashKey[RunningManager]()


def _read_line(proc: subprocess.Popen, timeout: float) -> Optional[dict]:
    """One JSON line from the manager's stdout, or None on timeout/EOF."""
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout
    buf = b""
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while b"\n" not in buf:
            left = deadline - time.monotonic()
            if left <= 0 or not sel.select(left):
                return None
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                return None
            buf += chunk
    return json.loads(buf.split(b"\n", 1)[0])


def _tail(path: Path, lines: int = 40) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return "<no manager log>"


def _killpg(proc: subprocess.Popen) -> None:
    """Kill the manager's process group: the manager and every
    service it spawned."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def pytest_sessionstart(session: pytest.Session) -> None:
    config = session.config
    if hasattr(config, "workerinput") or config.option.collectonly:
        return

    modules = registered_modules()
    if not modules:
        # This project registers no global fixtures: installing the
        # plugin must not cost a manager process in every run.
        return

    base = config._tmp_path_factory.getbasetemp() / "global"
    base.mkdir(parents=True, exist_ok=True)
    log_path = base / "manager.log"

    env = dict(os.environ)
    # Let the manager import whatever we can import (registered
    # fixture modules may live next to the tests).
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p and os.path.isdir(p))
    cmd = [sys.executable, "-m", "pytest_globalfixtures.manager", "--base-dir", str(base)]
    if prefix := os.environ.get(PREFIX_ENV):
        cmd += ["--prefix", prefix]
    for m in modules:
        cmd += ["--module", m]

    with open(log_path, "wb") as log:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=log,
            env=env,
            # Own session: terminal signals don't reach the manager
            # (it always shuts down through stdin EOF), and we can
            # killpg it together with its services.
            start_new_session=True,
        )

    ready = _read_line(proc, READY_TIMEOUT)
    if ready is None:
        _killpg(proc)
        proc.wait()
        pytest.exit(
            f"fixture manager did not become ready within {READY_TIMEOUT}s "
            f"(exit code {proc.returncode}), log {log_path}:\n{_tail(log_path)}",
            returncode=3,
        )

    os.environ[SOCKET_ENV] = ready["socket"]
    config.stash[MANAGER] = RunningManager(proc, log_path)


def pytest_unconfigure(config: pytest.Config) -> None:
    mgr = config.stash.get(MANAGER, None)
    if mgr is None:
        return
    del config.stash[MANAGER]
    os.environ.pop(SOCKET_ENV, None)

    proc = mgr.proc
    assert proc.stdin is not None
    proc.stdin.close()  # EOF: the same shutdown path as our own death
    try:
        proc.wait(STOP_TIMEOUT)
    except subprocess.TimeoutExpired:
        sys.stderr.write(
            f"fixture manager did not stop within {STOP_TIMEOUT}s, killing it "
            f"and its services; log {mgr.log_path}\n"
        )
    # Also sweeps anything a service left behind in the group.
    _killpg(proc)
    proc.wait()

    assert proc.stdout is not None
    tail = proc.stdout.read().strip().splitlines()
    proc.stdout.close()
    failures = json.loads(tail[-1]).get("delete_failures", 0) if tail else 0
    if proc.returncode != 0 or failures:
        sys.stderr.write(
            f"fixture manager exited with {proc.returncode}, "
            f"{failures} slice deletions failed; log {mgr.log_path}:\n"
            f"{_tail(mgr.log_path)}\n"
        )


@pytest.fixture(scope="session")
def fixture_manager() -> Iterator[Client]:
    """This test process's connection to the fixture manager.

    Request slices with `fixture_manager.slice(name, hint=..., **args)`;
    the pytest fixture wrapping that call decides the slice's scope.
    """
    client = Client()
    yield client
    client.close()
