"""The fixture manager process: `python -m pytest_globalfixtures.manager`.

Started by the main `pytest` process (see `plugin.py`) as a child in
its own session. It:

- imports the modules named by `--module`, which register global
  fixtures through `@global_fixture`;
- listens on a Unix socket in a private `mkdtemp` directory, speaking
  newline-delimited JSON: `{"id", "op", "args"}` -> `{"id", "ok"|"error"}`;
- prints one JSON ready line (`{"socket": ..., "run": ...}`) on stdout;
- runs until stdin reaches EOF (the parent closed it, or died), then
  deletes every remaining slice, stops every service, and prints one
  JSON exit line.

Slices belong to the connection that created them and are deleted as
soon as it closes, however the client process ended.
"""

from __future__ import annotations

import argparse
import importlib
import itertools
import json
import logging
import os
import random
import re
import shutil
import socketserver
import string
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .registry import REGISTRY, GlobalFixture, Registration, SliceName

log = logging.getLogger(__name__)

MAX_NAME_BYTES = 63  # postgres NAMEDATALEN - 1
PREFIX = "gft"  # slice name prefix, override with `--prefix`


def slice_name(run: str, seq: int, hint: Optional[str], prefix: str = PREFIX) -> str:
    """`<prefix>_<run>_<seq hex>[_<hint>]`, at most 63 bytes.

    The hint is lowercased and reduced to `[a-z0-9_]`; only the hint
    is truncated, so the unique prefix always survives.
    """
    base = f"{prefix}_{run}_{seq:x}"
    hint = re.sub(r"[^a-z0-9_]", "_", (hint or "").lower())
    if not hint:
        return base
    return f"{base}_{hint}"[:MAX_NAME_BYTES]


class ManagerError(Exception):
    """An error reported back to the requesting client."""


@dataclass
class Service:
    registration: Registration
    lock: threading.Lock = field(default_factory=threading.Lock)
    instance: Optional[GlobalFixture] = None
    attempts: int = 0


@dataclass
class SliceRecord:
    service: Service
    name: SliceName
    data: dict


class Manager:
    def __init__(self, base_dir: Path, run: str, prefix: str = PREFIX) -> None:
        self.base_dir = base_dir
        self.run = run
        self.prefix = prefix
        self.services = {name: Service(reg) for name, reg in REGISTRY.items()}
        self.slices: dict[int, SliceRecord] = {}
        self.lock = threading.Lock()
        self.seq = itertools.count(1)
        self.delete_failures = 0

    def _start(self, svc: Service) -> GlobalFixture:
        """Spawn or adopt lazily. A failure is not cached: the next
        request tries again, in a fresh directory."""
        with svc.lock:
            if svc.instance is not None:
                return svc.instance
            svc.attempts += 1
            name = svc.registration.name
            fx = svc.registration.instantiate()
            try:
                if fx.adopt(os.environ):
                    log.info("adopted %s", name)
                else:
                    d = self.base_dir / f"{name}-{svc.attempts}"
                    d.mkdir(parents=True)
                    fx.spawn(d)
                    log.info("spawned %s in %s", name, d)
            except Exception:
                log.exception("starting %s failed (attempt %d)", name, svc.attempts)
                try:
                    fx.stop()
                except Exception:
                    log.exception("stopping %s after a failed start failed", name)
                raise
            svc.instance = fx
            return fx

    def create(self, owned: set[int], fixture: str, hint=None, args=None) -> dict:
        svc = self.services.get(fixture)
        if svc is None:
            raise ManagerError(
                f"unknown global fixture {fixture!r}; registered: {sorted(self.services)}"
            )
        fx = self._start(svc)
        seq = next(self.seq)
        name = SliceName(
            slice_name(self.run, seq, hint, self.prefix), f"{self.run}{seq:x}"
        )
        data = fx.create_slice(name, dict(args or {}))
        with self.lock:
            self.slices[seq] = SliceRecord(svc, name, data)
            owned.add(seq)
        log.info("created %s/%s", fixture, name.full)
        return {"slice_id": seq, "name": name.full, "data": data}

    def delete(self, owned: set[int], slice_id: int) -> None:
        with self.lock:
            owned.discard(slice_id)
            rec = self.slices.pop(slice_id, None)
        if rec is None:
            return
        try:
            assert rec.service.instance is not None
            rec.service.instance.delete_slice(rec.name, rec.data)
            log.info("deleted %s/%s", rec.service.registration.name, rec.name.full)
        except Exception:
            # Logged and counted, never retried.
            self.delete_failures += 1
            log.exception("deleting %s failed", rec.name.full)

    def reclaim(self, owned: set[int]) -> None:
        for slice_id in sorted(owned):
            self.delete(owned, slice_id)

    def shutdown(self) -> None:
        with self.lock:
            remaining = set(self.slices)
        if remaining:
            log.info("deleting %d slices still held at shutdown", len(remaining))
        self.reclaim(remaining)
        for name, svc in self.services.items():
            with svc.lock:
                if svc.instance is None:
                    continue
                try:
                    svc.instance.stop()
                    log.info("stopped %s", name)
                except Exception:
                    log.exception("stopping %s failed", name)
                svc.instance = None


class Handler(socketserver.StreamRequestHandler):
    server: Server

    def handle(self) -> None:
        mgr = self.server.manager
        owned: set[int] = set()
        peer = "?"
        try:
            for line in self.rfile:
                req = json.loads(line)
                op, args = req.get("op"), req.get("args") or {}
                try:
                    if op == "hello":
                        peer = f"{args.get('worker')}/{args.get('pid')}"
                        log.info("hello from %s", peer)
                        result = {"run": mgr.run}
                    elif op == "slice.create":
                        result = mgr.create(owned, **args)
                    elif op == "slice.delete":
                        mgr.delete(owned, args["slice_id"])
                        result = {}
                    else:
                        raise ManagerError(f"unknown op {op!r}")
                    resp = {"id": req.get("id"), "ok": result}
                except Exception as e:
                    resp = {"id": req.get("id"), "error": f"{type(e).__name__}: {e}"}
                self.wfile.write(json.dumps(resp).encode() + b"\n")
                self.wfile.flush()
        except (ConnectionError, ValueError):
            log.exception("connection from %s broke", peer)
        finally:
            if owned:
                log.info("%s went away, reclaiming %d slices", peer, len(owned))
            mgr.reclaim(owned)


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, manager: Manager) -> None:
        self.manager = manager
        super().__init__(path, Handler)


def _emit(obj: dict) -> None:
    try:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, ValueError):
        pass  # the parent is gone; nobody to tell


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pytest_globalfixtures.manager")
    p.add_argument("--base-dir", type=Path, required=True)
    p.add_argument("--module", action="append", default=[])
    p.add_argument("--prefix", default=PREFIX, help="slice name prefix")
    a = p.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(threadName)s %(levelname)s %(message)s",
    )
    for m in a.module:
        importlib.import_module(m)

    a.base_dir.mkdir(parents=True, exist_ok=True)
    run = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    mgr = Manager(a.base_dir, run, a.prefix)

    sockdir = tempfile.mkdtemp(prefix="pytest-globalfixtures-")
    path = os.path.join(sockdir, "manager.sock")
    server = Server(path, mgr)
    threading.Thread(target=server.serve_forever, name="server", daemon=True).start()
    log.info("run %s serving %s on %s", run, sorted(mgr.services), path)
    _emit({"socket": path, "run": run})

    # Block until the parent closes our stdin, or dies.
    while sys.stdin.buffer.read(4096):
        pass
    log.info("stdin closed, shutting down")

    server.shutdown()
    server.server_close()
    mgr.shutdown()
    shutil.rmtree(sockdir, ignore_errors=True)
    _emit({"exit": 0, "delete_failures": mgr.delete_failures})
    return 0


if __name__ == "__main__":
    sys.exit(main())
