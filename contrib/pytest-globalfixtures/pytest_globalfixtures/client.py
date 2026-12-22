"""Client side of the fixture manager: one connection per test process."""

from __future__ import annotations

import itertools
import json
import os
import socket
import threading
from typing import Any, Optional

from .registry import REGISTRY, Slice

SOCKET_ENV = "PYTEST_FIXTURE_MANAGER_SOCKET"
PREFIX_ENV = "PYTEST_FIXTURE_PREFIX"  # optional slice-name prefix override


class FixtureManagerError(RuntimeError):
    """The manager refused or failed a request."""


class FixtureManagerGone(RuntimeError):
    """The connection to the manager is lost; it died or shut down."""


class Client:
    def __init__(self, path: Optional[str] = None) -> None:
        path = path or os.environ.get(SOCKET_ENV)
        if not path:
            raise FixtureManagerError(
                f"{SOCKET_ENV} is not set: the main pytest process did not start a "
                "fixture manager (is pytest_globalfixtures.plugin loaded?)"
            )
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self.rfile = self.sock.makefile("rb")
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        self.closed = False
        self.call(
            "hello",
            worker=os.environ.get("PYTEST_XDIST_WORKER", "main"),
            pid=os.getpid(),
        )

    def call(self, op: str, **args: Any) -> Any:
        with self.lock:
            if self.closed:
                raise FixtureManagerGone("connection to the fixture manager is closed")
            req_id = next(self.ids)
            msg = json.dumps({"id": req_id, "op": op, "args": args}).encode() + b"\n"
            try:
                self.sock.sendall(msg)
                line = self.rfile.readline()
            except OSError as e:
                raise FixtureManagerGone(f"lost the fixture manager: {e}") from e
            if not line:
                raise FixtureManagerGone("the fixture manager closed the connection")
        resp = json.loads(line)
        if "error" in resp:
            raise FixtureManagerError(f"{op}: {resp['error']}")
        return resp["ok"]

    def slice(self, fixture: str, hint: Optional[str] = None, **args: Any) -> Slice:
        """Request a slice of `fixture`. The manager picks the name;
        `hint` only makes it readable."""
        reg = REGISTRY.get(fixture)
        if reg is None:
            raise FixtureManagerError(
                f"unknown global fixture {fixture!r}; is its module imported?"
            )
        r = self.call("slice.create", fixture=fixture, hint=hint, args=args)
        return reg.cls.slice_cls.from_wire(self, r["slice_id"], r["name"], r["data"])

    def release(self, slice_id: int) -> None:
        self.call("slice.delete", slice_id=slice_id)

    def close(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            self.rfile.close()
            self.sock.close()
