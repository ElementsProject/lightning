"""RabbitMQ as a global fixture: one broker, one vhost per slice.

Adopt an existing broker by setting both `PYTEST_RABBITMQ_URI` (the amqp
port) and `PYTEST_RABBITMQ_ADMIN_URI` (the management API port); the
management user must be allowed to create and delete vhosts. With
neither set the manager spawns `rabbitmq-server` itself.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import time
from pathlib import Path
from textwrap import dedent
from typing import Mapping, Optional
from urllib.parse import quote, urlsplit

import psutil
import requests

from .registry import GlobalFixture, Slice, SliceName, global_fixture

START_TIMEOUT = 60
AUTH = ("guest", "guest")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RabbitMQSlice(Slice):
    """A vhost of the shared broker."""

    def __init__(self, client, slice_id, name, data) -> None:
        super().__init__(client, slice_id, name, data)
        self.vhost: str = data["vhost"]
        self.host: str = data["host"]
        self.port: int = data["port"]
        self.uri: str = data["uri"]
        self.user: str = data.get("user", AUTH[0])
        self.password: str = data.get("password", AUTH[1])

    def connection(self):
        """A pika BlockingConnection to this vhost."""
        import pika

        return pika.BlockingConnection(
            pika.ConnectionParameters(
                host=self.host,
                port=self.port,
                virtual_host=self.vhost,
                credentials=pika.PlainCredentials(self.user, self.password),
            )
        )


@global_fixture("rabbitmq")
class RabbitMQFixture(GlobalFixture):
    slice_cls = RabbitMQSlice

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.host = "127.0.0.1"
        self.amqp_port = 0
        self.admin_url = ""
        self.auth = AUTH  # management API
        self.amqp_auth = AUTH  # what tests connect with
        self.proc: Optional[subprocess.Popen] = None

    def _vhost_url(self, vhost: str) -> str:
        return f"{self.admin_url}/api/vhosts/{quote(vhost, safe='')}"

    def adopt(self, env: Mapping[str, str]) -> bool:
        amqp_uri = env.get("PYTEST_RABBITMQ_URI")
        admin_uri = env.get("PYTEST_RABBITMQ_ADMIN_URI")
        if amqp_uri is None and admin_uri is None:
            return False
        if amqp_uri is None or admin_uri is None:
            raise ValueError(
                "Either both PYTEST_RABBITMQ_ADMIN_URI and PYTEST_RABBITMQ_URI must be set, or neither."
            )
        amqp, admin = urlsplit(amqp_uri), urlsplit(admin_uri)
        self.host = amqp.hostname or "localhost"
        self.amqp_port = amqp.port or 5672
        self.amqp_auth = (amqp.username or AUTH[0], amqp.password or AUTH[1])
        self.auth = (admin.username or AUTH[0], admin.password or AUTH[1])
        self.admin_url = (
            f"{admin.scheme or 'http'}://{admin.hostname}:{admin.port or 15672}"
        )
        requests.get(
            f"{self.admin_url}/api/overview", auth=self.auth, timeout=10
        ).raise_for_status()  # fail now if unreachable
        return True

    def spawn(self, base_dir: Path) -> None:
        self.amqp_port = _free_port()
        admin_port = _free_port()
        dist_port = _free_port()
        plugins = base_dir / "plugins.txt"
        config = base_dir / "rabbitmq.conf"
        plugins.write_text("[rabbitmq_management].")
        config.write_text(
            dedent(f"""\
            management.tcp.port = {admin_port}
            management.tcp.ip   = 127.0.0.1
            """)
        )
        env = dict(os.environ)
        env.update(
            {
                "RABBITMQ_CONFIG_FILE": str(config),
                "RABBITMQ_MNESIA_BASE": str(base_dir / "mnesia"),
                "RABBITMQ_LOG_BASE": str(base_dir / "logs"),
                "RABBITMQ_NODE_IP_ADDRESS": "127.0.0.1",
                "RABBITMQ_NODE_PORT": str(self.amqp_port),
                "RABBITMQ_NODENAME": f"{os.urandom(8).hex()}@localhost",
                "RABBITMQ_ENABLED_PLUGINS_FILE": str(plugins),
                "RABBITMQ_DIST_PORT": str(dist_port),
            }
        )
        log = open(base_dir / "rabbitmq.log", "wb")
        self.proc = subprocess.Popen(
            ["rabbitmq-server"], env=env, stdout=log, stderr=subprocess.STDOUT
        )
        log.close()
        self.admin_url = f"http://127.0.0.1:{admin_port}"
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"rabbitmq-server exited with {self.proc.returncode}, see {base_dir}/rabbitmq.log"
                )
            try:
                r = requests.get(
                    f"{self.admin_url}/api/overview", auth=self.auth, timeout=5
                )
                if r.ok:
                    with socket.create_connection((self.host, self.amqp_port), 5):
                        return
            except (requests.RequestException, OSError):
                pass
            if time.monotonic() > deadline:
                self.stop()
                raise TimeoutError(
                    f"rabbitmq-server not ready after {START_TIMEOUT}s, see {base_dir}/rabbitmq.log"
                )
            time.sleep(0.2)

    def create_slice(self, name: SliceName, args: dict) -> dict:
        requests.put(
            self._vhost_url(name.full), auth=self.auth, timeout=30
        ).raise_for_status()
        user, password = self.amqp_auth
        try:
            # The creating (management) user gets access implicitly; the
            # amqp user may be a different one.
            requests.put(
                f"{self.admin_url}/api/permissions/{quote(name.full, safe='')}/{quote(user, safe='')}",
                json={"configure": ".*", "write": ".*", "read": ".*"},
                auth=self.auth,
                timeout=30,
            ).raise_for_status()
        except Exception:
            self.delete_slice(name, {"vhost": name.full})
            raise
        userinfo = f"{quote(user, safe='')}:{quote(password, safe='')}"
        return {
            "vhost": name.full,
            "host": self.host,
            "port": self.amqp_port,
            "user": user,
            "password": password,
            "uri": f"amqp://{userinfo}@{self.host}:{self.amqp_port}/{quote(name.full, safe='')}",
        }

    def delete_slice(self, name: SliceName, data: dict) -> None:
        r = requests.delete(self._vhost_url(data["vhost"]), auth=self.auth, timeout=30)
        if r.status_code != 404:
            r.raise_for_status()

    def stop(self) -> None:
        """SIGTERM the whole rabbitmq-server tree (script, erl, beam), then kill."""
        if self.proc is None:
            return
        try:
            root = psutil.Process(self.proc.pid)
            procs = root.children(recursive=True) + [root]
        except psutil.NoSuchProcess:
            procs = []
        for p in procs:
            try:
                p.send_signal(signal.SIGTERM)
            except psutil.NoSuchProcess:
                pass

        # Containers without a reaping init keep dead grandchildren as
        # zombies, which `psutil.wait_procs` would wait on until timeout.
        # A zombie is dead, so poll for non-zombies instead.
        def alive() -> list[psutil.Process]:
            out = []
            for p in procs:
                try:
                    if p.status() != psutil.STATUS_ZOMBIE:
                        out.append(p)
                except psutil.NoSuchProcess:
                    pass
            return out

        deadline = time.monotonic() + 20
        while alive() and time.monotonic() < deadline:
            time.sleep(0.1)
        for p in alive():
            try:
                p.kill()
            except psutil.NoSuchProcess:
                pass
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
        self.proc = None
