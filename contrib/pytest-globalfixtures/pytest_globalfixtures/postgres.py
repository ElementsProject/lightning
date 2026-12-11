"""PostgreSQL as a global fixture: one server, one database per slice.

Two independent registrations of the same class:

- `postgres`: the default one server, one database per slice. Adopt an
  externally started server with `PYTEST_POSTGRES_ADMIN_DSN`.
- `postgres_node`: a second, separate server for suites that need two
  distinct pools of databases. Adopt with
  `PYTEST_POSTGRES_NODE_ADMIN_DSN`. Slices of a registration with the
  `user_prefix` option also drop the `user_<key>_*` databases and roles
  created for them when they are released.

The admin DSN must name a role with CREATEDB and CREATEROLE. Slices
reuse its credentials, only swapping in their own database.
"""

from __future__ import annotations

import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit, urlunsplit

import psycopg2
import psycopg2.extensions
from psycopg2 import sql

from .registry import GlobalFixture, Slice, SliceName, global_fixture

START_TIMEOUT = 30


def _with_dbname(dsn: str, dbname: str) -> str:
    parts = urlsplit(dsn)
    return urlunsplit(parts._replace(path="/" + dbname))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _bindir() -> Path:
    for tool in ("pg_config",):
        pg_config = shutil.which(tool)
        if pg_config:
            d = Path(
                subprocess.check_output([pg_config, "--bindir"], text=True).strip()
            )
            if (d / "initdb").exists() and (d / "postgres").exists():
                return d
    initdb = shutil.which("initdb")
    if initdb and shutil.which("postgres"):
        return Path(initdb).parent
    raise RuntimeError(
        "cannot find `initdb` and `postgres` (pg_config --bindir or PATH)"
    )


class PostgresSlice(Slice):
    """A database of the shared server, with the pyln `PostgresDb` surface."""

    def __init__(self, client, slice_id, name, data) -> None:
        super().__init__(client, slice_id, name, data)
        self.dbname: str = data["dbname"]
        self.port: int = data["port"]
        self.user_prefix: Optional[str] = data.get("user_prefix")
        self.provider: Any = None  # set by pyln's node_factory
        self._conn = None

    def get_dsn(self) -> str:
        return self.data["dsn"]

    @property
    def conn(self):
        if self._conn is None:
            self._conn = psycopg2.connect(self.get_dsn())
        return self._conn

    def query(self, query: str) -> list[dict]:
        with self.conn.cursor() as cur:
            cur.execute(query)
            if cur.description is None:
                return []
            cols = [c.name for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def execute(self, query: str, params: tuple = ()) -> None:
        with self.conn, self.conn.cursor() as cur:
            cur.execute(query, params)

    def executemany(self, query: str, seq_of_params: list[tuple]) -> None:
        with self.conn, self.conn.cursor() as cur:
            cur.executemany(query.replace("?", "%s"), seq_of_params)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def stop(self) -> None:
        """pyln calls this on node teardown; the slice outlives it."""
        self.close()


@global_fixture("postgres", adopt_env="PYTEST_POSTGRES_ADMIN_DSN")
@global_fixture(
    "postgres_node", adopt_env="PYTEST_POSTGRES_NODE_ADMIN_DSN", user_prefix=True
)
class PostgresFixture(GlobalFixture):
    slice_cls = PostgresSlice

    def __init__(
        self, name: str, adopt_env: Optional[str] = None, user_prefix: bool = False
    ) -> None:
        super().__init__(name)
        self.adopt_env = adopt_env
        self.user_prefix = user_prefix
        self.admin_dsn: str = ""
        self.port: int = 0
        self.proc: Optional[subprocess.Popen] = None

    def _admin(self):
        conn = psycopg2.connect(self.admin_dsn)
        conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
        return conn

    def adopt(self, env: Mapping[str, str]) -> bool:
        dsn = env.get(self.adopt_env) if self.adopt_env else None
        if not dsn:
            return False
        self.admin_dsn = dsn
        self.port = urlsplit(dsn).port or 5432
        self._admin().close()  # fail now if unreachable
        return True

    def spawn(self, base_dir: Path) -> None:
        bindir = _bindir()
        pgdata = base_dir / "pgdata"
        subprocess.run(
            [
                bindir / "initdb",
                "-D",
                pgdata,
                "-U",
                "postgres",
                "--auth=trust",
                "-E",
                "UTF8",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.port = _free_port()
        log = open(base_dir / "postgres.log", "wb")
        self.proc = subprocess.Popen(
            [
                bindir / "postgres",
                "-D",
                pgdata,
                "-p",
                str(self.port),
                "-c",
                "listen_addresses=127.0.0.1",
                "-c",
                "unix_socket_directories=",
                "-c",
                "max_connections=1000",
                "-c",
                "shared_buffers=240MB",
                "-c",
                "fsync=off",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        log.close()
        self.admin_dsn = f"postgres://postgres@127.0.0.1:{self.port}/postgres"
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"postgres exited with {self.proc.returncode}, see {base_dir}/postgres.log"
                )
            try:
                self._admin().close()
                return
            except psycopg2.OperationalError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)

    def create_slice(self, name: SliceName, args: dict) -> dict:
        conn = self._admin()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name.full))
                )
        finally:
            conn.close()
        data = {
            "dbname": name.full,
            "port": self.port,
            "dsn": _with_dbname(self.admin_dsn, name.full),
        }
        if self.user_prefix:
            data["user_prefix"] = name.key
        return data

    def delete_slice(self, name: SliceName, data: dict) -> None:
        conn = self._admin()
        try:
            with conn.cursor() as cur:
                dbs = [name.full]
                roles: list[str] = []
                if data.get("user_prefix"):
                    pattern = f"user\\_{data['user_prefix']}\\_%"
                    cur.execute(
                        "SELECT datname FROM pg_database WHERE datname LIKE %s",
                        (pattern,),
                    )
                    dbs += [r[0] for r in cur.fetchall()]
                    cur.execute(
                        "SELECT rolname FROM pg_roles WHERE rolname LIKE %s", (pattern,)
                    )
                    roles = [r[0] for r in cur.fetchall()]
                for db in dbs:
                    cur.execute(
                        sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                            sql.Identifier(db)
                        )
                    )
                for role in roles:
                    cur.execute(
                        sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role))
                    )
        finally:
            conn.close()

    def stop(self) -> None:
        if self.proc is None:
            return
        self.proc.send_signal(signal.SIGINT)  # fast shutdown
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc = None


class SliceDbProvider:
    """pyln's `db_provider` interface on top of `postgres` slices.

    Every `get_db` call takes a fresh slice; `release_all` gives them
    back. `start`/`stop` are no-ops: the server belongs to the run.
    """

    def __init__(self, client, fixture: str = "postgres") -> None:
        self.client = client
        self.fixture = fixture
        self.slices: list[PostgresSlice] = []

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def get_db(self, node_directory: str, testname: str, node_id: int) -> PostgresSlice:
        s = self.client.slice(self.fixture, hint=f"{testname}_{node_id}")
        self.slices.append(s)
        return s

    def release_all(self) -> None:
        while self.slices:
            self.slices.pop().release()
