# pytest-globalfixtures

A pytest plugin that runs *global* fixtures — long-lived services
shared by every test — in a single manager process instead of once per
test or once per xdist worker.

Each `pytest` invocation (the xdist controller) starts one fixture
manager; every test process asks it for a *slice* of a service: its own
database on the shared postgres server, its own vhost on the shared
rabbitmq, and so on. Slices belong to the connection that created them
and are deleted as soon as that test process ends, crashed or not. The
manager (and everything it spawned) dies when the pytest session ends.

## Usage

Install it, register your services, and request slices from tests:

```python
# conftest.py  (the plugin self-registers via entry point; nothing needed)

# services.py
from pytest_globalfixtures.registry import GlobalFixture, global_fixture

@global_fixture("counter")
class Counter(GlobalFixture):
    def spawn(self, base_dir): ...
    def create_slice(self, name, args) -> dict: ...
    def delete_slice(self, name, data): ...
```

```python
def test_something(fixture_manager):
    with fixture_manager.slice("counter") as s:
        ...
```

A postgres registration ships in `pytest_globalfixtures.postgres`:
import that module to register `postgres` (and `postgres_node`)
slices — one shared server, one database per test, adopted externally
via `PYTEST_POSTGRES_ADMIN_DSN` if set.

## Environment

- `PYTEST_FIXTURE_MANAGER_SOCKET`: set by the plugin in the main
  process and inherited by xdist workers; clients find the manager
  through it.
- `PYTEST_FIXTURE_PREFIX`: optional override for the slice-name prefix
  (default `gft`).
- `PYTEST_POSTGRES_ADMIN_DSN` / `PYTEST_POSTGRES_NODE_ADMIN_DSN`:
  adopt an already-running postgres instead of spawning one.
