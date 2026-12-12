"""The service-author API: global fixtures, their slices, and registration.

A service is one module holding both halves:

- a `GlobalFixture` subclass, instantiated and driven by the fixture
  manager, which spawns or adopts the service and creates and deletes
  slices on it;
- a `Slice` subclass, used by test code, which wraps the JSON data
  returned by `GlobalFixture.create_slice` in a typed object.

Register the server half with `@global_fixture(name, **options)`. One
class may be registered several times under different names; each
registration becomes its own independent service, constructed as
`cls(name, **options)`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping

if TYPE_CHECKING:
    from .client import Client


@dataclass(frozen=True)
class SliceName:
    """The name the manager assigns to a slice.

    `full` is the database/vhost name. `key` is the short, unique
    `<run><seq>` part, for services that must derive further names
    (e.g. `user_<key>_<id>` databases a service derives from the key).
    """

    full: str
    key: str


class GlobalFixture:
    """Server half of a service. Runs inside the fixture manager.

    `spawn` or `adopt` is called once, lazily, on the first request
    for a slice. All methods are called from manager threads and must
    be synchronous; the manager serialises start/stop per fixture,
    but `create_slice` and `delete_slice` may run concurrently.
    """

    slice_cls: type[Slice]

    def __init__(self, name: str, **options: Any) -> None:
        self.name = name
        self.options = options

    def adopt(self, env: Mapping[str, str]) -> bool:
        """Use an already-running service if configured in `env`.

        Return False if none of this fixture's envvars are set (the
        manager then spawns). Raise if only some of them are set.
        """
        raise NotImplementedError

    def spawn(self, base_dir: Path) -> None:
        """Start the service, keeping its state under `base_dir`.

        Spawned processes must stay in the manager's process group
        (no `start_new_session`), so the controller can kill them.
        """
        raise NotImplementedError

    def create_slice(self, name: SliceName, args: dict) -> dict:
        """Create a slice and return its JSON-serialisable data.

        Must be all-or-nothing: undo any partial work before raising.
        """
        raise NotImplementedError

    def delete_slice(self, name: SliceName, data: dict) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        """Release the service: stop it if spawned. Best effort, also
        called after a failed `spawn`/`adopt`."""
        raise NotImplementedError


class Slice:
    """Client half of a service: what test code gets from
    `fixture_manager.slice(...)`.

    Usable as a context manager; leaving it releases the slice.
    """

    def __init__(self, client: Client, slice_id: int, name: str, data: dict) -> None:
        self._client = client
        self.slice_id = slice_id
        self.name = name
        self.data = data
        self.released = False

    @classmethod
    def from_wire(cls, client: Client, slice_id: int, name: str, data: dict) -> Slice:
        return cls(client, slice_id, name, data)

    def close(self) -> None:
        """Hook for subclasses to drop client-side resources before release."""

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        self.close()
        self._client.release(self.slice_id)

    def __enter__(self) -> Slice:
        return self

    def __exit__(self, *exc) -> None:
        self.release()


@dataclass(frozen=True)
class Registration:
    name: str
    cls: type[GlobalFixture]
    options: dict

    def instantiate(self) -> GlobalFixture:
        return self.cls(self.name, **self.options)


REGISTRY: dict[str, Registration] = {}


def global_fixture(name: str, **options: Any) -> Callable[[type], type]:
    """Register a `GlobalFixture` subclass under `name`."""

    def decorator(cls: type) -> type:
        if not (isinstance(cls, type) and issubclass(cls, GlobalFixture)):
            raise TypeError(f"@global_fixture({name!r}) needs a GlobalFixture subclass")
        existing = REGISTRY.get(name)
        if existing is not None and _qualname(existing.cls) != _qualname(cls):
            raise ValueError(f"global fixture {name!r} is already registered")
        REGISTRY[name] = Registration(name, cls, options)
        return cls

    return decorator


def _qualname(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


def registered_modules() -> list[str]:
    """Modules the manager must import to see every registration."""
    return sorted({r.cls.__module__ for r in REGISTRY.values()})
