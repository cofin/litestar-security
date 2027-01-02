"""Litestar-native short-lived key-value and fixed-window counter storage.

Builds directly on :class:`litestar.stores.base.Store` (including Litestar's
built-in ``MemoryStore``, ``FileStore``, ``RedisStore``, ``ValkeyStore``, and
``app.stores`` registry). Plain Litestar ``Store`` backends serialize
read-modify-write sequences through one process-wide :class:`_ProcessAsyncLock`,
matching Litestar's single-process ``Store`` contract. Multi-worker deployments
can subclass :class:`BaseSecurityStore` — or define ``pop``, ``set_if_absent``,
and ``increment`` directly on a ``RedisStore`` or ``ValkeyStore`` subclass — to
dispatch straight to native atomic backend operations without process locks.
"""

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from struct import Struct
from threading import Lock
from types import TracebackType
from typing import Protocol, cast, runtime_checkable

from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._internal import (
    aware_utc,
    exact_bool,
    exact_bytes,
    exact_int,
    exact_str,
    exact_type,
    raise_config,
    strict_trimmed_text,
)

__all__ = ("DEFAULT_STORE_NAME", "BaseSecurityStore")

DEFAULT_STORE_NAME = "litestar_security"

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_EXPIRY_HEADER = Struct(">Q")
_MAX_EXPIRY_US = (1 << 64) - 1
_MICROSECONDS_PER_SECOND = 1_000_000
_SECONDS_PER_DAY = 86_400
_MAX_WINDOW_SECONDS = 86_400
_MAX_COST = 1_000


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC instant."""
    return datetime.now(timezone.utc)


def _utc_epoch_micros(value: object) -> int:
    """Validate an aware timestamp and convert it to exact UTC epoch microseconds."""
    utc_value = aware_utc(value, message="Security store clock must return timezone-aware datetime")
    delta = utc_value - _EPOCH_UTC
    return (delta.days * _SECONDS_PER_DAY + delta.seconds) * _MICROSECONDS_PER_SECOND + delta.microseconds


def _ttl_micros(ttl: object) -> int:
    """Validate a strictly positive exact ``timedelta`` and return microseconds."""
    if not exact_type(ttl, timedelta) or ttl <= timedelta(0):
        message = "Security store TTL must be a positive timedelta"
        raise ValueError(message)
    return (ttl.days * _SECONDS_PER_DAY + ttl.seconds) * _MICROSECONDS_PER_SECOND + ttl.microseconds


def _validate_namespace_and_key(namespace: object, key: object) -> tuple[str, str]:
    """Validate trimmed, control-free namespace (without ``:``) and key strings."""
    if not strict_trimmed_text(namespace) or ":" in namespace or "\x00" in namespace:
        message = "Security store namespace must be non-empty trimmed text without ':' or control characters"
        raise ValueError(message)
    if not strict_trimmed_text(key) or "\x00" in key:
        message = "Security store key must be non-empty trimmed text without control characters"
        raise ValueError(message)
    return namespace, key


def _validate_put_args(
    namespace: object, key: object, value: object, ttl: object, overwrite: object
) -> tuple[str, str, bytes, int, bool]:
    """Validate all inputs for ``put`` before acquiring any store lock."""
    valid_namespace, valid_key = _validate_namespace_and_key(namespace, key)
    if not exact_bytes(value):
        message = "Security store value must be exact bytes"
        raise ValueError(message)
    ttl_us = _ttl_micros(ttl)
    if not exact_bool(overwrite):
        message = "Security store overwrite flag must be a bool"
        raise ValueError(message)
    return valid_namespace, valid_key, value, ttl_us, overwrite


def _validate_increment_args(
    namespace: object, key: object, window_seconds: object, cost: object
) -> tuple[str, str, int, int]:
    """Validate all inputs for ``increment`` before acquiring any store lock."""
    valid_namespace, valid_key = _validate_namespace_and_key(namespace, key)
    if not exact_int(window_seconds) or not 1 <= window_seconds <= _MAX_WINDOW_SECONDS:
        message = "Security store window_seconds must be an int between 1 and 86400"
        raise ValueError(message)
    if not exact_int(cost) or not 1 <= cost <= _MAX_COST:
        message = "Security store cost must be an int between 1 and 1000"
        raise ValueError(message)
    return valid_namespace, valid_key, window_seconds, cost


def _compute_expiry_us(now_us: int, ttl_us: int) -> int:
    """Compute an unsigned 64-bit UTC microsecond expiry timestamp."""
    expiry_us = now_us + ttl_us
    if expiry_us < 0 or expiry_us > _MAX_EXPIRY_US:
        message = "Security store expiry timestamp is out of supported range"
        raise ValueError(message)
    return expiry_us


def _window_bounds(now_us: int, window_seconds: int) -> tuple[int, int]:
    """Compute ``(window_index, retry_after_seconds)`` using exact integers."""
    window_us = window_seconds * _MICROSECONDS_PER_SECOND
    window_index = now_us // window_us
    window_end_us = (window_index + 1) * window_us
    remaining_us = window_end_us - now_us
    retry_after = max(1, (remaining_us + _MICROSECONDS_PER_SECOND - 1) // _MICROSECONDS_PER_SECOND)
    return window_index, retry_after


def _encode_entry(expiry_us: int, value: bytes) -> bytes:
    """Prefix raw entry bytes with an 8-byte big-endian microsecond expiry timestamp."""
    return _EXPIRY_HEADER.pack(expiry_us) + value


def _decode_entry(raw: object) -> tuple[int, bytes]:
    """Extract ``(expiry_us, value)`` from a serialized entry or fail closed."""
    if not isinstance(raw, bytes) or len(raw) < _EXPIRY_HEADER.size:
        message = "Security store entry is unreadable"
        raise RuntimeError(message)
    expiry_us = cast("int", _EXPIRY_HEADER.unpack_from(raw)[0])
    return expiry_us, raw[_EXPIRY_HEADER.size :]


def _decode_counter(raw: object) -> int:
    """Parse a stored decimal counter or fail closed."""
    if raw is None:
        return 0
    try:
        if isinstance(raw, (bytes, bytearray, str)):
            return int(raw)
    except ValueError:
        pass
    message = "Security store counter is unreadable"
    raise RuntimeError(message)


class _ProcessAsyncLock:
    """Process-wide async mutex that wakes waiters across event loops safely.

    Tracks ``_owner_loop`` so a loop that closes without releasing — or closes
    after a cross-loop ``call_soon_threadsafe`` handoff before executing the
    callback — cannot permanently deadlock subsequent event loops.
    """

    __slots__ = ("_guard", "_held", "_owner_loop", "_waiters")

    def __init__(self) -> None:
        self._guard = Lock()
        self._held = False
        self._owner_loop: asyncio.AbstractEventLoop | None = None
        self._waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = deque()

    def is_locked(self) -> bool:
        """Return whether the lock is currently held by an open event loop."""
        with self._guard:
            return self._held and (self._owner_loop is None or not self._owner_loop.is_closed())

    async def acquire(self) -> None:
        """Acquire the mutex, reclaiming ownership if the previous owner loop closed."""
        loop = asyncio.get_running_loop()
        with self._guard:
            if not self._held:
                self._held = True
                self._owner_loop = loop
                return
            if self._owner_loop is not None and self._owner_loop.is_closed():
                self._purge_closed_waiters_locked()
                self._owner_loop = loop
                return
            waiter: asyncio.Future[None] = loop.create_future()
            self._waiters.append((loop, waiter))
        try:
            await waiter
        except BaseException:
            with self._guard:
                try:
                    self._waiters.remove((loop, waiter))
                except ValueError:
                    if waiter.done() and not waiter.cancelled():
                        self._handoff_locked()
            raise

    def release(self) -> None:
        """Release ownership and hand off to the next live waiter if one exists."""
        with self._guard:
            self._handoff_locked()

    async def __aenter__(self) -> None:
        await self.acquire()

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc_value: BaseException | None, traceback: TracebackType | None
    ) -> None:
        del exc_type, exc_value, traceback
        self.release()

    def _purge_closed_waiters_locked(self) -> None:
        self._waiters = deque(
            (waiter_loop, waiter)
            for waiter_loop, waiter in self._waiters
            if not waiter.done() and not waiter_loop.is_closed()
        )

    def _handoff_locked(self) -> None:
        while self._waiters:
            loop, waiter = self._waiters.popleft()
            if waiter.done() or loop.is_closed():
                continue
            self._owner_loop = loop
            try:
                loop.call_soon_threadsafe(self._grant_waiter, waiter)
            except RuntimeError:
                continue
            return
        self._held = False
        self._owner_loop = None

    def _grant_waiter(self, waiter: asyncio.Future[None]) -> None:
        if not waiter.done():
            waiter.set_result(None)
            return
        with self._guard:
            self._handoff_locked()


_PROCESS_STORE_LOCK = _ProcessAsyncLock()


@runtime_checkable
class _AtomicPopCallable(Protocol):
    def __call__(self, key: str) -> Awaitable[bytes | None]: ...


@runtime_checkable
class _AtomicSetIfAbsentCallable(Protocol):
    def __call__(self, key: str, value: bytes, *, expires_in: timedelta) -> Awaitable[bool]: ...


@runtime_checkable
class _AtomicIncrementCallable(Protocol):
    def __call__(self, key: str, *, window_seconds: int, cost: int = 1) -> Awaitable[int]: ...


class BaseSecurityStore(Store):
    """Litestar :class:`~litestar.stores.base.Store` subclass with atomic hooks.

    Single-process deployments can pass any plain Litestar ``Store`` (such as
    ``MemoryStore`` or ``app.stores`` entries). Multi-worker deployments can
    subclass :class:`BaseSecurityStore` — or add ``pop``, ``set_if_absent``,
    and ``increment`` directly onto a ``RedisStore`` or ``ValkeyStore``
    subclass — to run atomic backend operations such as ``GETDEL``,
    ``SET NX EX``, ``INCRBY``/``EXPIRE``, or SQL ``DELETE ... RETURNING``.
    """

    __slots__ = ()

    async def pop(self, key: str) -> bytes | None:
        """Atomically remove and return the value stored under ``key``."""
        async with _PROCESS_STORE_LOCK:
            raw = await self.get(key)
            if raw is None:
                return None
            await self.delete(key)
            return raw

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        """Atomically store ``value`` under ``key`` only when no live value exists."""
        async with _PROCESS_STORE_LOCK:
            if await self.get(key) is not None:
                return False
            await self.set(key, value, expires_in=expires_in)
            return True

    async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
        """Atomically advance a fixed-window counter by ``cost`` and return the total."""
        async with _PROCESS_STORE_LOCK:
            raw = await self.get(key)
            new_count = _decode_counter(raw) + cost
            await self.set(key, str(new_count).encode("ascii"), expires_in=window_seconds)
            return new_count


def _native_hook(store: Store, name: str, base_default: object) -> object | None:
    """Return a bound atomic hook if ``store`` defines one beyond ``BaseSecurityStore``."""
    cls_attr = getattr(type(store), name, None)
    if cls_attr is None or cls_attr is base_default:
        return None
    bound = getattr(store, name, None)
    return bound if callable(bound) else None


class _SecurityStore:
    """Internal namespace and expiry wrapper over a Litestar :class:`Store`.

    Detects native atomic ``pop``, ``set_if_absent``, and ``increment`` overrides
    once at initialization or startup ``bind()`` time. Plain Litestar ``Store``
    instances serialize read-modify-write sequences under ``_PROCESS_STORE_LOCK``.
    """

    __slots__ = (
        "_clock",
        "_lock",
        "_native_increment",
        "_native_pop",
        "_native_set_if_absent",
        "_store",
        "_store_name",
    )

    def __init__(
        self,
        *,
        store: Store | None = None,
        store_name: str = DEFAULT_STORE_NAME,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not strict_trimmed_text(store_name):
            raise_config("Security store name must be non-empty trimmed text")
        if store is not None and not isinstance(cast("object", store), Store):
            raise_config("Security store must be a Litestar Store")
        if not callable(cast("object", clock)):
            raise_config("Security store clock must be callable")
        self._store: Store | None = None
        self._store_name = store_name
        self._clock = clock
        self._lock = _PROCESS_STORE_LOCK
        self._native_pop: _AtomicPopCallable | None = None
        self._native_set_if_absent: _AtomicSetIfAbsentCallable | None = None
        self._native_increment: _AtomicIncrementCallable | None = None
        if store is not None:
            self.bind(store)

    @property
    def store_name(self) -> str:
        """Return the configured Litestar store registry name."""
        return self._store_name

    @property
    def is_bound(self) -> bool:
        """Return whether a concrete Litestar ``Store`` has been attached."""
        return self._store is not None

    @property
    def raw_store(self) -> Store | None:
        """Return the underlying Litestar ``Store`` when bound."""
        return self._store

    def bind(self, store: Store) -> None:
        """Attach the concrete Litestar ``Store`` and inspect native atomic hooks."""
        if not isinstance(cast("object", store), Store):
            raise_config("Security store must be a Litestar Store")
        self._store = store
        store_clock = getattr(store, "_security_clock", None)
        if getattr(self._clock, "__name__", None) in {"_utc_now", "utc_now"} and callable(store_clock):
            self._clock = cast("Callable[[], datetime]", store_clock)
        self._native_pop = cast("_AtomicPopCallable | None", _native_hook(store, "pop", BaseSecurityStore.pop))
        self._native_set_if_absent = cast(
            "_AtomicSetIfAbsentCallable | None", _native_hook(store, "set_if_absent", BaseSecurityStore.set_if_absent)
        )
        self._native_increment = cast(
            "_AtomicIncrementCallable | None", _native_hook(store, "increment", BaseSecurityStore.increment)
        )

    async def put(self, namespace: str, key: str, value: bytes, *, ttl: timedelta, overwrite: bool = True) -> bool:
        """Store ``value`` under ``(namespace, key)`` with exact microsecond expiry."""
        valid_namespace, valid_key, valid_value, ttl_us, valid_overwrite = _validate_put_args(
            namespace, key, value, ttl, overwrite
        )
        store = self._require_store()
        storage_key = self._entry_key(valid_namespace, valid_key)
        ttl_seconds = max(1, (ttl_us + _MICROSECONDS_PER_SECOND - 1) // _MICROSECONDS_PER_SECOND)
        if not valid_overwrite and self._native_set_if_absent is not None:
            now_us = _utc_epoch_micros(self._clock())
            expiry_us = _compute_expiry_us(now_us, ttl_us)
            stored = await self._native_set_if_absent(
                storage_key, _encode_entry(expiry_us, valid_value), expires_in=timedelta(seconds=ttl_seconds)
            )
            if not exact_bool(stored):
                message = "Security store set_if_absent must return a bool"
                raise RuntimeError(message)
            return stored
        if valid_overwrite and self._native_pop is not None:
            now_us = _utc_epoch_micros(self._clock())
            expiry_us = _compute_expiry_us(now_us, ttl_us)
            await store.set(storage_key, _encode_entry(expiry_us, valid_value), expires_in=ttl_seconds)
            return True
        async with self._lock:
            now_us = _utc_epoch_micros(self._clock())
            expiry_us = _compute_expiry_us(now_us, ttl_us)
            if not valid_overwrite:
                raw = await store.get(storage_key)
                if raw is not None:
                    existing_expiry_us, _ = _decode_entry(raw)
                    if existing_expiry_us > now_us:
                        return False
            await store.set(storage_key, _encode_entry(expiry_us, valid_value), expires_in=ttl_seconds)
            return True

    async def get(self, namespace: str, key: str) -> bytes | None:
        """Return the live bytes stored at ``(namespace, key)`` without deleting them."""
        valid_namespace, valid_key = _validate_namespace_and_key(namespace, key)
        store = self._require_store()
        storage_key = self._entry_key(valid_namespace, valid_key)
        if self._native_pop is not None:
            now_us = _utc_epoch_micros(self._clock())
            raw = await store.get(storage_key)
            if raw is None:
                return None
            expiry_us, value = _decode_entry(raw)
            if expiry_us <= now_us:
                await store.delete(storage_key)
                return None
            return value
        async with self._lock:
            now_us = _utc_epoch_micros(self._clock())
            raw = await store.get(storage_key)
            if raw is None:
                return None
            expiry_us, value = _decode_entry(raw)
            if expiry_us <= now_us:
                await store.delete(storage_key)
                return None
            return value

    async def pop(self, namespace: str, key: str) -> bytes | None:
        """Atomically remove and return live bytes at ``(namespace, key)``."""
        valid_namespace, valid_key = _validate_namespace_and_key(namespace, key)
        store = self._require_store()
        storage_key = self._entry_key(valid_namespace, valid_key)
        if self._native_pop is not None:
            now_us = _utc_epoch_micros(self._clock())
            raw = await self._native_pop(storage_key)
            if raw is None:
                return None
            expiry_us, value = _decode_entry(raw)
            return value if expiry_us > now_us else None
        async with self._lock:
            now_us = _utc_epoch_micros(self._clock())
            raw = await store.get(storage_key)
            if raw is None:
                return None
            expiry_us, value = _decode_entry(raw)
            await store.delete(storage_key)
            return value if expiry_us > now_us else None

    async def increment(self, namespace: str, key: str, *, window_seconds: int, cost: int = 1) -> tuple[int, int]:
        """Advance the fixed-window counter by ``cost`` and return ``(count, retry_after)``."""
        valid_namespace, valid_key, valid_window, valid_cost = _validate_increment_args(
            namespace, key, window_seconds, cost
        )
        store = self._require_store()
        if self._native_increment is not None:
            now_us = _utc_epoch_micros(self._clock())
            window_index, retry_after = _window_bounds(now_us, valid_window)
            storage_key = self._counter_key(valid_namespace, window_index, valid_key)
            new_count = await self._native_increment(storage_key, window_seconds=valid_window, cost=valid_cost)
            if not exact_int(new_count) or new_count < 1:
                message = "Security store increment must return a positive int"
                raise RuntimeError(message)
            return new_count, retry_after
        async with self._lock:
            now_us = _utc_epoch_micros(self._clock())
            window_index, retry_after = _window_bounds(now_us, valid_window)
            storage_key = self._counter_key(valid_namespace, window_index, valid_key)
            raw = await store.get(storage_key)
            new_count = _decode_counter(raw) + valid_cost
            await store.set(storage_key, str(new_count).encode("ascii"), expires_in=valid_window)
            return new_count, retry_after

    def _require_store(self) -> Store:
        if self._store is None:
            message = "Security store has not been resolved"
            raise RuntimeError(message)
        return self._store

    def _entry_key(self, namespace: str, key: str) -> str:
        return f"{self._store_name}:{namespace}:{key}"

    def _counter_key(self, namespace: str, window_index: int, key: str) -> str:
        return f"{self._store_name}:cnt:{namespace}:{window_index}:{key}"


def resolve_security_store(
    source: str | Store | _SecurityStore | None,
    *,
    default_name: str = DEFAULT_STORE_NAME,
    clock: Callable[[], datetime] = _utc_now,
) -> _SecurityStore:
    """Normalize a configuration value into an internal :class:`_SecurityStore`.

    Args:
        source: ``None`` to bind the default registry store name, an exact store
            registry name, a concrete Litestar ``Store``, or an existing
            :class:`_SecurityStore`.
        default_name: Store registry name used when ``source`` is ``None`` or a
            concrete ``Store``.
        clock: Callable returning timezone-aware ``datetime`` instants.

    Returns:
        A :class:`_SecurityStore` ready for use or startup binding.

    Raises:
        ImproperlyConfiguredException: If ``source``, ``default_name``, or
            ``clock`` does not satisfy the contract.
    """
    if source is None:
        return _SecurityStore(store_name=default_name, clock=clock)
    if exact_str(source):
        if not strict_trimmed_text(source):
            raise_config("Security store name must be non-empty trimmed text")
        return _SecurityStore(store_name=source, clock=clock)
    source_value = cast("object", source)
    if isinstance(source_value, _SecurityStore):
        return source_value
    if isinstance(source_value, Store):
        return _SecurityStore(store=source_value, store_name=default_name, clock=clock)
    message = "Security store must be None, a store name, or a Litestar Store"
    raise ImproperlyConfiguredException(detail=message)


def coerce_store(
    source: Store | _SecurityStore,
    *,
    clock: Callable[[], datetime] = _utc_now,
    store_name: str = DEFAULT_STORE_NAME,
    label: str = "Security store",
) -> _SecurityStore:
    """Validate and wrap a Litestar ``Store`` (or pass through ``_SecurityStore``)."""
    source_value = cast("object", source)
    if isinstance(source_value, _SecurityStore):
        return source_value
    if isinstance(source_value, Store):
        return _SecurityStore(store=source_value, store_name=store_name, clock=clock)
    message = f"{label} must be a Litestar Store"
    raise ImproperlyConfiguredException(detail=message)
