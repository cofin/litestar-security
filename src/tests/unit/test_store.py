"""Unit tests for BaseSecurityStore, _SecurityStore, and _ProcessAsyncLock."""

import asyncio
from datetime import datetime, timedelta, timezone
from threading import Event as ThreadEvent
from threading import Thread
from typing import Any, cast

import pytest
from anyio import Event, create_task_group, fail_after
from anyio.lowlevel import checkpoint
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security._store as store_module
from litestar_security._store import (
    DEFAULT_STORE_NAME,
    BaseSecurityStore,
    _encode_entry,
    _ProcessAsyncLock,
    _SecurityStore,
    _utc_epoch_micros,
    _window_bounds,
    coerce_store,
    resolve_security_store,
)
from litestar_security.testing import FakeClock


class _TextSubclass(str):
    __slots__ = ()


class _BytesSubclass(bytes):
    __slots__ = ()


class _TimedeltaSubclass(timedelta):
    __slots__ = ()


class _SlottedInterleavingStore(BaseSecurityStore):
    """Minimal slotted BaseSecurityStore yielding between operations to expose races."""

    __slots__ = ("_values",)

    def __init__(self) -> None:
        self._values: dict[str, bytes] = {}

    def inject_raw(self, key: str, value: object) -> None:
        self._values[key] = cast("bytes", value)

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del expires_in
        await checkpoint()
        self._values[key] = value.encode("utf-8") if isinstance(value, str) else value

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del renew_for
        await checkpoint()
        return self._values.get(key)

    async def delete(self, key: str) -> None:
        await checkpoint()
        self._values.pop(key, None)

    async def delete_all(self) -> None:
        self._values.clear()

    async def exists(self, key: str) -> bool:
        return key in self._values

    async def expires_in(self, key: str) -> int | None:
        del key
        return None


class _NativeAtomicStore(BaseSecurityStore):
    """BaseSecurityStore overriding pop, set_if_absent, and increment natively."""

    __slots__ = (
        "_values",
        "delete_calls",
        "get_calls",
        "increment_calls",
        "increment_override",
        "pop_calls",
        "set_calls",
        "set_if_absent_calls",
        "set_if_absent_override",
    )

    def __init__(self) -> None:
        self._values: dict[str, bytes] = {}
        self.get_calls = 0
        self.set_calls = 0
        self.delete_calls = 0
        self.pop_calls = 0
        self.set_if_absent_calls = 0
        self.increment_calls = 0
        self.set_if_absent_override: object | None = None
        self.increment_override: object | None = None

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del expires_in
        self.set_calls += 1
        self._values[key] = value.encode("utf-8") if isinstance(value, str) else value

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del renew_for
        self.get_calls += 1
        return self._values.get(key)

    async def delete(self, key: str) -> None:
        self.delete_calls += 1
        self._values.pop(key, None)

    async def delete_all(self) -> None:
        self._values.clear()

    async def exists(self, key: str) -> bool:
        return key in self._values

    async def expires_in(self, key: str) -> int | None:
        del key
        return None

    async def pop(self, key: str) -> bytes | None:
        self.pop_calls += 1
        return self._values.pop(key, None)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        del expires_in
        self.set_if_absent_calls += 1
        if self.set_if_absent_override is not None:
            return cast("bool", self.set_if_absent_override)
        if key in self._values:
            return False
        self._values[key] = value
        return True

    async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
        del window_seconds
        self.increment_calls += 1
        if self.increment_override is not None:
            return cast("int", self.increment_override)
        current = int(self._values.get(key, b"0"))
        updated = current + cost
        self._values[key] = str(updated).encode("ascii")
        return updated


class _ClockedMemoryStore(MemoryStore):
    """MemoryStore exposing ``_security_clock`` for automatic clock binding."""

    __slots__ = ("_security_clock",)

    def __init__(self, clock: FakeClock) -> None:
        super().__init__()
        self._security_clock = clock


def test_store_module_exports_exact_public_surface() -> None:
    assert store_module.__all__ == ("DEFAULT_STORE_NAME", "BaseSecurityStore")
    assert DEFAULT_STORE_NAME == "litestar_security"


async def test_base_security_store_default_lock_backed_atomic_methods() -> None:
    store = _SlottedInterleavingStore()

    assert await store.pop("missing") is None
    assert await store.set_if_absent("k1", b"first", expires_in=timedelta(seconds=30)) is True
    assert await store.set_if_absent("k1", b"second", expires_in=timedelta(seconds=30)) is False
    assert await store.get("k1") == b"first"

    popped: list[bytes | None] = []

    async def race_pop() -> None:
        popped.append(await store.pop("k1"))

    async with create_task_group() as task_group:
        for _ in range(10):
            task_group.start_soon(race_pop)

    assert popped.count(b"first") == 1
    assert popped.count(None) == 9

    counts: list[int] = []

    async def race_increment() -> None:
        counts.append(await store.increment("cnt", window_seconds=60, cost=2))

    async with create_task_group() as task_group:
        for _ in range(6):
            task_group.start_soon(race_increment)

    assert sorted(counts) == [2 * step for step in range(1, 7)]

    store.inject_raw("bad-cnt", b"not-a-number")
    with pytest.raises(RuntimeError, match="counter is unreadable"):
        await store.increment("bad-cnt", window_seconds=60)


async def test_security_store_put_get_pop_lifecycle_and_exact_expiry(clock: FakeClock) -> None:
    wrapper = _SecurityStore(store=MemoryStore(), clock=clock)

    assert wrapper.is_bound
    assert await wrapper.get("ns", "missing") is None
    assert await wrapper.pop("ns", "missing") is None
    assert await wrapper.put("ns", "k1", b"v1", ttl=timedelta(seconds=5), overwrite=False) is True
    assert await wrapper.put("ns", "k1", b"v2", ttl=timedelta(seconds=5), overwrite=False) is False
    assert await wrapper.get("ns", "k1") == b"v1"
    assert await wrapper.get("ns", "k1") == b"v1"
    assert await wrapper.put("ns", "k1", b"v3", ttl=timedelta(seconds=5), overwrite=True) is True
    assert await wrapper.pop("ns", "k1") == b"v3"
    assert await wrapper.pop("ns", "k1") is None

    assert await wrapper.put("ns", "expiring", b"first", ttl=timedelta(milliseconds=250)) is True
    clock.advance(timedelta(milliseconds=249))
    assert await wrapper.get("ns", "expiring") == b"first"
    clock.advance(timedelta(milliseconds=1))
    assert await wrapper.get("ns", "expiring") is None
    assert await wrapper.pop("ns", "expiring") is None

    assert await wrapper.put("ns", "replace", b"old", ttl=timedelta(seconds=2)) is True
    clock.advance(timedelta(seconds=2))
    assert await wrapper.put("ns", "replace", b"new", ttl=timedelta(seconds=2), overwrite=False) is True
    assert await wrapper.get("ns", "replace") == b"new"


async def test_security_store_pop_allows_single_concurrent_winner(clock: FakeClock) -> None:
    wrapper = _SecurityStore(store=MemoryStore(), clock=clock)
    await wrapper.put("otp", "code-1", b"secret", ttl=timedelta(seconds=30))
    results: list[bytes | None] = []

    async def attempt_pop() -> None:
        results.append(await wrapper.pop("otp", "code-1"))

    async with create_task_group() as task_group:
        for _ in range(12):
            task_group.start_soon(attempt_pop)

    assert results.count(b"secret") == 1
    assert results.count(None) == 11


async def test_security_store_increment_window_accumulation_and_rollover(clock: FakeClock) -> None:
    wrapper = _SecurityStore(store=MemoryStore(), clock=clock)

    count1, retry1 = await wrapper.increment("rl", "client", window_seconds=60, cost=2)
    count2, retry2 = await wrapper.increment("rl", "client", window_seconds=60, cost=3)
    assert count1 == 2
    assert count2 == 5
    assert 1 <= retry1 <= 60
    assert retry2 == retry1

    clock.advance(timedelta(seconds=retry1 - 1, milliseconds=500))
    count3, retry3 = await wrapper.increment("rl", "client", window_seconds=60, cost=1)
    assert count3 == 6
    assert retry3 == 1

    clock.advance(timedelta(milliseconds=500))
    count4, retry4 = await wrapper.increment("rl", "client", window_seconds=60, cost=1)
    assert count4 == 1
    assert retry4 == 60


async def test_security_store_rejects_naive_clock_across_all_operations() -> None:
    naive_now = datetime(2026, 7, 26, 12, 0, tzinfo=timezone.utc).replace(tzinfo=None)
    wrapper = _SecurityStore(store=MemoryStore(), clock=lambda: naive_now)

    with pytest.raises(ValueError, match="timezone-aware"):
        await wrapper.put("ns", "k", b"v", ttl=timedelta(seconds=5))
    with pytest.raises(ValueError, match="timezone-aware"):
        await wrapper.get("ns", "k")
    with pytest.raises(ValueError, match="timezone-aware"):
        await wrapper.pop("ns", "k")
    with pytest.raises(ValueError, match="timezone-aware"):
        await wrapper.increment("ns", "k", window_seconds=60)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"namespace": ""},
        {"namespace": " ns"},
        {"namespace": "a:b"},
        {"namespace": "a\x00b"},
        {"namespace": _TextSubclass("ns")},
        {"key": ""},
        {"key": "k "},
        {"key": "k\x00x"},
        {"key": _TextSubclass("k")},
        {"value": "text"},
        {"value": _BytesSubclass(b"v")},
        {"ttl": timedelta(0)},
        {"ttl": timedelta(seconds=-1)},
        {"ttl": _TimedeltaSubclass(seconds=1)},
        {"ttl": 5},
        {"overwrite": 1},
    ],
)
async def test_security_store_put_validates_inputs(clock: FakeClock, kwargs: dict[str, Any]) -> None:
    wrapper = _SecurityStore(store=MemoryStore(), clock=clock)
    payload: dict[str, Any] = {
        "namespace": "ns",
        "key": "k",
        "value": b"v",
        "ttl": timedelta(seconds=1),
        "overwrite": True,
        **kwargs,
    }
    with pytest.raises(ValueError, match="Security store"):
        await wrapper.put(**payload)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"namespace": "bad:ns"},
        {"key": " bad"},
        {"window_seconds": 0},
        {"window_seconds": 86_401},
        {"window_seconds": True},
        {"cost": 0},
        {"cost": 1_001},
        {"cost": True},
    ],
)
async def test_security_store_increment_validates_inputs(clock: FakeClock, kwargs: dict[str, Any]) -> None:
    wrapper = _SecurityStore(store=MemoryStore(), clock=clock)
    payload: dict[str, Any] = {"namespace": "ns", "key": "k", "window_seconds": 60, "cost": 1, **kwargs}
    with pytest.raises(ValueError, match="Security store"):
        await wrapper.increment(**payload)


async def test_security_store_serializes_shared_slotted_store(clock: FakeClock) -> None:
    shared_store = _SlottedInterleavingStore()
    first = _SecurityStore(store=shared_store, store_name="shared", clock=clock)
    second = _SecurityStore(store=shared_store, store_name="shared", clock=clock)
    other = _SecurityStore(store=shared_store, store_name="other", clock=clock)

    await first.put("otp", "shared-key", b"only-once", ttl=timedelta(seconds=30))
    await other.put("otp", "shared-key", b"isolated", ttl=timedelta(seconds=30))
    pop_results: list[bytes | None] = []
    counts: list[int] = []

    async def race_pop(wrapper: _SecurityStore) -> None:
        pop_results.append(await wrapper.pop("otp", "shared-key"))

    async def race_increment(wrapper: _SecurityStore) -> None:
        count, _ = await wrapper.increment("rl", "bucket", window_seconds=60, cost=2)
        counts.append(count)

    async with create_task_group() as task_group:
        for index in range(10):
            wrapper = first if index % 2 else second
            task_group.start_soon(race_pop, wrapper)
            task_group.start_soon(race_increment, wrapper)

    assert pop_results.count(b"only-once") == 1
    assert pop_results.count(None) == 9
    assert sorted(counts) == [2 * step for step in range(1, 11)]
    assert await other.get("otp", "shared-key") == b"isolated"


async def test_security_store_dispatches_to_native_atomic_overrides_and_validates_returns(clock: FakeClock) -> None:
    native = _NativeAtomicStore()
    wrapper = _SecurityStore(store=native, store_name="native", clock=clock)

    assert await wrapper.put("ns", "k1", b"v1", ttl=timedelta(seconds=10), overwrite=False) is True
    assert native.set_if_absent_calls == 1
    assert native.get_calls == 0
    assert await wrapper.put("ns", "k1", b"v2", ttl=timedelta(seconds=10), overwrite=False) is False
    assert native.set_if_absent_calls == 2
    assert native.get_calls == 0

    assert await wrapper.put("ns", "k2", b"v2", ttl=timedelta(seconds=10), overwrite=True) is True
    assert native.set_calls == 1
    assert await wrapper.get("ns", "k2") == b"v2"
    assert native.get_calls == 1

    assert await wrapper.pop("ns", "k2") == b"v2"
    assert native.pop_calls == 1
    assert native.delete_calls == 0
    assert await wrapper.pop("ns", "k2") is None
    assert native.pop_calls == 2

    expired_us = _utc_epoch_micros(clock())
    await native.set("native:ns:expired", _encode_entry(expired_us, b"stale"))
    assert await wrapper.pop("ns", "expired") is None
    assert await wrapper.get("ns", "expired") is None

    await native.set("native:ns:expired_get", _encode_entry(expired_us, b"stale"))
    assert await wrapper.get("ns", "expired_get") is None
    assert native.delete_calls == 1

    count, retry = await wrapper.increment("rl", "client", window_seconds=60, cost=3)
    assert count == 3
    assert 1 <= retry <= 60
    assert native.increment_calls == 1

    native.set_if_absent_override = "not-a-bool"
    with pytest.raises(RuntimeError, match="set_if_absent must return a bool"):
        await wrapper.put("ns", "bad-bool", b"v", ttl=timedelta(seconds=10), overwrite=False)
    native.set_if_absent_override = None

    for bad_count in (0, -1, True, "1"):
        native.increment_override = bad_count
        with pytest.raises(RuntimeError, match="increment must return a positive int"):
            await wrapper.increment("rl", "bad-count", window_seconds=60)


@pytest.mark.parametrize("kwargs", [{"store_name": " "}, {"store": object()}, {"clock": "not-callable"}])
def test_security_store_init_validation(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        _SecurityStore(**kwargs)


async def test_security_store_unbound_guard_bind_clock_and_corrupt_data(clock: FakeClock) -> None:
    wrapper = _SecurityStore(store_name="custom")
    assert wrapper.store_name == "custom"
    assert not wrapper.is_bound
    assert wrapper.raw_store is None

    with pytest.raises(RuntimeError, match="not been resolved"):
        await wrapper.put("ns", "k", b"v", ttl=timedelta(seconds=5))
    with pytest.raises(RuntimeError, match="not been resolved"):
        await wrapper.get("ns", "k")
    with pytest.raises(RuntimeError, match="not been resolved"):
        await wrapper.pop("ns", "k")
    with pytest.raises(RuntimeError, match="not been resolved"):
        await wrapper.increment("ns", "k", window_seconds=60)

    with pytest.raises(ImproperlyConfiguredException):
        wrapper.bind(cast("Any", object()))

    backing = _ClockedMemoryStore(clock)
    wrapper.bind(backing)
    assert wrapper.is_bound
    assert wrapper.raw_store is backing
    assert await wrapper.put("ns", "k", b"ok", ttl=timedelta(seconds=5)) is True
    clock.advance(timedelta(seconds=5))
    assert await wrapper.get("ns", "k") is None

    await backing.set("custom:ns:bad", b"short")
    with pytest.raises(RuntimeError, match="entry is unreadable"):
        await wrapper.get("ns", "bad")
    with pytest.raises(RuntimeError, match="entry is unreadable"):
        await wrapper.pop("ns", "bad")
    with pytest.raises(RuntimeError, match="entry is unreadable"):
        await wrapper.put("ns", "bad", b"x", ttl=timedelta(seconds=5), overwrite=False)

    now_us = _utc_epoch_micros(clock())
    window_index, _ = _window_bounds(now_us, 60)
    await backing.set(f"custom:cnt:rl:{window_index}:bad", b"not-an-int")
    with pytest.raises(RuntimeError, match="counter is unreadable"):
        await wrapper.increment("rl", "bad", window_seconds=60)

    corrupt_type_store = _SlottedInterleavingStore()
    corrupt_wrapper = _SecurityStore(store=corrupt_type_store, store_name="custom", clock=clock)
    corrupt_type_store.inject_raw(f"custom:cnt:rl:{window_index}:obj", object())
    with pytest.raises(RuntimeError, match="counter is unreadable"):
        await corrupt_wrapper.increment("rl", "obj", window_seconds=60)


def test_resolve_and_coerce_security_store_variants_and_rejections(clock: FakeClock) -> None:
    default_resolved = resolve_security_store(None, clock=clock)
    assert isinstance(default_resolved, _SecurityStore)
    assert default_resolved.store_name == DEFAULT_STORE_NAME
    assert not default_resolved.is_bound

    named_resolved = resolve_security_store("app.security", clock=clock)
    assert isinstance(named_resolved, _SecurityStore)
    assert named_resolved.store_name == "app.security"
    assert not named_resolved.is_bound

    memory_backing = MemoryStore()
    store_resolved = resolve_security_store(memory_backing, default_name="custom.security", clock=clock)
    assert isinstance(store_resolved, _SecurityStore)
    assert store_resolved.is_bound
    assert store_resolved.raw_store is memory_backing
    assert store_resolved.store_name == "custom.security"
    assert resolve_security_store(store_resolved) is store_resolved

    coerced = coerce_store(memory_backing, clock=clock, store_name="coerced", label="Widget store")
    assert isinstance(coerced, _SecurityStore)
    assert coerced.raw_store is memory_backing
    assert coerced.store_name == "coerced"
    assert coerce_store(coerced) is coerced

    with pytest.raises(ImproperlyConfiguredException, match="Widget store must be a Litestar Store"):
        coerce_store(cast("Any", object()), label="Widget store")


@pytest.mark.parametrize("bad_source", ["", " padded ", "bad\x00name", _TextSubclass("ns"), 123, True, object()])
def test_resolve_security_store_rejects_invalid_sources(bad_source: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        resolve_security_store(cast("Any", bad_source))


def test_process_async_lock_reclaims_when_owner_loop_closes_without_releasing() -> None:
    lock = _ProcessAsyncLock()
    loop_a = asyncio.new_event_loop()
    loop_c = asyncio.new_event_loop()
    try:
        loop_a.run_until_complete(lock.acquire())
        assert lock.is_locked()
        loop_a.close()
        assert not lock.is_locked()

        async def acquire_and_release() -> None:
            async with lock:
                assert lock.is_locked()

        loop_c.run_until_complete(asyncio.wait_for(acquire_and_release(), timeout=1.0))
        assert not lock.is_locked()
    finally:
        if not loop_a.is_closed():
            loop_a.close()
        loop_c.close()


def test_process_async_lock_skips_closed_waiter_loop_during_handoff() -> None:
    lock = _ProcessAsyncLock()
    loop_a = asyncio.new_event_loop()
    loop_b = asyncio.new_event_loop()
    loop_b.set_exception_handler(lambda _loop, _context: None)
    loop_c = asyncio.new_event_loop()
    queued = ThreadEvent()
    waiter_tasks: list[asyncio.Task[None]] = []
    try:
        loop_a.run_until_complete(lock.acquire())

        def queue_on_loop_b() -> None:
            async def enqueue_waiter() -> asyncio.Task[None]:
                task = asyncio.create_task(lock.acquire())
                await asyncio.sleep(0)
                return task

            waiter_tasks.append(loop_b.run_until_complete(enqueue_waiter()))
            queued.set()

        thread = Thread(target=queue_on_loop_b)
        thread.start()
        assert queued.wait(timeout=1.0)
        thread.join(timeout=1.0)
        loop_b.close()

        lock.release()
        assert not lock.is_locked()

        async def acquire_on_c() -> None:
            async with lock:
                assert lock.is_locked()

        loop_c.run_until_complete(asyncio.wait_for(acquire_on_c(), timeout=1.0))
        assert not lock.is_locked()
    finally:
        for task in waiter_tasks:
            if not loop_b.is_closed():
                task.cancel()
        for loop in (loop_a, loop_b, loop_c):
            if not loop.is_closed():
                loop.close()


def test_process_async_lock_reclaims_when_handoff_target_closes_before_callback_runs() -> None:
    lock = _ProcessAsyncLock()
    loop_a = asyncio.new_event_loop()
    loop_b = asyncio.new_event_loop()
    loop_b.set_exception_handler(lambda _loop, _context: None)
    loop_c = asyncio.new_event_loop()
    waiter_task: asyncio.Task[None] | None = None
    try:
        loop_a.run_until_complete(lock.acquire())

        async def enqueue_waiter() -> asyncio.Task[None]:
            task = asyncio.create_task(lock.acquire())
            await asyncio.sleep(0)
            return task

        waiter_task = loop_b.run_until_complete(enqueue_waiter())
        lock.release()
        assert lock.is_locked()
        loop_b.close()
        assert not lock.is_locked()

        async def acquire_on_c() -> None:
            async with lock:
                assert lock.is_locked()

        loop_c.run_until_complete(asyncio.wait_for(acquire_on_c(), timeout=1.0))
        assert not lock.is_locked()
    finally:
        if waiter_task is not None and not loop_b.is_closed():
            waiter_task.cancel()
        for loop in (loop_a, loop_b, loop_c):
            if not loop.is_closed():
                loop.close()


async def test_process_async_lock_handles_cancellation_cleanly() -> None:
    lock = _ProcessAsyncLock()
    await lock.acquire()
    started = Event()
    entered = Event()

    async def wait_for_lock() -> None:
        started.set()
        async with lock:
            entered.set()

    with fail_after(1):
        async with create_task_group() as task_group:
            task_group.start_soon(wait_for_lock)
            await started.wait()
            task_group.cancel_scope.cancel()

    assert not entered.is_set()
    assert lock.is_locked()
    lock.release()
    assert not lock.is_locked()
