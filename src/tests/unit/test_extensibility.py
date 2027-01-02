"""Cross-feature extension-boundary tests."""

import asyncio
import inspect
from datetime import timedelta
from threading import Event as ThreadEvent
from threading import Lock
from typing import Protocol

import pytest
from anyio import CancelScope, Event, create_task_group
from anyio.lowlevel import checkpoint
from litestar.stores.memory import MemoryStore

import litestar_security.workers as workers_module
from litestar_security._store import resolve_security_store
from litestar_security.accounts import AccountStore, CredentialStore, InvitationStore, RefreshStore, SessionStore
from litestar_security.providers.api_key import APIKeyStore
from litestar_security.workers import WorkerLimiter

_ATOMIC_METHODS: tuple[tuple[type[object], tuple[str, ...]], ...] = (
    (AccountStore, ("create_account", "mark_verified", "bump_epoch")),
    (CredentialStore, ("create", "compare_and_update", "remove")),
    (SessionStore, ("revoke_by_external_sid",)),
    (RefreshStore, ("rotate",)),
    (APIKeyStore, ("rotate",)),
    (InvitationStore, ("consume",)),
)


@pytest.mark.parametrize(("protocol_type", "method_names"), _ATOMIC_METHODS)
def test_atomic_protocols_are_feature_owned_and_async(
    protocol_type: type[object], method_names: tuple[str, ...]
) -> None:
    assert issubclass(protocol_type, Protocol)
    assert protocol_type.__module__ != "litestar_security.testing"
    assert {name for name in method_names if not inspect.iscoroutinefunction(protocol_type.__dict__[name])} == set()


@pytest.mark.parametrize(("protocol_type", "method_names"), _ATOMIC_METHODS)
def test_capability_protocols_do_not_expose_generic_persistence_methods(
    protocol_type: type[object], method_names: tuple[str, ...]
) -> None:
    assert set(method_names).issubset(protocol_type.__dict__)
    assert not {"add", "update", "delete", "query", "transaction", "connection"}.intersection(protocol_type.__dict__)


async def test_security_store_pop_is_atomic_and_single_use() -> None:
    store = resolve_security_store(MemoryStore())

    assert await store.put("mfa-login", "challenge-1", b"payload", ttl=timedelta(minutes=5), overwrite=False)
    assert not await store.put("mfa-login", "challenge-1", b"other", ttl=timedelta(minutes=5), overwrite=False)

    outcomes: list[bytes | None] = []

    async def consume() -> None:
        outcomes.append(await store.pop("mfa-login", "challenge-1"))

    async with create_task_group() as task_group:
        task_group.start_soon(consume)
        task_group.start_soon(consume)

    assert outcomes.count(b"payload") == 1
    assert outcomes.count(None) == 1


async def test_blocking_call_runner_enforces_its_capacity_limit() -> None:
    runner = workers_module.BlockingCallRunner(limiter=WorkerLimiter(1))
    loop = asyncio.get_running_loop()
    first_started = Event()
    release = ThreadEvent()
    state_lock = Lock()
    active = 0
    maximum_active = 0
    completed: list[int] = []

    def operation(value: int) -> int:
        nonlocal active, maximum_active
        with state_lock:
            active += 1
            maximum_active = max(maximum_active, active)
        if value == 1:
            loop.call_soon_threadsafe(first_started.set)
        release.wait()
        with state_lock:
            active -= 1
        return value

    async def run(value: int) -> None:
        completed.append(await runner.run(operation, value))

    async with create_task_group() as task_group:
        task_group.start_soon(run, 1)
        await first_started.wait()
        task_group.start_soon(run, 2)
        await checkpoint()
        release.set()

    assert maximum_active == 1
    assert sorted(completed) == [1, 2]


async def test_blocking_call_runner_finishes_in_flight_mutation_before_cancellation() -> None:
    runner = workers_module.BlockingCallRunner(limiter=WorkerLimiter(1))
    loop = asyncio.get_running_loop()
    started = Event()
    caller_finished = Event()
    release = ThreadEvent()
    scopes: list[CancelScope] = []
    mutations: list[str] = []

    def mutation() -> None:
        loop.call_soon_threadsafe(started.set)
        release.wait()
        mutations.append("committed")

    async def call() -> None:
        try:
            with CancelScope() as scope:
                scopes.append(scope)
                await runner.run(mutation)
        finally:
            caller_finished.set()

    async with create_task_group() as task_group:
        task_group.start_soon(call)
        await started.wait()
        scopes[0].cancel()
        await checkpoint()
        assert not caller_finished.is_set()
        release.set()

    assert mutations == ["committed"]
    assert caller_finished.is_set()
