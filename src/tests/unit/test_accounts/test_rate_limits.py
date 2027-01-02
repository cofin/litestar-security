"""Unit tests for rate-limit policies, limiters, guards, and client-key extraction."""

from collections.abc import Awaitable
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib import import_module
from types import SimpleNamespace
from typing import Any, cast

import pytest
from anyio import create_task_group
from litestar.exceptions import HTTPException, ImproperlyConfiguredException, TooManyRequestsException
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
import litestar_security.accounts._operations as operations_module
import litestar_security.accounts._rate_limits as rate_limits_module
import litestar_security.accounts.controllers._local as controllers_module
from litestar_security._store import BaseSecurityStore
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.testing import FakeClock, InMemorySecurityBackend
from tests.fixtures.accounts import (
    AsyncOutcome,
    CollectingSink,
    ExplosiveHeaders,
    FailingSink,
    InterleavingStore,
    LocalAccessStore,
    PasswordHasher,
    RaisingLimiter,
    ScriptedLimiter,
    local_access_account,
    memory_limiter,
    rate_limit_guard,
    refresh_service,
)

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)


async def _assert_http_exception(
    awaitable: Awaitable[object], exception_type: type[HTTPException], *, status_code: int, detail: str
) -> HTTPException:
    with pytest.raises(exception_type) as exc_info:
        await awaitable
    assert exc_info.value.status_code == status_code
    assert exc_info.value.detail == detail
    return exc_info.value


def test_refresh_codec_rejects_runtime_non_text_token() -> None:
    codec = accounts_module.RefreshTokenCodec(pepper=b"p" * 32)
    assert isinstance(codec.verify(object()), InvalidCredentials)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("limit", "window"),
    [
        (0, timedelta(minutes=1)),
        (True, timedelta(minutes=1)),
        (10_000_000, timedelta(minutes=1)),
        (10, timedelta(0)),
        (10, timedelta(days=2)),
        (10, timedelta(seconds=1, microseconds=1)),
        (10, cast("Any", 60)),
    ],
)
def test_rate_limit_policy_rejects_unbounded_budgets(limit: object, window: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.RateLimitPolicy(limit=cast("Any", limit), window=cast("Any", window))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"operation": " "},
        {"operation": "local.login", "client_key": " "},
        {"operation": "local.login", "subject_digest": "x" * 513},
        {"operation": "local.login", "cost": 0},
        {"operation": "local.login", "cost": True},
    ],
)
def test_rate_limit_request_rejects_unbounded_bucket_keys(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="Rate limit"):
        accounts_module.RateLimitAttempt(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"allowed": cast("Any", 1)},
        {"allowed": False, "retry_after": 0},
        {"allowed": False, "retry_after": cast("Any", "5")},
        {"allowed": True, "retry_after": 5},
    ],
)
def test_rate_limit_decision_requires_a_retry_hint_only_on_denial(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"(?i)rate limit"):
        accounts_module.RateLimitDecision(**kwargs)


async def test_unlimited_rate_limiter_allows_every_attempt() -> None:
    decision = await accounts_module.UnlimitedRateLimiter().acquire(
        accounts_module.RateLimitAttempt(operation="local.login")
    )
    assert decision == accounts_module.RateLimitDecision(allowed=True)


@pytest.mark.parametrize("forwarded_for", ["203.0.113.9, 10.0.0.1", "198.51.100.1, 203.0.113.9, 10.0.0.1"])
def test_forwarded_client_key_uses_only_trusted_proxy_hops(forwarded_for: str) -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"})
    connection = cast(
        "Any", SimpleNamespace(client=SimpleNamespace(host="10.0.0.5"), headers={"x-forwarded-for": forwarded_for})
    )

    assert extractor(connection) == "203.0.113.9"


@pytest.mark.parametrize("peer", ["203.0.113.8", "unparseable-peer"])
def test_forwarded_client_key_ignores_spoofed_header_from_an_untrusted_peer(peer: str) -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"})
    connection = cast("Any", SimpleNamespace(client=SimpleNamespace(host=peer), headers=ExplosiveHeaders()))

    assert extractor(connection) == peer


def test_forwarded_client_key_returns_none_when_the_connection_has_no_peer() -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"})

    assert extractor(cast("Any", SimpleNamespace(client=None, headers={}))) is None


def test_forwarded_client_key_normalizes_the_configured_header_name() -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"}, header=" X-Client-Forwarded-For ")
    connection = cast(
        "Any",
        SimpleNamespace(client=SimpleNamespace(host="10.0.0.5"), headers={"x-client-forwarded-for": "203.0.113.9"}),
    )

    assert extractor(connection) == "203.0.113.9"


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"trusted_proxies": set()}, "at least one trusted proxy"),
        ({"trusted_proxies": {"not-a-cidr"}}, "CIDR networks"),
        ({"trusted_proxies": {"10.0.0.0/8"}, "max_hops": True}, "positive integer"),
        ({"trusted_proxies": {"10.0.0.0/8"}, "max_hops": 0}, "positive integer"),
        ({"trusted_proxies": {"10.0.0.0/8"}, "header": "  "}, "nonempty header name"),
    ],
)
def test_forwarded_client_key_validates_its_configuration(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.forwarded_client_key(**cast("Any", kwargs))


@pytest.mark.parametrize(
    ("peer", "header", "expected"),
    [
        ("::ffff:10.0.0.5", "203.0.113.9, 10.0.0.1", "203.0.113.9"),
        ("10.0.0.5", "203.0.113.9, malformed", "10.0.0.5"),
        ("unparseable-peer", "203.0.113.9", "unparseable-peer"),
    ],
)
def test_forwarded_client_key_normalizes_addresses_and_falls_back_safely(peer: str, header: str, expected: str) -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"})
    connection = cast("Any", SimpleNamespace(client=SimpleNamespace(host=peer), headers={"x-forwarded-for": header}))

    assert extractor(connection) == expected


@pytest.mark.parametrize("headers", [{}, {"x-forwarded-for": "10.0.0.1, 10.0.0.2"}])
def test_forwarded_client_key_falls_back_when_no_external_hop_is_available(headers: dict[str, str]) -> None:
    extractor = accounts_module.forwarded_client_key(trusted_proxies={"10.0.0.0/8"})
    connection = cast("Any", SimpleNamespace(client=SimpleNamespace(host="10.0.0.5"), headers=headers))

    assert extractor(connection) == "10.0.0.5"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"store_name": " "},
        {"store": cast("Any", object())},
        {"clock": cast("Any", object())},
        {"policies": {" ": accounts_module.RateLimitPolicy(limit=1, window=timedelta(minutes=1))}},
        {"policies": {"local.login": cast("Any", object())}},
    ],
)
def test_store_rate_limiter_validates_its_configuration(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.StoreRateLimiter(**kwargs)


class _MemorySecurityStore(BaseSecurityStore):
    def __init__(self) -> None:
        self._inner = MemoryStore()

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        await self._inner.set(key, value, expires_in=expires_in)

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        return await self._inner.get(key, renew_for=renew_for)

    async def delete(self, key: str) -> None:
        await self._inner.delete(key)

    async def delete_all(self) -> None:
        await self._inner.delete_all()

    async def exists(self, key: str) -> bool:
        return await self._inner.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self._inner.expires_in(key)


def test_store_rate_limiter_binds_litestar_and_security_stores() -> None:
    limiter = accounts_module.StoreRateLimiter()
    with pytest.raises(ImproperlyConfiguredException):
        limiter.bind(cast("Any", object()))
    assert limiter.store is None

    memory_store = MemoryStore()
    limiter.bind(memory_store)
    assert limiter.store is memory_store

    security_store = _MemorySecurityStore()
    limiter.bind(security_store)
    assert limiter.store is security_store


async def test_store_rate_limiter_allows_unconfigured_operations_and_fails_closed_without_a_store() -> None:
    limiter = memory_limiter()
    assert await limiter.acquire(accounts_module.RateLimitAttempt(operation="local.unbudgeted")) == (
        accounts_module.RateLimitDecision(allowed=True)
    )
    unbound = accounts_module.StoreRateLimiter()
    with pytest.raises(RuntimeError, match="store has not been resolved"):
        await unbound.acquire(accounts_module.RateLimitAttempt(operation="local.login", client_key="1.1.1.1"))


@pytest.mark.parametrize("backend_kind", ["security_store", "litestar_store"])
async def test_store_rate_limiter_denies_after_the_window_budget_and_recovers_next_window(backend_kind: str) -> None:
    moment = [datetime(2026, 7, 27, 12, 0, tzinfo=timezone.utc)]
    backend = _MemorySecurityStore() if backend_kind == "security_store" else MemoryStore()
    limiter = accounts_module.StoreRateLimiter(store=backend, clock=lambda: moment[0])
    request = accounts_module.RateLimitAttempt(operation="local.login", client_key="1.1.1.1")
    decisions = [await limiter.acquire(request) for _ in range(11)]

    assert [decision.allowed for decision in decisions] == [True] * 10 + [False]
    assert decisions[-1].retry_after == 300

    moment[0] = moment[0] + timedelta(minutes=5)
    assert (await limiter.acquire(request)).allowed


@pytest.mark.parametrize("backend_kind", ["security_store", "litestar_store"])
async def test_store_rate_limiter_enforces_client_and_subject_buckets_independently(backend_kind: str) -> None:
    clock = FakeClock(datetime(2026, 7, 27, 12, 0, tzinfo=timezone.utc))
    backend = _MemorySecurityStore() if backend_kind == "security_store" else MemoryStore()
    limiter = accounts_module.StoreRateLimiter(store=backend, clock=clock)

    for _ in range(10):
        assert (
            await limiter.acquire(
                accounts_module.RateLimitAttempt(
                    operation="local.login", client_key="client-a", subject_digest="subject-a"
                )
            )
        ).allowed

    client_exhausted = await limiter.acquire(
        accounts_module.RateLimitAttempt(operation="local.login", client_key="client-a", subject_digest="subject-b")
    )
    subject_exhausted = await limiter.acquire(
        accounts_module.RateLimitAttempt(operation="local.login", client_key="client-b", subject_digest="subject-a")
    )
    fresh = await limiter.acquire(
        accounts_module.RateLimitAttempt(operation="local.login", client_key="client-c", subject_digest="subject-c")
    )
    assert not client_exhausted.allowed
    assert not subject_exhausted.allowed
    assert fresh.allowed


@pytest.mark.parametrize("waits", [(12, 45), (45, 12), (1, 1)])
async def test_store_rate_limiter_reports_longest_retry_after_from_window_bounds(waits: tuple[int, int]) -> None:
    seen_calls: list[tuple[str, int, int]] = []
    window_start = datetime(2026, 7, 27, 12, 0, tzinfo=timezone.utc)
    clock_times = iter((
        window_start + timedelta(seconds=300 - waits[0]),
        window_start + timedelta(seconds=300 - waits[0]),
        window_start + timedelta(seconds=300 - waits[1]),
    ))
    last_time = window_start + timedelta(seconds=300 - waits[-1])

    class ScriptedSecurityStore(_MemorySecurityStore):
        async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
            seen_calls.append((key, window_seconds, cost))
            return 11

    limiter = accounts_module.StoreRateLimiter(
        store=ScriptedSecurityStore(), clock=lambda: next(clock_times, last_time)
    )
    decision = await limiter.acquire(
        accounts_module.RateLimitAttempt(operation="local.login", client_key="client-a", subject_digest="subject-a")
    )

    assert len(seen_calls) == 2
    assert all(":cnt:rate_limit:" in call[0] and call[1] == 300 and call[2] == 1 for call in seen_calls)
    expected_wait = max(1, *waits)
    assert decision == accounts_module.RateLimitDecision(allowed=False, retry_after=expected_wait)


@pytest.mark.parametrize("backend_kind", ["security_store", "litestar_store"])
async def test_store_rate_limiter_fails_closed_on_naive_clock(backend_kind: str) -> None:
    naive_now = datetime(2026, 7, 27, 12, 0)  # noqa: DTZ001
    backend = _MemorySecurityStore() if backend_kind == "security_store" else MemoryStore()
    limiter = accounts_module.StoreRateLimiter(store=backend, clock=lambda: naive_now)

    with pytest.raises(ValueError, match="timezone-aware"):
        await limiter.acquire(accounts_module.RateLimitAttempt(operation="local.login", client_key="1.1.1.1"))

    outcome = await rate_limit_guard(limiter).check("local.login", client_key="1.1.1.1")
    assert isinstance(outcome, VerificationUnavailable)


async def test_store_rate_limiter_fails_closed_when_security_store_increment_raises(clock: FakeClock) -> None:
    class FailingSecurityStore(_MemorySecurityStore):
        async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
            del key, window_seconds, cost
            msg = "security store backend unavailable"
            raise RuntimeError(msg)

    limiter = accounts_module.StoreRateLimiter(store=FailingSecurityStore(), clock=clock)
    outcome = await rate_limit_guard(limiter).check("local.login", client_key="1.1.1.1")
    assert isinstance(outcome, VerificationUnavailable)


async def test_store_rate_limiter_serializes_concurrent_single_bucket_acquires(clock: FakeClock) -> None:
    limiter = accounts_module.StoreRateLimiter(
        policies={"concurrent": accounts_module.RateLimitPolicy(limit=5, window=timedelta(minutes=1))},
        store=InterleavingStore(),
        clock=clock,
    )
    request = accounts_module.RateLimitAttempt(operation="concurrent", client_key="shared")
    decisions: list[accounts_module.RateLimitDecision] = []

    async def acquire() -> None:
        decisions.append(await limiter.acquire(request))

    async with create_task_group() as task_group:
        for _ in range(20):
            task_group.start_soon(acquire)

    assert sum(decision.allowed for decision in decisions) == 5


async def test_store_rate_limiter_serializes_concurrent_shared_store_acquires(clock: FakeClock) -> None:
    store = InterleavingStore()
    policies = {"concurrent": accounts_module.RateLimitPolicy(limit=5, window=timedelta(minutes=1))}
    first_limiter = accounts_module.StoreRateLimiter(policies=policies, store=store, clock=clock)
    second_limiter = accounts_module.StoreRateLimiter(policies=policies, store=store, clock=clock)
    request = accounts_module.RateLimitAttempt(operation="concurrent", client_key="shared")
    decisions: list[accounts_module.RateLimitDecision] = []

    async def acquire(limiter: accounts_module.StoreRateLimiter) -> None:
        decisions.append(await limiter.acquire(request))

    async with create_task_group() as task_group:
        for index in range(20):
            task_group.start_soon(acquire, first_limiter if index % 2 else second_limiter)

    assert sum(decision.allowed for decision in decisions) == 5


def test_default_rate_limit_policies_cover_every_rate_limited_operation() -> None:
    assert rate_limits_module.DEFAULT_RATE_LIMIT_POLICIES.keys() == operations_module.RATE_LIMITED_OPERATIONS


def test_rate_limits_module_does_not_define_duplicate_process_async_lock() -> None:
    assert not hasattr(rate_limits_module, "_ProcessAsyncLock")
    assert not hasattr(rate_limits_module, "_PROCESS_RATE_LIMIT_LOCK")


async def test_store_rate_limiter_enforces_exact_concurrent_multi_bucket_counts(clock: FakeClock) -> None:
    policies = {"concurrent": accounts_module.RateLimitPolicy(limit=5, window=timedelta(minutes=1))}
    limiter = accounts_module.StoreRateLimiter(policies=policies, store=InterleavingStore(), clock=clock)
    request = accounts_module.RateLimitAttempt(
        operation="concurrent", client_key="client-a", subject_digest="subject-a"
    )
    decisions: list[accounts_module.RateLimitDecision] = []

    async def acquire() -> None:
        decisions.append(await limiter.acquire(request))

    async with create_task_group() as task_group:
        for _ in range(20):
            task_group.start_soon(acquire)

    assert sum(decision.allowed for decision in decisions) == 5


async def test_store_rate_limiter_budgets_password_verify_by_default(clock: FakeClock) -> None:
    limiter = memory_limiter(clock=clock)
    request = accounts_module.RateLimitAttempt(operation="local.password.verify", client_key="1.1.1.1")
    decisions = [await limiter.acquire(request) for _ in range(11)]

    assert [decision.allowed for decision in decisions] == [True] * 10 + [False]


async def test_store_rate_limiter_fails_closed_on_an_unreadable_counter(clock: FakeClock) -> None:
    store = MemoryStore()
    limiter = accounts_module.StoreRateLimiter(store=store, clock=clock)
    request = accounts_module.RateLimitAttempt(operation="local.login", client_key="1.1.1.1")
    await limiter.acquire(request)
    key = next(iter(store._store))  # noqa: SLF001
    await store.set(key, b"not-a-number")

    with pytest.raises(RuntimeError, match="counter is unreadable"):
        await limiter.acquire(request)


async def test_store_rate_limiter_denies_when_either_bucket_is_exhausted(clock: FakeClock) -> None:
    limiter = memory_limiter(clock=clock)
    for _ in range(10):
        await limiter.acquire(accounts_module.RateLimitAttempt(operation="local.login", client_key="shared"))

    fresh_subject = accounts_module.RateLimitAttempt(
        operation="local.login", client_key="shared", subject_digest="unused-digest"
    )
    decision = await limiter.acquire(fresh_subject)

    assert not decision.allowed


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limiter": cast("Any", object())},
        {"pepper": b"short"},
        {"events": cast("Any", object())},
        {"clock": cast("Any", object())},
        {"event_ids": cast("Any", object())},
    ],
)
def test_rate_limit_guard_validates_its_ports(kwargs: dict[str, Any]) -> None:
    base: dict[str, Any] = {"limiter": accounts_module.UnlimitedRateLimiter(), "pepper": b"p" * 32}
    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.RateLimitGuard(**{**base, **kwargs})


def test_rate_limit_guard_digests_never_carry_the_identifier() -> None:
    guard = rate_limit_guard(accounts_module.UnlimitedRateLimiter())

    digest = guard.subject_digest("user@example.com")

    assert "user@example.com" not in digest
    assert digest == guard.subject_digest("user@example.com")
    assert digest != guard.subject_digest("other@example.com")
    assert digest != rate_limit_guard(accounts_module.UnlimitedRateLimiter(), pepper=b"q" * 32).subject_digest(
        "user@example.com"
    )


@pytest.mark.parametrize("limiter", [RaisingLimiter(), ScriptedLimiter(cast("Any", object()))])
async def test_rate_limit_guard_fails_closed_when_the_limiter_is_unusable(limiter: object) -> None:
    outcome = await rate_limit_guard(limiter).check("local.login", client_key="1.1.1.1")

    assert isinstance(outcome, VerificationUnavailable)


async def test_rate_limit_guard_reports_denials_and_emits_one_account_free_event() -> None:
    sink = CollectingSink()
    guard = rate_limit_guard(
        ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=42)),
        events=sink,
        event_ids=lambda: "event-1",
    )

    outcome = await guard.check("local.login", client_key="1.1.1.1", identifier="user@example.com")

    assert outcome == accounts_module.RateLimited(retry_after=42)
    assert [(event.operation, event.outcome, event.account_id) for event in sink.events] == [
        ("local.login", "rate_limited", None)
    ]


async def test_rate_limit_guard_allows_and_passes_a_digested_subject() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=True))
    guard = rate_limit_guard(limiter)

    assert await guard.check("local.login", client_key="1.1.1.1", identifier="user@example.com") is None
    assert limiter.requests[0].subject_digest == guard.subject_digest("user@example.com")
    assert limiter.requests[0].client_key == "1.1.1.1"


async def test_rate_limit_guard_logs_unbuildable_denial_events_without_changing_the_denial(
    caplog: pytest.LogCaptureFixture,
) -> None:
    guard = rate_limit_guard(
        ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=1)),
        clock=cast("Any", lambda: None),
    )

    outcome = await guard.check("local.login", client_key="1.1.1.1")

    assert outcome == accounts_module.RateLimited(retry_after=1)
    assert "Rate limit event could not be built" in caplog.text


async def test_rate_limit_guard_survives_a_failing_denial_sink(caplog: pytest.LogCaptureFixture) -> None:
    guard = rate_limit_guard(
        ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=1)), events=FailingSink()
    )

    outcome = await guard.check("local.login", client_key="1.1.1.1")

    assert outcome == accounts_module.RateLimited(retry_after=1)
    assert "Security event sink failed for local.login" in caplog.text


def test_validate_rate_limits_rejects_a_foreign_guard() -> None:
    rate_limits_module.validate_rate_limits(None, name="Service")
    with pytest.raises(ImproperlyConfiguredException, match="Service rate limits"):
        rate_limits_module.validate_rate_limits(object(), name="Service")


def _raising_normalizer(_identifier: str) -> str:
    msg = "normalizer down"
    raise RuntimeError(msg)


def _denyingrate_limit_guard(**kwargs: Any) -> Any:
    return rate_limit_guard(ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=7)), **kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rate_limits": cast("Any", object())},
        {"events": cast("Any", object())},
        {"clock": cast("Any", object())},
        {"event_ids": cast("Any", object())},
    ],
)
def test_password_login_service_validates_limiting_and_audit_ports(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.PasswordLoginService(
            accounts=LocalAccessStore(local_access_account()),
            credentials=InMemorySecurityBackend().credentials,
            hasher=PasswordHasher(),
            **kwargs,
        )


async def test_password_login_is_limited_before_any_password_work() -> None:
    hasher = PasswordHasher()
    service = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(local_access_account()),
        credentials=InMemorySecurityBackend().credentials,
        hasher=hasher,
        rate_limits=_denyingrate_limit_guard(),
    )

    outcome = await service.authenticate("user@example.com", "secret", client_key="1.1.1.1", now=_JWT_NOW)

    assert outcome == accounts_module.RateLimited(retry_after=7)
    assert hasher.calls == []


async def test_password_login_still_consumes_a_budget_for_an_unnormalizable_identifier() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=True))
    service = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(local_access_account()),
        credentials=InMemorySecurityBackend().credentials,
        hasher=PasswordHasher(),
        normalizer=cast("Any", _raising_normalizer),
        rate_limits=rate_limit_guard(limiter),
    )

    outcome = await service.authenticate("user@example.com", "secret", client_key="1.1.1.1", now=_JWT_NOW)

    assert isinstance(outcome, VerificationUnavailable)
    assert limiter.requests[0].subject_digest is None
    assert limiter.requests[0].client_key == "1.1.1.1"


async def test_password_login_logs_unbuildable_decision_events_without_changing_the_decision(
    caplog: pytest.LogCaptureFixture,
) -> None:
    service = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(None),
        credentials=InMemorySecurityBackend().credentials,
        hasher=PasswordHasher(),
        clock=cast("Any", lambda: None),
    )

    outcome = await service.authenticate("missing@example.com", "secret", now=_JWT_NOW)

    assert isinstance(outcome, InvalidCredentials)
    assert "Security event could not be built for local.login" in caplog.text


async def test_password_login_emits_one_decision_event_per_outcome() -> None:
    sink = CollectingSink()
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    backend.accounts.seed_account(
        account_id="account-1", normalized_identifier="user@example.com", active=True, verified=True, security_epoch=3
    )
    await backend.credentials.create(
        accounts_module.CredentialState(
            credential_id="password",
            account_id="account-1",
            kind="password",
            data={"password_hash": "current-hash"},
            created_at=_JWT_NOW,
        ),
        event=accounts_module.SecurityEvent("seed-pw", _JWT_NOW, "seed", "created", "account-1"),
    )
    service = accounts_module.PasswordLoginService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        hasher=PasswordHasher(
            accounts_module.PasswordVerificationOutcome(accounts_module.PasswordVerificationStatus.VERIFIED)
        ),
        events=sink,
        event_ids=lambda: "event-1",
    )
    denied = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(None),
        credentials=InMemorySecurityBackend().credentials,
        hasher=PasswordHasher(),
        events=sink,
        event_ids=lambda: "event-2",
    )

    await service.authenticate("user@example.com", "correct horse battery staple", now=_JWT_NOW)
    await denied.authenticate("missing@example.com", "correct horse battery staple", now=_JWT_NOW)

    assert [event.outcome for event in sink.events] == ["verified", "attempted"]


async def test_registration_is_limited_before_hashing() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    hasher = PasswordHasher()
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=backend.store,
        hasher=hasher,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        registration=accounts_module.RegistrationPolicy.public(),
        rate_limits=_denyingrate_limit_guard(),
    )

    outcome = await service.register("user@example.com", "correct horse battery staple", now=_JWT_NOW)

    assert outcome == accounts_module.RateLimited(retry_after=7)
    assert hasher.hash_calls == []


async def test_verification_resend_is_limited_and_reports_a_denial() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts,
        store=backend.store,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        rate_limits=_denyingrate_limit_guard(),
    )

    assert await service.resend("user@example.com", now=_JWT_NOW) == accounts_module.RateLimited(retry_after=7)


async def test_verification_resend_consumes_a_budget_for_an_unnormalizable_identifier() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=True))
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts,
        store=backend.store,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        normalizer=cast("Any", _raising_normalizer),
        rate_limits=rate_limit_guard(limiter),
    )

    assert isinstance(await service.resend("user@example.com", now=_JWT_NOW), accounts_module.LifecycleAccepted)
    assert limiter.requests[0].subject_digest is None


@pytest.mark.parametrize("family", ["verification", "recovery"])
async def test_uniform_store_cost_for_present_and_absent_identifiers(family: str) -> None:
    counts: dict[str, int] = {}
    for name, present in (("present", True), ("absent", False)):
        backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
        if present:
            backend.accounts.seed_account(
                account_id="account-1", normalized_identifier="user@example.com", verified=family == "recovery"
            )
        seen = 0

        class CountingStore(_MemorySecurityStore):
            async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
                nonlocal seen
                seen += 1
                if await self._inner.get(key) is not None:
                    return False
                await self._inner.set(key, value, expires_in=expires_in)
                return True

            async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
                nonlocal seen
                seen += 1
                return await super().get(key, renew_for=renew_for)

        store = CountingStore()
        codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32)
        if family == "verification":
            outcome = await accounts_module.VerificationTokenService(
                accounts=backend.accounts, store=store, tokens=codec, clock=lambda: _JWT_NOW
            ).resend("user@example.com", now=_JWT_NOW)
        else:
            outcome = await accounts_module.RecoveryTokenService(
                accounts=backend.accounts,
                credentials=backend.credentials,
                store=store,
                tokens=codec,
                hasher=PasswordHasher(),
                clock=lambda: _JWT_NOW,
            ).request("user@example.com", now=_JWT_NOW)
        assert isinstance(outcome, accounts_module.LifecycleAccepted)
        counts[name] = seen

    assert counts["present"] == counts["absent"] == 1


async def test_verification_consume_buckets_only_the_client_never_the_token() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=7))
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts,
        store=backend.store,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        rate_limits=rate_limit_guard(limiter),
    )

    outcome = await service.consume("vt_token.secret", client_key="1.1.1.1", now=_JWT_NOW)

    assert outcome == accounts_module.RateLimited(retry_after=7)
    assert limiter.requests[0].operation == "local.verification.consume"
    assert limiter.requests[0].client_key == "1.1.1.1"
    assert limiter.requests[0].subject_digest is None


async def test_generated_verification_confirm_reports_denials_with_the_client_bucket() -> None:
    captured: dict[str, object] = {}

    async def consume(token: object, *, client_key: str | None = None) -> object:
        del token
        captured["client_key"] = client_key
        return accounts_module.RateLimited(retry_after=7)

    services = cast(
        "Any",
        SimpleNamespace(verification=SimpleNamespace(consume=consume), client_key_for=lambda _connection: "1.1.1.1"),
    )
    handler = cast("Any", controllers_module._LocalLifecycleController.confirm_verification.fn)  # noqa: SLF001

    error = await _assert_http_exception(
        handler(
            None,
            accounts_module.LocalToken(token="vt_token.secret"),  # noqa: S106
            cast("Any", SimpleNamespace()),
            services,
        ),
        TooManyRequestsException,
        status_code=429,
        detail="Too many requests.",
    )

    assert error.headers["Retry-After"] == "7"
    assert captured["client_key"] == "1.1.1.1"


async def test_recovery_request_and_reset_are_limited() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32)
    service = accounts_module.RecoveryTokenService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=backend.store,
        tokens=codec,
        hasher=PasswordHasher(),
        rate_limits=_denyingrate_limit_guard(),
    )

    assert await service.request("user@example.com", now=_JWT_NOW) == accounts_module.RateLimited(retry_after=7)
    reset = await service.reset("rc_token.secret", "correct horse battery staple", now=_JWT_NOW)
    assert reset == accounts_module.RateLimited(retry_after=7)


async def test_recovery_request_consumes_a_budget_for_an_unnormalizable_identifier() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=True))
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    service = accounts_module.RecoveryTokenService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=backend.store,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        hasher=PasswordHasher(),
        normalizer=cast("Any", _raising_normalizer),
        rate_limits=rate_limit_guard(limiter),
    )

    assert isinstance(await service.request("user@example.com", now=_JWT_NOW), accounts_module.LifecycleAccepted)
    assert limiter.requests[0].subject_digest is None


async def test_recovery_reset_buckets_only_the_client_never_the_token() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=True))
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    service = accounts_module.RecoveryTokenService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=backend.store,
        tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        hasher=PasswordHasher(),
        rate_limits=rate_limit_guard(limiter),
    )

    await service.reset("rc_token.secret", "correct horse battery staple", client_key="1.1.1.1", now=_JWT_NOW)

    assert limiter.requests[0].subject_digest is None
    assert limiter.requests[0].client_key == "1.1.1.1"


async def test_password_login_emits_an_attempt_event_for_a_known_account_with_a_wrong_password() -> None:
    sink = CollectingSink()
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    backend.accounts.seed_account(local_access_account())
    await backend.credentials.create(
        accounts_module.CredentialState(
            credential_id="password",
            account_id="account-1",
            kind="password",
            data={"password_hash": "current-hash"},
            created_at=_JWT_NOW,
        ),
        event=accounts_module.SecurityEvent("seed-pw", _JWT_NOW, "seed", "created", "account-1"),
    )
    service = accounts_module.PasswordLoginService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        hasher=PasswordHasher(
            accounts_module.PasswordVerificationOutcome(accounts_module.PasswordVerificationStatus.INVALID)
        ),
        events=sink,
        event_ids=lambda: "event-1",
    )

    outcome = await service.authenticate("person@example.com", "wrong", now=_JWT_NOW)

    assert isinstance(outcome, InvalidCredentials)
    assert [(event.outcome, event.account_id) for event in sink.events] == [("attempted", "account-1")]


@pytest.mark.parametrize(("active", "verified"), [(False, True), (True, False)])
async def test_password_login_rejects_inactive_or_unverified_accounts_after_password_verification(
    active: bool,  # noqa: FBT001
    verified: bool,  # noqa: FBT001
) -> None:
    account = local_access_account(active=active, verified=verified)
    service = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(account),
        credentials=InMemorySecurityBackend().credentials,
        hasher=PasswordHasher(
            accounts_module.PasswordVerificationOutcome(accounts_module.PasswordVerificationStatus.VERIFIED)
        ),
    )
    assert isinstance(await service.authenticate("user@example.com", "correct", now=_JWT_NOW), InvalidCredentials)


async def test_password_login_maps_lookup_failures_and_mismatched_proofs_to_sanitized_outcomes() -> None:
    failing = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(local_access_account(), fail_lookup=True),
        credentials=InMemorySecurityBackend().credentials,
        hasher=PasswordHasher(),
    )
    assert isinstance(await failing.authenticate("user@example.com", "secret", now=_JWT_NOW), VerificationUnavailable)

    account = local_access_account()
    service = accounts_module.PasswordLoginService(
        accounts=LocalAccessStore(account), credentials=InMemorySecurityBackend().credentials, hasher=PasswordHasher()
    )
    object.__setattr__(
        service,
        "_reauthentication",
        SimpleNamespace(
            verify=AsyncOutcome(
                accounts_module.PasswordReauthenticationProof(
                    account_id="other-account",
                    security_epoch=account.security_epoch,
                    authenticated_at=_JWT_NOW,
                    expires_at=_JWT_NOW + timedelta(minutes=5),
                )
            )
        ),
    )
    assert isinstance(await service.authenticate("user@example.com", "secret", now=_JWT_NOW), InvalidCredentials)

    object.__setattr__(service, "_reauthentication", SimpleNamespace(verify=AsyncOutcome(VerificationUnavailable())))
    assert isinstance(await service.authenticate("user@example.com", "secret", now=_JWT_NOW), VerificationUnavailable)


async def test_refresh_rotation_is_limited_by_client_only() -> None:
    limiter = ScriptedLimiter(accounts_module.RateLimitDecision(allowed=False, retry_after=7))
    service, _store, _accounts, _account = refresh_service()
    limited = replace(service, rate_limits=rate_limit_guard(limiter))

    outcome = await limited.rotate("rt_token.secret", client_key="1.1.1.1", now=_JWT_NOW)

    assert outcome == accounts_module.RateLimited(retry_after=7)
    assert limiter.requests[0].subject_digest is None
    assert limiter.requests[0].operation == "local.refresh.rotate"


def test_route_errors_map_denials_to_429_with_a_retry_hint() -> None:
    with pytest.raises(TooManyRequestsException) as limited_info:
        controllers_module.route_error(accounts_module.RateLimited(retry_after=42))
    with pytest.raises(TooManyRequestsException) as unhinted_info:
        controllers_module.route_error(accounts_module.RateLimited())

    assert limited_info.value.status_code == 429
    assert limited_info.value.detail == "Too many requests."
    assert limited_info.value.headers["Retry-After"] == "42"
    assert unhinted_info.value.status_code == 429
    assert unhinted_info.value.detail == "Too many requests."
    assert not unhinted_info.value.headers or "Retry-After" not in unhinted_info.value.headers


@pytest.mark.parametrize("handler_name", ["recovery", "verification"])
async def test_generated_lifecycle_handlers_report_denials_instead_of_the_shared_accepted_response(
    handler_name: str,
) -> None:
    limited = accounts_module.RateLimited(retry_after=7)

    async def deny(*_args: object, **_kwargs: object) -> object:
        return limited

    services = cast(
        "Any",
        SimpleNamespace(
            recovery=SimpleNamespace(request=deny),
            verification=SimpleNamespace(resend=deny),
            client_key_for=lambda _connection: "1.1.1.1",
        ),
    )
    handler = cast("Any", getattr(controllers_module._LocalLifecycleController, handler_name).fn)  # noqa: SLF001
    identifier = accounts_module.LocalIdentifier(identifier="user@example.com")

    error = await _assert_http_exception(
        handler(None, identifier, cast("Any", SimpleNamespace()), services),
        TooManyRequestsException,
        status_code=429,
        detail="Too many requests.",
    )

    assert error.headers["Retry-After"] == "7"


def test_default_rate_limit_policies_map_exactly_the_rate_limited_operations() -> None:
    operations = import_module("litestar_security.accounts._operations")

    assert "RATE_LIMITED_OPERATIONS" in operations.__all__
    assert accounts_module.DEFAULT_RATE_LIMIT_POLICIES.keys() == operations.RATE_LIMITED_OPERATIONS
    assert {
        operations.MFA_TOTP_REMOVE,
        operations.PASSKEY_REMOVE,
        operations.PASSWORD_VERIFY,
        operations.VERIFICATION_CONSUME,
    } <= operations.RATE_LIMITED_OPERATIONS


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.5", "203.0.113.5"),
        ("203.0.113.5:4711", "203.0.113.5"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("[::1]:4711", "::1"),
        ("::ffff:203.0.113.5", "203.0.113.5"),
        ("not-an-address", None),
        ("[unterminated", None),
        ("203.0.113.5:garbage", None),
        ("203.0.113.5:", None),
        ("[::1]garbage", None),
        ("[::1]:garbage", None),
        ("[::1]:", None),
        ("[::1]:0", None),
        ("[::1]:65536", None),
        ("", None),
    ],
)
def test_parse_forwarded_address_normalizes_supported_forms(raw: str, expected: str | None) -> None:
    auth_service = import_module("litestar_security.accounts._auth_service")

    address = auth_service.__dict__["_parse_forwarded_address"](raw)

    assert (None if address is None else str(address)) == expected
