"""JWKS provider behavior.."""

import asyncio
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast

import jwt
import pytest
from anyio import CancelScope, Event, create_task_group, fail_after, get_cancelled_exc_class
from anyio.lowlevel import checkpoint
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.providers.jwks import (
    AsyncJWKSFetcher,
    CachedJWKSProvider,
    InMemoryJWKSCache,
    JWKSCachePolicy,
    JWKSFetchOutcome,
    JWKSFetchTarget,
    JWKSJWTVerifier,
    JWKSSource,
    normalize_fetcher,
)
from litestar_security.providers.jwt import JWTValidationConfig, JWTVerifier, VerificationKey
from litestar_security.workers import WorkerLimiter, WorkerLimits
from tests.fixtures.collaborators import RecordingJWKSFetcher, build_jwks_response, build_jwks_source

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)

_JWT_ISSUER = "https://issuer.example"

_JWKS_URI = f"{_JWT_ISSUER}/.well-known/jwks.json"


def _RecordingJWKSFetcher(  # noqa: N802
    *responses: JWKSFetchOutcome | Exception | Callable[[JWKSFetchTarget], JWKSFetchOutcome],
) -> RecordingJWKSFetcher:
    return RecordingJWKSFetcher(list(responses))


class _BlockingJWKSFetcher:
    def __init__(
        self,
        *responses: JWKSFetchOutcome | Exception | Callable[[JWKSFetchTarget], JWKSFetchOutcome],
        immediate_calls: int = 0,
        maximum_calls: int = 1,
        issuers: tuple[str, ...] = (),
    ) -> None:
        self.responses = responses
        self.immediate_calls = immediate_calls
        self.maximum_calls = maximum_calls
        self.requests: list[JWKSFetchTarget] = []
        self.started = Event()
        self.started_by_issuer = {issuer: Event() for issuer in issuers}
        self.release = Event()
        self.finished = Event()
        self.active = 0
        self.cancelled = 0

    async def fetch(self, request: JWKSFetchTarget) -> JWKSFetchOutcome:
        self.requests.append(request)
        call_number = len(self.requests)
        if call_number > self.maximum_calls:
            message = "Concurrent JWKS fetch escaped single-flight coordination"
            raise AssertionError(message)
        if call_number > self.immediate_calls:
            self.active += 1
            self.started.set()
            if issuer_started := self.started_by_issuer.get(request.issuer):
                issuer_started.set()
            try:
                await self.release.wait()
            except get_cancelled_exc_class():
                self.cancelled += 1
                raise
            finally:
                self.active -= 1
                if self.active == 0:
                    self.finished.set()
        response = self.responses[call_number - 1]
        if isinstance(response, Exception):
            raise response
        return response(request) if callable(response) else response


def _verification_jwk(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], algorithm: str = "EdDSA", key_id: str = "key-1"
) -> dict[str, object]:
    key = VerificationKey(key_id=key_id, algorithm=algorithm, key=jwt_key_material[algorithm][1])  # type: ignore[arg-type]
    return dict(cast("Mapping[str, object]", key.public_jwk))


def test_jwks_public_cache_defaults_and_fetcher_contract() -> None:
    policy = JWKSCachePolicy()
    response = JWKSFetchOutcome(status_code=304, body=b"", headers={"cache-control": "max-age=60"})
    default_response = JWKSFetchOutcome(status_code=304)
    fetcher = _RecordingJWKSFetcher(response)

    assert isinstance(fetcher, AsyncJWKSFetcher)
    assert policy.default_ttl == timedelta(minutes=15)
    assert policy.minimum_ttl == timedelta(seconds=30)
    assert policy.maximum_ttl == timedelta(hours=24)
    assert policy.unknown_kid_cooldown == timedelta(seconds=30)
    assert policy.stale_if_error == timedelta(0)
    assert policy.warm_on_startup is False
    assert policy.maximum_unknown_keys == 1024
    assert default_response.body == b""
    assert default_response.headers == {}
    with pytest.raises(TypeError):
        response.headers["cache-control"] = "changed"  # type: ignore[index]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"default_ttl": 30},
        {"default_ttl": timedelta(0)},
        {"minimum_ttl": timedelta(0)},
        {"maximum_ttl": timedelta(0)},
        {"minimum_ttl": timedelta(minutes=2), "maximum_ttl": timedelta(minutes=1)},
        {"default_ttl": timedelta(seconds=29)},
        {"default_ttl": timedelta(hours=25)},
        {"unknown_kid_cooldown": timedelta(0)},
        {"stale_if_error": timedelta(seconds=-1)},
        {"warm_on_startup": 1},
        {"maximum_document_bytes": 0},
        {"maximum_document_bytes": True},
        {"maximum_document_bytes": 1_048_577},
        {"maximum_keys": 0},
        {"maximum_keys": True},
        {"maximum_keys": 129},
        {"maximum_unknown_keys": 0},
        {"maximum_unknown_keys": True},
    ],
    ids=[
        "duration-type",
        "default-ttl",
        "minimum-ttl",
        "maximum-ttl",
        "ttl-order",
        "default-below-minimum",
        "default-above-maximum",
        "unknown-kid-cooldown",
        "negative-stale",
        "warmup-type",
        "document-bytes-zero",
        "document-bytes-bool",
        "document-bytes-maximum",
        "keys-zero",
        "keys-bool",
        "keys-maximum",
        "unknown-keys-zero",
        "unknown-keys-bool",
    ],
)
def test_jwks_cache_policy_rejects_unsafe_bounds(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        JWKSCachePolicy(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status_code": True},
        {"status_code": 99},
        {"status_code": 600},
        {"status_code": 200, "body": "body"},
        {"status_code": 200, "headers": {1: "value"}},
        {"status_code": 200, "headers": {"": "value"}},
        {"status_code": 200, "headers": {"name": 1}},
        {"status_code": 200, "headers": object()},
    ],
    ids=[
        "status-bool",
        "status-low",
        "status-high",
        "body-type",
        "header-name-type",
        "header-name-empty",
        "header-value-type",
        "header-mapping-type",
    ],
)
def test_jwks_fetch_response_rejects_invalid_transport_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        JWKSFetchOutcome(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "factory",
    [
        lambda: JWKSSource(issuer=" ", jwks_uri=_JWKS_URI, algorithms=frozenset({"EdDSA"})),
        lambda: JWKSSource(issuer=_JWT_ISSUER, jwks_uri=" ", algorithms=frozenset({"EdDSA"})),
        lambda: JWKSSource(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI, algorithms=frozenset()),
        lambda: JWKSSource(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI, algorithms=frozenset({"none"})),
        lambda: CachedJWKSProvider(entries=(), fetcher=_RecordingJWKSFetcher()),
        lambda: CachedJWKSProvider(entries=(build_jwks_source(), build_jwks_source()), fetcher=_RecordingJWKSFetcher()),
        lambda: CachedJWKSProvider(
            entries=(object(),),  # type: ignore[arg-type]
            fetcher=_RecordingJWKSFetcher(),
        ),
        lambda: CachedJWKSProvider(
            entries=(build_jwks_source(),),
            fetcher=object(),  # type: ignore[arg-type]
        ),
    ],
    ids=[
        "issuer",
        "uri",
        "empty-algorithms",
        "unsupported-algorithm",
        "empty-entries",
        "duplicate-entry",
        "entry-type",
        "fetcher-type",
    ],
)
def test_jwks_provider_rejects_invalid_configured_entries(factory: Callable[[], object]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        factory()


async def test_jwks_cold_load_uses_default_ttl_and_fresh_hit_does_no_fetch(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    jwk = _verification_jwk(jwt_key_material)
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(jwk, headers={"etag": '"generation-1"'}),
        build_jwks_response(jwk, headers={"etag": '"generation-2"'}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    cold = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)
    fresh = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + timedelta(minutes=14, seconds=59)
    )
    boundary = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + timedelta(minutes=15))

    assert isinstance(cold, VerificationKey)
    assert fresh is cold
    assert isinstance(boundary, VerificationKey)
    assert fetcher.requests == [
        JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI, etag=None),
        JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI, etag='"generation-1"'),
    ]


@pytest.mark.parametrize("cache_state", ["cold", "expired"])
async def test_jwks_concurrent_callers_share_one_refresh(
    cache_state: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    expired = cache_state == "expired"
    jwk = _verification_jwk(jwt_key_material)
    response = build_jwks_response(jwk, headers={"cache-control": "max-age=30", "etag": '"generation-1"'})
    fetcher = _BlockingJWKSFetcher(
        response, response, immediate_calls=1 if expired else 0, maximum_calls=2 if expired else 1
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)
    now = _JWT_NOW
    if expired:
        assert isinstance(await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=now), VerificationKey)
        now += timedelta(seconds=30)
    outcomes: list[object | None] = [None] * 100

    async def select(index: int) -> None:
        outcomes[index] = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=now)

    async with create_task_group() as task_group:
        for index in range(len(outcomes)):
            task_group.start_soon(select, index)
        await fetcher.started.wait()
        await checkpoint()
        fetcher.release.set()

    expected_fetches = 2 if expired else 1
    assert len(fetcher.requests) == expected_fetches
    assert isinstance(outcomes[0], VerificationKey)
    assert all(outcome is outcomes[0] for outcome in outcomes)


async def test_jwks_cancelling_one_waiter_preserves_shared_refresh(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    fetcher = _BlockingJWKSFetcher(
        build_jwks_response(_verification_jwk(jwt_key_material), headers={"cache-control": "max-age=60"})
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)
    cancelled_scope: list[CancelScope] = []
    cancelled_outcomes: list[object] = []
    survivor_outcomes: list[object] = []
    survivor_started = Event()
    cancelled_finished = Event()

    async def cancelled_waiter() -> None:
        try:
            with CancelScope() as scope:
                cancelled_scope.append(scope)
                cancelled_outcomes.append(
                    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)
                )
        finally:
            cancelled_finished.set()

    async def survivor() -> None:
        survivor_started.set()
        survivor_outcomes.append(await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW))

    async with create_task_group() as task_group:
        task_group.start_soon(cancelled_waiter)
        await fetcher.started.wait()
        task_group.start_soon(survivor)
        await survivor_started.wait()
        await checkpoint()
        cancelled_scope[0].cancel()
        with fail_after(1):
            await cancelled_finished.wait()
        assert fetcher.active == 1
        fetcher.release.set()

    assert cancelled_outcomes == []
    assert len(fetcher.requests) == 1
    assert len(survivor_outcomes) == 1
    assert isinstance(survivor_outcomes[0], VerificationKey)


async def test_jwks_independent_issuer_refreshes_proceed_concurrently(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    second_issuer = "https://issuer-two.example"
    second_uri = f"{second_issuer}/jwks"
    first = _verification_jwk(jwt_key_material, "EdDSA", "first")
    second = _verification_jwk(jwt_key_material, "ES256", "second")

    def respond(request: JWKSFetchTarget) -> JWKSFetchOutcome:
        return build_jwks_response(
            first if request.issuer == _JWT_ISSUER else second, headers={"cache-control": "max-age=60"}
        )

    fetcher = _BlockingJWKSFetcher(respond, respond, maximum_calls=2, issuers=(_JWT_ISSUER, second_issuer))
    provider = CachedJWKSProvider(
        entries=(
            build_jwks_source(),
            build_jwks_source(issuer=second_issuer, jwks_uri=second_uri, algorithms=frozenset({"ES256"})),
        ),
        fetcher=fetcher,
    )
    outcomes: list[object] = []

    async def select(issuer: str, uri: str, kid: str, algorithm: str) -> None:
        outcomes.append(await provider.select_key(issuer, uri, kid, algorithm, now=_JWT_NOW))

    async with create_task_group() as task_group:
        task_group.start_soon(select, _JWT_ISSUER, _JWKS_URI, "first", "EdDSA")
        await fetcher.started_by_issuer[_JWT_ISSUER].wait()
        task_group.start_soon(select, second_issuer, second_uri, "second", "ES256")
        with fail_after(1):
            await fetcher.started_by_issuer[second_issuer].wait()
        fetcher.release.set()

    assert len(fetcher.requests) == 2
    assert {outcome.algorithm for outcome in outcomes if isinstance(outcome, VerificationKey)} == {"EdDSA", "ES256"}


async def test_jwks_fresh_issuer_path_is_lock_and_fetch_free(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    second_issuer = "https://fresh.example"
    second_uri = f"{second_issuer}/jwks"
    first = build_jwks_response(
        _verification_jwk(jwt_key_material, key_id="first"), headers={"cache-control": "max-age=30"}
    )
    second = build_jwks_response(
        _verification_jwk(jwt_key_material, key_id="second"), headers={"cache-control": "max-age=300"}
    )
    fetcher = _BlockingJWKSFetcher(first, second, first, immediate_calls=2, maximum_calls=3)

    class FailingLock:
        async def __aenter__(self) -> None:
            msg = "fresh selection acquired the entry lock"
            raise AssertionError(msg)

        async def __aexit__(self, *_args: object) -> None:
            return None

    provider = CachedJWKSProvider(
        entries=(build_jwks_source(), build_jwks_source(issuer=second_issuer, jwks_uri=second_uri)), fetcher=fetcher
    )
    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "first", "EdDSA", now=_JWT_NOW)
    await provider.select_key(second_issuer, second_uri, "second", "EdDSA", now=_JWT_NOW)
    state = cast("Any", provider)._entries[(second_issuer, second_uri)]  # noqa: SLF001
    state.lock = FailingLock()
    fresh_result: list[object] = []

    async def refresh_expired() -> None:
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "first", "EdDSA", now=_JWT_NOW + timedelta(seconds=30))

    async with create_task_group() as task_group:
        task_group.start_soon(refresh_expired)
        await fetcher.started.wait()
        with fail_after(0.1):
            fresh_result.append(
                await provider.select_key(
                    second_issuer, second_uri, "second", "EdDSA", now=_JWT_NOW + timedelta(seconds=30)
                )
            )
        fetcher.release.set()

    assert isinstance(fresh_result[0], VerificationKey)
    assert len(fetcher.requests) == 3


async def test_jwks_single_flight_and_cache_bounds(jwt_key_material: Mapping[str, tuple[bytes, bytes]]) -> None:
    keys = tuple(_verification_jwk(jwt_key_material, key_id=f"known-{index}") for index in range(4))
    response = build_jwks_response(*keys, headers={"cache-control": "max-age=60"})
    blocking_fetcher = _BlockingJWKSFetcher(response)
    cold_provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=blocking_fetcher)
    cold_results: list[object | None] = [None] * 100

    async def select_cold(index: int) -> None:
        cold_results[index] = await cold_provider.select_key(_JWT_ISSUER, _JWKS_URI, "known-0", "EdDSA", now=_JWT_NOW)

    async with create_task_group() as task_group:
        for index in range(len(cold_results)):
            task_group.start_soon(select_cold, index)
        await blocking_fetcher.started.wait()
        await checkpoint()
        blocking_fetcher.release.set()

    policy = JWKSCachePolicy(maximum_keys=4, maximum_unknown_keys=64)
    not_modified = JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=60"})
    bounded_fetcher = _RecordingJWKSFetcher(response, not_modified)
    bounded_provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=bounded_fetcher, policy=policy)
    await bounded_provider.select_key(_JWT_ISSUER, _JWKS_URI, "known-0", "EdDSA", now=_JWT_NOW)
    for _ in range(1_000):
        await bounded_provider.select_key(
            _JWT_ISSUER, _JWKS_URI, "repeated-unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=1)
        )
    for index in range(1_000):
        await bounded_provider.select_key(
            _JWT_ISSUER, _JWKS_URI, f"unknown-{index}", "EdDSA", now=_JWT_NOW + timedelta(seconds=1)
        )
    state = cast("Any", bounded_provider)._entries[(_JWT_ISSUER, _JWKS_URI)]  # noqa: SLF001
    snapshot = cast("Any", bounded_provider)._cache.get(_JWT_ISSUER, _JWKS_URI)  # noqa: SLF001

    assert len(blocking_fetcher.requests) == 1
    assert all(result is cold_results[0] for result in cold_results)
    assert len(bounded_fetcher.requests) == 2
    assert len(cast("Any", bounded_provider)._entries) == 1  # noqa: SLF001
    assert snapshot is not None
    assert len(snapshot.keys) <= policy.maximum_keys
    assert len(state.negative) <= policy.maximum_unknown_keys


async def test_jwks_fresh_unknown_key_forces_one_refresh_and_retries(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    rotated = _verification_jwk(jwt_key_material, key_id="rotated")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60", "etag": '"generation-1"'}),
        build_jwks_response(known, rotated, headers={"cache-control": "max-age=60", "etag": '"generation-2"'}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    outcome = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "rotated", "EdDSA", now=_JWT_NOW + timedelta(seconds=1))

    assert isinstance(outcome, VerificationKey)
    assert outcome.key_id == "rotated"
    assert len(fetcher.requests) == 2


async def test_cache_shared_providers_collapse_forced_unknown_key_refresh(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    rotated = _verification_jwk(jwt_key_material, key_id="rotated")
    fetcher = _BlockingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60", "etag": '"generation-1"'}),
        build_jwks_response(known, rotated, headers={"cache-control": "max-age=60", "etag": '"generation-2"'}),
        immediate_calls=1,
        maximum_calls=2,
    )
    cache = InMemoryJWKSCache()
    providers = tuple(
        CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, cache=cache) for _ in range(2)
    )
    assert isinstance(
        await providers[0].select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    selections = tuple(
        asyncio.create_task(
            provider.select_key(_JWT_ISSUER, _JWKS_URI, "rotated", "EdDSA", now=_JWT_NOW + timedelta(seconds=1))
        )
        for provider in providers
    )

    await fetcher.started.wait()
    await checkpoint()
    fetcher.release.set()

    assert all(isinstance(selection, VerificationKey) for selection in await asyncio.gather(*selections))
    assert len(fetcher.requests) == 2


async def test_jwks_unknown_selection_negative_cache_is_per_generation_tuple(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="shared")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60", "etag": '"generation-1"'}),
        JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=60"}),
    )
    provider = CachedJWKSProvider(
        entries=(build_jwks_source(algorithms=frozenset({"EdDSA", "ES256"})),), fetcher=fetcher
    )

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "shared", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    first = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "shared", "ES256", now=_JWT_NOW + timedelta(seconds=1))
    second = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "shared", "ES256", now=_JWT_NOW + timedelta(seconds=2))
    valid_tuple = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "shared", "EdDSA", now=_JWT_NOW + timedelta(seconds=2)
    )

    assert isinstance(first, InvalidCredentials)
    assert isinstance(second, InvalidCredentials)
    assert isinstance(valid_tuple, VerificationKey)
    assert len(fetcher.requests) == 2


async def test_jwks_expired_unknown_selection_is_cached_after_refresh(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=30", "etag": '"generation-1"'}),
        JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=60"}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    outcome = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=30)
    )
    repeated = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=31)
    )

    assert isinstance(outcome, InvalidCredentials)
    assert isinstance(repeated, InvalidCredentials)
    assert len(fetcher.requests) == 2


async def test_jwks_failed_forced_refresh_is_generation_limited_and_prunes_expired_negative(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60", "etag": '"generation-1"'}),
        OSError("temporary"),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    failed = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=1))
    suppressed = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=2)
    )
    after_cooldown = await provider.select_key(
        _JWT_ISSUER, _JWKS_URI, "unknown", "EdDSA", now=_JWT_NOW + timedelta(seconds=32)
    )

    assert isinstance(failed, VerificationUnavailable)
    assert isinstance(suppressed, InvalidCredentials)
    assert isinstance(after_cooldown, InvalidCredentials)
    assert len(fetcher.requests) == 2


async def test_jwks_generation_replacement_invalidates_unknown_key_negatives(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    replacement = _verification_jwk(jwt_key_material, key_id="replacement")
    formerly_unknown = _verification_jwk(jwt_key_material, key_id="absent")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=30", "etag": '"generation-1"'}),
        JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=30"}),
        build_jwks_response(replacement, headers={"cache-control": "max-age=30", "etag": '"generation-2"'}),
        build_jwks_response(
            replacement, formerly_unknown, headers={"cache-control": "max-age=30", "etag": '"generation-3"'}
        ),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "absent", "EdDSA", now=_JWT_NOW + timedelta(seconds=1)),
        InvalidCredentials,
    )
    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "replacement", "EdDSA", now=_JWT_NOW + timedelta(seconds=31)),
        VerificationKey,
    )
    outcome = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "absent", "EdDSA", now=_JWT_NOW + timedelta(seconds=32))

    assert isinstance(outcome, VerificationKey)
    assert len(fetcher.requests) == 4


async def test_jwks_unknown_key_negative_cache_is_bounded_lru(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    known = _verification_jwk(jwt_key_material, key_id="known")
    not_modified = JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=60"})
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60", "etag": '"generation-1"'}),
        *(not_modified for _ in range(5)),
    )
    provider = CachedJWKSProvider(
        entries=(build_jwks_source(),), fetcher=fetcher, policy=JWKSCachePolicy(maximum_unknown_keys=3)
    )

    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW), VerificationKey
    )
    for kid in ("unknown-a", "unknown-b", "unknown-c", "unknown-d"):
        assert isinstance(
            await provider.select_key(_JWT_ISSUER, _JWKS_URI, kid, "EdDSA", now=_JWT_NOW + timedelta(seconds=1)),
            InvalidCredentials,
        )
    state = cast("Any", provider)._entries[(_JWT_ISSUER, _JWKS_URI)]  # noqa: SLF001
    assert tuple((generation, kid, algorithm) for generation, kid, algorithm in state.negative) == (
        (1, "unknown-b", "EdDSA"),
        (1, "unknown-c", "EdDSA"),
        (1, "unknown-d", "EdDSA"),
    )
    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "unknown-a", "EdDSA", now=_JWT_NOW + timedelta(seconds=2)),
        InvalidCredentials,
    )

    assert len(state.negative) == 3
    assert tuple(key[1] for key in state.negative) == ("unknown-c", "unknown-d", "unknown-a")
    assert len(fetcher.requests) == 2


async def test_jwks_shared_refresh_failure_is_consistent_for_all_waiters(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    del jwt_key_material
    fetcher = _BlockingJWKSFetcher(OSError("shared fetch detail"))
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)
    outcomes: list[object | None] = [None] * 100

    async def select(index: int) -> None:
        outcomes[index] = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)

    async with create_task_group() as task_group:
        for index in range(len(outcomes)):
            task_group.start_soon(select, index)
        await fetcher.started.wait()
        await checkpoint()
        fetcher.release.set()

    assert len(fetcher.requests) == 1
    assert isinstance(outcomes[0], VerificationUnavailable)
    assert all(outcome is outcomes[0] for outcome in outcomes)


async def test_jwks_pending_refresh_cancellation_is_sanitized() -> None:
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=_RecordingJWKSFetcher())
    cancelled_task = asyncio.create_task(checkpoint())
    cancelled_task.cancel()
    await checkpoint()
    state = cast("Any", provider)._entries[(_JWT_ISSUER, _JWKS_URI)]  # noqa: SLF001
    state.refresh = SimpleNamespace(task=cancelled_task)

    outcome = await cast("Any", provider)._refresh_singleflight(state, _JWT_NOW)  # noqa: SLF001

    assert isinstance(outcome, VerificationUnavailable)
    await provider.aclose()


async def test_jwks_close_cancels_and_awaits_live_refresh_tasks(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    fetcher = _BlockingJWKSFetcher(build_jwks_response(_verification_jwk(jwt_key_material)))
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    async def select() -> None:
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)

    async with create_task_group() as task_group:
        task_group.start_soon(select)
        await fetcher.started.wait()
        task_group.start_soon(provider.aclose)
        with fail_after(1):
            await fetcher.finished.wait()

    assert fetcher.active == 0
    assert fetcher.cancelled == 1
    assert isinstance(
        await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW), VerificationUnavailable
    )


async def test_closing_one_provider_preserves_cache_shared_refresh(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    fetcher = _BlockingJWKSFetcher(build_jwks_response(_verification_jwk(jwt_key_material)))
    cache = InMemoryJWKSCache()
    first = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, cache=cache)
    second = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, cache=cache)
    first_selection = asyncio.create_task(first.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW))

    await fetcher.started.wait()
    second_selection = asyncio.create_task(second.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW))
    await checkpoint()
    close = asyncio.create_task(first.aclose())
    await checkpoint()

    assert fetcher.cancelled == 0
    assert fetcher.active == 1
    fetcher.release.set()
    assert isinstance(await second_selection, VerificationKey)
    assert isinstance(await first_selection, VerificationUnavailable)
    await close


@pytest.mark.parametrize(
    ("cache_control", "fresh_offset", "expired_offset"),
    [
        ("public, max-age=1", timedelta(seconds=29), timedelta(seconds=30)),
        ("max-age=999999", timedelta(minutes=59, seconds=59), timedelta(hours=1)),
        ("public, malformed=value", timedelta(minutes=14, seconds=59), timedelta(minutes=15)),
    ],
    ids=["minimum-clamp", "maximum-clamp", "default-fallback"],
)
async def test_jwks_cache_control_ttl_is_clamped_or_defaults(
    cache_control: str,
    fresh_offset: timedelta,
    expired_offset: timedelta,
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    jwk = _verification_jwk(jwt_key_material)
    policy = JWKSCachePolicy(maximum_ttl=timedelta(hours=1))
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(jwk, headers={"cache-control": cache_control}),
        build_jwks_response(jwk, headers={"cache-control": cache_control}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, policy=policy)

    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)
    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + fresh_offset)
    assert len(fetcher.requests) == 1

    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + expired_offset)
    assert len(fetcher.requests) == 2


@pytest.mark.parametrize("directive", ["no-cache", "no-store"])
async def test_jwks_no_cache_and_no_store_revalidate_immediately(
    directive: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    jwk = _verification_jwk(jwt_key_material)
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(jwk, headers={"cache-control": directive, "etag": '"generation-1"'}),
        build_jwks_response(jwk, headers={"cache-control": "max-age=60", "etag": '"generation-2"'}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    first = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)
    second = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)

    assert isinstance(first, VerificationKey)
    assert isinstance(second, VerificationKey)
    assert len(fetcher.requests) == 2
    assert fetcher.requests[1].etag == '"generation-1"'


async def test_jwks_conditional_304_retains_snapshot_and_recomputes_freshness(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    jwk = _verification_jwk(jwt_key_material)
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(jwk, headers={"cache-control": "max-age=30", "etag": '"generation-1"'}),
        JWKSFetchOutcome(status_code=304, body=b"", headers={"cache-control": "max-age=60"}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    original = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)
    retained = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + timedelta(seconds=30))
    fresh = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW + timedelta(seconds=89))

    assert retained is original
    assert fresh is original
    assert len(fetcher.requests) == 2
    assert fetcher.requests[1].etag == '"generation-1"'


async def test_jwks_304_without_a_live_snapshot_is_unavailable() -> None:
    fetcher = _RecordingJWKSFetcher(JWKSFetchOutcome(status_code=304, body=b"", headers={}))
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher)

    outcome = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)

    assert isinstance(outcome, VerificationUnavailable)


async def test_jwks_fetcher_returning_wrong_response_type_is_unavailable() -> None:
    class _WrongResponseFetcher:
        async def fetch(self, _request: JWKSFetchTarget) -> object:
            return object()

    provider = CachedJWKSProvider(
        entries=(build_jwks_source(),),
        fetcher=_WrongResponseFetcher(),  # type: ignore[arg-type]
    )

    outcome = await provider.select_key(_JWT_ISSUER, _JWKS_URI, "key-1", "EdDSA", now=_JWT_NOW)

    assert isinstance(outcome, VerificationUnavailable)


async def test_jwks_metrics_are_vendor_neutral_and_redacted(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    records: list[tuple[str, float | None, dict[str, str]]] = []

    class Metrics:
        def increment(self, name: str, *, attributes: Mapping[str, str] = {}) -> None:
            records.append((name, None, dict(attributes)))

        def observe(self, name: str, value: float, *, attributes: Mapping[str, str] = {}) -> None:
            records.append((name, value, dict(attributes)))

    known = _verification_jwk(jwt_key_material, key_id="known")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(known, headers={"cache-control": "max-age=60"}), OSError("operational-detail")
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, metrics=Metrics())

    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "known", "EdDSA", now=_JWT_NOW)
    await provider.select_key(_JWT_ISSUER, _JWKS_URI, "attacker-kid", "EdDSA", now=_JWT_NOW)
    rendered = repr(records)

    assert {"security.jwks.refresh_success", "security.jwks.unknown_key", "security.jwks.refresh_failure"} <= {
        name for name, _, _ in records
    }
    assert all(value is None or value >= 0 for _, value, _ in records)
    assert all(secret not in rendered for secret in (_JWT_ISSUER, _JWKS_URI, "attacker-kid", "operational-detail"))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"metrics": object()}, "must implement SecurityMetrics"),
        ({"fetcher_owned": 1}, "ownership must be boolean"),
        ({"worker_limits": object()}, "worker limits must be WorkerLimits"),
    ],
)
def test_jwks_provider_rejects_invalid_runtime_configuration(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        CachedJWKSProvider(
            entries=(build_jwks_source(),),
            fetcher=_RecordingJWKSFetcher(),
            **kwargs,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(("fetcher_owned", "expected_closes"), [(False, 0), (True, 1)])
async def test_jwks_provider_closes_only_owned_fetchers(
    *, fetcher_owned: bool, expected_closes: int, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    class Fetcher:
        def __init__(self) -> None:
            self.closes = 0

        async def fetch(self, _request: JWKSFetchTarget) -> JWKSFetchOutcome:
            return build_jwks_response(_verification_jwk(jwt_key_material))

        async def aclose(self) -> None:
            self.closes += 1

    fetcher = Fetcher()
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, fetcher_owned=fetcher_owned)

    await provider.aclose()
    await provider.aclose()

    assert fetcher.closes == expected_closes


async def test_jwks_provider_closes_owned_sync_fetcher_in_worker() -> None:
    class SyncFetcher:
        def __init__(self) -> None:
            self.closes = 0

        def fetch(self, _request: JWKSFetchTarget) -> JWKSFetchOutcome:
            return JWKSFetchOutcome(status_code=200, body=b'{"keys":[]}')

        def close(self) -> None:
            self.closes += 1

    source = SyncFetcher()
    normalized = normalize_fetcher(source, limiter=WorkerLimiter(1))
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=normalized, fetcher_owned=True)

    await provider.aclose()

    assert source.closes == 1


async def test_jwks_provider_accepts_owned_sync_fetcher_without_close() -> None:
    class SyncFetcher:
        def fetch(self, _request: JWKSFetchTarget) -> JWKSFetchOutcome:
            return JWKSFetchOutcome(status_code=200, body=b'{"keys":[]}')

    provider = CachedJWKSProvider(
        entries=(build_jwks_source(),),
        fetcher=normalize_fetcher(SyncFetcher(), limiter=WorkerLimiter(1)),
        fetcher_owned=True,
    )

    await provider.aclose()


@pytest.mark.parametrize("close_mode", ["absent", "sync"])
async def test_jwks_provider_accepts_owned_fetchers_without_async_close(close_mode: str) -> None:
    closes: list[str] = []

    class Fetcher:
        async def fetch(self, _request: JWKSFetchTarget) -> JWKSFetchOutcome:
            return JWKSFetchOutcome(status_code=200, body=b'{"keys":[]}')

    class SyncCloseFetcher(Fetcher):
        def aclose(self) -> None:
            closes.append("sync")

    fetcher = Fetcher() if close_mode == "absent" else SyncCloseFetcher()
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=fetcher, fetcher_owned=True)

    await provider.aclose()
    await provider.aclose()

    assert closes == ([] if close_mode == "absent" else [close_mode])


def _signed_jwks_token(
    private_key: bytes, *, algorithm: str, kid: str, issuer: str = _JWT_ISSUER, audience: str = "api"
) -> str:
    payload = {
        "iss": issuer,
        "sub": "user-1",
        "aud": audience,
        "iat": int(_JWT_NOW.timestamp()),
        "exp": int((_JWT_NOW + timedelta(minutes=10)).timestamp()),
    }
    encoded = jwt.encode(payload, private_key, algorithm=algorithm, headers={"kid": kid, "typ": "JWT"})
    return encoded.decode() if isinstance(encoded, bytes) else encoded


@pytest.mark.parametrize("algorithm", ["RS256", "ES256"])
async def test_jwks_jwt_verifier_verifies_and_caches_per_kid_and_alg(
    algorithm: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    private_key, _public_key = jwt_key_material[algorithm]
    jwk = _verification_jwk(jwt_key_material, algorithm=algorithm, key_id=f"{algorithm.lower()}-1")
    fetcher = _RecordingJWKSFetcher(build_jwks_response(jwk, headers={"cache-control": "max-age=60"}))
    provider = CachedJWKSProvider(
        entries=(build_jwks_source(algorithms=frozenset({"RS256", "ES256"})),), fetcher=fetcher
    )
    verifier = JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({"api"}),
            algorithms=frozenset({"RS256", "ES256"}),
            access_token_profile=False,
            token_types=frozenset({"jwt"}),
        ),
        jwks=provider,
        jwks_uri=_JWKS_URI,
    )
    assert isinstance(verifier, JWTVerifier)
    token = _signed_jwks_token(private_key, algorithm=algorithm, kid=f"{algorithm.lower()}-1")

    first = await verifier.verify(token, now=_JWT_NOW)
    second = await verifier.verify(token, now=_JWT_NOW + timedelta(seconds=1))

    assert isinstance(first, Authenticated)
    assert first.claims.subject == "user-1"
    assert first.evidence.mechanism == "jwt"
    assert first.evidence.slot == "jwks"
    assert isinstance(second, Authenticated)
    assert len(fetcher.requests) == 1
    await provider.aclose()


async def test_jwks_jwt_verifier_rejects_bad_signature_unknown_kid_and_disallowed_alg(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    es_private, _ = jwt_key_material["ES256"]
    rs_private, _ = jwt_key_material["RS256"]
    jwk = _verification_jwk(jwt_key_material, algorithm="ES256", key_id="es-1")
    fetcher = _RecordingJWKSFetcher(
        build_jwks_response(jwk, headers={"cache-control": "max-age=60"}),
        JWKSFetchOutcome(status_code=304, headers={"cache-control": "max-age=60"}),
    )
    provider = CachedJWKSProvider(entries=(build_jwks_source(algorithms=frozenset({"ES256"})),), fetcher=fetcher)
    verifier = JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({"api"}),
            algorithms=frozenset({"ES256"}),
            access_token_profile=False,
            token_types=frozenset({"jwt"}),
        ),
        jwks=provider,
        jwks_uri=_JWKS_URI,
    )
    valid_token = _signed_jwks_token(es_private, algorithm="ES256", kid="es-1")
    tampered_tail = "BB" if valid_token.endswith("AA") else "AA"
    tampered_token = f"{valid_token[:-4]}{tampered_tail}{valid_token[-2:]}"
    unknown_kid_token = _signed_jwks_token(es_private, algorithm="ES256", kid="missing")
    disallowed_alg_token = _signed_jwks_token(rs_private, algorithm="RS256", kid="es-1")

    assert await verifier.verify(tampered_token, now=_JWT_NOW) == InvalidCredentials()
    assert await verifier.verify(unknown_kid_token, now=_JWT_NOW) == InvalidCredentials()
    assert await verifier.verify(disallowed_alg_token, now=_JWT_NOW) == InvalidCredentials()
    await provider.aclose()


async def test_jwks_jwt_verifier_propagates_verification_unavailable(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    es_private, _ = jwt_key_material["ES256"]
    provider = CachedJWKSProvider(
        entries=(build_jwks_source(algorithms=frozenset({"ES256"})),), fetcher=_RecordingJWKSFetcher(OSError("down"))
    )
    verifier = JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({"api"}),
            algorithms=frozenset({"ES256"}),
            access_token_profile=False,
            token_types=frozenset({"jwt"}),
        ),
        jwks=provider,
        jwks_uri=_JWKS_URI,
    )
    token = _signed_jwks_token(es_private, algorithm="ES256", kid="es-1")

    assert await verifier.verify(token, now=_JWT_NOW) == VerificationUnavailable()
    await provider.aclose()


@pytest.mark.parametrize(
    "overrides",
    [
        {"config": object()},
        {"jwks": object()},
        {"jwks_uri": ""},
        {"jwks_uri": "   "},
        {"mechanism_name": ""},
        {"slot_name": " "},
        {"worker_limits": object()},
        {"maximum_token_bytes": 0},
        {"maximum_token_bytes": -1},
        {"maximum_token_bytes": True},
        {"maximum_token_bytes": "16384"},
    ],
    ids=[
        "config-type",
        "jwks-type",
        "empty-uri",
        "blank-uri",
        "empty-mechanism",
        "blank-slot",
        "worker-limits-type",
        "max-bytes-zero",
        "max-bytes-negative",
        "max-bytes-bool",
        "max-bytes-str",
    ],
)
def test_jwks_jwt_verifier_rejects_invalid_constructor_arguments(overrides: dict[str, object]) -> None:
    provider = CachedJWKSProvider(entries=(build_jwks_source(),), fetcher=_RecordingJWKSFetcher())
    kwargs: dict[str, object] = {
        "config": JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({"api"}),
            algorithms=frozenset({"EdDSA"}),
            access_token_profile=False,
        ),
        "jwks": provider,
        "jwks_uri": _JWKS_URI,
        "worker_limits": WorkerLimits(),
    }
    kwargs.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        JWKSJWTVerifier(**kwargs)  # type: ignore[arg-type]


async def test_jwks_jwt_verifier_accepts_untyped_access_token_only_when_opted_in(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    rs_private, _ = jwt_key_material["RS256"]
    jwk = _verification_jwk(jwt_key_material, algorithm="RS256", key_id="workos-1")
    provider = CachedJWKSProvider(
        entries=(build_jwks_source(algorithms=frozenset({"RS256"})),),
        fetcher=_RecordingJWKSFetcher(build_jwks_response(jwk)),
    )
    claims = {
        "iss": _JWT_ISSUER,
        "sub": "user-1",
        "aud": "orders-api",
        "exp": int((_JWT_NOW + timedelta(minutes=10)).timestamp()),
        "iat": int(_JWT_NOW.timestamp()),
        "client_id": "client-1",
        "jti": "jti-1",
    }
    untyped_token = jwt.encode(claims, rs_private, algorithm="RS256", headers={"kid": "workos-1", "typ": None})
    wrong_type_token = jwt.encode(claims, rs_private, algorithm="RS256", headers={"kid": "workos-1", "typ": "JWT"})
    strict = JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=_JWT_ISSUER, audiences=frozenset({"orders-api"}), algorithms=frozenset({"RS256"})
        ),
        jwks=provider,
        jwks_uri=_JWKS_URI,
    )
    relaxed = JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({"orders-api"}),
            algorithms=frozenset({"RS256"}),
            allow_missing_token_type=True,
        ),
        jwks=provider,
        jwks_uri=_JWKS_URI,
    )

    assert await strict.verify(untyped_token, now=_JWT_NOW) == InvalidCredentials()
    assert await relaxed.verify(wrong_type_token, now=_JWT_NOW) == InvalidCredentials()
    outcome = await relaxed.verify(untyped_token, now=_JWT_NOW)
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.subject == "user-1"
    await provider.aclose()
