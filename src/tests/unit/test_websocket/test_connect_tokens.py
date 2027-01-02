"""Unit tests for WebSocket connect tokens, policy fingerprinting, and close frames."""

import gc
import json
from collections.abc import Awaitable, Callable
from dataclasses import FrozenInstanceError, is_dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace

import anyio
import anyio.lowlevel
import pytest
from litestar.enums import HttpMethod
from litestar.exceptions import ImproperlyConfiguredException
from litestar.handlers import WebsocketRouteHandler
from litestar.handlers.http_handlers import HTTPRouteHandler
from litestar.stores.memory import MemoryStore

import litestar_security.websocket as websocket_module
import litestar_security.websocket._connect_tokens as connect_tokens_module
from litestar_security._internal import RUNTIME_PLAN_OPT_KEY
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.authentication import SecurityRuntimePlan
from litestar_security.context import (
    AuthenticationEvidence,
    CredentialRestrictions,
    NullSessionHandle,
    Principal,
    ResourcePermission,
    SecurityContext,
)
from litestar_security.testing import InMemorySecurityBackend
from litestar_security.websocket import (
    IssuedWebSocketConnectToken,
    WebSocketConnectAuthorization,
    WebSocketConnectTokenIssuer,
    WebSocketConnectTokenService,
    issue_websocket_connect_token,
)

_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)


def _connect_token_record(**changes: object) -> WebSocketConnectAuthorization:
    values = {
        "connect_token_id": "aWlpaWlpaWlpaWlpaWlpaQ",
        "digest": b"d" * 32,
        "subject_id": "subject-1",
        "security_epoch": 7,
        "route_name": "reports.socket",
        "origin": "https://trusted.example",
        "restrictions": CredentialRestrictions(),
        "policy_fingerprint": "f" * 64,
        "issued_at": _NOW,
        "expires_at": _NOW + timedelta(seconds=30),
        **changes,
    }
    return WebSocketConnectAuthorization(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "changes",
    [
        {"connect_token_id": "bad"},
        {"digest": bytearray(32)},
        {"digest": b"short"},
        {"subject_id": ""},
        {"security_epoch": -1},
        {"security_epoch": True},
        {"route_name": ""},
        {"restrictions": object()},
        {"policy_fingerprint": ""},
        {"expires_at": _NOW},
        {"expires_at": _NOW + timedelta(minutes=3)},
        {"credential_expires_at": _NOW + timedelta(seconds=29)},
    ],
)
def test_websocket_connect_token_record_rejects_invalid_storage_values(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="record is invalid"):
        _connect_token_record(**changes)


def test_connect_token_record_defaults_credential_expires_at_to_none() -> None:
    record = _connect_token_record()
    assert record.credential_expires_at is None


def _token_digest(value: str) -> bytes:
    _prefix, token_id, secret = value.split(".")
    return sha256(
        b"litestar-security/websocket-connect-token/v1\x00"
        + token_id.encode("ascii")
        + b"\x00"
        + secret.encode("ascii")
    ).digest()


def _valid_payload(**overrides: object) -> bytes:
    document: dict[str, object] = {
        "connect_token_id": "aWlpaWlpaWlpaWlpaWlpaQ",
        "subject_id": "subject-1",
        "security_epoch": 7,
        "route_name": "reports.socket",
        "origin": "https://trusted.example",
        "restrictions": {"scopes": None, "roles": None, "capabilities": None, "tenant_ids": None, "resources": None},
        "policy_fingerprint": "f" * 64,
        "issued_at": _NOW.isoformat(),
        "expires_at": (_NOW + timedelta(seconds=30)).isoformat(),
        "credential_expires_at": (_NOW + timedelta(seconds=30)).isoformat(),
        **overrides,
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


@pytest.mark.parametrize("remaining", [None, timedelta(hours=1), timedelta(seconds=3)])
async def test_websocket_connect_token_redemption_and_credential_deadlines(remaining: timedelta | None) -> None:
    store = InMemorySecurityBackend(clock=lambda: _NOW).store
    store_view = resolve_security_store(store, clock=lambda: _NOW)
    service = WebSocketConnectTokenService(store=store, clock=lambda: _NOW)
    expiry = _NOW + remaining if remaining is not None else None
    context = SecurityContext(
        session=NullSessionHandle(),
        evidence=(AuthenticationEvidence("bearer", "authorization.bearer", _NOW, expires_at=expiry),),
    )
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=context,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )

    raw = await store_view.get("ws_connect", _token_digest(issued.value).hex())
    assert raw is not None
    payload = json.loads(raw)
    assert payload["credential_expires_at"] == (expiry.isoformat() if expiry is not None else None)
    assert issued.expires_at == _NOW + min(remaining or service.ttl, service.ttl)


async def test_websocket_connect_token_rejects_an_expired_minting_context() -> None:
    store = InMemorySecurityBackend(clock=lambda: _NOW).store
    service = WebSocketConnectTokenService(store=store, clock=lambda: _NOW)
    context = SecurityContext(
        session=NullSessionHandle(),
        evidence=(AuthenticationEvidence("bearer", "authorization.bearer", _NOW, expires_at=_NOW),),
    )

    with pytest.raises(ValueError, match="unexpired security context"):
        await service.issue(
            principal=Principal(id="subject-1"),
            context=context,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            security_epoch=7,
        )


def test_issued_websocket_connect_token_rejects_invalid_value_and_naive_expiry() -> None:
    with pytest.raises(ValueError, match="Issued WebSocket connect token"):
        IssuedWebSocketConnectToken(value="invalid", expires_at=_NOW)
    with pytest.raises(ValueError, match="timezone-aware"):
        _connect_token_record(issued_at=_NOW.replace(tzinfo=None))


async def test_websocket_connect_token_rejects_duplicate_entropy_and_preserves_on_wrong_secret() -> None:
    store = InMemorySecurityBackend(clock=lambda: _NOW).store
    store_view = resolve_security_store(store, clock=lambda: _NOW)
    service = WebSocketConnectTokenService(
        store=store, clock=lambda: _NOW, entropy=lambda length: b"i" * length if length == 16 else b"s" * length
    )
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )
    with pytest.raises(ValueError, match="already exists"):
        await service.issue(
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            security_epoch=7,
        )

    _prefix, token_id, secret = issued.value.split(".")
    wrong_secret = f"wsct.{token_id}.{'d' * 43}"
    assert len(token_id) == 22
    assert len(secret) == 43
    assert (
        await service.consume(
            wrong_secret,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(7),
        )
        is None
    )
    assert await store_view.get("ws_connect", _token_digest(issued.value).hex()) is not None
    consumed = await service.consume(
        issued.value,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )
    assert consumed is not None
    assert (
        await service.consume(
            issued.value,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(7),
        )
        is None
    )


def test_in_memory_security_backend_store_is_litestar_memory_store() -> None:
    store = InMemorySecurityBackend(clock=lambda: _NOW).store
    assert isinstance(store, MemoryStore)


@pytest.mark.parametrize(
    "kwargs", [{"store": object()}, {"ttl": 30}, {"ttl": timedelta(0)}, {"clock": None}, {"entropy": None}]
)
def test_websocket_connect_token_service_rejects_invalid_configuration(kwargs: dict[str, object]) -> None:
    values = {"store": MemoryStore(), **kwargs}
    with pytest.raises(ImproperlyConfiguredException, match=r"service configuration|Litestar Store"):
        WebSocketConnectTokenService(**values)  # type: ignore[arg-type]


async def test_websocket_connect_token_service_rejects_anonymous_invalid_and_unavailable_inputs() -> None:
    service = WebSocketConnectTokenService(store=MemoryStore(), clock=lambda: _NOW)
    issue_kwargs = {
        "route_name": "reports.socket",
        "origin": "https://trusted.example",
        "policy_fingerprint": "f" * 64,
        "security_epoch": 7,
    }
    with pytest.raises(ValueError, match="authenticated"):
        await service.issue(
            principal=Principal(id=None), context=SecurityContext(session=NullSessionHandle()), **issue_kwargs
        )
    with pytest.raises(ValueError, match="authenticated"):
        await service.issue(
            principal=Principal(id="subject-1"),
            context=object(),  # type: ignore[arg-type]
            **issue_kwargs,
        )
    assert (
        await service.consume(
            object(),
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(7),
        )
        is None
    )

    class BrokenStore(BaseSecurityStore):
        async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
            del key, renew_for
            return None

        async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
            del key, value, expires_in

        async def delete(self, key: str) -> None:
            del key

        async def delete_all(self) -> None:
            return None

        async def exists(self, key: str) -> bool:
            del key
            return False

        async def expires_in(self, key: str) -> int | None:
            del key
            return None

        async def pop(self, key: str) -> bytes | None:
            del key
            raise RuntimeError

    broken = WebSocketConnectTokenService(store=BrokenStore(), clock=lambda: _NOW)
    with pytest.raises(websocket_module.WebSocketConnectTokenUnavailableError):
        await broken.consume(
            "wsct.aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(7),
        )


@pytest.mark.parametrize(
    "raw_payload",
    [
        b"not-json",
        b"{}",
        _valid_payload(restrictions="bad"),
        _valid_payload(restrictions={"scopes": None}),
        _valid_payload(
            restrictions={"scopes": "bad", "roles": None, "capabilities": None, "tenant_ids": None, "resources": None}
        ),
        _valid_payload(
            restrictions={"scopes": [1], "roles": None, "capabilities": None, "tenant_ids": None, "resources": None}
        ),
        _valid_payload(
            restrictions={"scopes": None, "roles": None, "capabilities": None, "tenant_ids": None, "resources": "bad"}
        ),
        _valid_payload(
            restrictions={"scopes": None, "roles": None, "capabilities": None, "tenant_ids": None, "resources": ["bad"]}
        ),
        _valid_payload(
            restrictions={
                "scopes": None,
                "roles": None,
                "capabilities": None,
                "tenant_ids": None,
                "resources": [{"resource": "reports"}],
            }
        ),
        _valid_payload(
            restrictions={
                "scopes": None,
                "roles": None,
                "capabilities": None,
                "tenant_ids": None,
                "resources": [{"resource": 1, "scopes": []}],
            }
        ),
        _valid_payload(
            restrictions={
                "scopes": None,
                "roles": None,
                "capabilities": None,
                "tenant_ids": None,
                "resources": [{"resource": "reports", "scopes": [1]}],
            }
        ),
        _valid_payload(issued_at=123),
        _valid_payload(connect_token_id="ampqampqampqampqampqag"),  # noqa: S106
    ],
)
async def test_websocket_connect_token_consume_fails_closed_on_corrupted_payload(raw_payload: bytes) -> None:
    token = "wsct.aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"  # noqa: S105
    raw_store = MemoryStore()
    store_view = resolve_security_store(raw_store, clock=lambda: _NOW)
    await store_view.put(
        "ws_connect", _token_digest(token).hex(), raw_payload, ttl=timedelta(seconds=30), overwrite=False
    )
    service = WebSocketConnectTokenService(store=raw_store, clock=lambda: _NOW)

    with pytest.raises(websocket_module.WebSocketConnectTokenUnavailableError):
        await service.consume(
            token,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(7),
        )


async def test_websocket_connect_token_consume_returns_none_when_record_is_expired() -> None:
    token = "wsct.aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"  # noqa: S105
    raw_store = MemoryStore()
    store_view = resolve_security_store(raw_store, clock=lambda: _NOW)
    await store_view.put(
        "ws_connect", _token_digest(token).hex(), _valid_payload(), ttl=timedelta(seconds=60), overwrite=False
    )
    service = WebSocketConnectTokenService(store=raw_store, clock=lambda: _NOW + timedelta(seconds=31))

    result = await service.consume(
        token,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )

    assert result is None


@pytest.mark.parametrize("entropy", [lambda _length: b"bad", lambda _length: object()])
async def test_websocket_connect_token_service_rejects_invalid_entropy(entropy: object) -> None:
    service = WebSocketConnectTokenService(
        store=MemoryStore(),
        clock=lambda: _NOW,
        entropy=entropy,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="entropy is unavailable"):
        await service.issue(
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            security_epoch=7,
        )


async def test_websocket_connect_token_service_sanitizes_entropy_failure() -> None:
    def unavailable(_length: int) -> bytes:
        raise RuntimeError

    service = WebSocketConnectTokenService(store=MemoryStore(), clock=lambda: _NOW, entropy=unavailable)
    with pytest.raises(ValueError, match="entropy is unavailable"):
        await service.issue(
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            security_epoch=7,
        )


async def test_issue_websocket_connect_token_helper_issues_bound_connect_token() -> None:
    issued = await issue_websocket_connect_token(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
        restrictions=CredentialRestrictions(),
        store=MemoryStore(),
        clock=lambda: _NOW,
    )
    assert issued.expires_at == _NOW + timedelta(seconds=30)


@pytest.mark.parametrize("value", [b"bytes", "wrong.parts", "bad." + "a" * 22 + "." + "b" * 43])
def test_issued_connect_token_rejects_noncanonical_proofs(value: object) -> None:
    with pytest.raises(ValueError, match="Issued WebSocket connect token"):
        IssuedWebSocketConnectToken(value=value, expires_at=_NOW)  # type: ignore[arg-type]


def test_connect_token_codec_rejects_short_id_segment() -> None:
    assert connect_tokens_module._CONNECT_TOKEN_CODEC.parse(f"wsct.{'a' * 21}.{'b' * 43}") is None  # noqa: SLF001


def test_websocket_policy_fingerprint_is_stable_for_default_shape() -> None:
    plan = SimpleNamespace(
        authenticate=True,
        required=True,
        allow_anonymous=False,
        participant_names=frozenset({"bearer"}),
        alternatives=((SimpleNamespace(name="bearer", scopes=("reports:read",)),),),
    )
    assert websocket_module.websocket_policy_fingerprint(plan) == websocket_module.websocket_policy_fingerprint(plan)


def test_websocket_policy_fingerprint_uses_canonical_versioned_json_primitives() -> None:
    left = SimpleNamespace(
        authenticate=True,
        required=True,
        allow_anonymous=False,
        participant_names=frozenset({"cookie", "bearer"}),
        alternatives=((SimpleNamespace(name="bearer", scopes=("reports:read",)),),),
    )
    right = SimpleNamespace(
        authenticate=True,
        required=True,
        allow_anonymous=False,
        participant_names=frozenset({"bearer", "cookie"}),
        alternatives=((SimpleNamespace(name="bearer", scopes=("reports:read",)),),),
    )

    assert websocket_module.websocket_policy_fingerprint(left) == websocket_module.websocket_policy_fingerprint(right)
    with pytest.raises(ValueError, match="policy fingerprint"):
        websocket_module.websocket_policy_fingerprint(
            SimpleNamespace(
                authenticate=1,
                required=True,
                allow_anonymous=False,
                participant_names=frozenset({"bearer"}),
                alternatives=(),
            )
        )


@pytest.mark.parametrize(
    "plan",
    [
        SimpleNamespace(
            authenticate=True, required=True, allow_anonymous=False, participant_names=("bearer",), alternatives=()
        ),
        SimpleNamespace(
            authenticate=True, required=True, allow_anonymous=False, participant_names=frozenset({""}), alternatives=()
        ),
        SimpleNamespace(
            authenticate=True,
            required=True,
            allow_anonymous=False,
            participant_names=frozenset({"bearer"}),
            alternatives=[],
        ),
        SimpleNamespace(
            authenticate=True,
            required=True,
            allow_anonymous=False,
            participant_names=frozenset({"bearer"}),
            alternatives=([],),
        ),
        SimpleNamespace(
            authenticate=True,
            required=True,
            allow_anonymous=False,
            participant_names=frozenset({"bearer"}),
            alternatives=((SimpleNamespace(name="bearer", scopes=["reports:read"]),),),
        ),
        SimpleNamespace(
            authenticate=True,
            required=True,
            allow_anonymous=False,
            participant_names=frozenset({"bearer"}),
            alternatives=((SimpleNamespace(name="", scopes=()),),),
        ),
    ],
)
def test_websocket_policy_fingerprint_rejects_malformed_plan_shapes(plan: object) -> None:
    with pytest.raises(ValueError, match="policy fingerprint"):
        websocket_module.websocket_policy_fingerprint(plan)


def test_websocket_policy_fingerprint_accepts_an_absent_participant_set() -> None:
    plan = SimpleNamespace(
        authenticate=False, required=False, allow_anonymous=True, participant_names=None, alternatives=()
    )

    assert len(websocket_module.websocket_policy_fingerprint(plan)) == 64


async def test_connect_token_issuer_mints_by_route_name_and_rejects_invalid_targets() -> None:
    class App:
        handlers: dict[str, object]

        def get_handler_index_by_name(self, name: str) -> object | None:
            return self.handlers.get(name)

    async def _noop() -> None:
        return None

    plan = SecurityRuntimePlan(required=True, participant_names=frozenset({"bearer"}))
    websocket_handler = WebsocketRouteHandler(fn=_noop, name="reports.socket", opt={RUNTIME_PLAN_OPT_KEY: plan})
    http_handler = HTTPRouteHandler(fn=_noop, name="reports.http", http_method=HttpMethod.GET)
    missing_plan_handler = WebsocketRouteHandler(fn=_noop, name="reports.missing-plan")
    mismatch_handler = WebsocketRouteHandler(fn=_noop, name="reports.mismatch", opt={RUNTIME_PLAN_OPT_KEY: object()})
    wrong_name_handler = WebsocketRouteHandler(fn=_noop, name="reports.actual", opt={RUNTIME_PLAN_OPT_KEY: plan})
    app = App()
    app.handlers = {
        "reports.socket": {"handler": websocket_handler},
        "reports.http": {"handler": http_handler},
        "reports.missing-plan": {"handler": missing_plan_handler},
        "reports.mismatch": {"handler": mismatch_handler},
        "reports.alias": {"handler": wrong_name_handler},
    }
    store = MemoryStore()
    issuer = WebSocketConnectTokenIssuer(app=app, store=store, clock=lambda: _NOW)  # type: ignore[arg-type]
    principal = Principal(id="subject-1")
    context = SecurityContext(session=NullSessionHandle())
    origin = "https://trusted.example"

    with pytest.raises(ImproperlyConfiguredException, match="does not resolve"):
        await issuer.issue("missing", principal=principal, context=context, origin=origin, security_epoch=7)
    with pytest.raises(ImproperlyConfiguredException, match="does not resolve"):
        await issuer.issue("reports.http", principal=principal, context=context, origin=origin, security_epoch=7)
    with pytest.raises(ImproperlyConfiguredException, match="has no compiled"):
        await issuer.issue(
            "reports.missing-plan", principal=principal, context=context, origin=origin, security_epoch=7
        )
    with pytest.raises(ImproperlyConfiguredException, match="has an invalid"):
        await issuer.issue("reports.mismatch", principal=principal, context=context, origin=origin, security_epoch=7)
    with pytest.raises(ImproperlyConfiguredException, match="does not match"):
        await issuer.issue("reports.alias", principal=principal, context=context, origin=origin, security_epoch=7)

    issued = await issuer.issue("reports.socket", principal=principal, context=context, origin=origin, security_epoch=7)
    consumed = await WebSocketConnectTokenService(store=store, clock=lambda: _NOW).consume(
        issued.value,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint=websocket_module.websocket_policy_fingerprint(plan),
        current_security_epoch=_epoch(7),
    )

    assert consumed is not None
    assert consumed.subject_id == "subject-1"


async def test_close_websocket_sends_sanitized_event() -> None:
    messages: list[dict[str, object]] = []

    async def send(message: dict[str, object]) -> None:
        messages.append(message)

    await websocket_module.close_websocket(send, code=4401, reason="authentication_required")  # type: ignore[arg-type]
    assert messages == [{"type": "websocket.close", "code": 4401, "reason": "authentication_required"}]


async def test_websocket_connect_token_is_digest_only_one_time_and_exactly_bound() -> None:
    store = MemoryStore()
    store_view = resolve_security_store(store, clock=lambda: _NOW)
    service = WebSocketConnectTokenService(
        store=store,
        ttl=timedelta(seconds=30),
        clock=lambda: _NOW,
        entropy=lambda length: b"i" * length if length == 16 else b"s" * length,
    )
    restrictions = CredentialRestrictions(
        scopes=frozenset({"reports:read"}),
        roles=frozenset({"analyst"}),
        capabilities=frozenset({"stream"}),
        tenant_ids=frozenset({"tenant-a"}),
        resources=frozenset({ResourcePermission(resource="reports", scopes=frozenset({"read"}))}),
    )

    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
        restrictions=restrictions,
    )

    assert isinstance(issued, IssuedWebSocketConnectToken)
    assert issued.value not in repr(issued)
    raw = await store_view.get("ws_connect", _token_digest(issued.value).hex())
    assert raw is not None
    assert issued.value.encode() not in raw
    consumed = await service.consume(
        issued.value,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )
    replay = await service.consume(
        issued.value,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )

    assert consumed is not None
    assert consumed.subject_id == "subject-1"
    assert consumed.security_epoch == 7
    assert consumed.restrictions == restrictions
    assert replay is None


def _epoch(value: object) -> Callable[[str], Awaitable[object]]:
    async def current_security_epoch(_subject_id: str) -> object:
        if isinstance(value, Exception):
            raise value
        return value

    return current_security_epoch


@pytest.mark.parametrize("current", [None, True, -1, RuntimeError("offline")])
async def test_websocket_connect_token_epoch_verification_fails_unavailable_after_atomic_consume(
    current: object,
) -> None:
    store = MemoryStore()
    store_view = resolve_security_store(store, clock=lambda: _NOW)
    service = WebSocketConnectTokenService(store=store, clock=lambda: _NOW)
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )

    with pytest.raises(websocket_module.WebSocketConnectTokenUnavailableError):
        await service.consume(
            issued.value,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(current),
        )
    assert await store_view.get("ws_connect", _token_digest(issued.value).hex()) is None


async def test_websocket_connect_token_epoch_mismatch_is_unauthorized_after_atomic_consume() -> None:
    store = MemoryStore()
    store_view = resolve_security_store(store, clock=lambda: _NOW)
    service = WebSocketConnectTokenService(store=store, clock=lambda: _NOW)
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )

    assert (
        await service.consume(
            issued.value,
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            current_security_epoch=_epoch(8),
        )
        is None
    )
    assert await store_view.get("ws_connect", _token_digest(issued.value).hex()) is None


@pytest.mark.parametrize(
    ("origin", "wrong_origin", "wrong_route", "wrong_fingerprint"),
    [
        ("https://trusted.example", "https://trusted.example", "other.socket", "f" * 64),
        ("tauri://localhost", "capacitor://localhost", "reports.socket", "f" * 64),
        ("https://trusted.example", "https://trusted.example", "reports.socket", "0" * 64),
    ],
)
async def test_websocket_connect_token_is_consumed_before_later_binding_failure(
    origin: str, wrong_origin: str, wrong_route: str, wrong_fingerprint: str
) -> None:
    service = WebSocketConnectTokenService(
        store=MemoryStore(), clock=lambda: _NOW, entropy=lambda length: b"i" * length if length == 16 else b"s" * length
    )
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin=origin,
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )

    mismatch = await service.consume(
        issued.value,
        route_name=wrong_route,
        origin=wrong_origin,
        policy_fingerprint=wrong_fingerprint,
        current_security_epoch=_epoch(7),
    )
    retry = await service.consume(
        issued.value,
        route_name="reports.socket",
        origin=origin,
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )

    assert mismatch is None
    assert retry is None


async def test_websocket_connect_token_atomic_double_consume_has_one_winner() -> None:
    async def consume(service: WebSocketConnectTokenService, value: str, results: list[object]) -> None:
        results.append(
            await service.consume(
                value,
                route_name="reports.socket",
                origin="https://trusted.example",
                policy_fingerprint="f" * 64,
                current_security_epoch=_epoch(7),
            )
        )

    for _ in range(100):
        service = WebSocketConnectTokenService(
            store=MemoryStore(),
            clock=lambda: _NOW,
            entropy=lambda length: b"i" * length if length == 16 else b"s" * length,
        )
        issued = await service.issue(
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            route_name="reports.socket",
            origin="https://trusted.example",
            policy_fingerprint="f" * 64,
            security_epoch=7,
        )
        results: list[object] = []

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(consume, service, issued.value, results)
            task_group.start_soon(consume, service, issued.value, results)

        assert sum(result is not None for result in results) == 1


@pytest.mark.parametrize("store_clock", ["advancing", "fixed"])
async def test_websocket_connect_token_expiry_boundary_is_exclusive_and_deletes_record(store_clock: str) -> None:
    current = [_NOW]
    store = InMemorySecurityBackend(clock=(lambda: current[0]) if store_clock == "advancing" else (lambda: _NOW)).store
    store_view = resolve_security_store(store, clock=lambda: current[0])
    service = WebSocketConnectTokenService(
        store=store,
        ttl=timedelta(seconds=30),
        clock=lambda: current[0],
        entropy=lambda length: b"i" * length if length == 16 else b"s" * length,
    )
    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        security_epoch=7,
    )
    current[0] = issued.expires_at

    consumed = await service.consume(
        issued.value,
        route_name="reports.socket",
        origin="https://trusted.example",
        policy_fingerprint="f" * 64,
        current_security_epoch=_epoch(7),
    )

    assert consumed is None
    assert await store_view.get("ws_connect", _token_digest(issued.value).hex()) is None


async def test_websocket_connect_token_issuer_validates_native_allowlist_and_origin() -> None:
    class App:
        def __init__(self, handler: WebsocketRouteHandler) -> None:
            self._handlers = {"reports.socket": {"handler": handler}}

        def get_handler_index_by_name(self, name: str) -> object | None:
            return self._handlers.get(name)

    async def _noop() -> None:
        return None

    plan = SecurityRuntimePlan(required=True, participant_names=frozenset({"bearer"}))
    handler = WebsocketRouteHandler(fn=_noop, name="reports.socket", opt={RUNTIME_PLAN_OPT_KEY: plan})
    store = MemoryStore()
    app = App(handler)
    with pytest.raises(ImproperlyConfiguredException, match="clock must be callable"):
        WebSocketConnectTokenIssuer(app=app, store=store, clock=None)  # type: ignore[arg-type]
    with pytest.raises(ImproperlyConfiguredException, match="allowed origins"):
        WebSocketConnectTokenIssuer(app=app, store=store, allowed_native_origins="tauri://localhost")  # type: ignore[arg-type]
    with pytest.raises(ImproperlyConfiguredException, match="native"):
        WebSocketConnectTokenIssuer(app=app, store=store, allowed_native_origins=["tauri://*"])  # type: ignore[arg-type]

    issuer = WebSocketConnectTokenIssuer(
        app=app,  # type: ignore[arg-type]
        store=store,
        clock=lambda: _NOW,
        allowed_native_origins=["tauri://localhost"],
    )
    assert issuer.allowed_native_origins == frozenset({"tauri://localhost"})
    context = SecurityContext(session=NullSessionHandle())
    with pytest.raises(ImproperlyConfiguredException, match="origin must be non-empty text"):
        await issuer.issue(
            "reports.socket",
            principal=Principal(id="subject-1"),
            context=context,
            origin=None,  # type: ignore[arg-type]
            security_epoch=1,
        )
    with pytest.raises(ImproperlyConfiguredException, match="canonical HTTP"):
        await issuer.issue(
            "reports.socket",
            principal=Principal(id="subject-1"),
            context=context,
            origin="HTTPS://trusted.example",
            security_epoch=1,
        )
    with pytest.raises(ImproperlyConfiguredException, match="canonical HTTP"):
        _connect_token_record(origin="HTTPS://trusted.example")
    with pytest.raises(ImproperlyConfiguredException, match="native origin must be allowed"):
        await issuer.issue(
            "reports.socket",
            principal=Principal(id="subject-1"),
            context=context,
            origin="capacitor://localhost",
            security_epoch=1,
        )


def _make_route_handler() -> tuple[SecurityRuntimePlan, WebsocketRouteHandler]:
    async def _noop() -> None:
        return None

    plan = SecurityRuntimePlan(required=True, participant_names=frozenset({"bearer"}))
    handler = WebsocketRouteHandler(fn=_noop, name="reports.socket", opt={RUNTIME_PLAN_OPT_KEY: plan})
    return plan, handler


class _WeakrefAppStub:
    def __init__(self, handler: WebsocketRouteHandler) -> None:
        self.handlers = {"reports.socket": {"handler": handler}}

    def get_handler_index_by_name(self, name: str) -> object | None:
        return self.handlers.get(name)


class _SlottedAppStub:
    __slots__ = ("handlers",)

    def __init__(self, handler: WebsocketRouteHandler) -> None:
        self.handlers = {"reports.socket": {"handler": handler}}

    def get_handler_index_by_name(self, name: str) -> object | None:
        return self.handlers.get(name)


@pytest.mark.parametrize("app_kind", ["weakref", "slotted"])
async def test_connect_token_issuer_resolves_live_weakref_and_slotted_apps(app_kind: str) -> None:
    _, handler = _make_route_handler()
    app: object = _WeakrefAppStub(handler) if app_kind == "weakref" else _SlottedAppStub(handler)
    store = MemoryStore()
    issuer = WebSocketConnectTokenIssuer(app=app, store=store, clock=lambda: _NOW)  # type: ignore[arg-type]

    assert issuer.app is app
    issued = await issuer.issue(
        "reports.socket",
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        origin="https://trusted.example",
        security_epoch=7,
    )
    assert issued.value
    if app_kind == "slotted":
        del app
        gc.collect()
        reissued = await issuer.issue(
            "reports.socket",
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            origin="https://trusted.example",
            security_epoch=7,
        )
        assert reissued.value


async def test_connect_token_issuer_raises_after_weakref_app_is_collected() -> None:
    _, handler = _make_route_handler()
    app = _WeakrefAppStub(handler)
    store = MemoryStore()
    issuer = WebSocketConnectTokenIssuer(app=app, store=store, clock=lambda: _NOW)  # type: ignore[arg-type]

    del app
    gc.collect()

    with pytest.raises(ImproperlyConfiguredException, match="application reference is no longer available"):
        _ = issuer.app
    with pytest.raises(ImproperlyConfiguredException, match="application reference is no longer available"):
        await issuer.issue(
            "reports.socket",
            principal=Principal(id="subject-1"),
            context=SecurityContext(session=NullSessionHandle()),
            origin="https://trusted.example",
            security_epoch=7,
        )


def test_connect_token_issuer_preserves_frozen_slotted_dataclass_contract() -> None:
    _, handler = _make_route_handler()
    app = _WeakrefAppStub(handler)
    store = MemoryStore()
    issuer = WebSocketConnectTokenIssuer(app=app, store=store, clock=lambda: _NOW)  # type: ignore[arg-type]

    assert is_dataclass(WebSocketConnectTokenIssuer)
    assert WebSocketConnectTokenIssuer.__dataclass_params__.frozen  # type: ignore[attr-defined]
    assert "__slots__" in WebSocketConnectTokenIssuer.__dict__
    assert not hasattr(issuer, "__dict__")
    with pytest.raises(FrozenInstanceError):
        issuer.ttl = timedelta(seconds=5)  # type: ignore[misc]
    with pytest.raises((AttributeError, TypeError)):
        issuer.extra_attribute = True  # type: ignore[attr-defined]
