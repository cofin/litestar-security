"""Integration tests for Litestar security middleware and dependency injection."""

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, ClassVar, Literal, cast

import anyio
import jwt
import pytest
from litestar import Controller, Litestar, Request, Response, Router, WebSocket, asgi, get, post, websocket
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.di import NamedDependency
from litestar.enums import ScopeType
from litestar.exceptions import (
    ImproperlyConfiguredException,
    NotAuthorizedException,
    PermissionDeniedException,
    ServiceUnavailableException,
    WebSocketDisconnect,
)
from litestar.middleware import ASGIMiddleware, DefineMiddleware
from litestar.middleware.session.base import BaseSessionBackend
from litestar.middleware.session.client_side import CookieBackendConfig
from litestar.middleware.session.server_side import ServerSideSessionConfig
from litestar.params import FromPath
from litestar.status_codes import HTTP_401_UNAUTHORIZED, HTTP_503_SERVICE_UNAVAILABLE
from litestar.stores.memory import MemoryStore
from litestar.testing import AsyncTestClient, TestClient
from litestar.types import ASGIApp, Message, Receive, Scope, Send

from litestar_security import MFAConfig, SecurityConfig, SecurityPlugin, authentication
from litestar_security._compat import HAS_OWNERSHIP_LAYERS, HAS_TYPE_DEPENDENCY, options_handler_creator
from litestar_security._internal import scope_state
from litestar_security.accounts import (
    CreateRefreshFamilyCommand,
    CredentialState,
    LocalAccountState,
    LocalAuth,
    LocalAuthSecrets,
    NotificationCommand,
    PasswordPolicy,
    PasswordVerificationOutcome,
    PasswordVerificationStatus,
    ProtectedSecret,
    PurposeTokenCodec,
    RecoveryCodeGrant,
    RecoveryCodePepper,
    RefreshReceiptKey,
    RefreshReceiptSealer,
    RefreshTokenCodec,
    RegistrationPolicy,
    SecurityEvent,
    SessionBindingConfig,
    UserAuthSession,
)
from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    AuthenticationRegistry,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    SecurityMiddleware,
    SecurityMiddlewareWrapper,
    SecurityRuntimeConfig,
    SecurityRuntimePlan,
    VerificationUnavailable,
    exclude,
    public,
    required,
)
from litestar_security.config import ExternalCSRF
from litestar_security.context import (
    AuthenticationEvidence,
    AuthorizationSnapshot,
    CredentialRestrictions,
    NullSessionHandle,
    Principal,
    SecurityContext,
    SessionPersistenceUnavailableError,
)
from litestar_security.guards import (
    AuthorizationDecision,
    AuthorizationPredicate,
    requires_authenticated,
    requires_role,
    requires_scope,
)
from litestar_security.headers import ROUTE_HEADERS_SCOPE_KEY, SecurityHeadersConfig
from litestar_security.plugin import CurrentUser
from litestar_security.providers.jwt import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    JWTClaims,
    JWTValidationConfig,
    JWTVerifier,
    LocalKeyRing,
    PyJWTVerifier,
    SigningKey,
)
from litestar_security.testing import (
    InMemoryAccountStore,
    InMemoryCredentialStore,
    InMemoryRefreshStore,
    InMemorySecurityBackend,
    InMemorySessionStore,
)
from litestar_security.websocket import (
    WebSocketConnectAuthorization,
    WebSocketConnectTokenIssuer,
    WebSocketConnectTokenService,
    WebSocketSecurityConfig,
    websocket_policy_fingerprint,
)
from tests.fixtures.auth_stubs import (
    build_provider,
    receive_ws_json,
    session_middleware,
    unwrap_exception,
    websocket_session,
)

_NOW = datetime(2026, 7, 26, tzinfo=timezone.utc)


def _local_auth_secrets(*, refresh: bool = False) -> LocalAuthSecrets:
    return LocalAuthSecrets(
        purpose_tokens=PurposeTokenCodec(pepper=b"p" * 32),
        refresh_codec=RefreshTokenCodec(pepper=b"q" * 32) if refresh else None,
        refresh_receipts=(
            RefreshReceiptSealer(active_key=RefreshReceiptKey("test-key", b"r" * 32)) if refresh else None
        ),
    )


class _Slot:
    name = "authorization.bearer"

    def __init__(self, extraction: object, events: list[str] | None = None) -> None:
        self.extraction = extraction
        self.events = events
        self.calls = 0

    def extract(self, _connection: object) -> object:
        self.calls += 1
        if self.events is not None:
            self.events.append("extract")
        return self.extraction


class _Authenticator:
    name = "bearer"
    slot = "authorization.bearer"
    participates_by_default = True

    def __init__(self, outcome: object, *, mutate_session: bool = False) -> None:
        self.outcome = outcome
        self.mutate_session = mutate_session
        self.calls = 0

    async def authenticate(self, _credential: str, connection: ASGIConnection) -> object:
        self.calls += 1
        if self.mutate_session:
            assert "session" in connection.scope
            connection.scope["session"]["failure_seen"] = True
        return self.outcome


class _Resolver:
    async def resolve(self, claims: str) -> Principal[object]:
        return Principal(id=claims)


class _JWTResolver:
    async def resolve(self, claims: JWTClaims) -> Principal[object]:
        return Principal(id=claims.subject)


@dataclass(frozen=True)
class _UnavailableJWTVerifier:
    config: JWTValidationConfig

    async def verify(self, _token: str, *, now: datetime) -> VerificationUnavailable:
        del now
        return VerificationUnavailable()


@dataclass
class _SessionConfig:
    exclude: str | list[str] | None = None
    exclude_opt_key: str = "skip_session"
    exclude_path_pattern: Any = None
    scopes: set[ScopeType] = field(default_factory=lambda: {ScopeType.HTTP, ScopeType.WEBSOCKET})


class _MemorySessionBackend(BaseSessionBackend[Any]):
    def __init__(self) -> None:
        super().__init__(_SessionConfig())
        self.stored: dict[str, object] = {}
        self.store_calls = 0

    def get_session_id(self, _connection: ASGIConnection) -> None:
        return None

    async def store_in_message(self, scope_session: object, _message: Message, _connection: ASGIConnection) -> None:
        self.store_calls += 1
        self.stored = dict(cast("dict[str, object]", scope_session))

    async def load_from_connection(self, _connection: ASGIConnection) -> dict[str, Any]:
        return dict(self.stored)


def _runtime(
    outcome: object | None = None,
    *,
    extraction: object | None = None,
    mutate_session: bool = False,
    plan_lookup: Callable[[Scope], SecurityRuntimePlan] | None = None,
) -> tuple[SecurityRuntimeConfig[object], _Slot | None, _Authenticator | None]:
    if outcome is None:
        return (SecurityRuntimeConfig(registry=AuthenticationRegistry(), plan_lookup=plan_lookup), None, None)
    slot = _Slot(extraction if extraction is not None else PresentedCredential("token"))
    authenticator = _Authenticator(outcome, mutate_session=mutate_session)
    registry = AuthenticationRegistry(
        slots=[slot],  # type: ignore[list-item]
        mechanisms=[
            AuthenticationMechanism(
                authenticator=authenticator,  # type: ignore[arg-type]
                resolver=_Resolver(),
            )
        ],
    )
    return (SecurityRuntimeConfig(registry=registry, plan_lookup=plan_lookup), slot, authenticator)


def _scope(scope_type: str = "http", *, method: str = "GET", route_handler: object | None = None) -> Scope:
    return cast(
        "Scope",
        {
            "type": scope_type,
            "asgi": {"spec_version": "2.0", "version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "root_path": "",
            "headers": [],
            "client": ("test", 50000),
            "server": ("testserver", 80),
            "route_handler": route_handler or _RouteHandler(),
        },
    )


async def _receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


async def _send(_message: Message) -> None:
    return None


@dataclass
class _RouteHandler:
    opt: dict[str, object] | None = None
    fn: Callable[..., object] | None = None

    def __post_init__(self) -> None:
        self.opt = self.opt or {}
        self.fn = self.fn or (lambda: None)


@dataclass
class _WebSocketRouteHandler(_RouteHandler):
    handler_name: str = "socket"
    guards_present: bool = False
    authorization_error: Exception | None = None
    authorization_calls: int = 0

    @property
    def guards(self) -> tuple[object, ...]:
        return self.resolve_guards()

    def resolve_guards(self) -> tuple[object, ...]:
        return (object(),) if self.guards_present else ()

    async def authorize_connection(self, *, connection: object) -> None:
        del connection
        self.authorization_calls += 1
        if self.authorization_error is not None:
            raise self.authorization_error


@pytest.mark.parametrize("scope_type", ["http", "websocket"])
async def test_anonymous_http_and_websocket_always_receive_typed_scope(scope_type: str) -> None:
    observed: list[Scope] = []
    config, _, _ = _runtime()

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed.append(scope)

    await SecurityMiddleware(app=app, config=config)(_scope(scope_type), _receive, _send)

    assert isinstance(observed[0]["user"], Principal)
    assert not observed[0]["user"].is_authenticated
    assert isinstance(observed[0]["auth"], SecurityContext)


@pytest.mark.parametrize("scope_type", ["http", "websocket"])
async def test_authenticated_http_and_websocket_replace_anonymous_scope(scope_type: str) -> None:
    observed: list[Scope] = []
    success = Authenticated(
        claims="user-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
    )
    config, slot, authenticator = _runtime(success)

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed.append(scope)

    await SecurityMiddleware(app=app, config=config)(_scope(scope_type), _receive, _send)

    assert observed[0]["user"].id == "user-1"
    assert observed[0]["auth"].evidence[0].mechanism == "bearer"
    assert slot is not None
    assert slot.calls == 1
    assert authenticator is not None
    assert authenticator.calls == 1


async def test_explicit_bypass_initializes_scope_without_extracting() -> None:
    observed: list[Scope] = []
    config, slot, _ = _runtime(InvalidCredentials())
    route_handler = _RouteHandler(opt={"litestar_security_plan": SecurityRuntimePlan(authenticate=False)})

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed.append(scope)

    await SecurityMiddleware(app=app, config=config)(_scope(route_handler=route_handler), _receive, _send)

    assert isinstance(observed[0]["user"], Principal)
    assert isinstance(observed[0]["auth"], SecurityContext)
    assert slot is not None
    assert slot.calls == 0


async def test_generated_options_initializes_scope_without_extracting() -> None:
    observed: list[Scope] = []
    config, slot, _ = _runtime(InvalidCredentials())

    def options_handler() -> None:
        return None

    creator = options_handler_creator()
    assert creator is not None
    options_handler.__module__ = creator.__module__
    options_handler.__qualname__ = f"{getattr(creator, '__qualname__', '')}.<locals>.options_handler"
    route_handler = _RouteHandler(fn=options_handler)

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed.append(scope)

    await SecurityMiddleware(app=app, config=config)(
        _scope(method="OPTIONS", route_handler=route_handler), _receive, _send
    )

    assert isinstance(observed[0]["user"], Principal)
    assert isinstance(observed[0]["auth"], SecurityContext)
    assert slot is not None
    assert slot.calls == 0


async def test_lookalike_options_handler_is_authenticated_not_bypassed() -> None:
    """Verify an application handler sharing module and name without the generated qualname is still authenticated."""
    config, slot, _ = _runtime(InvalidCredentials())

    def options_handler() -> None:
        return None

    options_handler.__module__ = "litestar.routes.http"
    route_handler = _RouteHandler(fn=options_handler)

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        del scope

    with pytest.raises(NotAuthorizedException):
        await SecurityMiddleware(app=app, config=config)(
            _scope(method="OPTIONS", route_handler=route_handler), _receive, _send
        )
    assert slot is not None
    assert slot.calls == 1


@pytest.mark.parametrize(
    ("outcome", "status_code", "exception_name"),
    [
        (InvalidCredentials(), HTTP_401_UNAUTHORIZED, "NotAuthorizedException"),
        (VerificationUnavailable(), HTTP_503_SERVICE_UNAVAILABLE, "ServiceUnavailableException"),
    ],
)
async def test_native_exception_dispatch_and_hooks_observe_anonymous_scope(
    outcome: object, status_code: int, exception_name: str
) -> None:
    hook_observations: list[tuple[object, object]] = []
    config, _, _ = _runtime(outcome)

    @get("/")
    async def handler() -> dict[str, bool]:
        return {"unreachable": True}

    async def after_exception(_exc: Exception, scope: Scope) -> None:
        hook_observations.append((scope["user"], scope["auth"]))

    def exception_handler(request: Request, exc: Exception) -> Response[dict[str, object]]:
        return Response(
            content={
                "handled": type(exc).__name__,
                "anonymous": not request.user.is_authenticated,
                "typed_context": isinstance(request.auth, SecurityContext),
            },
            status_code=status_code,
        )

    app = Litestar(
        route_handlers=[handler],
        middleware=[SecurityMiddlewareWrapper(config=config)],
        after_exception=[after_exception],
        exception_handlers={NotAuthorizedException: exception_handler, ServiceUnavailableException: exception_handler},
    )

    async with AsyncTestClient(app=app) as client:
        response = await client.get("/")

    assert response.status_code == status_code
    assert response.json() == {"handled": exception_name, "anonymous": True, "typed_context": True}
    assert isinstance(hook_observations[0][0], Principal)
    assert isinstance(hook_observations[0][1], SecurityContext)


class _BareRuntimeSessionMiddleware(ASGIMiddleware):
    """Bare ``ASGIMiddleware`` wrapper around a ``BaseSessionBackend``."""

    def __init__(self, *, backend: BaseSessionBackend[Any]) -> None:
        self.backend = backend

    async def handle(self, scope: Scope, receive: Receive, send: Send, next_app: ASGIApp) -> None:
        connection = ASGIConnection[Any, Any, Any, Any](scope, receive=receive, send=send)
        scope["session"] = await self.backend.load_from_connection(connection)

        async def wrapped_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                await self.backend.store_in_message(scope.get("session"), message, connection)
            await send(message)

        await next_app(scope, receive, wrapped_send)


@pytest.mark.parametrize("middleware_kind", ["define", "asgi"])
async def test_native_session_loads_before_security_and_persists_through_401(
    middleware_kind: Literal["define", "asgi"],
) -> None:
    backend = _MemorySessionBackend()
    configured_session: DefineMiddleware | ASGIMiddleware = (
        session_middleware(backend) if middleware_kind == "define" else _BareRuntimeSessionMiddleware(backend=backend)
    )
    config, _, _ = _runtime(
        InvalidCredentials(),
        mutate_session=True,
        plan_lookup=lambda scope: (
            SecurityRuntimePlan(authenticate=False)
            if scope["path"] == "/session"
            else SecurityRuntimePlan(authenticate=True, required=True, participant_names=frozenset({"bearer"}))
        ),
    )

    @get("/protected")
    async def protected() -> None:
        return None

    @get("/session")
    async def session_value(request: Request) -> dict[str, object]:
        return {"failure_seen": request.session.get("failure_seen")}

    app = Litestar(
        route_handlers=[protected, session_value],
        middleware=[configured_session, SecurityMiddlewareWrapper(config=config)],
    )

    async with AsyncTestClient(app=app) as client:
        denied = await client.get("/protected")
        persisted = await client.get("/session")

    assert denied.status_code == HTTP_401_UNAUTHORIZED
    assert persisted.json() == {"failure_seen": True}


async def test_wrapper_runtime_order_and_native_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    builds = 0

    def _wrap_exception_probe(app: ASGIApp) -> ASGIApp:
        nonlocal builds
        builds += 1

        async def boundary(scope: Scope, receive: Receive, send: Send) -> None:
            events.append("inner_exception_boundary")
            await app(scope, receive, send)

        return boundary

    async def route(_scope: Scope, _receive: Receive, _send: Send) -> None:
        events.append("route")

    async def csrf(scope: Scope, receive: Receive, send: Send) -> None:
        events.append("csrf")
        await route(scope, receive, send)

    monkeypatch.setattr(authentication, "wrap_exception_handler", _wrap_exception_probe)
    config, _, _ = _runtime(
        plan_lookup=lambda _scope: events.append("security") or SecurityRuntimePlan(authenticate=False)
    )
    wrapper = SecurityMiddlewareWrapper(config=config)(csrf)

    await wrapper(_scope(), _receive, _send)
    await wrapper(_scope(), _receive, _send)

    assert events == [
        "inner_exception_boundary",
        "security",
        "csrf",
        "route",
        "inner_exception_boundary",
        "security",
        "csrf",
        "route",
    ]
    assert builds == 1


@dataclass(frozen=True)
class _DependencyUser:
    name: str


class _DependencySlot:
    name = "test"

    def extract(self, _connection: ASGIConnection[Any, Any, Any, Any]) -> PresentedCredential[str]:
        return PresentedCredential("credential")


class _DependencyAuthenticator:
    name = "test"
    slot = "test"
    participates_by_default = True

    async def authenticate(
        self, _credential: str, _connection: ASGIConnection[Any, Any, Any, Any]
    ) -> Authenticated[str]:
        return Authenticated(
            claims="subject",
            evidence=AuthenticationEvidence(mechanism=self.name, slot=self.slot, authenticated_at=_NOW),
        )


class _DependencyResolver:
    def __init__(self, principal: Principal[_DependencyUser]) -> None:
        self.principal = principal

    async def resolve(self, _claims: str) -> Principal[_DependencyUser]:
        return self.principal


def _identity_plugin(principal: Principal[_DependencyUser]) -> SecurityPlugin[_DependencyUser]:
    return SecurityPlugin(
        SecurityConfig(
            slots=(_DependencySlot(),),
            mechanisms=(
                AuthenticationMechanism(
                    authenticator=_DependencyAuthenticator(), resolver=_DependencyResolver(principal)
                ),
            ),
        )
    )


@pytest.mark.parametrize(
    "dependency_name", ["principal", "security_context", "current_user", "websocket_connect_tokens"]
)
def test_dependency_providers_are_non_threaded_and_request_local(dependency_name: str) -> None:
    app_config = SecurityPlugin(SecurityConfig()).on_app_init(AppConfig())
    expected_keys: set[object] = {"principal", "security_context", "current_user", "websocket_connect_tokens"}
    if HAS_TYPE_DEPENDENCY:
        expected_keys |= {Principal, SecurityContext, WebSocketConnectTokenIssuer}
    assert set(app_config.dependencies) == expected_keys
    provider = app_config.dependencies[dependency_name]
    assert provider.sync_to_thread is False
    if HAS_OWNERSHIP_LAYERS:
        assert provider.use_cache is False
    else:
        assert cast("Any", provider).scope == "handler"


def test_anonymous_dependency_injection_is_typed() -> None:
    @get("/")
    async def handler(
        principal: NamedDependency[Principal[_DependencyUser]], security_context: NamedDependency[SecurityContext]
    ) -> dict[str, bool]:
        return {
            "anonymous": not principal.is_authenticated,
            "typed_context": isinstance(security_context, SecurityContext),
        }

    with TestClient(Litestar(route_handlers=[handler], plugins=[SecurityPlugin()])) as client:
        response = client.get("/")

    assert response.json() == {"anonymous": True, "typed_context": True}


def test_composite_bearer_runs_through_the_complete_litestar_runtime() -> None:
    issuer = "https://runtime.example"
    audience = "runtime-api"
    now = datetime.now(timezone.utc)
    verification_config = JWTValidationConfig(
        issuer=issuer, audiences=frozenset({audience}), algorithms=frozenset({"HS256"})
    )
    signing_key = bytes(range(32))
    claims = {
        "iss": issuer,
        "sub": "runtime-user",
        "aud": audience,
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=1)).timestamp()),
        "client_id": "runtime-client",
        "jti": "runtime-token",
    }
    token = jwt.encode(claims, signing_key, algorithm="HS256", headers={"typ": "at+jwt"})
    wrong_key_token = jwt.encode(claims, bytes(range(1, 33)), algorithm="HS256", headers={"typ": "at+jwt"})

    def build_app(verifier: JWTVerifier[JWTClaims]) -> Litestar:
        physical_slot, mechanism_value = CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(
                BearerTokenSlot(
                    name="runtime",
                    selector=BearerSlotSelector(issuers=frozenset({issuer}), audiences=frozenset({audience})),
                    verifier=verifier,
                ),
            ),
        ).build(_JWTResolver())

        @get("/")
        async def handler(request: Request) -> dict[str, object]:
            return {
                "id": request.user.id,
                "mechanism": request.auth.evidence[0].mechanism,
                "slot": request.auth.evidence[0].slot,
            }

        return Litestar(
            route_handlers=[handler],
            openapi_config=None,
            plugins=[
                SecurityPlugin(
                    SecurityConfig(slots=(physical_slot,), mechanisms=(mechanism_value,))  # type: ignore[arg-type]
                )
            ],
        )

    verifier = PyJWTVerifier(config=verification_config, key=signing_key, require_key_id=False)
    with TestClient(build_app(verifier)) as client:
        authenticated = client.get("/", headers={"Authorization": f"Bearer {token}"})
        invalid = client.get("/", headers={"Authorization": f"Bearer {wrong_key_token}"})

    with TestClient(build_app(_UnavailableJWTVerifier(verification_config))) as client:
        unavailable = client.get("/", headers={"Authorization": f"Bearer {token}"})

    assert authenticated.status_code == 200
    assert authenticated.json() == {"id": "runtime-user", "mechanism": "bearer", "slot": "runtime"}
    assert invalid.status_code == HTTP_401_UNAUTHORIZED
    assert unavailable.status_code == HTTP_503_SERVICE_UNAVAILABLE


class _ControllableAccountStore(InMemoryAccountStore):
    """In-memory account store with toggleable lookup and epoch failures."""

    __slots__ = ("account_id", "state")

    def __init__(self, *, account_id: str, state: SimpleNamespace, clock: Callable[[], datetime]) -> None:
        super().__init__(clock=clock)
        self.account_id = account_id
        self.state = state

    async def get_by_id(self, account_id: str) -> LocalAccountState[object] | None:
        if self.state.fail_lookup:
            raise OSError
        account = await super().get_by_id(account_id)
        if account is None:
            return None
        return replace(account, security_epoch=cast("int", self.state.epoch))

    async def current_epoch(self, account_id: str) -> int | None:
        if self.state.fail_epoch:
            raise OSError
        return cast("int", self.state.epoch) if account_id == self.account_id else None


class _CountingSessionStore(InMemorySessionStore):
    """In-memory session store recording active session touches."""

    __slots__ = ("state",)

    def __init__(
        self, *, state: SimpleNamespace, clock: Callable[[], datetime], accounts: InMemoryAccountStore
    ) -> None:
        super().__init__(clock=clock, accounts=accounts)
        self.state = state

    async def touch(self, session_id: str, *, now: datetime) -> UserAuthSession | None:
        touched = await super().touch(session_id, now=now)
        if touched is not None:
            self.state.touches += 1
        return touched


def _native_local_accounts() -> tuple[SimpleNamespace, LocalAccountState[object]]:
    state = SimpleNamespace(epoch=1, fail_epoch=False, fail_lookup=False, touches=0)
    account_store = _ControllableAccountStore(account_id="account-1", state=state, clock=lambda: _NOW)
    account = account_store.seed_account(
        account_id="account-1",
        normalized_identifier="user@example.com",
        display_name="User",
        active=True,
        verified=True,
        security_epoch=1,
        user=object(),
    )
    session_store = _CountingSessionStore(state=state, clock=lambda: _NOW, accounts=account_store)
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    return (
        SimpleNamespace(
            accounts=account_store,
            credentials=backend.credentials,
            sessions=session_store,
            refresh_tokens=backend.refresh_tokens,
            invitations=backend.invitations,
            store=backend.store,
            state=state,
        ),
        account,
    )


@dataclass(frozen=True, slots=True)
class _RoutePasswordHasher:
    async def hash(self, password: str) -> str:
        return f"test-hash:{password}"

    async def verify(self, encoded_hash: str | None, password: str) -> PasswordVerificationOutcome:
        return PasswordVerificationOutcome(
            PasswordVerificationStatus.VERIFIED
            if encoded_hash == f"test-hash:{password}"
            else PasswordVerificationStatus.INVALID
        )


@dataclass(slots=True)
class _RouteMFASecretProtector:
    """Minimal reversible protector for generated-route MFA integration journeys."""

    active_key_version: str = "test-mfa"

    async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedSecret:
        return ProtectedSecret(ciphertext=associated_data + secret, key_version=self.active_key_version)

    async def unprotect(self, protected: ProtectedSecret, *, associated_data: bytes) -> bytes:
        assert protected.ciphertext.startswith(associated_data)
        return protected.ciphertext.removeprefix(associated_data)


class _TrackingRefreshStore(InMemoryRefreshStore):
    """In-memory refresh store exposing public created and revoked counters."""

    __slots__ = ("created_count", "revoked_count")

    def __init__(self, *, accounts: InMemoryAccountStore) -> None:
        super().__init__(accounts=accounts)
        self.created_count = 0
        self.revoked_count = 0

    async def create_family(self, command: CreateRefreshFamilyCommand, *, event: SecurityEvent) -> bool:
        created = await super().create_family(command, event=event)
        if created:
            self.created_count += 1
        return created

    async def revoke_family(self, family_id: str, *, event: SecurityEvent) -> bool:
        revoked = await super().revoke_family(family_id, event=event)
        if revoked:
            self.revoked_count += 1
        return revoked

    async def revoke_token(self, token_id: str, token_digest: bytes, *, event: SecurityEvent) -> bool:
        revoked = await super().revoke_token(token_id, token_digest, event=event)
        if revoked:
            self.revoked_count += 1
        return revoked

    async def revoke_token_for_account(
        self, account_id: str, token_id: str, token_digest: bytes, *, event: SecurityEvent
    ) -> bool:
        revoked = await super().revoke_token_for_account(account_id, token_id, token_digest, event=event)
        if revoked:
            self.revoked_count += 1
        return revoked

    async def revoke_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        revoked = await super().revoke_for_account(account_id, event=event)
        self.revoked_count += revoked
        return revoked


class _RouteBackend:
    """In-memory backend wrapper capturing delivered one-time tokens for route tests."""

    __slots__ = ("backend", "delivered", "refresh_tokens")

    def __init__(self) -> None:
        self.backend = InMemorySecurityBackend(
            clock=lambda: datetime.now(timezone.utc), identifiers=lambda namespace, sequence: f"{namespace}-{sequence}"
        )
        self.refresh_tokens = _TrackingRefreshStore(accounts=self.backend.accounts)
        self.delivered: list[NotificationCommand] = []

    async def on_notify(self, notification: NotificationCommand) -> None:
        self.delivered.append(notification)

    def _latest_token(self, template: str) -> str | None:
        tokens = [command.token for command in self.delivered if command.template == template]
        return tokens[-1] if tokens else None

    @property
    def verification_token(self) -> str | None:
        return self._latest_token("local.verify")

    @property
    def recovery_token(self) -> str | None:
        return self._latest_token("local.recovery")

    def seed_account(self) -> LocalAccountState[object]:
        return self.backend.accounts.seed_account(
            account_id="account-1",
            normalized_identifier="user@example.com",
            display_name="User",
            active=True,
            verified=True,
            security_epoch=1,
            user=object(),
        )

    async def seed_password(self, password: str) -> None:
        await self.backend.credentials.create(
            CredentialState(
                credential_id="password",
                account_id="account-1",
                kind="password",
                data={"password_hash": f"test-hash:{password}"},
                version=0,
                created_at=_NOW,
            ),
            event=SecurityEvent(
                event_id="evt-seed-password",
                occurred_at=_NOW,
                operation="accounts.seed_password",
                outcome="ok",
                account_id="account-1",
            ),
        )

    async def clear_sessions(self) -> None:
        await self.backend.sessions.revoke_sessions_for_account(
            "account-1",
            event=SecurityEvent(
                event_id="evt-clear-sessions",
                occurred_at=datetime.now(timezone.utc),
                operation="sessions.clear",
                outcome="ok",
                account_id="account-1",
            ),
        )


def _mfa_at_login_config(
    accounts: _RouteBackend | None = None, *, required: bool | Literal["enrolled"] = True
) -> MFAConfig:
    """Build the minimal MFA capability graph needed by local-login route tests."""
    credentials = accounts.backend.credentials if accounts is not None else InMemoryCredentialStore()
    store = accounts.backend.store if accounts is not None else MemoryStore()
    return MFAConfig(
        credentials=credentials,
        store=store,
        secret_protector=_RouteMFASecretProtector(),
        recovery_peppers=(RecoveryCodePepper("test-mfa", b"m" * 32),),
        require_at_login=required,
        register_routes=False,
    )


def _verified_route_accounts() -> _RouteBackend:
    """Return a backend with a direct, verified account ready for password seeding."""
    backend = _RouteBackend()
    backend.seed_account()
    return backend


async def test_local_access_token_runtime_enforces_scope_account_and_epoch(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    accounts, account = _native_local_accounts()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=accounts.accounts,
        credentials=accounts.credentials,
        refresh_tokens=accounts.refresh_tokens,
        store=accounts.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
    )
    issuer = local_auth.access_token_issuer
    assert issuer is not None
    issued = await issuer.issue(account, scopes=frozenset({"reports:read"}), now=datetime.now(timezone.utc))
    assert not isinstance(issued, (InvalidCredentials, VerificationUnavailable))
    bearer_slot = local_auth.bearer_slot
    assert bearer_slot is not None
    invalid_verification = await bearer_slot.verifier.verify("malformed", now=datetime.now(timezone.utc))
    assert isinstance(invalid_verification, InvalidCredentials)

    @get("/", auth=required("bearer"), guards=[requires_scope("reports:read")])
    async def handler(request: Request) -> dict[str, object]:
        return {
            "id": request.user.id,
            "slot": request.auth.evidence[0].slot,
            "scopes": sorted(request.auth.authorization.scopes),
        }

    app = Litestar(
        route_handlers=[handler], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))]
    )
    headers = {"Authorization": f"Bearer {issued.access_token}"}
    async with AsyncTestClient(app=app) as client:
        authenticated = await client.get("/", headers=headers)
        malformed = await client.get("/", headers={"Authorization": "Bearer malformed"})
        accounts.state.epoch = 2
        invalidated = await client.get("/", headers=headers)
        accounts.state.epoch = 1
        accounts.state.fail_epoch = True
        unavailable = await client.get("/", headers=headers)

    assert authenticated.status_code == 200
    assert authenticated.json() == {"id": "account-1", "slot": "local", "scopes": ["reports:read"]}
    assert malformed.status_code == HTTP_401_UNAUTHORIZED
    assert invalidated.status_code == HTTP_401_UNAUTHORIZED
    assert unavailable.status_code == HTTP_503_SERVICE_UNAVAILABLE


@pytest.mark.parametrize("backend_kind", ["client", "server"])
def test_real_native_session_backends_preserve_anonymous_state_and_resist_fixation(  # noqa: PLR0915
    backend_kind: str,
) -> None:
    accounts, account = _native_local_accounts()
    binding = SessionBindingConfig(
        pepper=b"p" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
    )
    local_auth = LocalAuth.session(
        accounts=accounts.accounts,
        credentials=accounts.credentials,
        sessions=accounts.sessions,
        store=accounts.store,
        secrets=_local_auth_secrets(),
        binding=binding,
    )
    external_csrf = ExternalCSRF("runtime", lambda _method, _path, _policy: True)
    current_time = [datetime(2026, 7, 27, tzinfo=timezone.utc)]
    session_auth = cast("Any", local_auth.session_auth)
    session_auth.clock = lambda: current_time[0]
    session_config = (
        CookieBackendConfig(
            secret=bytes(range(16)),
            key="native-session",
            max_age=600,
            scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
            secure=False,
        )
        if backend_kind == "client"
        else ServerSideSessionConfig(
            key="native-session",
            max_age=600,
            scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
            secure=False,
            store="sessions",
        )
    )

    @get("/anonymous", auth=public())
    async def anonymous_handler(request: Request) -> dict[str, int]:
        visits = cast("int", request.session.get("visits", 0)) + 1
        request.session["visits"] = visits
        return {"visits": visits}

    @get("/me", auth=required("session"))
    async def current_handler(request: Request) -> dict[str, str]:
        return {"id": request.user.id}

    @get("/login", auth=public())
    async def login_handler(request: Request) -> dict[str, str]:
        result = await session_auth.establish(request, account)
        assert not isinstance(result, VerificationUnavailable)
        return {"session_id": result.session_id}

    @post("/logout", auth=required("session"))
    async def logout_handler(request: Request) -> dict[str, bool]:
        return {"revoked": bool(await session_auth.logout(request))}

    @post("/revoke/{session_id:str}", auth=required("session"))
    async def revoke_handler(request: Request, session_id: FromPath[str]) -> dict[str, bool]:
        return {"revoked": bool(await session_auth.revoke_session(request, request.user.id, session_id))}

    @websocket("/ws", auth=required("session"))
    async def websocket_handler(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_json({"id": socket.user.id})
        await socket.close()

    app = Litestar(
        route_handlers=[
            anonymous_handler,
            current_handler,
            login_handler,
            logout_handler,
            revoke_handler,
            websocket_handler,
        ],
        middleware=[session_config.middleware],
        openapi_config=None,
        stores={"sessions": MemoryStore()},
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    external_csrf=external_csrf,
                    local_auth=local_auth,
                    websocket=WebSocketSecurityConfig(
                        allowed_origins=frozenset({"http://testserver.local"}), clock=lambda: current_time[0]
                    ),
                )
            )
        ],
    )

    with TestClient(app) as client:
        assert client.get("/anonymous").json() == {"visits": 1}
        assert client.get("/anonymous").json() == {"visits": 2}
        fixed_native = client.cookies.get("native-session")
        assert fixed_native is not None
        assert client.cookies.get("binding") is None

        first_login = client.get("/login")
        assert first_login.status_code == 200
        first_native = client.cookies.get("native-session")
        first_binding = client.cookies.get("binding")
        assert first_native is not None
        assert first_binding is not None
        cookie_headers = first_login.headers.get_list("set-cookie")
        assert any(header.startswith("native-session=") for header in cookie_headers)
        assert any(header.startswith("binding=") for header in cookie_headers)
        assert sum(header.count(first_binding) for header in cookie_headers) == 1
        assert client.get("/me").json() == {"id": "account-1"}
        with client.websocket_connect("/ws", headers={"Origin": "http://testserver.local"}) as socket:
            assert socket.receive_json() == {"id": "account-1"}
        assert accounts.state.touches == 0
        current_time[0] += timedelta(minutes=5)
        assert client.get("/me").status_code == 200
        assert client.get("/me").status_code == 200
        assert accounts.state.touches == 1

        assert client.post("/logout").json() == {"revoked": True}
        assert client.cookies.get("binding") is None
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED

        assert client.get("/login").status_code == 200
        accounts.state.epoch = 2
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED
        accounts.state.epoch = 1

        revoke_login = client.get("/login")
        assert client.post(f"/revoke/{revoke_login.json()['session_id']}").json() == {"revoked": True}
        assert client.cookies.get("binding") is None
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED

        expiry_login = client.get("/login")
        assert expiry_login.status_code == 200
        current_time[0] += timedelta(minutes=10)
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED
        current_time[0] += timedelta(seconds=1)

        assert client.get("/login").status_code == 200
        replay_native = client.cookies.get("native-session")
        replay_binding = client.cookies.get("binding")
        assert replay_native is not None
        assert replay_binding is not None
        assert client.get("/login").status_code == 200
        assert client.cookies.get("binding") != replay_binding

        client.cookies.clear()
        client.cookies.set("native-session", replay_native)
        client.cookies.set("binding", replay_binding)
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED

        client.cookies.clear()
        client.cookies.set("native-session", fixed_native)
        assert client.get("/me").status_code == HTTP_401_UNAUTHORIZED


def test_generated_session_routes_complete_local_account_lifecycle() -> None:
    accounts = _RouteBackend()
    csrf = CSRFConfig(secret="s" * 32)
    binding = SessionBindingConfig(
        pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
    )
    local_auth = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=binding,
        password_hasher=_RoutePasswordHasher(),
        registration=RegistrationPolicy.public(),
        on_notify=accounts.on_notify,
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )
    initial_password = "initial password 123"  # noqa: S105
    changed_password = "changed password 123"  # noqa: S105
    recovered_password = "recovered password 123"  # noqa: S105

    with TestClient(app) as client:
        assert client.get("/csrf").status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        registration = client.post(
            "/auth/register",
            json={"identifier": "user@example.com", "password": initial_password, "display_name": "User"},
        )
        assert registration.status_code == 202, registration.text
        assert accounts.verification_token is not None
        assert client.post("/auth/verification/confirm", json={"token": accounts.verification_token}).status_code == 200

        login = client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": initial_password}, headers=csrf_headers
        )
        assert login.status_code == 200
        assert login.json() == {"account_id": "account-1", "display_name": "User"}
        sessions = client.get("/auth/sessions")
        assert sessions.status_code == 200, sessions.text
        assert sessions.json()["sessions"][0]["current"] is True

        change = client.post(
            "/auth/password/change",
            json={"current_password": initial_password, "password": changed_password},
            headers=csrf_headers,
        )
        assert change.status_code == 200
        assert client.get("/auth/sessions").status_code == 200
        assert client.post("/auth/password/recovery", json={"identifier": "user@example.com"}).status_code == 202
        assert accounts.recovery_token is not None
        assert (
            client.post(
                "/auth/password/reset", json={"token": accounts.recovery_token, "password": recovered_password}
            ).status_code
            == 200
        )
        assert client.get("/auth/sessions").status_code == HTTP_401_UNAUTHORIZED

        assert (
            client.post(
                "/auth/login",
                json={"identifier": "user@example.com", "password": recovered_password},
                headers=csrf_headers,
            ).status_code
            == 200
        )
        logout = client.post("/auth/logout", headers=csrf_headers)
        assert logout.status_code == 200
        assert client.get("/auth/sessions").status_code == HTTP_401_UNAUTHORIZED


async def test_generated_session_login_rotates_and_succeeds_with_existing_stale_session_cookie() -> None:
    """Verify login rotates and succeeds with 200 when a stale session cookie references an expired session."""
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    csrf = CSRFConfig(secret="s" * 32)
    binding = SessionBindingConfig(
        pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
    )
    local_auth = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=binding,
        password_hasher=_RoutePasswordHasher(),
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )

    async with AsyncTestClient(app) as client:
        assert (await client.get("/csrf")).status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        first_login = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        assert first_login.status_code == 200

        await accounts.clear_sessions()

        second_login = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        assert second_login.status_code == 200
        assert second_login.json() == {"account_id": "account-1", "display_name": "User"}
        assert (await client.get("/auth/sessions")).status_code == 200


def test_local_auth_enforces_custom_password_policy_on_registration_and_change() -> None:
    """Verify PasswordPolicy(minimum_length=20) enforces length bounds on registration.

    Rejects a 17-char (< 20) password with 400 and accepts a 24-char (>= 20) password with 202.
    """
    accounts = _RouteBackend()
    csrf = CSRFConfig(secret="s" * 32)
    binding = SessionBindingConfig(
        pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
    )
    custom_policy = PasswordPolicy(minimum_length=20)
    local_auth = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=binding,
        password_hasher=_RoutePasswordHasher(),
        password_policy=custom_policy,
        registration=RegistrationPolicy.public(),
        on_notify=accounts.on_notify,
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )

    with TestClient(app) as client:
        assert client.get("/csrf").status_code == 200
        too_short_reg = client.post(
            "/auth/register",
            json={"identifier": "user@example.com", "password": "short_pass_123456", "display_name": "User"},
        )
        assert too_short_reg.status_code == 400

        valid_reg = client.post(
            "/auth/register",
            json={"identifier": "user@example.com", "password": "valid_long_password_1234", "display_name": "User"},
        )
        assert valid_reg.status_code == 202


def test_generated_token_routes_register_verify_login_refresh_and_revoke(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    accounts = _RouteBackend()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        refresh_tokens=accounts.refresh_tokens,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
        password_hasher=_RoutePasswordHasher(),
        registration=RegistrationPolicy.public(),
        on_notify=accounts.on_notify,
    )
    app = Litestar(
        route_handlers=[], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))]
    )
    password = "initial password 123"  # noqa: S105

    with TestClient(app) as client:
        assert (
            client.post("/auth/register", json={"identifier": "user@example.com", "password": password}).status_code
            == 202
        )
        assert accounts.verification_token is not None
        assert client.post("/auth/verification/confirm", json={"token": accounts.verification_token}).status_code == 200

        login = client.post("/auth/token", json={"identifier": "user@example.com", "password": password})
        assert login.status_code == 200
        assert login.headers["cache-control"] == "no-store"
        first = login.json()
        rotated = client.post(
            "/auth/token/refresh",
            json={"token": first["refresh_token"]},
            headers={"Idempotency-Key": "aWlpaWlpaWlpaWlpaWlpaQ"},
        )
        assert rotated.status_code == 200
        assert rotated.headers["pragma"] == "no-cache"
        second = rotated.json()
        revoke = client.post(
            "/auth/token/revoke",
            json={"token": second["refresh_token"]},
            headers={"Authorization": f"Bearer {second['access_token']}"},
        )

    assert revoke.status_code == 200
    assert revoke.json() == {"detail": "Token revoked."}
    assert accounts.refresh_tokens.revoked_count > 0


async def test_generated_session_login_requires_and_completes_mfa() -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    mfa = _mfa_at_login_config(accounts)
    recovery_codes = await cast("Any", mfa.mfa_service).generate_recovery_codes("account-1")
    assert isinstance(recovery_codes, RecoveryCodeGrant)
    csrf = CSRFConfig(secret="s" * 32)
    local_auth: Any = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=SessionBindingConfig(
            pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
        ),
        password_hasher=_RoutePasswordHasher(),
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))],
    )
    async with AsyncTestClient(app=app) as client:
        assert (await client.get("/csrf")).status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        pending = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        challenge = pending.json()
        before_completion = await client.get("/auth/sessions")
        completed = await client.post(
            "/auth/login/mfa",
            json={
                "account_id": challenge["account_id"],
                "challenge": challenge["challenge"],
                "method": "recovery-code",
                "code": recovery_codes.codes[0],
            },
            headers=csrf_headers,
        )
        sessions = await client.get("/auth/sessions")

    assert pending.status_code == 403
    assert challenge["code"] == "mfa_required"
    assert challenge["methods"] == ["recovery-code", "totp"]
    assert before_completion.status_code == HTTP_401_UNAUTHORIZED
    assert completed.status_code == 200
    assert completed.json() == {"account_id": "account-1", "display_name": "User"}
    assert sessions.status_code == 200


async def test_conditional_mfa_login_when_unenrolled_signs_in_directly() -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    mfa = _mfa_at_login_config(accounts, required="enrolled")
    csrf = CSRFConfig(secret="s" * 32)
    local_auth: Any = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=SessionBindingConfig(
            pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
        ),
        password_hasher=_RoutePasswordHasher(),
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))],
    )
    async with AsyncTestClient(app=app) as client:
        assert (await client.get("/csrf")).status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        response = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        sessions = await client.get("/auth/sessions")

    assert response.status_code == 200
    assert response.json() == {"account_id": "account-1", "display_name": "User"}
    assert sessions.status_code == 200


async def test_conditional_mfa_login_when_enrolled_requires_challenge() -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    mfa = _mfa_at_login_config(accounts, required="enrolled")
    recovery_codes = await cast("Any", mfa.mfa_service).generate_recovery_codes("account-1")
    assert isinstance(recovery_codes, RecoveryCodeGrant)
    await accounts.backend.credentials.create(
        CredentialState(
            credential_id="mfa-recovery",
            account_id="account-1",
            kind="totp",
            data={"secret": "test-placeholder"},
            version=0,
            created_at=_NOW,
        ),
        event=SecurityEvent(
            event_id="evt-seed-totp",
            occurred_at=_NOW,
            operation="mfa.totp.enroll",
            outcome="ok",
            account_id="account-1",
        ),
    )
    csrf = CSRFConfig(secret="s" * 32)
    local_auth: Any = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=SessionBindingConfig(
            pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
        ),
        password_hasher=_RoutePasswordHasher(),
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))],
    )
    async with AsyncTestClient(app=app) as client:
        assert (await client.get("/csrf")).status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        pending = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        challenge = pending.json()

    assert pending.status_code == 403
    assert challenge["code"] == "mfa_required"
    assert challenge["methods"] == ["recovery-code", "totp"]


async def test_generated_token_login_requires_and_completes_mfa(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    mfa = _mfa_at_login_config(accounts)
    recovery_codes = await cast("Any", mfa.mfa_service).generate_recovery_codes("account-1")
    assert isinstance(recovery_codes, RecoveryCodeGrant)
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth: Any = LocalAuth.tokens(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        refresh_tokens=accounts.refresh_tokens,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
        password_hasher=_RoutePasswordHasher(),
    )
    app = Litestar(
        route_handlers=[], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))]
    )
    async with AsyncTestClient(app=app) as client:
        pending = await client.post("/auth/token", json={"identifier": "user@example.com", "password": password})
        challenge = pending.json()
        issued_before_completion = accounts.refresh_tokens.created_count
        completed = await client.post(
            "/auth/token/mfa",
            json={
                "account_id": challenge["account_id"],
                "challenge": challenge["challenge"],
                "method": "recovery-code",
                "code": recovery_codes.codes[0],
            },
        )

    assert pending.status_code == 403
    assert challenge["code"] == "mfa_required"
    assert issued_before_completion == 0
    assert completed.status_code == 200
    assert {"access_token", "refresh_token"} <= completed.json().keys()


async def test_require_at_login_false_preserves_unchallenged_token_login(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth: Any = LocalAuth.tokens(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        refresh_tokens=accounts.refresh_tokens,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
        password_hasher=_RoutePasswordHasher(),
    )
    app = Litestar(
        route_handlers=[],
        openapi_config=None,
        plugins=[
            SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=_mfa_at_login_config(accounts, required=False)))
        ],
    )
    async with AsyncTestClient(app=app) as client:
        login = await client.post("/auth/token", json={"identifier": "user@example.com", "password": password})
        completion = await client.post("/auth/token/mfa", json={})

    assert login.status_code == 200
    assert {"access_token", "refresh_token"} <= login.json().keys()
    assert completion.status_code == 404


async def test_require_at_login_false_preserves_unchallenged_session_login() -> None:
    password = "initial password 123"  # noqa: S105
    accounts = _verified_route_accounts()
    await accounts.seed_password(password)
    csrf = CSRFConfig(secret="s" * 32)
    local_auth: Any = LocalAuth.session(
        accounts=accounts.backend.accounts,
        credentials=accounts.backend.credentials,
        sessions=accounts.backend.sessions,
        store=accounts.backend.store,
        secrets=_local_auth_secrets(),
        binding=SessionBindingConfig(
            pepper=b"b" * 32, cookie_name="binding", secure=False, allow_insecure=True, max_age=600
        ),
        password_hasher=_RoutePasswordHasher(),
    )
    session_config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
    )

    @get("/csrf", auth=public(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    app = Litestar(
        route_handlers=[csrf_seed],
        csrf_config=csrf,
        middleware=[session_config.middleware],
        openapi_config=None,
        plugins=[
            SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=_mfa_at_login_config(accounts, required=False)))
        ],
    )
    async with AsyncTestClient(app=app) as client:
        assert (await client.get("/csrf")).status_code == 200
        csrf_headers = {csrf.header_name: cast("str", client.cookies.get(csrf.cookie_name))}
        login = await client.post(
            "/auth/login", json={"identifier": "user@example.com", "password": password}, headers=csrf_headers
        )
        sessions = await client.get("/auth/sessions")
        completion = await client.post("/auth/login/mfa", json={}, headers=csrf_headers)

    assert login.status_code == 200
    assert login.json() == {"account_id": "account-1", "display_name": "User"}
    assert sessions.status_code == 200
    assert completion.status_code == 404


def test_native_guard_layers_remain_cumulative_for_http_and_websocket_with_child_policy() -> None:
    events: list[str] = []

    def probe(name: str) -> Callable[[ASGIConnection, object], None]:
        def guard(_connection: ASGIConnection, _handler: object) -> None:
            events.append(name)

        return guard

    class GuardedController(Controller):
        path = "/guarded"
        guards: ClassVar = [probe("controller")]

        @get("/http", guards=[probe("handler")], auth=public())
        async def http_handler(self) -> dict[str, bool]:
            return {"ok": True}

        @websocket("/ws", guards=[probe("handler")], auth=public())
        async def websocket_handler(self, socket: WebSocket) -> None:
            await socket.accept()
            await socket.send_text("ok")
            await socket.close()

    app = Litestar(
        route_handlers=[Router(path="/api", route_handlers=[GuardedController], guards=[probe("router")])],
        guards=[probe("app")],
        plugins=[SecurityPlugin()],
    )

    with TestClient(app) as client:
        response = client.get("/api/guarded/http")
        http_events = tuple(events)
        events.clear()
        with client.websocket_connect("/api/guarded/ws") as socket:
            websocket_message = socket.receive_text()
        websocket_events = tuple(events)

    assert response.status_code == 200
    assert websocket_message == "ok"
    assert http_events == websocket_events == ("app", "router", "controller", "handler")


@pytest.mark.parametrize("connection_type", [Request, WebSocket])
def test_authorization_guard_has_identical_http_and_websocket_decisions(connection_type: object) -> None:
    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_message: Message) -> None:
        return None

    scope = _scope("http" if connection_type is Request else "websocket")
    scope["user"] = Principal(id="user-1")
    scope["auth"] = SecurityContext(
        session=NullSessionHandle(), authorization=AuthorizationSnapshot(scopes={"reports:read"})
    )
    connection = connection_type(scope=scope, receive=receive, send=send)  # type: ignore[operator]

    requires_scope("reports:read")(connection, _RouteHandler())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("extraction", "outcome", "expected_code", "expected_reason"),
    [
        (NoCredentials(), NoCredentials(), 4401, "authentication_required"),
        (InvalidCredentials(), NoCredentials(), 4401, "authentication_required"),
        (PresentedCredential("credential"), VerificationUnavailable(), 1013, "verification_unavailable"),
    ],
)
def test_websocket_authentication_denial_closes_before_accept_handler_and_di(
    extraction: object, outcome: object, expected_code: int, expected_reason: str
) -> None:
    events: list[str] = []
    slot = _Slot(extraction)
    authenticator = _Authenticator(outcome)

    async def provide_resource() -> str:
        events.append("dependency")
        return "resource"

    @websocket("/ws")
    async def handler(socket: WebSocket, resource: NamedDependency[str]) -> None:
        events.append(resource)
        await socket.accept()

    app = Litestar(
        route_handlers=[handler],
        dependencies={"resource": build_provider(provide_resource, key="resource")},
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(slot,),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=authenticator,  # type: ignore[arg-type]
                            resolver=_Resolver(),
                        ),
                    ),
                    websocket=WebSocketSecurityConfig(),
                )
            )
        ],
    )

    with (
        TestClient(app) as client,
        pytest.RaisesGroup(WebSocketDisconnect, flatten_subgroups=True, allow_unwrapped=True) as captured,
        client.websocket_connect("/ws"),
    ):
        pass

    disconnect = cast("WebSocketDisconnect", unwrap_exception(captured.value))
    assert disconnect.code == expected_code
    assert disconnect.detail == expected_reason
    assert events == []


def test_websocket_native_guard_denial_closes_before_handler_and_di() -> None:
    events: list[str] = []

    async def provide_resource() -> str:
        events.append("dependency")
        return "resource"

    @websocket("/ws", guards=[requires_scope("reports:write")])
    async def handler(socket: WebSocket, resource: NamedDependency[str]) -> None:
        events.append(resource)
        await socket.accept()

    app = Litestar(
        route_handlers=[handler],
        dependencies={"resource": build_provider(provide_resource, key="resource")},
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(_DependencySlot(),),
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=_DependencyAuthenticator(),
                            resolver=_DependencyResolver(Principal(id="subject")),
                        ),
                    ),
                    websocket=WebSocketSecurityConfig(),
                )
            )
        ],
    )

    with (
        TestClient(app) as client,
        pytest.RaisesGroup(WebSocketDisconnect, flatten_subgroups=True, allow_unwrapped=True) as captured,
        client.websocket_connect("/ws"),
    ):
        pass

    disconnect = cast("WebSocketDisconnect", unwrap_exception(captured.value))
    assert disconnect.code == 4403
    assert disconnect.detail == "authorization_denied"
    assert events == []


@pytest.mark.parametrize(
    ("scope_changes", "websocket_config", "expected_code", "expected_reason"),
    [
        (
            {"headers": [(b"origin", b"https://wrong.example")]},
            WebSocketSecurityConfig(allowed_origins=frozenset({"https://trusted.example"})),
            4403,
            "origin_denied",
        ),
        (
            {"headers": [(b"origin", b"https://trusted.example")], "query_string": b"connect_token=not-configured"},
            WebSocketSecurityConfig(allowed_origins=frozenset({"https://trusted.example"})),
            4401,
            "authentication_required",
        ),
    ],
)
async def test_websocket_transport_failures_are_mapped_before_application(
    scope_changes: dict[str, object],
    websocket_config: WebSocketSecurityConfig,
    expected_code: int,
    expected_reason: str,
) -> None:
    messages: list[Message] = []
    app_called = False

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        nonlocal app_called
        app_called = True

    async def send(message: Message) -> None:
        messages.append(message)

    runtime, _, _ = _runtime()
    runtime = replace(runtime, websocket=websocket_config)
    scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    scope.update(cast("dict[str, Any]", scope_changes))
    await SecurityMiddleware(app=app, config=runtime)(scope, _receive, send)

    assert messages == [{"type": "websocket.close", "code": expected_code, "reason": expected_reason}]
    assert app_called is False


@pytest.mark.parametrize("credential_expiry", [_NOW + timedelta(hours=1), None])
async def test_connect_token_socket_uses_issuing_credential_deadline(credential_expiry: datetime | None) -> None:
    current = [_NOW]
    store = MemoryStore()
    sleeper_delays: list[float] = []
    messages: list[Message] = []
    accepted = anyio.Event()
    exchange_message = anyio.Event()
    message_sent = anyio.Event()
    expire = anyio.Event()
    origin = "https://browser.example"

    async def current_security_epoch(_subject_id: str) -> int:
        return 7

    async def sleeper(delay: float) -> None:
        sleeper_delays.append(delay)
        await expire.wait()

    async def send(message: Message) -> None:
        messages.append(message)

    async def app(scope: Scope, _receive: Receive, send: Send) -> None:
        assert scope["auth"].expires_at == credential_expiry
        await send({"type": "websocket.accept", "subprotocol": None, "headers": []})
        accepted.set()
        await exchange_message.wait()
        await send({"type": "websocket.send", "text": "active"})
        message_sent.set()
        if credential_expiry is not None:
            await anyio.sleep_forever()

    runtime, _, _ = _runtime()
    runtime = replace(
        runtime,
        websocket=WebSocketSecurityConfig(
            allowed_origins=frozenset({origin}),
            connect_token_store=store,
            current_security_epoch=current_security_epoch,
            clock=lambda: current[0],
            sleeper=sleeper,
        ),
    )
    scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    scope["headers"] = [(b"origin", origin.encode("ascii"))]
    issued = await WebSocketConnectTokenService(store=store, clock=lambda: current[0]).issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(
            session=NullSessionHandle(),
            evidence=(AuthenticationEvidence("bearer", "authorization.bearer", _NOW, expires_at=credential_expiry),),
        ),
        route_name="socket",
        origin=origin,
        policy_fingerprint=websocket_policy_fingerprint(runtime.resolve_plan(scope)),
        security_epoch=7,
    )
    scope["query_string"] = f"connect_token={issued.value}".encode("ascii")
    middleware = SecurityMiddleware(app=app, config=runtime)

    with anyio.fail_after(5):
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(middleware, scope, _receive, send)
            await accepted.wait()
            current[0] = issued.expires_at + timedelta(seconds=1)
            exchange_message.set()
            await message_sent.wait()
            assert messages[-1] == {"type": "websocket.send", "text": "active"}
            if credential_expiry is not None:
                current[0] = credential_expiry
                expire.set()

    if credential_expiry is None:
        assert sleeper_delays == []
    else:
        assert sleeper_delays == [3600.0]
        assert messages[-1] == {"type": "websocket.close", "code": 4401, "reason": "credential_expired"}


async def test_connect_token_socket_combines_credential_deadlines() -> None:
    current = [_NOW]
    store = MemoryStore()
    sleeper_delays: list[float] = []
    messages: list[Message] = []
    accepted = anyio.Event()
    expire = anyio.Event()
    origin = "https://browser.example"
    bearer_expiry = _NOW + timedelta(minutes=15)

    async def current_security_epoch(_subject_id: str) -> int:
        return 7

    async def sleeper(delay: float) -> None:
        sleeper_delays.append(delay)
        await expire.wait()

    async def send(message: Message) -> None:
        messages.append(message)

    async def app(scope: Scope, _receive: Receive, send: Send) -> None:
        assert scope["auth"].expires_at == bearer_expiry
        await send({"type": "websocket.accept", "subprotocol": None, "headers": []})
        accepted.set()
        await anyio.sleep_forever()

    runtime, _, _ = _runtime(
        outcome=Authenticated(
            claims="subject-1",
            evidence=AuthenticationEvidence("bearer", "authorization.bearer", _NOW, expires_at=bearer_expiry),
        ),
        extraction=PresentedCredential("token"),
    )
    runtime = replace(
        runtime,
        websocket=WebSocketSecurityConfig(
            allowed_origins=frozenset({origin}),
            connect_token_store=store,
            current_security_epoch=current_security_epoch,
            clock=lambda: current[0],
            sleeper=sleeper,
        ),
    )
    scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    scope["headers"] = [(b"origin", origin.encode("ascii"))]
    issued = await WebSocketConnectTokenService(store=store, clock=lambda: current[0]).issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="socket",
        origin=origin,
        policy_fingerprint=websocket_policy_fingerprint(runtime.resolve_plan(scope)),
        security_epoch=7,
    )
    scope["query_string"] = f"connect_token={issued.value}".encode("ascii")
    middleware = SecurityMiddleware(app=app, config=runtime)

    with anyio.fail_after(5):
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(middleware, scope, _receive, send)
            await accepted.wait()
            current[0] = bearer_expiry
            expire.set()

    assert sleeper_delays == [900.0]
    assert messages[-1] == {"type": "websocket.close", "code": 4401, "reason": "credential_expired"}


async def test_connect_token_socket_legacy_record_retains_redemption_deadline() -> None:
    legacy_delays: list[float] = []
    legacy_messages: list[Message] = []
    legacy_accepted = anyio.Event()
    legacy_expire = anyio.Event()
    origin = "https://browser.example"

    class LegacyConnectTokenStore(MemoryStore):
        async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
            if isinstance(value, bytes) and len(value) > 8 and value[8:9] == b"{":
                document = json.loads(value[8:].decode("utf-8"))
                document["credential_expires_at"] = document["expires_at"]
                rewritten = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
                value = value[:8] + rewritten
            await super().set(key, value, expires_in=expires_in)

    legacy_store = LegacyConnectTokenStore()

    async def current_security_epoch(_subject_id: str) -> int:
        return 7

    async def legacy_sleeper(delay: float) -> None:
        legacy_delays.append(delay)
        await legacy_expire.wait()

    async def legacy_send(message: Message) -> None:
        legacy_messages.append(message)

    async def legacy_app(scope: Scope, _receive: Receive, send: Send) -> None:
        assert scope["auth"].expires_at == _NOW + timedelta(seconds=30)
        await send({"type": "websocket.accept", "subprotocol": None, "headers": []})
        legacy_accepted.set()
        await anyio.sleep_forever()

    legacy_runtime, _, _ = _runtime()
    legacy_runtime = replace(
        legacy_runtime,
        websocket=WebSocketSecurityConfig(
            allowed_origins=frozenset({origin}),
            connect_token_store=legacy_store,
            current_security_epoch=current_security_epoch,
            clock=lambda: _NOW,
            sleeper=legacy_sleeper,
        ),
    )
    legacy_scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    legacy_scope["headers"] = [(b"origin", origin.encode("ascii"))]
    legacy_issued = await WebSocketConnectTokenService(store=legacy_store, clock=lambda: _NOW).issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="socket",
        origin=origin,
        policy_fingerprint=websocket_policy_fingerprint(legacy_runtime.resolve_plan(legacy_scope)),
        security_epoch=7,
    )
    legacy_scope["query_string"] = f"connect_token={legacy_issued.value}".encode("ascii")
    legacy_middleware = SecurityMiddleware(app=legacy_app, config=legacy_runtime)

    with anyio.fail_after(5):
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(legacy_middleware, legacy_scope, _receive, legacy_send)
            await legacy_accepted.wait()
            legacy_expire.set()

    assert legacy_delays == [30.0]
    assert legacy_messages[-1] == {"type": "websocket.close", "code": 4401, "reason": "credential_expired"}


async def test_websocket_revocation_hook_receives_secret_free_session_binding() -> None:
    observed: list[object] = []
    success = Authenticated(
        claims="subject-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
    )

    class RevocationSource:
        async def wait(self, binding: object) -> None:
            observed.append(binding)

    runtime, _, _ = _runtime(success)
    runtime = replace(runtime, websocket=WebSocketSecurityConfig(revocation_source=RevocationSource()))

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        await anyio.sleep_forever()

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    scope["session"] = {"_litestar_security": {"session_id": "session-1"}}
    await SecurityMiddleware(app=app, config=runtime)(scope, _receive, send)

    binding = observed[0]
    assert binding.subject_id == "subject-1"
    assert binding.session_id == "session-1"
    assert binding.credential_ids == frozenset({"bearer:authorization.bearer"})
    assert messages == [{"type": "websocket.close", "code": 4401, "reason": "credential_revoked"}]


@pytest.mark.parametrize(
    ("snapshot", "expected_message", "guards_present"),
    [
        (AuthorizationSnapshot(scopes={"reports:read"}), None, True),
        (AuthorizationSnapshot(scopes={"reports:read"}), None, False),
        (object(), {"type": "websocket.close", "code": 1013, "reason": "verification_unavailable"}, True),
    ],
)
async def test_websocket_authorization_refresh_replaces_snapshot_and_rechecks_guards(
    snapshot: object,
    expected_message: dict[str, object] | None,
    guards_present: bool,  # noqa: FBT001
) -> None:
    refreshed = anyio.Event()
    sleep_calls = 0
    success = Authenticated(
        claims="subject-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
    )

    class Refresher:
        async def refresh(self, **_kwargs: object) -> object:
            refreshed.set()
            return snapshot

    async def sleeper(_delay: float) -> None:
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls > 1:
            await anyio.sleep_forever()

    runtime, _, _ = _runtime(success)
    runtime = replace(
        runtime,
        websocket=WebSocketSecurityConfig(
            refresh_interval=timedelta(seconds=1), snapshot_refresher=Refresher(), sleeper=sleeper
        ),
    )
    route_handler = _WebSocketRouteHandler(guards_present=guards_present)
    observed_scope: list[Scope] = []

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed_scope.append(scope)
        await refreshed.wait()
        if expected_message is not None:
            await anyio.sleep_forever()

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    await SecurityMiddleware(app=app, config=runtime)(_scope("websocket", route_handler=route_handler), _receive, send)

    assert messages == ([] if expected_message is None else [expected_message])
    if expected_message is None:
        assert observed_scope[0]["auth"].authorization == snapshot
        assert route_handler.authorization_calls == int(guards_present)


@pytest.mark.parametrize("error", [NotAuthorizedException(), PermissionDeniedException()])
async def test_websocket_handler_authorization_exceptions_map_to_4403(error: Exception) -> None:
    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        raise error

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    runtime, _, _ = _runtime()
    await SecurityMiddleware(app=app, config=runtime)(
        _scope("websocket", route_handler=_WebSocketRouteHandler()), _receive, send
    )

    assert messages == [{"type": "websocket.close", "code": 4403, "reason": "authorization_denied"}]


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (4500, "Authentication required"),
        (4500, "Permission denied"),
        (1011, "Authentication required"),
        (1011, "Permission denied"),
        (4401, "Not Authorized"),
        (4403, "Permission Denied"),
    ],
)
async def test_websocket_send_with_guard_mapping_rewrites_litestar_2_and_3_pending_closes(
    code: int, reason: str
) -> None:
    async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
        await send({"type": "websocket.close", "code": code, "reason": reason})

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    runtime, _, _ = _runtime()
    await SecurityMiddleware(app=app, config=runtime)(
        _scope("websocket", route_handler=_WebSocketRouteHandler()), _receive, send
    )

    assert messages == [{"type": "websocket.close", "code": 4403, "reason": "authorization_denied"}]


@pytest.mark.parametrize(
    ("accept_first", "code", "reason"),
    [(False, 4500, "custom_app_error"), (False, 1011, "unexpected_failure"), (True, 4403, "Permission Denied")],
)
async def test_websocket_send_with_guard_mapping_preserves_custom_and_post_accept_closes(
    accept_first: bool,  # noqa: FBT001
    code: int,
    reason: str,
) -> None:
    async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
        if accept_first:
            await send({"type": "websocket.accept"})
        await send({"type": "websocket.close", "code": code, "reason": reason})

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    runtime, _, _ = _runtime()
    await SecurityMiddleware(app=app, config=runtime)(
        _scope("websocket", route_handler=_WebSocketRouteHandler()), _receive, send
    )

    expected: list[Message] = [{"type": "websocket.close", "code": code, "reason": reason}]
    if accept_first:
        expected.insert(0, {"type": "websocket.accept"})
    assert messages == expected


@pytest.mark.parametrize(
    ("outcome", "plan", "expected_status"),
    [
        (None, SecurityRuntimePlan(authenticate=False, require=(requires_authenticated(),)), 401),
        (
            Authenticated(
                claims="subject-1",
                evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
                grants=AuthorizationSnapshot(roles={"member"}),
            ),
            SecurityRuntimePlan(authenticate=True, required=True, require=(requires_role("admin"),)),
            403,
        ),
        (
            Authenticated(
                claims="subject-1",
                evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
                grants=AuthorizationSnapshot(roles={"admin"}),
            ),
            SecurityRuntimePlan(authenticate=True, required=True, require=(requires_role("admin"),)),
            200,
        ),
    ],
)
def test_http_runtime_plan_require_enforces_401_403_and_200(
    outcome: object | None, plan: SecurityRuntimePlan, expected_status: int
) -> None:
    runtime, _, _ = _runtime(outcome, plan_lookup=lambda _scope: plan)

    @get("/guarded")
    async def guarded() -> dict[str, bool]:
        return {"ok": True}

    app = Litestar(
        route_handlers=[guarded], middleware=[SecurityMiddlewareWrapper(config=runtime)], openapi_config=None
    )
    with TestClient(app) as client:
        response = client.get("/guarded")
    assert response.status_code == expected_status


@pytest.mark.parametrize("header_override", [SecurityHeadersConfig.hardened(), False])
async def test_http_runtime_plan_headers_recorded_in_scope_state(
    header_override: SecurityHeadersConfig | Literal[False],
) -> None:
    observed: list[object] = []

    async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
        observed.append(scope_state(scope).get(ROUTE_HEADERS_SCOPE_KEY))

    plan = SecurityRuntimePlan(authenticate=False, headers=header_override)
    runtime, _, _ = _runtime(plan_lookup=lambda _scope: plan)
    await SecurityMiddleware(app=app, config=runtime)(_scope("http"), _receive, _send)

    assert observed == [header_override]


@pytest.mark.parametrize("allow", [True, False])
async def test_websocket_bypass_enforces_only_plan_require_without_extraction_or_handshake(
    allow: bool,  # noqa: FBT001
) -> None:
    class StaticPredicate(AuthorizationPredicate):
        def decide(self, connection: ASGIConnection[Any, Any, Any, Any]) -> AuthorizationDecision:
            del connection
            return AuthorizationDecision(granted=allow, code="allowed" if allow else "denied")

    app_called = False

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        nonlocal app_called
        app_called = True

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    success = Authenticated(
        claims="subject-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
    )
    plan = SecurityRuntimePlan(authenticate=True, bypass_authentication=True, require=(StaticPredicate(),))
    runtime, slot, _ = _runtime(success, plan_lookup=lambda _scope: plan)
    runtime = replace(
        runtime, websocket=WebSocketSecurityConfig(allowed_origins=frozenset({"https://trusted.example"}))
    )
    scope = _scope("websocket", route_handler=_WebSocketRouteHandler())
    scope["headers"] = [(b"origin", b"https://evil.example")]
    await SecurityMiddleware(app=app, config=runtime)(scope, _receive, send)

    assert slot is not None
    assert slot.calls == 0
    assert app_called is allow
    assert messages == ([] if allow else [{"type": "websocket.close", "code": 4403, "reason": "authorization_denied"}])


@pytest.mark.parametrize(
    ("roles", "expected_messages"),
    [
        (frozenset({"admin"}), []),
        (frozenset({"member"}), [{"type": "websocket.close", "code": 4403, "reason": "authorization_denied"}]),
    ],
)
async def test_websocket_authenticated_handshake_enforces_plan_require(
    roles: frozenset[str], expected_messages: list[Message]
) -> None:
    called = False

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        nonlocal called
        called = True

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    success = Authenticated(
        claims="subject-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
        grants=AuthorizationSnapshot(roles=roles),
    )
    plan = SecurityRuntimePlan(authenticate=True, required=True, require=(requires_role("admin"),))
    runtime, _, _ = _runtime(success, plan_lookup=lambda _scope: plan)
    await SecurityMiddleware(app=app, config=runtime)(
        _scope("websocket", route_handler=_WebSocketRouteHandler()), _receive, send
    )

    assert called is (not expected_messages)
    assert messages == expected_messages


async def test_websocket_authorization_refresh_closes_4403_when_plan_require_revoked() -> None:
    refreshed = anyio.Event()
    sleep_calls = 0
    success = Authenticated(
        claims="subject-1",
        evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
        grants=AuthorizationSnapshot(roles={"admin"}),
    )

    class Refresher:
        async def refresh(self, **_kwargs: object) -> AuthorizationSnapshot:
            refreshed.set()
            return AuthorizationSnapshot(roles=frozenset())

    async def sleeper(_delay: float) -> None:
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls > 1:
            await anyio.sleep_forever()

    plan = SecurityRuntimePlan(authenticate=True, required=True, require=(requires_role("admin"),))
    runtime, _, _ = _runtime(success, plan_lookup=lambda _scope: plan)
    runtime = replace(
        runtime,
        websocket=WebSocketSecurityConfig(
            refresh_interval=timedelta(seconds=1), snapshot_refresher=Refresher(), sleeper=sleeper
        ),
    )

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        await refreshed.wait()
        await anyio.sleep_forever()

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    await SecurityMiddleware(app=app, config=runtime)(
        _scope("websocket", route_handler=_WebSocketRouteHandler()), _receive, send
    )

    assert messages == [{"type": "websocket.close", "code": 4403, "reason": "authorization_denied"}]


def _runtime_connect_token_record() -> WebSocketConnectAuthorization:
    return WebSocketConnectAuthorization(
        connect_token_id="aWlpaWlpaWlpaWlpaWlpaQ",  # noqa: S106
        digest=b"d" * 32,
        subject_id="subject-1",
        security_epoch=7,
        route_name="socket",
        origin="https://trusted.example",
        restrictions=CredentialRestrictions(scopes=frozenset({"reports:read"})),
        policy_fingerprint="f" * 64,
        issued_at=_NOW,
        expires_at=_NOW + timedelta(seconds=30),
    )


async def test_websocket_connect_token_merge_requires_the_same_authenticated_subject() -> None:
    runtime, _, _ = _runtime()

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        return None

    middleware = SecurityMiddleware(app=app, config=runtime)
    context = SecurityContext(
        session=NullSessionHandle(), authorization=AuthorizationSnapshot(scopes={"reports:read", "reports:write"})
    )
    principal, merged = await middleware._merge_connect_token(  # noqa: SLF001
        _runtime_connect_token_record(), principal=Principal(id="subject-1"), context=context, session=context.session
    )

    assert principal.id == "subject-1"
    assert merged.authorization.scopes == frozenset({"reports:read"})
    with pytest.raises(NotAuthorizedException):
        await middleware._merge_connect_token(  # noqa: SLF001
            _runtime_connect_token_record(),
            principal=Principal(id="other-subject"),
            context=context,
            session=context.session,
        )


@pytest.mark.parametrize(
    ("resolution", "expected_error"),
    [
        (AuthorizationSnapshot(scopes={"reports:read", "reports:write"}), None),
        (VerificationUnavailable(), ServiceUnavailableException),
        (InvalidCredentials(), NotAuthorizedException),
        (RuntimeError(), ServiceUnavailableException),
    ],
)
async def test_anonymous_websocket_connect_token_uses_authorization_resolver(
    resolution: object, expected_error: type[Exception] | None
) -> None:
    class Resolver:
        async def resolve(self, _principal: Principal[object]) -> object:
            if isinstance(resolution, Exception):
                raise resolution
            return resolution

    runtime = SecurityRuntimeConfig(registry=AuthenticationRegistry(authorization_resolver=Resolver()))

    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        return None

    middleware = SecurityMiddleware(app=app, config=runtime)
    context = SecurityContext(session=NullSessionHandle())
    if expected_error is not None:
        with pytest.raises(expected_error):
            await middleware._merge_connect_token(  # noqa: SLF001
                _runtime_connect_token_record(), principal=Principal(id=None), context=context, session=context.session
            )
        return

    principal, merged = await middleware._merge_connect_token(  # noqa: SLF001
        _runtime_connect_token_record(), principal=Principal(id=None), context=context, session=context.session
    )
    assert principal.id == "subject-1"
    assert merged.authorization.scopes == frozenset({"reports:read"})


async def test_public_websocket_and_http_install_the_same_anonymous_context_with_async_client() -> None:
    observed: list[tuple[Principal[object], SecurityContext]] = []

    @get("/http", auth=public())
    async def http_handler(request: Request) -> dict[str, bool]:
        observed.append((request.user, request.auth))
        return {"anonymous": not request.user.is_authenticated}

    @websocket("/ws", auth=public())
    async def websocket_handler(socket: WebSocket) -> None:
        observed.append((socket.user, socket.auth))
        await socket.accept()
        await socket.send_json({"anonymous": not socket.user.is_authenticated})
        await socket.close()

    app = Litestar(
        route_handlers=[http_handler, websocket_handler],
        plugins=[SecurityPlugin(SecurityConfig(websocket=WebSocketSecurityConfig()))],
    )
    async with AsyncTestClient(app=app) as client:
        assert (await client.get("/http")).json() == {"anonymous": True}
        async with websocket_session(client, "/ws") as socket:
            assert await receive_ws_json(socket) == {"anonymous": True}

    assert len(observed) == 2
    assert all(
        isinstance(principal, Principal) and isinstance(context, SecurityContext) for principal, context in observed
    )


def test_exclude_bypasses_http_websocket_and_asgi_credential_work() -> None:
    slot = _Slot(PresentedCredential("credential"))
    authenticator = _Authenticator(NoCredentials())
    observed: list[tuple[Principal[object], SecurityContext]] = []

    @get("/http", auth=exclude())
    async def http_handler(request: Request) -> None:
        observed.append((request.user, request.auth))

    @websocket("/ws", auth=exclude())
    async def websocket_handler(socket: WebSocket) -> None:
        observed.append((socket.user, socket.auth))
        await socket.accept()
        await socket.close()

    @asgi("/mount", auth=exclude(), copy_scope=True)
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del receive
        observed.append((cast("Principal[object]", scope["user"]), cast("SecurityContext", scope["auth"])))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    config = SecurityConfig(
        slots=(slot,),  # type: ignore[arg-type]
        mechanisms=(
            AuthenticationMechanism(
                authenticator=authenticator,  # type: ignore[arg-type]
                resolver=_Resolver(),
            ),
        ),
        headers=SecurityHeadersConfig(static={"X-Content-Type-Options": "nosniff"}),
    )
    app = Litestar(
        route_handlers=[http_handler, websocket_handler, mounted_app],
        openapi_config=None,
        plugins=[SecurityPlugin(config)],
    )

    with TestClient(app) as client:
        http_response = client.get("/http", headers={"Authorization": "Bearer credential"})
        asgi_response = client.get("/mount", headers={"Authorization": "Bearer credential"})
        with client.websocket_connect("/ws", headers={"Authorization": "Bearer credential"}):
            pass

    assert http_response.status_code == asgi_response.status_code == 200
    assert http_response.headers["x-content-type-options"] == "nosniff"
    assert slot.calls == authenticator.calls == 0
    assert len(observed) == 3
    assert all(not principal.is_authenticated and context.evidence == () for principal, context in observed)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda session: session.set("new", "value"),
        lambda session: session.pop("existing"),
        lambda session: session.clear(),
    ],
    ids=["set", "pop", "clear"],
)
def test_websocket_native_session_is_read_only_and_never_persisted(mutation: Callable[[Any], object]) -> None:
    backend = _MemorySessionBackend()
    backend.stored = {"existing": "value"}

    @websocket("/ws", auth=public())
    async def websocket_handler(socket: WebSocket) -> None:
        assert socket.auth.session.is_available
        assert not socket.auth.session.can_persist
        assert socket.auth.session.get("existing") == "value"
        with pytest.raises(SessionPersistenceUnavailableError, match="cannot persist"):
            mutation(socket.auth.session)
        await socket.accept()
        await socket.send_json({"existing": socket.auth.session.get("existing")})
        await socket.close()

    app = Litestar(
        route_handlers=[websocket_handler],
        middleware=[session_middleware(backend)],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    websocket=WebSocketSecurityConfig(allowed_origins=frozenset({"http://testserver.local"}))
                )
            )
        ],
    )
    with TestClient(app) as client, client.websocket_connect("/ws") as socket:
        assert socket.receive_json() == {"existing": "value"}

    assert backend.stored == {"existing": "value"}
    assert backend.store_calls == 0


def test_websocket_message_loop_performs_security_work_once() -> None:
    slot = _Slot(PresentedCredential("subject"))
    authenticator = _Authenticator(
        Authenticated(
            claims="subject",
            evidence=AuthenticationEvidence(
                mechanism="bearer", slot="authorization.bearer", authenticated_at=datetime.now(timezone.utc)
            ),
        )
    )

    class CountingResolver:
        def __init__(self) -> None:
            self.calls = 0

        async def resolve(self, claims: str) -> Principal[object]:
            self.calls += 1
            return Principal(id=claims)

    resolver = CountingResolver()

    @websocket("/ws")
    async def websocket_handler(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_text(await socket.receive_text())
        await socket.send_text(await socket.receive_text())
        await socket.close()

    app = Litestar(
        route_handlers=[websocket_handler],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(slot,),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(authenticator=authenticator, resolver=resolver),  # type: ignore[arg-type]
                    ),
                    websocket=WebSocketSecurityConfig(),
                )
            )
        ],
    )
    with TestClient(app) as client, client.websocket_connect("/ws") as socket:
        socket.send_text("first")
        assert socket.receive_text() == "first"
        socket.send_text("second")
        assert socket.receive_text() == "second"

    assert (slot.calls, authenticator.calls, resolver.calls) == (1, 1, 1)


async def test_matching_one_time_connect_token_authenticates_cross_origin_websocket_once() -> None:
    store = MemoryStore()
    slot = _Slot(NoCredentials())
    authenticator = _Authenticator(NoCredentials())

    async def current_security_epoch(_subject_id: str) -> int:
        return 7

    @websocket("/ws", name="reports.socket")
    async def handler(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_json({
            "subject": socket.user.id,
            "mechanisms": [evidence.mechanism for evidence in socket.auth.evidence],
        })
        await socket.close()

    app = Litestar(
        route_handlers=[handler],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(slot,),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=authenticator,  # type: ignore[arg-type]
                            resolver=_Resolver(),
                        ),
                    ),
                    websocket=WebSocketSecurityConfig(
                        allowed_origins=frozenset({"https://browser.example"}),
                        connect_token_store=store,
                        current_security_epoch=current_security_epoch,
                    ),
                )
            )
        ],
    )
    now = datetime.now(timezone.utc)
    service = WebSocketConnectTokenService(store=store, clock=lambda: now)
    compiled_handler = next(
        route.route_handler
        for route in app.routes
        if getattr(route, "path", None) == "/ws"  # type: ignore[attr-defined]
    )
    plan = compiled_handler.opt["litestar_security_plan"]

    issued = await service.issue(
        principal=Principal(id="subject-1"),
        context=SecurityContext(session=NullSessionHandle()),
        route_name="reports.socket",
        origin="https://browser.example",
        policy_fingerprint=websocket_policy_fingerprint(plan),
        security_epoch=7,
    )
    async with AsyncTestClient(app=app) as client:
        async with websocket_session(
            client, f"/ws?connect_token={issued.value}", headers={"Origin": "https://browser.example"}
        ) as socket:
            message = await receive_ws_json(socket)
        with pytest.RaisesGroup(WebSocketDisconnect, flatten_subgroups=True, allow_unwrapped=True) as replay:
            async with websocket_session(
                client, f"/ws?connect_token={issued.value}", headers={"Origin": "https://browser.example"}
            ):
                pass

    assert message == {"subject": "subject-1", "mechanisms": ["websocket-connect-token"]}
    assert cast("WebSocketDisconnect", unwrap_exception(replay.value)).code == 4401


@pytest.mark.parametrize("origin", ["https://browser.example", "tauri://localhost", "capacitor://localhost"])
async def test_websocket_connect_tokens_dependency_mints_by_route_name_end_to_end(origin: str) -> None:
    store = MemoryStore()
    slot = _Slot(PresentedCredential("subject-1"))
    authenticator = _Authenticator(
        Authenticated(
            claims="subject-1",
            evidence=AuthenticationEvidence(mechanism="bearer", slot="authorization.bearer", authenticated_at=_NOW),
        )
    )
    now = datetime.now(timezone.utc)

    async def current_security_epoch(_subject_id: str) -> int:
        return 7

    websocket_config = WebSocketSecurityConfig(
        allowed_origins=frozenset({"https://browser.example"}),
        allowed_native_origins=frozenset({"tauri://localhost", "capacitor://localhost"}),
        connect_token_store=store,
        current_security_epoch=current_security_epoch,
        clock=lambda: now,
    )

    @post("/tickets", name="tickets", auth=required("bearer"))
    async def mint(
        websocket_connect_tokens: NamedDependency[WebSocketConnectTokenIssuer],
        principal: NamedDependency[Principal[Any]],
        security_context: NamedDependency[SecurityContext],
    ) -> dict[str, str]:
        issued = await websocket_connect_tokens.issue(
            "reports.socket", principal=principal, context=security_context, origin=origin, security_epoch=7
        )
        return {"connect_token": issued.value}

    @websocket("/ws", name="reports.socket", auth=required("bearer"))
    async def handler(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_json({"subject": socket.user.id})
        await socket.close()

    app = Litestar(
        route_handlers=[mint, handler],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(slot,),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=authenticator,  # type: ignore[arg-type]
                            resolver=_Resolver(),
                        ),
                    ),
                    websocket=websocket_config,
                )
            )
        ],
    )
    issuer = WebSocketConnectTokenIssuer(
        app=app, store=store, clock=websocket_config.clock, ttl=websocket_config.connect_token_ttl
    )
    principal = Principal(id="subject-1")
    context = SecurityContext(session=NullSessionHandle())

    with pytest.raises(ImproperlyConfiguredException, match="does not resolve"):
        await issuer.issue(
            "missing", principal=principal, context=context, origin="https://browser.example", security_epoch=7
        )
    with pytest.raises(ImproperlyConfiguredException, match="does not resolve"):
        await issuer.issue(
            "tickets", principal=principal, context=context, origin="https://browser.example", security_epoch=7
        )
    with pytest.raises(ImproperlyConfiguredException, match="native origin must be allowed"):
        await issuer.issue(
            "reports.socket", principal=principal, context=context, origin="tauri://localhost", security_epoch=7
        )

    async with AsyncTestClient(app=app) as client:
        response = await client.post("/tickets")
        assert response.status_code == 201
        connect_token = response.json()["connect_token"]
        async with websocket_session(
            client, f"/ws?connect_token={connect_token}", headers={"Origin": origin}
        ) as socket:
            message = await receive_ws_json(socket)
        with pytest.RaisesGroup(WebSocketDisconnect, flatten_subgroups=True, allow_unwrapped=True) as replay:
            async with websocket_session(client, f"/ws?connect_token={connect_token}", headers={"Origin": origin}):
                pass

    assert message == {"subject": "subject-1"}
    assert cast("WebSocketDisconnect", unwrap_exception(replay.value)).code == 4401


@pytest.mark.parametrize(
    ("principal", "expected_principal", "expected_user_status", "expected_user"),
    [
        (
            Principal(id="user-1", user=_DependencyUser(name="Ada")),
            {"id": "user-1", "has_user": True, "evidence": "test"},
            200,
            "Ada",
        ),
        (Principal(id="service-1"), {"id": "service-1", "has_user": False, "evidence": "test"}, 401, None),
    ],
)
def test_authenticated_dependency_injection_for_user_and_service_principals(
    principal: Principal[_DependencyUser],
    expected_principal: dict[str, object],
    expected_user_status: int,
    expected_user: str | None,
) -> None:
    @get("/principal")
    async def principal_handler(
        principal: NamedDependency[Principal[_DependencyUser]], security_context: NamedDependency[SecurityContext]
    ) -> dict[str, object]:
        return {"id": principal.id, "has_user": principal.has_user, "evidence": security_context.evidence[0].mechanism}

    @get("/user")
    async def user_handler(current_user: CurrentUser[_DependencyUser]) -> str:
        return current_user.name

    with TestClient(
        Litestar(
            route_handlers=[principal_handler, user_handler], openapi_config=None, plugins=[_identity_plugin(principal)]
        )
    ) as client:
        principal_response = client.get("/principal")
        user_response = client.get("/user")

    assert principal_response.json() == expected_principal
    assert user_response.status_code == expected_user_status
    if expected_user is not None:
        assert user_response.text == expected_user
