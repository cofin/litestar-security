"""One-time credentials that authorize a single WebSocket connection.

A connect token is issued to an already-authenticated caller, bound to one
route, origin, and policy, and consumed atomically at handshake.
"""

import json
import weakref
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from importlib import import_module
from secrets import token_bytes
from typing import TYPE_CHECKING, Any, cast

from litestar.app import Litestar
from litestar.exceptions import ImproperlyConfiguredException
from litestar.handlers import WebsocketRouteHandler
from litestar.stores.base import Store

from litestar_security._internal import exact_int, exact_str, resolve_handler_plan
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._tokens import (
    OpaqueTokenCodec,
    OpaqueTokenGenerationError,
    OpaqueTokenProof,
    decode_base64url_fixed,
)
from litestar_security._validation import exact_type, loads_bounded_json_object
from litestar_security.context import CredentialRestrictions, Principal, ResourcePermission, SecurityContext
from litestar_security.websocket._internal import (
    HTTP_ORIGIN_PREFIXES,
    aware_utc,
    normalize_allowed_origins,
    strict_text,
    validate_origin,
)
from litestar_security.websocket._lifecycle import websocket_policy_fingerprint

if TYPE_CHECKING:
    from litestar_security.authentication import SecurityRuntimePlan

__all__ = (
    "IssuedWebSocketConnectToken",
    "WebSocketConnectAuthorization",
    "WebSocketConnectTokenIssuer",
    "WebSocketConnectTokenService",
    "WebSocketConnectTokenUnavailableError",
    "issue_websocket_connect_token",
)

MAXIMUM_CONNECT_TOKEN_TTL = timedelta(minutes=2)
_WS_CONNECT_NAMESPACE = "ws_connect"
_CONNECT_TOKEN_ID_BYTES = 16
_CONNECT_TOKEN_SECRET_BYTES = 32
_CONNECT_TOKEN_PREFIX = "wsct"  # noqa: S105
_CONNECT_TOKEN_SEPARATOR = "."  # noqa: S105
_CONNECT_TOKEN_DOMAIN = b"litestar-security/websocket-connect-token/v1\x00"
_DIGEST_BYTES = 32
_MAXIMUM_CONNECT_TOKEN_PAYLOAD_BYTES = 64 * 1024
_MAXIMUM_CONNECT_TOKEN_PAYLOAD_DEPTH = 8
_EXPECTED_RECORD_KEYS = frozenset({
    "connect_token_id",
    "subject_id",
    "security_epoch",
    "route_name",
    "origin",
    "restrictions",
    "policy_fingerprint",
    "issued_at",
    "expires_at",
    "credential_expires_at",
})
_EXPECTED_RESTRICTION_KEYS = frozenset({"scopes", "roles", "capabilities", "tenant_ids", "resources"})
_EXPECTED_RESOURCE_KEYS = frozenset({"resource", "scopes"})


def _connect_token_codec(entropy: Callable[[int], bytes] = token_bytes) -> OpaqueTokenCodec:
    return OpaqueTokenCodec(
        prefix=_CONNECT_TOKEN_PREFIX,
        domain=_CONNECT_TOKEN_DOMAIN,
        pepper=None,
        id_bytes=_CONNECT_TOKEN_ID_BYTES,
        secret_bytes=_CONNECT_TOKEN_SECRET_BYTES,
        id_separator=_CONNECT_TOKEN_SEPARATOR,
        secret_separator=_CONNECT_TOKEN_SEPARATOR,
        include_prefix_in_id=False,
        digest_secret_as_bytes=False,
        entropy=entropy,
    )


_CONNECT_TOKEN_CODEC = _connect_token_codec()


@dataclass(frozen=True, slots=True)
class WebSocketConnectAuthorization:
    """Digest-only binding with separate redemption and issuing credential deadlines.

    Stores persist ``credential_expires_at`` including explicit ``None`` for
    non-expiring credentials. Omitted values default to ``None``.
    """

    connect_token_id: str
    digest: bytes = field(repr=False, metadata={"sensitive": True})
    subject_id: str
    security_epoch: int
    route_name: str
    origin: str
    restrictions: CredentialRestrictions
    policy_fingerprint: str
    issued_at: datetime
    expires_at: datetime
    credential_expires_at: datetime | None = None

    def __post_init__(self) -> None:
        """Validate the immutable connect token binding and exclusive expiry."""
        issued_at = aware_utc(self.issued_at)
        expires_at = aware_utc(self.expires_at)
        credential_expires_at = None if self.credential_expires_at is None else aware_utc(self.credential_expires_at)
        if (
            decode_base64url_fixed(self.connect_token_id, expected_bytes=_CONNECT_TOKEN_ID_BYTES) is None
            or self.digest.__class__ is not bytes
            or len(self.digest) != _DIGEST_BYTES
            or not strict_text(self.subject_id)
            or self.security_epoch.__class__ is not int
            or self.security_epoch < 0
            or not strict_text(self.route_name)
            or not strict_text(self.origin)
            or self.restrictions.__class__ is not CredentialRestrictions
            or not strict_text(self.policy_fingerprint)
            or expires_at <= issued_at
            or expires_at - issued_at > MAXIMUM_CONNECT_TOKEN_TTL
            or (credential_expires_at is not None and expires_at > credential_expires_at)
        ):
            message = "WebSocket connect token record is invalid"
            raise ValueError(message)
        validate_origin(self.origin, native=not self.origin.lower().startswith(HTTP_ORIGIN_PREFIXES))
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "expires_at", expires_at)
        object.__setattr__(self, "credential_expires_at", credential_expires_at)


@dataclass(frozen=True, slots=True, repr=False)
class IssuedWebSocketConnectToken:
    """Reveal-once WebSocket connect token value."""

    value: str = field(repr=False, metadata={"sensitive": True})
    expires_at: datetime

    def __post_init__(self) -> None:
        """Require canonical connect token material and a timezone-aware expiry."""
        if _CONNECT_TOKEN_CODEC.parse(self.value) is None:
            message = "Issued WebSocket connect token is invalid"
            raise ValueError(message)
        object.__setattr__(self, "expires_at", aware_utc(self.expires_at))

    def __repr__(self) -> str:
        """Return a secret-free representation."""
        return f"IssuedWebSocketConnectToken(value='<redacted>', expires_at={self.expires_at!r})"


class WebSocketConnectTokenUnavailableError(RuntimeError):
    """Raised when the application connect token store cannot verify a connect token."""


@dataclass(frozen=True, slots=True)
class WebSocketConnectTokenService:
    """Issue and atomically consume exact one-handshake connect token bindings."""

    store: Store | _SecurityStore
    ttl: timedelta = timedelta(seconds=30)
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc), repr=False, compare=False)
    entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate the Litestar store and bounded connect token lifetime."""
        if (
            self.ttl.__class__ is not timedelta
            or not timedelta(0) < self.ttl <= MAXIMUM_CONNECT_TOKEN_TTL
            or not callable(self.clock)
            or not callable(self.entropy)
        ):
            message = "WebSocket connect token service configuration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(
            self, "_store", coerce_store(self.store, clock=self.clock, label="WebSocket connect token store")
        )

    async def issue(
        self,
        *,
        principal: Principal[Any],
        context: SecurityContext,
        route_name: str,
        origin: str,
        policy_fingerprint: str,
        security_epoch: int,
        restrictions: CredentialRestrictions | None = None,
    ) -> IssuedWebSocketConnectToken:
        """Issue one digest-only, exact-route connect token for an authenticated context."""
        if not principal.is_authenticated or context.__class__ is not SecurityContext:
            message = "WebSocket connect tokens require an authenticated security context"
            raise ValueError(message)
        now = aware_utc(self.clock())
        credential_expires_at = context.expires_at
        expires_at = now + self.ttl
        if credential_expires_at is not None:
            if credential_expires_at <= now:
                message = "WebSocket connect tokens require an unexpired security context"
                raise ValueError(message)
            expires_at = min(expires_at, credential_expires_at)
        try:
            issued_token = _connect_token_codec(self.entropy).issue()
        except OpaqueTokenGenerationError:
            message = "WebSocket connect token entropy is unavailable"
            raise ValueError(message) from None
        selected_restrictions = restrictions if restrictions is not None else CredentialRestrictions()
        record = WebSocketConnectAuthorization(
            connect_token_id=issued_token.token_id,
            digest=issued_token.digest,
            subject_id=cast("str", principal.id),
            security_epoch=security_epoch,
            route_name=route_name,
            origin=origin,
            restrictions=selected_restrictions,
            policy_fingerprint=policy_fingerprint,
            issued_at=now,
            expires_at=expires_at,
            credential_expires_at=credential_expires_at,
        )
        payload = _serialize_record(record)
        written = await self._store.put(
            _WS_CONNECT_NAMESPACE, record.digest.hex(), payload, ttl=record.expires_at - now, overwrite=False
        )
        if not written:
            message = "WebSocket connect token ID already exists"
            raise ValueError(message)
        return IssuedWebSocketConnectToken(value=issued_token.value, expires_at=record.expires_at)

    async def consume(
        self,
        value: object,
        *,
        route_name: str,
        origin: str,
        policy_fingerprint: str,
        current_security_epoch: Callable[[str], Awaitable[int | None]],
    ) -> WebSocketConnectAuthorization | None:
        """Atomically consume a connect token before authoritative epoch and route checks."""
        proof = _CONNECT_TOKEN_CODEC.parse(value)
        if proof is None:
            return None
        record = await self._consume_record(proof)
        if record is None:
            return None
        try:
            current_epoch = cast("object", await current_security_epoch(record.subject_id))
        except Exception:  # noqa: BLE001
            raise WebSocketConnectTokenUnavailableError from None
        if not exact_int(current_epoch) or current_epoch < 0:
            raise WebSocketConnectTokenUnavailableError
        if current_epoch != record.security_epoch:
            return None
        if (
            record.route_name != route_name
            or record.origin != origin
            or record.policy_fingerprint != policy_fingerprint
        ):
            return None
        return record

    async def _consume_record(self, proof: OpaqueTokenProof) -> WebSocketConnectAuthorization | None:
        try:
            raw = await self._store.pop(_WS_CONNECT_NAMESPACE, proof.digest.hex())
        except Exception:  # noqa: BLE001
            raise WebSocketConnectTokenUnavailableError from None
        if raw is None:
            return None
        now = aware_utc(self.clock())
        try:
            record = _deserialize_record(raw, digest=proof.digest)
        except Exception:  # noqa: BLE001
            raise WebSocketConnectTokenUnavailableError from None
        if record.connect_token_id != proof.token_id:
            raise WebSocketConnectTokenUnavailableError
        if record.expires_at <= now:
            return None
        return record


def _strong_app_ref(app: Litestar) -> Callable[[], Litestar | None]:
    def resolve() -> Litestar:
        return app

    return resolve


@dataclass(frozen=True, slots=True, init=False)
class WebSocketConnectTokenIssuer:
    """Mint one-time WebSocket connect tokens by route name."""

    _app_ref: Callable[[], Litestar | None] = field(repr=False, compare=False)
    store: object
    _store: _SecurityStore = field(repr=False, compare=False)
    clock: Callable[[], datetime] = field(repr=False, compare=False)
    ttl: timedelta
    allowed_native_origins: frozenset[str]

    def __init__(
        self,
        app: Litestar,
        store: Store | _SecurityStore,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        ttl: timedelta = timedelta(seconds=30),
        allowed_native_origins: Collection[str] = frozenset(),
    ) -> None:
        """Initialize the issuer with a weak reference to the application when supported."""
        if not callable(cast("object", clock)):
            message = "WebSocket connect token issuer clock must be callable"
            raise ImproperlyConfiguredException(detail=message)
        coerced_store = coerce_store(store, clock=clock, label="WebSocket connect token store")
        normalized_origins = normalize_allowed_origins(allowed_native_origins, native=True)
        try:
            app_ref: Callable[[], Litestar | None] = weakref.ref(app)
        except TypeError:
            app_ref = _strong_app_ref(app)
        object.__setattr__(self, "_app_ref", app_ref)
        object.__setattr__(self, "store", store)
        object.__setattr__(self, "_store", coerced_store)
        object.__setattr__(self, "clock", clock)
        object.__setattr__(self, "ttl", ttl)
        object.__setattr__(self, "allowed_native_origins", normalized_origins)

    @property
    def app(self) -> Litestar:
        """Resolve the referenced Litestar application or fail if it was collected."""
        resolved = self._app_ref()
        if resolved is None:
            message = "WebSocket connect token application reference is no longer available"
            raise ImproperlyConfiguredException(detail=message)
        return resolved

    async def issue(
        self,
        route_name: str,
        *,
        principal: Principal[Any],
        context: SecurityContext,
        origin: str,
        security_epoch: int,
        restrictions: CredentialRestrictions | None = None,
        ttl: timedelta | None = None,
    ) -> IssuedWebSocketConnectToken:
        """Resolve one route name to its compiled plan and mint a connect token.

        Args:
            route_name: The registered Litestar route handler name.
            principal: The authenticated principal minting the connect token.
            context: The current request's security context.
            origin: The exact canonical Origin the connect token is bound to.
            security_epoch: The authoritative non-negative epoch bound to the token.
            restrictions: Optional narrowed authorization restrictions.
            ttl: Optional override for the configured connect token lifetime.

        Returns:
            The reveal-once issued connect token.

        Raises:
            ImproperlyConfiguredException: If the route name does not resolve to
                a registered WebSocket handler with a compiled runtime plan, or
                if the application reference is no longer available.
        """
        app = self.app
        index = app.get_handler_index_by_name(route_name)
        if index is None:
            message = f"WebSocket connect token route {route_name!r} does not resolve to a registered WebSocket handler"
            raise ImproperlyConfiguredException(detail=message)
        handler = index["handler"]
        if not isinstance(handler, WebsocketRouteHandler):
            message = f"WebSocket connect token route {route_name!r} does not resolve to a registered WebSocket handler"
            raise ImproperlyConfiguredException(detail=message)
        if handler.name != route_name:
            message = f"WebSocket connect token route {route_name!r} does not match its registered handler name"
            raise ImproperlyConfiguredException(detail=message)
        plan = resolve_handler_plan(app, handler)
        if plan is None:
            message = f"WebSocket connect token route {route_name!r} has no compiled security runtime plan"
            raise ImproperlyConfiguredException(detail=message)
        runtime_plan_type = cast(
            "type[SecurityRuntimePlan]", import_module("litestar_security.authentication").SecurityRuntimePlan
        )
        if not isinstance(plan, runtime_plan_type):
            message = f"WebSocket connect token route {route_name!r} has an invalid compiled security runtime plan"
            raise ImproperlyConfiguredException(detail=message)
        if not strict_text(origin):
            message = "WebSocket connect token origin must be non-empty text"
            raise ImproperlyConfiguredException(detail=message)
        if not origin.lower().startswith(HTTP_ORIGIN_PREFIXES) and origin not in self.allowed_native_origins:
            message = "WebSocket connect token native origin must be allowed"
            raise ImproperlyConfiguredException(detail=message)
        service = WebSocketConnectTokenService(
            store=self._store, clock=self.clock, ttl=ttl if ttl is not None else self.ttl
        )
        return await service.issue(
            principal=principal,
            context=context,
            route_name=route_name,
            origin=origin,
            security_epoch=security_epoch,
            policy_fingerprint=websocket_policy_fingerprint(plan),
            restrictions=restrictions,
        )


async def issue_websocket_connect_token(
    *,
    principal: Principal[Any],
    context: SecurityContext,
    route_name: str,
    origin: str,
    policy_fingerprint: str,
    security_epoch: int,
    restrictions: CredentialRestrictions,
    store: Store | _SecurityStore,
    clock: Callable[[], datetime],
    ttl: timedelta = timedelta(seconds=30),
) -> IssuedWebSocketConnectToken:
    """Issue one reveal-once WebSocket connect token through an application store.

    Args:
        principal: The authenticated principal the connect token speaks for.
        context: The security context the connect token is bound to.
        route_name: The single route the connect token authorizes; it is valid nowhere else.
        origin: The exact origin the handshake must present.
        policy_fingerprint: The compiled policy binding the handshake revalidates.
        security_epoch: The authoritative non-negative epoch bound to the token.
        restrictions: The credential restrictions carried into the connection.
        store: The application store that persists the digest-only record.
        clock: The timezone-aware clock used for issuance and expiry.
        ttl: How long the connect token stays valid, bounded by the two-minute maximum.

    Returns:
        The issued connect token, whose reveal-once value is not recoverable from the
        stored record.

    Raises:
        ValueError: If the principal is unauthenticated, the context is not a
            ``SecurityContext``, or any binding fails validation.
    """
    return await WebSocketConnectTokenService(store=store, ttl=ttl, clock=clock).issue(
        principal=principal,
        context=context,
        route_name=route_name,
        origin=origin,
        policy_fingerprint=policy_fingerprint,
        security_epoch=security_epoch,
        restrictions=restrictions,
    )


def _serialize_restrictions(restrictions: CredentialRestrictions) -> dict[str, object]:
    return {
        "scopes": sorted(restrictions.scopes) if restrictions.scopes is not None else None,
        "roles": sorted(restrictions.roles) if restrictions.roles is not None else None,
        "capabilities": sorted(restrictions.capabilities) if restrictions.capabilities is not None else None,
        "tenant_ids": sorted(restrictions.tenant_ids) if restrictions.tenant_ids is not None else None,
        "resources": (
            [
                {"resource": permission.resource, "scopes": sorted(permission.scopes)}
                for permission in sorted(
                    restrictions.resources,
                    key=lambda permission: (permission.resource, tuple(sorted(permission.scopes))),
                )
            ]
            if restrictions.resources is not None
            else None
        ),
    }


def _serialize_record(record: WebSocketConnectAuthorization) -> bytes:
    document = {
        "connect_token_id": record.connect_token_id,
        "subject_id": record.subject_id,
        "security_epoch": record.security_epoch,
        "route_name": record.route_name,
        "origin": record.origin,
        "restrictions": _serialize_restrictions(record.restrictions),
        "policy_fingerprint": record.policy_fingerprint,
        "issued_at": record.issued_at.isoformat(),
        "expires_at": record.expires_at.isoformat(),
        "credential_expires_at": (
            record.credential_expires_at.isoformat() if record.credential_expires_at is not None else None
        ),
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _deserialize_str_set(value: object) -> frozenset[str] | None:
    if value is None:
        return None
    if not exact_type(value, list):
        message = "Invalid restriction string set"
        raise ValueError(message)
    items = cast("list[object]", value)
    if any(not exact_str(item) for item in items):
        message = "Invalid restriction string set"
        raise ValueError(message)
    return frozenset(cast("list[str]", items))


def _deserialize_resources(value: object) -> frozenset[ResourcePermission] | None:
    if value is None:
        return None
    if not exact_type(value, list):
        message = "Invalid restriction resources"
        raise ValueError(message)
    entries = cast("list[object]", value)
    permissions: list[ResourcePermission] = []
    for entry in entries:
        if not exact_type(entry, dict):
            message = "Invalid restriction resource entry"
            raise ValueError(message)
        entry_map = cast("dict[object, object]", entry)
        if frozenset(entry_map) != _EXPECTED_RESOURCE_KEYS:
            message = "Invalid restriction resource entry"
            raise ValueError(message)
        resource = entry_map["resource"]
        scopes = entry_map["scopes"]
        if not exact_str(resource) or not exact_type(scopes, list):
            message = "Invalid restriction resource fields"
            raise ValueError(message)
        scope_items = cast("list[object]", scopes)
        if any(not exact_str(scope) for scope in scope_items):
            message = "Invalid restriction resource fields"
            raise ValueError(message)
        permissions.append(ResourcePermission(resource=resource, scopes=frozenset(cast("list[str]", scope_items))))
    return frozenset(permissions)


def _deserialize_datetime(value: object) -> datetime:
    if not exact_str(value):
        message = "Invalid timestamp"
        raise ValueError(message)
    return datetime.fromisoformat(value)


def _deserialize_record(raw: bytes, *, digest: bytes) -> WebSocketConnectAuthorization:
    document = loads_bounded_json_object(
        raw, maximum_bytes=_MAXIMUM_CONNECT_TOKEN_PAYLOAD_BYTES, maximum_depth=_MAXIMUM_CONNECT_TOKEN_PAYLOAD_DEPTH
    )
    if frozenset(document) != _EXPECTED_RECORD_KEYS:
        message = "Unexpected connect token payload fields"
        raise ValueError(message)
    raw_restrictions = document["restrictions"]
    if not exact_type(raw_restrictions, dict):
        message = "Invalid connect token restrictions"
        raise ValueError(message)
    restriction_map = cast("dict[object, object]", raw_restrictions)
    if frozenset(restriction_map) != _EXPECTED_RESTRICTION_KEYS:
        message = "Invalid connect token restrictions"
        raise ValueError(message)
    restrictions = CredentialRestrictions(
        scopes=_deserialize_str_set(restriction_map["scopes"]),
        roles=_deserialize_str_set(restriction_map["roles"]),
        capabilities=_deserialize_str_set(restriction_map["capabilities"]),
        tenant_ids=_deserialize_str_set(restriction_map["tenant_ids"]),
        resources=_deserialize_resources(restriction_map["resources"]),
    )
    raw_credential_expires_at = document["credential_expires_at"]
    credential_expires_at = (
        None if raw_credential_expires_at is None else _deserialize_datetime(raw_credential_expires_at)
    )
    return WebSocketConnectAuthorization(
        connect_token_id=cast("str", document["connect_token_id"]),
        digest=digest,
        subject_id=cast("str", document["subject_id"]),
        security_epoch=cast("int", document["security_epoch"]),
        route_name=cast("str", document["route_name"]),
        origin=cast("str", document["origin"]),
        restrictions=restrictions,
        policy_fingerprint=cast("str", document["policy_fingerprint"]),
        issued_at=_deserialize_datetime(document["issued_at"]),
        expires_at=_deserialize_datetime(document["expires_at"]),
        credential_expires_at=credential_expires_at,
    )
