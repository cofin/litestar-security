"""Typed authentication contracts and deterministic mechanism registration."""

from collections.abc import Awaitable, Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, is_dataclass, replace
from datetime import timedelta
from hashlib import sha256
from inspect import iscoroutinefunction
from secrets import token_urlsafe
from typing import TYPE_CHECKING, Any, Generic, Literal, Protocol, TypeAlias, TypeVar, cast

from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.enums import ScopeType
from litestar.exceptions import (
    ImproperlyConfiguredException,
    NotAuthorizedException,
    PermissionDeniedException,
    ServiceUnavailableException,
    TooManyRequestsException,
    WebSocketException,
)
from litestar.middleware import ASGIMiddleware
from litestar.middleware.session.base import SessionMiddleware
from litestar.openapi.spec import SecurityScheme
from litestar.types import ASGIApp, HTTPScope, Message, Receive, Scope, Send

from litestar_security._compat import (
    build_middleware_constraints,
    options_handler_creator,
    resolve_guards,
    wrap_csrf_middleware,
    wrap_exception_handler,
)
from litestar_security._internal import (
    CSRF_INTERNAL_EXCLUDE_KEY,
    RUNTIME_PLAN_OPT_KEY,
    SAFE_HTTP_METHODS,
    FrozenDict,
    exact_int,
    normalize_name,
    scope_state,
    strict_text,
)
from litestar_security._typing import Self
from litestar_security._validation import ASCII_CONTROL_LIMIT, bounded_int, exact_bool, exact_str, raise_config
from litestar_security.context import (
    AuthenticationEvidence,
    AuthorizationSnapshot,
    CredentialRestrictions,
    LitestarSessionHandle,
    NullSessionHandle,
    Principal,
    ResourcePermission,
    SecurityContext,
    SessionHandle,
    resolve_authorization,
)
from litestar_security.guards import AuthorizationPredicate
from litestar_security.headers import ROUTE_HEADERS_SCOPE_KEY, SecurityHeadersConfig
from litestar_security.websocket import (
    WebSocketBinding,
    WebSocketCloseCoordinator,
    WebSocketConnectAuthorization,
    WebSocketConnectTokenService,
    WebSocketConnectTokenUnavailableError,
    WebSocketHandshake,
    WebSocketSecurityConfig,
    close_websocket,
    extract_websocket_handshake,
    supervise_websocket_lifetime,
    websocket_policy_fingerprint,
)

if TYPE_CHECKING:
    from litestar.handlers.base import BaseRouteHandler

    from litestar_security._store import _SecurityStore

__all__ = (
    "CSRF_REQUIRED_OPT_KEY",
    "Authenticated",
    "AuthenticationMechanism",
    "AuthenticationOutcome",
    "AuthenticationPolicy",
    "AuthenticationRegistry",
    "AuthorizationResolver",
    "CredentialExtraction",
    "CredentialSlot",
    "CredentialVerifier",
    "IdentityResolution",
    "IdentityResolver",
    "InvalidCredentials",
    "MechanismRequirement",
    "NoCredentials",
    "PresentedCredential",
    "RateLimitRule",
    "VerificationUnavailable",
    "all_of",
    "any_of",
    "at_least",
    "cookie_mechanism",
    "exclude",
    "header_mechanism",
    "mechanism",
    "optional",
    "public",
    "required",
)


CredentialT = TypeVar("CredentialT")


ClaimsT = TypeVar("ClaimsT")


UserT = TypeVar("UserT")


_CredentialT = TypeVar("_CredentialT")


_ClaimsT = TypeVar("_ClaimsT")


_UserT = TypeVar("_UserT")


_RequestCredentialT_contra = TypeVar("_RequestCredentialT_contra", contravariant=True)


_ResolverClaimsT_contra = TypeVar("_ResolverClaimsT_contra", contravariant=True)


_AUTHENTICATION_UNAVAILABLE = "Authentication service unavailable"


_LITESTAR_GUARD_CLOSE_CODES = frozenset({1011, 4401, 4403, 4500})


_GUARD_DENIAL_REASONS = frozenset({
    "Authentication required",
    "Permission denied",
    "Not Authorized",
    "Permission Denied",
})


_MAX_RATE_LIMIT = 1_000_000


_MAX_RATE_LIMIT_WINDOW = timedelta(days=1)


_MAX_RATE_LIMIT_OPERATION_LENGTH = 512


_MAX_RATE_LIMIT_COST = 1_000


_VALID_RATE_LIMIT_KEYS = ("ip", "subject", "ip_and_subject")


_ASCII_DELETE = 127


_DEFAULT_HEADER_MAX_BYTES = 8_192


_DEFAULT_COOKIE_MAX_BYTES = 4_096


_MAX_CREDENTIAL_BYTES = 65_536


AUTH_POLICY_OPT_KEY = "auth"


CSRF_REQUIRED_OPT_KEY = "csrf_required"


_SECURITY_RESPONSE_HEADERS_SCOPE_KEY = "_litestar_security_response_headers"


def queue_security_response_header(scope: Scope, header: tuple[bytes, bytes]) -> None:
    """Queue one encoded header for the next HTTP response start event."""
    if scope["type"] != ScopeType.HTTP:
        return
    headers = cast("list[tuple[bytes, bytes]]", scope_state(scope).setdefault(_SECURITY_RESPONSE_HEADERS_SCOPE_KEY, []))
    headers.append(header)


def is_generated_options_handler(handler: object) -> bool:
    """Report whether a callable is an OPTIONS handler Litestar generated for a route.

    This is the one predicate every compile-time and runtime bypass shares, so
    the two sites can never drift apart. The handler is matched by the module
    and exact qualname of the closure Litestar's OPTIONS factory produces, both
    read from that callable rather than spelled as string literals, so a
    Litestar reorganization fails here instead of silently reclassifying routes.
    An application handler that merely shares the function name is not matched
    and is authenticated normally.

    Args:
        handler: The route handler function to identify.

    Returns:
        True only when Litestar generated the handler to answer OPTIONS.
    """
    creator = options_handler_creator()
    return (
        getattr(handler, "__module__", None) == getattr(creator, "__module__", None)
        and getattr(handler, "__qualname__", None) == f"{getattr(creator, '__qualname__', '')}.<locals>.options_handler"
    )


class AuthenticationPolicy:
    """Immutable closed request-authentication expression."""

    __slots__ = ()

    def __new__(cls, *_args: object, **_kwargs: object) -> Self:
        """Require construction through the validated public factories."""
        if cls is AuthenticationPolicy:
            message = "Authentication policy must be created by a Litestar Security policy helper"
            raise ImproperlyConfiguredException(detail=message)
        return super().__new__(cls)


@dataclass(frozen=True, slots=True)
class PublicPolicy(AuthenticationPolicy):
    issue_csrf_cookie: bool = False


@dataclass(frozen=True, slots=True)
class ExcludePolicy(AuthenticationPolicy):
    pass


@dataclass(frozen=True, slots=True)
class OptionalPolicy(AuthenticationPolicy):
    policy: AuthenticationPolicy


def mechanism(name: str, *scopes: str) -> "MechanismRequirement":
    """Select a named mechanism and its requested OAuth or OIDC scopes.

    Args:
        name: The configured mechanism name.
        *scopes: Provider scopes to request. Only OAuth and OIDC schemes accept these.

    Returns:
        The requirement, for use inside a policy expression.
    """
    return MechanismRequirement(name=name, scopes=tuple(scopes))


def public(*, issue_csrf_cookie: bool = False) -> AuthenticationPolicy:
    """Deliberately skip request credential verification.

    Args:
        issue_csrf_cookie: Issue the native CSRF cookie on a safe HTTP handler.

    Returns:
        A policy that authenticates nothing, leaving the anonymous principal in place.
    """
    if cast("object", issue_csrf_cookie).__class__ is not bool:
        message = "Public CSRF cookie issuance must be a boolean"
        raise ImproperlyConfiguredException(detail=message)
    return PublicPolicy(issue_csrf_cookie=issue_csrf_cookie)


def exclude() -> AuthenticationPolicy:
    """Bypass request authentication while preserving the default CSRF policy.

    Returns:
        A policy that skips credential extraction and authentication.
    """
    return ExcludePolicy()


def required(*requirements: "str | MechanismRequirement") -> AuthenticationPolicy:
    """Require an explicit OR expression or the implicit default participants.

    Args:
        *requirements: Mechanism names or requirements. Passing none requires any
            mechanism that participates by default.

    Returns:
        A policy that rejects a request presenting no accepted credential.
    """
    if requirements:
        return any_of(*requirements)
    return MechanismPolicy(operator="any_of", requirements=(), implicit=True)


_AUTHENTICATION_REQUIRED = "Authentication required"


def optional(policy: AuthenticationPolicy) -> AuthenticationPolicy:
    """Allow anonymous access only when a positive policy sees no credential.

    A presented-but-invalid credential is still rejected: optional means the
    route tolerates absence, not failure.

    Args:
        policy: The positive policy to apply when a credential is present.

    Returns:
        A policy that admits anonymous callers alongside authenticated ones.

    Raises:
        ImproperlyConfiguredException: If the policy is public or already optional.
    """
    _validate_policy(policy)
    if isinstance(policy, OptionalPolicy):
        message = "Authentication policy cannot contain a nested optional expression"
        raise ImproperlyConfiguredException(detail=message)
    if isinstance(policy, PublicPolicy):
        message = "Optional authentication requires a positive authentication policy"
        raise ImproperlyConfiguredException(detail=message)
    return OptionalPolicy(policy=policy)


@dataclass(frozen=True, slots=True)
class MechanismRequirement:
    """Select one configured mechanism and optional provider scopes."""

    name: str
    scopes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Normalize and validate the mechanism requirement."""
        name = normalize_name(self.name, "Authentication mechanism name")
        scopes = tuple(normalize_name(scope, "Authentication scope") for scope in self.scopes)
        if len(frozenset(scopes)) != len(scopes):
            message = f"Duplicate scope in authentication mechanism {name}"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "scopes", scopes)


def any_of(*requirements: str | MechanismRequirement) -> AuthenticationPolicy:
    """Require at least one named authentication mechanism.

    Args:
        *requirements: Mechanism names or requirements to accept.

    Returns:
        A policy satisfied by any one participant.
    """
    return MechanismPolicy(operator="any_of", requirements=_normalize_requirements(requirements, "any_of"))


def all_of(*requirements: str | MechanismRequirement) -> AuthenticationPolicy:
    """Require every named authentication mechanism.

    Args:
        *requirements: Mechanism names or requirements that must all succeed.

    Returns:
        A policy satisfied only when every participant succeeds.
    """
    return MechanismPolicy(operator="all_of", requirements=_normalize_requirements(requirements, "all_of"))


def at_least(count: int, *requirements: str | MechanismRequirement) -> AuthenticationPolicy:
    """Require a positive threshold of named authentication mechanisms.

    Args:
        count: How many participants must succeed.
        *requirements: Mechanism names or requirements to draw from.

    Returns:
        A policy satisfied by any ``count`` of the participants.

    Raises:
        ImproperlyConfiguredException: If the count is not between one and the
            number of participants.
    """
    normalized = _normalize_requirements(requirements, "at_least")
    if not 1 <= count <= len(normalized):
        message = f"at_least count must be between 1 and {len(normalized)}"
        raise ImproperlyConfiguredException(detail=message)
    return MechanismPolicy(operator="at_least", requirements=normalized, count=count)


_PolicyOperator = Literal["any_of", "all_of", "at_least"]


@dataclass(frozen=True, slots=True)
class MechanismPolicy(AuthenticationPolicy):
    operator: _PolicyOperator
    requirements: tuple[MechanismRequirement, ...]
    count: int | None = None
    implicit: bool = False


@dataclass(frozen=True, slots=True)
class PresentedCredential(Generic[CredentialT]):
    """A credential extracted from one owned request slot."""

    value: CredentialT = field(repr=False)


@dataclass(frozen=True, slots=True)
class NoCredentials:
    """Indicate that an owned slot contains no credential."""


@dataclass(frozen=True, slots=True)
class Authenticated(Generic[ClaimsT]):
    """Carry the typed result of successful credential verification."""

    claims: ClaimsT = field(repr=False)
    evidence: AuthenticationEvidence
    grants: AuthorizationSnapshot = field(default_factory=AuthorizationSnapshot)
    restrictions: CredentialRestrictions = field(default_factory=CredentialRestrictions)


@dataclass(frozen=True, slots=True)
class InvalidCredentials:
    """Indicate that a presented credential cannot authenticate."""

    code: str = "invalid_credentials"


CredentialExtraction: TypeAlias = NoCredentials | PresentedCredential[CredentialT] | InvalidCredentials


@dataclass(frozen=True, slots=True)
class VerificationUnavailable:
    """Indicate that a verifier cannot make a trustworthy decision."""

    code: str = "verification_unavailable"
    retry_after: int | None = None


AuthenticationOutcome: TypeAlias = NoCredentials | Authenticated[ClaimsT] | InvalidCredentials | VerificationUnavailable


IdentityResolution: TypeAlias = Principal[UserT] | NoCredentials | InvalidCredentials | VerificationUnavailable


AuthorizationResolution: TypeAlias = AuthorizationSnapshot | InvalidCredentials | VerificationUnavailable


class CredentialSlot(Protocol[_CredentialT]):
    """Synchronous, non-blocking credential extraction boundary."""

    name: str

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[_CredentialT]:
        """Extract at most one credential from the connection.

        Runs synchronously on every request, so it must not block or perform I/O.

        Args:
            connection: The incoming connection.

        Returns:
            The presented credential, ``NoCredentials`` when this slot is empty,
            or ``InvalidCredentials`` when the slot is malformed.
        """
        ...  # pragma: no cover


class CredentialVerifier(Protocol[_RequestCredentialT_contra, _ClaimsT]):
    """Async credential verification boundary."""

    name: str
    slot: str
    participates_by_default: bool

    async def authenticate(
        self, credential: _RequestCredentialT_contra, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> AuthenticationOutcome[_ClaimsT]:
        """Verify a credential without resolving application identity.

        Args:
            credential: The value produced by this authenticator's slot.
            connection: The incoming connection.

        Returns:
            The verified claims, or a sanitized outcome describing why
            verification did not succeed.
        """
        ...  # pragma: no cover


class IdentityResolver(Protocol[_ResolverClaimsT_contra, _UserT]):
    """Async mapping from verified claims to one application principal."""

    async def resolve(self, claims: _ResolverClaimsT_contra) -> IdentityResolution[_UserT]:
        """Resolve verified claims into a principal or sanitized resolution outcome.

        Args:
            claims: The claims produced by the paired authenticator.

        Returns:
            The application principal; ``NoCredentials`` when the verified
            claims carry no identity for this application, so this mechanism
            contributes nothing and any other presented credential decides;
            ``InvalidCredentials`` for an expected unknown or inactive
            identity; or ``VerificationUnavailable`` for expected dependency
            trouble.

        Raises:
            Exception: For an unexpected resolver error or outage. The
                evaluator catches this boundary in ``_resolve()`` and maps it
                to one sanitized 503 response.
        """
        ...  # pragma: no cover


class AuthorizationResolver(Protocol[_UserT]):
    """Application-owned resolution of authorization for one verified principal."""

    async def resolve(self, principal: Principal[_UserT]) -> AuthorizationResolution:
        """Load one immutable application authorization snapshot.

        Args:
            principal: The same-subject principal established by authentication.

        Returns:
            The immutable application authorization snapshot;
            ``InvalidCredentials`` for an expected authorization denial; or
            ``VerificationUnavailable`` for expected dependency trouble.

        Raises:
            Exception: For an unexpected resolver error or outage. The
                evaluator catches this boundary in ``_resolve_authorization()``
                and maps it to one sanitized 503 response.
        """
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class AuthenticationMechanism(Generic[CredentialT, ClaimsT, UserT]):
    """Pair one slot authenticator with its identity resolver."""

    authenticator: CredentialVerifier[CredentialT, ClaimsT]
    resolver: IdentityResolver[ClaimsT, UserT]
    scheme_name: str | None = None
    security_scheme: SecurityScheme | None = field(default=None, hash=False)
    additional_security_schemes: Mapping[str, SecurityScheme] = field(
        default_factory=lambda: FrozenDict({}), hash=False
    )
    session_capable: bool = False
    header_credential: bool = field(default=False, kw_only=True)
    """This mechanism extracts credentials exclusively from explicit request headers."""

    def __post_init__(self) -> None:
        """Validate the optional native OpenAPI scheme pair."""
        header_credential: object = self.header_credential
        if header_credential.__class__ is not bool:
            message = "Header credential declaration must be a boolean"
            raise ImproperlyConfiguredException(detail=message)
        if self.header_credential and self.session_capable:
            message = "Session-capable mechanisms cannot declare explicit header credentials"
            raise ImproperlyConfiguredException(detail=message)
        if (self.scheme_name is None) is not (self.security_scheme is None) or (
            self.additional_security_schemes and self.scheme_name is None
        ):
            message = "Authentication mechanism OpenAPI scheme name and definition must be configured together"
            raise ImproperlyConfiguredException(detail=message)
        if self.scheme_name is not None:
            object.__setattr__(self, "scheme_name", normalize_name(self.scheme_name, "OpenAPI security scheme name"))
        additional: dict[str, SecurityScheme] = {}
        for extra_name, extra_scheme in self.additional_security_schemes.items():
            normalized_extra = normalize_name(extra_name, "OpenAPI security scheme name")
            if normalized_extra == self.scheme_name:
                message = f"Duplicate OpenAPI security scheme name: {normalized_extra}"
                raise ImproperlyConfiguredException(detail=message)
            if not isinstance(cast("object", extra_scheme), SecurityScheme):
                message = f"OpenAPI security scheme {normalized_extra} must be a SecurityScheme"
                raise ImproperlyConfiguredException(detail=message)
            additional[normalized_extra] = extra_scheme
        if self.header_credential and any(
            scheme is not None and scheme.security_scheme_in == "cookie"
            for scheme in (self.security_scheme, *additional.values())
        ):
            message = "Cookie-scheme mechanisms cannot declare explicit header credentials"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "additional_security_schemes", FrozenDict(additional))


@dataclass(slots=True)
class _BoundCredentialSlot(Generic[CredentialT]):
    """Wrap an authenticator's extractor under its normalized slot name."""

    name: str
    extractor: Callable[[ASGIConnection[Any, Any, Any, Any]], CredentialExtraction[CredentialT]]

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[CredentialT]:
        return self.extractor(connection)


def _has_control_chars(value: str) -> bool:
    return any(ord(character) < ASCII_CONTROL_LIMIT or ord(character) == _ASCII_DELETE for character in value)


def _validate_token_name(value: str, label: str, *, forbidden: str) -> str:
    normalized = normalize_name(value, label)
    if (
        not normalized.isascii()
        or _has_control_chars(normalized)
        or any(character.isspace() or character in forbidden for character in normalized)
    ):
        raise_config(f"{label} must be valid ASCII without whitespace or control characters")
    return normalized


def _is_async_callable(value: object) -> bool:
    if not callable(value):
        return False
    if iscoroutinefunction(value):
        return True
    return iscoroutinefunction(getattr(type(value), "__call__", None))  # noqa: B004


def _validate_mechanism_collaborators(
    *, verify: object, resolver: object, maximum_bytes: object, participates_by_default: object
) -> int:
    if not _is_async_callable(verify):
        raise_config("Credential verifier must be an async callable")
    if not callable(getattr(resolver, "resolve", None)):
        raise_config("Identity resolver must define resolve")
    if not exact_bool(participates_by_default):
        raise_config("Mechanism participation flag must be a boolean")
    return bounded_int(
        maximum_bytes,
        minimum=1,
        maximum=_MAX_CREDENTIAL_BYTES,
        message=f"Credential maximum_bytes must be an integer between 1 and {_MAX_CREDENTIAL_BYTES}",
    )


@dataclass(slots=True)
class _HeaderAuthenticator(Generic[ClaimsT]):
    """Extract and verify credentials from a single ASCII HTTP header."""

    name: str
    header_name: str
    slot: str
    verify: Callable[[str, ASGIConnection[Any, Any, Any, Any]], Awaitable[AuthenticationOutcome[ClaimsT]]]
    prefix: str = ""
    maximum_bytes: int = _DEFAULT_HEADER_MAX_BYTES
    participates_by_default: bool = True

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[str]:
        header_bytes = self.header_name.encode("ascii")
        values = [value for name, value in connection.scope["headers"] if name.lower() == header_bytes]
        if not values:
            return NoCredentials()
        if len(values) != 1 or len(values[0]) > self.maximum_bytes or not values[0].isascii():
            return InvalidCredentials()
        decoded = values[0].decode("ascii")
        if _has_control_chars(decoded):
            return InvalidCredentials()
        if self.prefix:
            if not decoded.startswith(self.prefix):
                return NoCredentials()
            token = decoded.removeprefix(self.prefix).strip()
        else:
            token = decoded.strip()
        return PresentedCredential(token) if token else InvalidCredentials()

    async def authenticate(
        self, credential: str, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> AuthenticationOutcome[ClaimsT]:
        return await self.verify(credential, connection)


@dataclass(slots=True)
class _CookieAuthenticator(Generic[ClaimsT]):
    """Extract and verify credentials from a single HTTP cookie."""

    name: str
    cookie_name: str
    slot: str
    verify: Callable[[str, ASGIConnection[Any, Any, Any, Any]], Awaitable[AuthenticationOutcome[ClaimsT]]]
    maximum_bytes: int = _DEFAULT_COOKIE_MAX_BYTES
    participates_by_default: bool = True

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[str]:
        value = connection.cookies.get(self.cookie_name)
        if value is None:
            return NoCredentials()
        if not value or len(value.encode("utf-8", "surrogateescape")) > self.maximum_bytes or _has_control_chars(value):
            return InvalidCredentials()
        return PresentedCredential(value)

    async def authenticate(
        self, credential: str, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> AuthenticationOutcome[ClaimsT]:
        return await self.verify(credential, connection)


def header_mechanism(
    name: str,
    *,
    header_name: str,
    verify: Callable[[str, ASGIConnection[Any, Any, Any, Any]], Awaitable[AuthenticationOutcome[ClaimsT]]],
    resolver: IdentityResolver[ClaimsT, UserT],
    prefix: str = "",
    maximum_bytes: int = _DEFAULT_HEADER_MAX_BYTES,
    participates_by_default: bool = True,
    scheme_name: str | None = None,
    security_scheme: SecurityScheme | None = None,
) -> AuthenticationMechanism[str, ClaimsT, UserT]:
    """Build a self-extracting header-credential authentication mechanism."""
    normalized_name = normalize_name(name, "Authentication mechanism name")
    raw_header = _validate_token_name(header_name, "Header name", forbidden=":")
    normalized_header = raw_header.lower()
    if not exact_str(prefix) or not prefix.isascii() or _has_control_chars(prefix):
        raise_config("Header credential prefix must be valid ASCII without control characters")
    bounded_max = _validate_mechanism_collaborators(
        verify=verify, resolver=resolver, maximum_bytes=maximum_bytes, participates_by_default=participates_by_default
    )
    authenticator = _HeaderAuthenticator(
        name=normalized_name,
        header_name=normalized_header,
        slot=f"header.{normalized_header}",
        verify=verify,
        prefix=prefix,
        maximum_bytes=bounded_max,
        participates_by_default=participates_by_default,
    )
    return AuthenticationMechanism(
        authenticator=authenticator,
        resolver=resolver,
        scheme_name=normalized_name if scheme_name is None else scheme_name,
        security_scheme=(
            SecurityScheme(type="apiKey", name=raw_header, security_scheme_in="header")
            if security_scheme is None
            else security_scheme
        ),
        header_credential=True,
    )


def cookie_mechanism(
    name: str,
    *,
    cookie_name: str,
    verify: Callable[[str, ASGIConnection[Any, Any, Any, Any]], Awaitable[AuthenticationOutcome[ClaimsT]]],
    resolver: IdentityResolver[ClaimsT, UserT],
    maximum_bytes: int = _DEFAULT_COOKIE_MAX_BYTES,
    participates_by_default: bool = True,
    scheme_name: str | None = None,
    security_scheme: SecurityScheme | None = None,
) -> AuthenticationMechanism[str, ClaimsT, UserT]:
    """Build a self-extracting cookie-credential authentication mechanism."""
    normalized_name = normalize_name(name, "Authentication mechanism name")
    normalized_cookie = _validate_token_name(cookie_name, "Cookie name", forbidden=";=")
    bounded_max = _validate_mechanism_collaborators(
        verify=verify, resolver=resolver, maximum_bytes=maximum_bytes, participates_by_default=participates_by_default
    )
    authenticator = _CookieAuthenticator(
        name=normalized_name,
        cookie_name=normalized_cookie,
        slot=f"cookie.{normalized_cookie}",
        verify=verify,
        maximum_bytes=bounded_max,
        participates_by_default=participates_by_default,
    )
    return AuthenticationMechanism(
        authenticator=authenticator,
        resolver=resolver,
        scheme_name=normalized_name if scheme_name is None else scheme_name,
        security_scheme=(
            SecurityScheme(type="apiKey", name=normalized_cookie, security_scheme_in="cookie")
            if security_scheme is None
            else security_scheme
        ),
        session_capable=True,
    )


@dataclass(frozen=True, slots=True)
class AuthenticationRegistry(Generic[UserT]):
    """Validate and compile deterministic credential-slot ownership."""

    slots: Sequence[CredentialSlot[Any]] = ()
    mechanisms: Sequence[AuthenticationMechanism[Any, Any, UserT]] = ()
    authorization_resolver: AuthorizationResolver[UserT] | None = field(default=None, repr=False, compare=False)
    require_default: bool = False
    _slots_by_name: Mapping[str, CredentialSlot[Any]] = field(init=False, repr=False, compare=False)
    _mechanisms_by_name: Mapping[str, AuthenticationMechanism[Any, Any, UserT]] = field(
        init=False, repr=False, compare=False
    )
    _mechanisms_by_slot: Mapping[str, AuthenticationMechanism[Any, Any, UserT]] = field(
        init=False, repr=False, compare=False
    )
    _slot_names: tuple[str, ...] = field(init=False, repr=False)
    _mechanism_names: tuple[str, ...] = field(init=False, repr=False)
    _default_mechanism_names: tuple[str, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Normalize names and reject ambiguous ownership before startup."""
        explicit_slots = tuple(self.slots)
        mechanisms = tuple(self.mechanisms)
        self._validate_authorization_resolver(self.authorization_resolver)
        slots_by_name, slot_names, registered_slots = self._register_slots(explicit_slots, mechanisms)
        slots = self._coordinate_bearer_slots(tuple(registered_slots), slots_by_name, slot_names)

        mechanisms_by_name: dict[str, AuthenticationMechanism[Any, Any, UserT]] = {}
        mechanisms_by_slot: dict[str, AuthenticationMechanism[Any, Any, UserT]] = {}
        mechanism_names: list[str] = []
        default_names: list[str] = []
        for mechanism in mechanisms:
            name = normalize_name(mechanism.authenticator.name, "Authentication mechanism name")
            slot_name = normalize_name(mechanism.authenticator.slot, "Credential slot reference")
            if name in mechanisms_by_name:
                message = f"Duplicate authentication mechanism: {name}"
                raise ImproperlyConfiguredException(detail=message)
            if slot_name not in slots_by_name:
                message = f"Authentication mechanism {name} references undefined credential slot {slot_name}"
                raise ImproperlyConfiguredException(detail=message)
            if slot_name in mechanisms_by_slot:
                if slot_name == "authorization.bearer":
                    message = "authorization.bearer must have one composite authenticator owner"
                else:
                    message = f"Duplicate owner for credential slot: {slot_name}"
                raise ImproperlyConfiguredException(detail=message)
            mechanisms_by_name[name] = mechanism
            mechanisms_by_slot[slot_name] = mechanism
            mechanism_names.append(name)
            if mechanism.authenticator.participates_by_default:
                default_names.append(name)

        self._validate_bearer_prefix_overlaps(slots_by_name, mechanisms_by_slot)

        if self.require_default and not default_names:
            message = "A required default authentication plan needs at least one participating mechanism"
            raise ImproperlyConfiguredException(detail=message)

        object.__setattr__(self, "slots", slots)
        object.__setattr__(self, "mechanisms", mechanisms)
        object.__setattr__(self, "_slots_by_name", FrozenDict(slots_by_name))
        object.__setattr__(self, "_mechanisms_by_name", FrozenDict(mechanisms_by_name))
        object.__setattr__(self, "_mechanisms_by_slot", FrozenDict(mechanisms_by_slot))
        object.__setattr__(self, "_slot_names", tuple(slot_names))
        object.__setattr__(self, "_mechanism_names", tuple(mechanism_names))
        object.__setattr__(self, "_default_mechanism_names", tuple(default_names))

    @property
    def slot_names(self) -> tuple[str, ...]:
        """Return normalized slot names in configuration order."""
        return self._slot_names

    @property
    def mechanism_names(self) -> tuple[str, ...]:
        """Return normalized mechanism names in configuration order."""
        return self._mechanism_names

    @property
    def default_mechanism_names(self) -> tuple[str, ...]:
        """Return default-participating mechanism names in configuration order."""
        return self._default_mechanism_names

    def get_slot(self, name: str) -> CredentialSlot[Any]:
        """Look up an owned slot by normalized name.

        Args:
            name: The slot name, normalized before lookup.

        Returns:
            The registered slot.
        """
        return self._slots_by_name[normalize_name(name, "Credential slot name")]

    def get_mechanism(self, name: str) -> AuthenticationMechanism[Any, Any, UserT]:
        """Look up a mechanism by normalized name.

        Args:
            name: The mechanism name, normalized before lookup.

        Returns:
            The registered mechanism.
        """
        return self._mechanisms_by_name[normalize_name(name, "Authentication mechanism name")]

    def get_mechanism_for_slot(self, name: str) -> AuthenticationMechanism[Any, Any, UserT] | None:
        """Look up the sole mechanism owning a normalized slot.

        Args:
            name: The slot name, normalized before lookup.

        Returns:
            The owning mechanism, or ``None`` when no mechanism claims the slot.
        """
        return self._mechanisms_by_slot.get(normalize_name(name, "Credential slot name"))

    def evaluator(self) -> "_AuthenticationEvaluator[UserT]":
        """Create a stateless evaluator bound to this compiled registry.

        Returns:
            An evaluator that may be shared across requests.
        """
        return _AuthenticationEvaluator(self)

    @staticmethod
    def _validate_authorization_resolver(resolver: object | None) -> None:
        if resolver is not None and not callable(getattr(resolver, "resolve", None)):
            message = "Authorization resolver must define resolve"
            raise ImproperlyConfiguredException(detail=message)

    @staticmethod
    def _register_slots(
        explicit_slots: tuple[CredentialSlot[Any], ...],
        mechanisms: tuple[AuthenticationMechanism[Any, Any, UserT], ...],
    ) -> tuple[dict[str, CredentialSlot[Any]], list[str], list[CredentialSlot[Any]]]:
        slots_by_name: dict[str, CredentialSlot[Any]] = {}
        slot_names: list[str] = []
        registered_slots: list[CredentialSlot[Any]] = []
        for slot in explicit_slots:
            name = normalize_name(slot.name, "Credential slot name")
            if name in slots_by_name:
                message = f"Duplicate credential slot: {name}"
                raise ImproperlyConfiguredException(detail=message)
            slots_by_name[name] = slot
            slot_names.append(name)
            registered_slots.append(slot)

        for mechanism in mechanisms:
            slot_name = normalize_name(mechanism.authenticator.slot, "Credential slot reference")
            raw_extractor: object = getattr(mechanism.authenticator, "extract", None)
            if slot_name not in slots_by_name and callable(raw_extractor):
                raw_name: object = getattr(mechanism.authenticator, "name", None)
                registered: CredentialSlot[Any] = (
                    cast("CredentialSlot[Any]", mechanism.authenticator)
                    if strict_text(raw_name) and raw_name == slot_name
                    else _BoundCredentialSlot(
                        name=slot_name,
                        extractor=cast(
                            "Callable[[ASGIConnection[Any, Any, Any, Any]], CredentialExtraction[Any]]", raw_extractor
                        ),
                    )
                )
                slots_by_name[slot_name] = registered
                slot_names.append(slot_name)
                registered_slots.append(registered)
        return slots_by_name, slot_names, registered_slots

    @staticmethod
    def _coordinate_bearer_slots(
        slots: tuple[CredentialSlot[Any], ...], slots_by_name: dict[str, CredentialSlot[Any]], slot_names: Sequence[str]
    ) -> tuple[CredentialSlot[Any], ...]:
        if "authorization.bearer" not in slots_by_name:
            return slots
        bearer_prefixes = tuple(
            sorted({
                cast("str", getattr(slot, "bearer_prefix", ""))
                for slot in slots_by_name.values()
                if getattr(slot, "accept_authorization_bearer", False) is True
            })
        )
        if not bearer_prefixes:
            return slots
        bearer_slot = slots_by_name["authorization.bearer"]
        bearer_slot_obj = cast("object", bearer_slot)
        existing_prefixes = cast("tuple[str, ...]", getattr(bearer_slot_obj, "excluded_prefixes", ()))
        combined_prefixes = tuple(sorted({*existing_prefixes, *bearer_prefixes}))
        slots_by_name["authorization.bearer"] = (
            replace(cast("Any", bearer_slot_obj), excluded_prefixes=combined_prefixes)
            if is_dataclass(bearer_slot_obj)
            and not isinstance(bearer_slot_obj, type)
            and hasattr(bearer_slot_obj, "excluded_prefixes")
            else _PrefixExcludingBearerSlot(inner=bearer_slot, excluded_prefixes=combined_prefixes)
        )
        for slot_key, slot_value in tuple(slots_by_name.items()):
            if getattr(slot_value, "accept_authorization_bearer", False) is True:
                slots_by_name[slot_key] = replace(cast("Any", slot_value), coexists_with_bearer_slot=True)
        return tuple(slots_by_name[name] for name in slot_names)

    @staticmethod
    def _validate_bearer_prefix_overlaps(
        slots_by_name: Mapping[str, CredentialSlot[Any]],
        mechanisms_by_slot: Mapping[str, AuthenticationMechanism[Any, Any, UserT]],
    ) -> None:
        bearer_mechanism = mechanisms_by_slot.get("authorization.bearer")
        if bearer_mechanism is None:
            return
        opaque_prefixes = cast("tuple[str, ...]", getattr(bearer_mechanism.authenticator, "opaque_prefixes", ()))
        if not opaque_prefixes:
            return
        api_key_prefixes = tuple(
            cast("str", getattr(slot, "bearer_prefix", ""))
            for slot in slots_by_name.values()
            if getattr(slot, "accept_authorization_bearer", False) is True
        )
        for opaque_prefix in opaque_prefixes:
            for api_key_prefix in api_key_prefixes:
                if opaque_prefix.startswith(api_key_prefix) or api_key_prefix.startswith(opaque_prefix):
                    message = "Opaque bearer slot prefix overlaps with an API key Bearer prefix"
                    raise ImproperlyConfiguredException(detail=message)


@dataclass(slots=True)
class _PrefixExcludingBearerSlot(Generic[CredentialT]):
    """Wrap a custom bearer slot so prefixed API-key tokens yield ``NoCredentials``."""

    inner: CredentialSlot[CredentialT]
    excluded_prefixes: tuple[str, ...]
    name: str = field(default="authorization.bearer", init=False)

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[CredentialT]:
        """Yield ``NoCredentials`` for valid single-header prefixed Bearer API keys."""
        authorization_values = tuple(
            value for header, value in connection.scope["headers"] if header.lower() == b"authorization"
        )
        if len(authorization_values) == 1 and authorization_values[0].isascii():
            value = authorization_values[0].decode("ascii")
            scheme, separator, token = value.partition(" ")
            if (
                separator == " "
                and scheme.lower() == "bearer"
                and value.isprintable()
                and " " not in token
                and token.startswith(self.excluded_prefixes)
            ):
                return NoCredentials()
        return self.inner.extract(connection)


@dataclass(frozen=True, slots=True)
class RateLimitRule:
    """Rate-limit budget attached to a route runtime plan."""

    limit: int
    window: timedelta
    operation: str | None = None
    cost: int = 1
    key_by: Literal["ip", "subject", "ip_and_subject"] = "ip"

    def __post_init__(self) -> None:
        """Validate rate-limit bounds, window granularity, and keying mode."""
        window = cast("object", self.window)
        if not exact_int(self.limit) or not 1 <= self.limit <= _MAX_RATE_LIMIT:
            raise ImproperlyConfiguredException(detail="Rate limit must be a positive bounded integer")
        if (
            not isinstance(window, timedelta)
            or not timedelta(0) < window <= _MAX_RATE_LIMIT_WINDOW
            or window.microseconds != 0
        ):
            raise ImproperlyConfiguredException(
                detail="Rate limit window must be positive whole seconds of at most one day"
            )
        if self.operation is not None and (
            not strict_text(self.operation) or len(self.operation) > _MAX_RATE_LIMIT_OPERATION_LENGTH
        ):
            raise ImproperlyConfiguredException(detail="Rate limit operation must be bounded non-empty text")
        if not exact_int(self.cost) or not 1 <= self.cost <= _MAX_RATE_LIMIT_COST:
            raise ImproperlyConfiguredException(detail="Rate limit cost must be a positive bounded integer")
        if self.key_by not in _VALID_RATE_LIMIT_KEYS:
            raise ImproperlyConfiguredException(detail="Rate limit key_by must be 'ip', 'subject', or 'ip_and_subject'")


@dataclass(frozen=True, slots=True)
class SecurityRuntimePlan:
    """Compiled per-route authentication work for the runtime middleware."""

    authenticate: bool = True
    bypass_authentication: bool = False
    required: bool = False
    participant_names: frozenset[str] | None = None
    alternatives: tuple[tuple[MechanismRequirement, ...], ...] = ()
    allow_anonymous: bool = False
    csrf_required: bool | None = None
    csrf_enforcement: str | None = None
    csrf_header_exemption: bool = False
    require: tuple[AuthorizationPredicate, ...] = ()
    headers: SecurityHeadersConfig | Literal[False] | None = None
    rate_limits: tuple[RateLimitRule, ...] | Literal[False] | None = None

    def __post_init__(self) -> None:
        """Freeze explicit participant names."""
        alternatives = tuple(tuple(alternative) for alternative in self.alternatives)
        object.__setattr__(self, "alternatives", alternatives)
        if alternatives and self.participant_names is None:
            object.__setattr__(
                self,
                "participant_names",
                frozenset(requirement.name for alternative in alternatives for requirement in alternative),
            )
        if self.participant_names is not None:
            object.__setattr__(
                self,
                "participant_names",
                frozenset(normalize_name(name, "Authentication participant") for name in self.participant_names),
            )


@dataclass(frozen=True, slots=True)
class SecurityRuntimeConfig(Generic[UserT]):
    """Per-application runtime state consumed by security middleware."""

    registry: AuthenticationRegistry[UserT]
    resource_metadata_url: str | None = None
    websocket: WebSocketSecurityConfig = field(default_factory=WebSocketSecurityConfig)
    plan_lookup: Callable[[Scope], SecurityRuntimePlan | None] | None = field(default=None, repr=False)
    native_csrf: CSRFConfig | None = field(default=None, repr=False)
    csrf_session_cookie: str | None = None
    csrf_extra_cookies: frozenset[str] = frozenset()
    store: "_SecurityStore | None" = field(default=None, repr=False, compare=False)
    csrf_cookie_names: frozenset[str] = field(init=False, repr=False)
    _default_plan: SecurityRuntimePlan = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Compile the implicit route plan once."""
        csrf_cookie = self.native_csrf.cookie_name if self.native_csrf is not None else None
        cookie_names = {name for name in (csrf_cookie, self.csrf_session_cookie) if name is not None}
        cookie_names.update(self.csrf_extra_cookies)
        for mechanism in self.registry.mechanisms:
            for scheme in (mechanism.security_scheme, *mechanism.additional_security_schemes.values()):
                if scheme is not None and scheme.security_scheme_in == "cookie" and scheme.name is not None:
                    cookie_names.add(scheme.name)
        object.__setattr__(self, "csrf_cookie_names", frozenset(cookie_names))
        participants = frozenset(self.registry.default_mechanism_names)
        object.__setattr__(
            self,
            "_default_plan",
            SecurityRuntimePlan(
                authenticate=bool(participants), required=bool(participants), participant_names=participants or None
            ),
        )

    def resolve_plan(self, scope: Scope) -> SecurityRuntimePlan:
        """Resolve generated OPTIONS, custom lookup, route opt, then default."""
        if self._is_generated_options(scope):
            return SecurityRuntimePlan(authenticate=False)
        if self.plan_lookup is not None and (looked_up := self.plan_lookup(scope)) is not None:
            return looked_up
        route_handler = cast("Mapping[str, object]", scope).get("route_handler")
        opt = cast("Mapping[str, object] | None", getattr(route_handler, "opt", None))
        if isinstance(opt, Mapping) and isinstance(plan := opt.get(RUNTIME_PLAN_OPT_KEY), SecurityRuntimePlan):
            return plan
        return self._default_plan

    @staticmethod
    def _is_generated_options(scope: Scope) -> bool:
        if scope["type"] != ScopeType.HTTP:
            return False
        http_scope: HTTPScope = scope
        if http_scope["method"] != "OPTIONS":
            return False
        route_handler = cast("Mapping[str, object]", scope).get("route_handler")
        return is_generated_options_handler(getattr(route_handler, "fn", None))


class SecurityMiddleware(Generic[UserT]):
    """Initialize typed anonymous state, then evaluate the compiled route plan."""

    __slots__ = ("_csrf", "app", "config", "evaluator")

    def __init__(self, app: ASGIApp, config: SecurityRuntimeConfig[UserT]) -> None:
        """Initialize security evaluation for the next ASGI app."""
        self.app = app
        self.config = config
        self.evaluator = config.registry.evaluator()
        self._csrf = (
            wrap_csrf_middleware(app, replace(config.native_csrf, exclude_from_csrf_key=CSRF_INTERNAL_EXCLUDE_KEY))
            if config.native_csrf is not None
            else None
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Populate connection identity/context before every bypass or failure."""
        session = cast("SessionHandle", LitestarSessionHandle(scope) if "session" in scope else NullSessionHandle())
        scope["user"] = Principal[UserT].anonymous()
        scope["auth"] = SecurityContext(session=session)
        plan = self.config.resolve_plan(scope)
        if scope["type"] == ScopeType.WEBSOCKET:
            await self._handle_websocket(scope, receive, send, session=session, plan=plan)
            return
        if plan.headers is not None:
            scope_state(scope)[ROUTE_HEADERS_SCOPE_KEY] = plan.headers
        exempt_from_csrf = False
        connection: ASGIConnection[Any, Principal[UserT], SecurityContext, Any] | None = None
        if plan.authenticate:
            connection = ASGIConnection[Any, Principal[UserT], SecurityContext, Any](
                scope=scope, receive=receive, send=send
            )
            try:
                extracted = self.evaluator.extract(connection) if plan.csrf_header_exemption else None
                principal, context = await self.evaluator.evaluate(connection, session, plan=plan, extracted=extracted)
            except NotAuthorizedException as exc:
                self._advertise_resource_metadata(exc, config=self.config, plan=plan)
                raise
            scope["user"] = principal
            scope["auth"] = context
            exempt_from_csrf = bool(extracted and context.evidence and self._can_exempt_csrf(connection, extracted))
        has_rate_limits = isinstance(plan.rate_limits, tuple) and bool(plan.rate_limits)
        if (has_rate_limits or plan.require) and connection is None:
            connection = ASGIConnection[Any, Principal[UserT], SecurityContext, Any](
                scope=scope, receive=receive, send=send
            )
        if has_rate_limits:
            await self._enforce_rate_limits(
                scope,
                cast("ASGIConnection[Any, Principal[UserT], SecurityContext, Any]", connection),
                principal=scope["user"],
                context=scope["auth"],
                rules=cast("tuple[RateLimitRule, ...]", plan.rate_limits),
            )
        if plan.require:
            self._enforce_require(plan.require, cast("ASGIConnection[Any, Any, Any, Any]", connection), scope)
        app = self.app if self._csrf is None or not plan.csrf_header_exemption or exempt_from_csrf else self._csrf
        await app(scope, receive, send)

    async def _enforce_rate_limits(
        self,
        scope: Scope,
        connection: ASGIConnection[Any, Any, Any, Any],
        *,
        principal: Principal[Any],
        context: SecurityContext,
        rules: Sequence[RateLimitRule],
    ) -> None:
        store = self.config.store
        if store is None:
            raise ServiceUnavailableException(detail="Rate limit service is unavailable")
        client = connection.client
        client_ip = client.host if client is not None and client.host else "unknown"
        http_scope = cast("HTTPScope", scope)
        route_handler = cast("Mapping[str, object]", scope).get("route_handler")
        default_operation = f"{http_scope['method']}:{getattr(route_handler, 'path', None) or http_scope['path']}"
        is_authenticated = bool(context.evidence) and bool(principal.id)
        retry_after = 0
        for rule in rules:
            operation = default_operation if rule.operation is None else rule.operation
            if rule.key_by == "ip" or not is_authenticated:
                buckets: tuple[tuple[str, str], ...] = (("ip", client_ip),)
            elif rule.key_by == "subject":
                buckets = (("sub", cast("str", principal.id)),)
            else:
                buckets = (("ip", client_ip), ("sub", cast("str", principal.id)))
            window_seconds = int(rule.window.total_seconds())
            for bucket_kind, bucket_value in buckets:
                bucket_key = sha256(f"route\x00{operation}\x00{bucket_kind}\x00{bucket_value}".encode()).hexdigest()
                try:
                    used, wait = await store.increment(
                        "rate_limit", bucket_key, window_seconds=window_seconds, cost=rule.cost
                    )
                except Exception:  # noqa: BLE001
                    raise ServiceUnavailableException(detail="Rate limit service is unavailable") from None
                if used > rule.limit:
                    retry_after = max(retry_after, wait)
        if retry_after > 0:
            raise TooManyRequestsException(detail="Too many requests", headers={"Retry-After": str(retry_after)})

    @staticmethod
    def _enforce_require(
        predicates: Sequence[AuthorizationPredicate], connection: ASGIConnection[Any, Any, Any, Any], scope: Scope
    ) -> None:
        route_handler = cast("BaseRouteHandler", cast("Mapping[str, object]", scope).get("route_handler"))
        for predicate in predicates:
            predicate(connection, route_handler)

    async def _enforce_websocket_require(
        self,
        predicates: Sequence[AuthorizationPredicate],
        connection: ASGIConnection[Any, Any, Any, Any],
        scope: Scope,
        send: Send,
    ) -> bool:
        try:
            self._enforce_require(predicates, connection, scope)
        except (NotAuthorizedException, PermissionDeniedException):
            await close_websocket(
                send, code=self.config.websocket.close_codes.unauthorized, reason="authorization_denied"
            )
            return False
        return True

    def _can_exempt_csrf(
        self, connection: ASGIConnection[Any, Any, Any, Any], extracted: Sequence[tuple[str, CredentialExtraction[Any]]]
    ) -> bool:
        scope = cast("HTTPScope", connection.scope)
        if scope["method"] in SAFE_HTTP_METHODS or cast("Mapping[str, object]", scope).get("session"):
            return False
        if sum(name.lower() == b"cookie" for name, _value in scope["headers"]) > 1:
            return False
        cookies = connection.cookies
        if not self.config.csrf_cookie_names.isdisjoint(cookies):
            return False
        if self.config.csrf_session_cookie is not None:
            chunk_prefix = f"{self.config.csrf_session_cookie}-"
            if any(name.startswith(chunk_prefix) for name in cookies):
                return False
        registry = self.config.registry
        return all(
            (mechanism := registry.get_mechanism_for_slot(slot)) is not None and mechanism.header_credential
            for slot, extraction in extracted
            if isinstance(extraction, PresentedCredential)
        )

    async def _handle_websocket(  # noqa: C901, PLR0915
        self, scope: Scope, receive: Receive, send: Send, *, session: SessionHandle, plan: SecurityRuntimePlan
    ) -> None:
        if plan.bypass_authentication:
            if plan.require:
                connection = ASGIConnection[Any, Principal[UserT], SecurityContext, Any](
                    scope=scope, receive=receive, send=send
                )
                if not await self._enforce_websocket_require(plan.require, connection, scope, send):
                    return
            await self.app(scope, receive, send)
            return
        connection = ASGIConnection[Any, Principal[UserT], SecurityContext, Any](
            scope=scope, receive=receive, send=send
        )
        extracted = self.evaluator.extract(connection)
        uses_cookie_credentials = any(
            isinstance(extraction, PresentedCredential)
            and (mechanism := self.config.registry.get_mechanism_for_slot(slot_name)) is not None
            and mechanism.session_capable
            for slot_name, extraction in extracted
        )
        try:
            handshake = extract_websocket_handshake(
                connection, config=self.config.websocket, uses_cookie_credentials=uses_cookie_credentials
            )
            if handshake.connect_token is not None:
                principal, context = await self._authenticate_connect_token(
                    scope=scope,
                    connection=connection,
                    handshake=handshake,
                    session=session,
                    plan=plan,
                    extracted=extracted,
                )
                scope["user"] = principal
                scope["auth"] = context
            elif plan.authenticate:
                principal, context = await self.evaluator.evaluate(connection, session, plan=plan, extracted=extracted)
                scope["user"] = principal
                scope["auth"] = context
        except WebSocketException as exc:
            reason = (
                "origin_denied"
                if exc.code == self.config.websocket.close_codes.unauthorized
                else "authentication_required"
            )
            await close_websocket(send, code=exc.code, reason=reason)
            return
        except NotAuthorizedException:
            await close_websocket(
                send, code=self.config.websocket.close_codes.unauthenticated, reason="authentication_required"
            )
            return
        except (ServiceUnavailableException, WebSocketConnectTokenUnavailableError):
            await close_websocket(
                send, code=self.config.websocket.close_codes.verification_unavailable, reason="verification_unavailable"
            )
            return
        if plan.require and not await self._enforce_websocket_require(plan.require, connection, scope, send):
            return
        coordinator = WebSocketCloseCoordinator(send)
        current_context = cast("SecurityContext", scope["auth"])
        route_name = self._websocket_route_name(scope)
        revocation_hook: Callable[[], Awaitable[None]] | None = None
        refresh_hook: Callable[[], Awaitable[None]] | None = None
        if (
            self.config.websocket.revocation_source is not None
            and cast("Principal[Any]", scope["user"]).is_authenticated
        ):
            source = self.config.websocket.revocation_source
            binding = self._websocket_binding(
                principal=cast("Principal[Any]", scope["user"]), context=current_context, route_name=route_name
            )

            async def wait_for_revocation() -> None:
                await source.wait(binding)

            revocation_hook = wait_for_revocation

        if self.config.websocket.snapshot_refresher is not None:
            refresher = self.config.websocket.snapshot_refresher

            async def refresh_authorization() -> None:
                nonlocal current_context
                principal = cast("Principal[UserT]", scope["user"])
                snapshot = await refresher.refresh(
                    principal=principal, previous=current_context.authorization, route_name=route_name
                )
                if snapshot.__class__ is not AuthorizationSnapshot:
                    raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE)
                current_context = replace(
                    current_context, authorization=resolve_authorization(snapshot, current_context.restrictions)
                )
                scope["auth"] = current_context
                if plan.require:
                    self._enforce_require(plan.require, connection, scope)
                route_handler = cast("Any", cast("Mapping[str, object]", scope).get("route_handler"))
                if resolve_guards(route_handler):
                    await route_handler.authorize_connection(connection=connection)

            refresh_hook = refresh_authorization

        async def send_with_guard_mapping(message: Message) -> None:
            if (
                message["type"] == "websocket.close"
                and coordinator.state == "pending"
                and message.get("code") in _LITESTAR_GUARD_CLOSE_CODES
                and message.get("reason") in _GUARD_DENIAL_REASONS
            ):
                message = {
                    "type": "websocket.close",
                    "code": self.config.websocket.close_codes.unauthorized,
                    "reason": "authorization_denied",
                }
            await coordinator.send(message)

        try:

            async def handle() -> None:
                await self.app(scope, receive, send_with_guard_mapping)

            await supervise_websocket_lifetime(
                handle,
                expires_at=current_context.expires_at,
                coordinator=coordinator,
                unauthenticated_close_code=self.config.websocket.close_codes.unauthenticated,
                unauthorized_close_code=self.config.websocket.close_codes.unauthorized,
                unavailable_close_code=self.config.websocket.close_codes.verification_unavailable,
                revocation_wait=revocation_hook,
                refresh=refresh_hook,
                refresh_interval=self.config.websocket.refresh_interval,
                clock=self.config.websocket.clock,
                sleeper=self.config.websocket.sleeper,
            )
        except (NotAuthorizedException, PermissionDeniedException):
            await coordinator.close(code=self.config.websocket.close_codes.unauthorized, reason="authorization_denied")

    async def _authenticate_connect_token(
        self,
        *,
        scope: Scope,
        connection: ASGIConnection[Any, Any, Any, Any],
        handshake: WebSocketHandshake,
        session: SessionHandle,
        plan: SecurityRuntimePlan,
        extracted: Sequence[tuple[str, CredentialExtraction[Any]]],
    ) -> tuple[Principal[UserT], SecurityContext]:
        connect_token_store = self.config.websocket.connect_token_store
        route_name = self._websocket_route_name(scope)
        if connect_token_store is None or handshake.origin is None or not route_name or handshake.connect_token is None:
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        connect_token = await WebSocketConnectTokenService(
            store=connect_token_store, ttl=self.config.websocket.connect_token_ttl, clock=self.config.websocket.clock
        ).consume(
            handshake.connect_token,
            route_name=route_name,
            origin=handshake.origin,
            policy_fingerprint=websocket_policy_fingerprint(plan),
            current_security_epoch=cast(
                "Callable[[str], Awaitable[int | None]]", self.config.websocket.current_security_epoch
            ),
        )
        if connect_token is None:
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        non_connect_token_plan = replace(plan, required=False, alternatives=(), allow_anonymous=True)
        principal, context = await self.evaluator.evaluate(
            connection, session, plan=non_connect_token_plan, extracted=extracted
        )
        return await self._merge_connect_token(connect_token, principal=principal, context=context, session=session)

    async def _merge_connect_token(
        self,
        connect_token: WebSocketConnectAuthorization,
        *,
        principal: Principal[UserT],
        context: SecurityContext,
        session: SessionHandle,
    ) -> tuple[Principal[UserT], SecurityContext]:
        if principal.is_authenticated:
            if principal.id != connect_token.subject_id:
                raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
            authorization = resolve_authorization(context.authorization, (connect_token.restrictions,))
        else:
            principal = Principal(id=connect_token.subject_id)
            resolver = self.config.registry.authorization_resolver
            snapshot = (
                AuthorizationSnapshot()
                if resolver is None
                else await _resolve_principal_authorization(resolver, principal)
            )
            authorization = resolve_authorization(snapshot, (connect_token.restrictions,))
        evidence = AuthenticationEvidence(
            mechanism="websocket-connect-token",
            slot=self.config.websocket.connect_token_query_parameter,
            authenticated_at=connect_token.issued_at,
            expires_at=getattr(connect_token, "credential_expires_at", connect_token.expires_at),
            methods=frozenset({"websocket-connect-token"}),
        )
        return principal, SecurityContext(
            session=session,
            evidence=(*context.evidence, evidence),
            authorization=authorization,
            restrictions=(*context.restrictions, connect_token.restrictions),
        )

    @staticmethod
    def _advertise_resource_metadata(
        exc: NotAuthorizedException, *, config: SecurityRuntimeConfig[Any], plan: SecurityRuntimePlan
    ) -> None:
        """Add RFC 9728 discovery to one applicable RFC 6750 challenge."""
        metadata_url = config.resource_metadata_url
        if metadata_url is None or not SecurityMiddleware._plan_uses_bearer(config.registry, plan):
            return
        headers = dict(exc.headers or {})
        header_name = next((name for name in headers if name.lower() == "www-authenticate"), "WWW-Authenticate")
        challenge = headers.get(header_name)
        parameter = f'resource_metadata="{SecurityMiddleware._quote_challenge_value(metadata_url)}"'
        if challenge is None:
            headers[header_name] = f"Bearer {parameter}"
        elif challenge.split(maxsplit=1)[0].lower() == "bearer" and "resource_metadata=" not in challenge.lower():
            headers[header_name] = f"{challenge}, {parameter}"
        else:
            return
        exc.headers = headers

    @staticmethod
    def _plan_uses_bearer(registry: AuthenticationRegistry[Any], plan: SecurityRuntimePlan) -> bool:
        participants = plan.participant_names
        names = registry.default_mechanism_names if participants is None else participants
        for name in names:
            mechanism = registry.get_mechanism(name)
            for scheme in (mechanism.security_scheme, *mechanism.additional_security_schemes.values()):
                if (
                    scheme is not None
                    and scheme.type == "http"
                    and scheme.scheme is not None
                    and scheme.scheme.lower() == "bearer"
                ):
                    return True
        return False

    @staticmethod
    def _quote_challenge_value(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"')

    @staticmethod
    def _websocket_route_name(scope: Scope) -> str:
        route_handler = cast("Mapping[str, object]", scope).get("route_handler")
        return cast("str | None", getattr(route_handler, "name", None)) or cast(
            "str", getattr(route_handler, "handler_name", "")
        )

    @staticmethod
    def _websocket_binding(*, principal: Principal[Any], context: SecurityContext, route_name: str) -> WebSocketBinding:
        session_value = context.session.get("_litestar_security")
        session_mapping = cast("Mapping[str, object]", session_value) if isinstance(session_value, Mapping) else None
        session_id = cast("str | None", session_mapping.get("session_id")) if session_mapping is not None else None
        return WebSocketBinding(
            connection_id=token_urlsafe(16),
            subject_id=cast("str", principal.id),
            credential_ids=frozenset(f"{evidence.mechanism}:{evidence.slot}" for evidence in context.evidence),
            session_id=session_id,
            route_name=route_name,
        )


class SecurityMiddlewareWrapper(ASGIMiddleware, Generic[UserT]):
    """Compose Litestar's native exception boundary around security middleware."""

    scopes = (ScopeType.HTTP, ScopeType.WEBSOCKET, ScopeType.ASGI)
    constraints = build_middleware_constraints(SessionMiddleware)

    def __init__(self, config: SecurityRuntimeConfig[UserT]) -> None:
        """Initialize the middleware factory with compiled security configuration."""
        self.config = config

    def __call__(self, app: ASGIApp) -> ASGIApp:
        """Wrap a downstream ASGI app with security middleware and exception handling."""
        wrapped = wrap_exception_handler(SecurityMiddleware(app=app, config=self.config))

        async def middleware(scope: Scope, receive: Receive, send: Send) -> None:
            async def send_with_security_headers(message: Message) -> None:
                if message["type"] == "http.response.start":
                    queued = cast(
                        "list[tuple[bytes, bytes]] | None",
                        scope_state(scope).pop(_SECURITY_RESPONSE_HEADERS_SCOPE_KEY, None),
                    )
                    if queued:
                        message = cast(
                            "Message",
                            {
                                **message,
                                "headers": [
                                    *cast("Sequence[tuple[bytes, bytes]]", message.get("headers", ())),
                                    *queued,
                                ],
                            },
                        )
                await send(message)

            await wrapped(scope, receive, send_with_security_headers)

        return middleware

    async def handle(self, scope: Scope, receive: Receive, send: Send, next_app: ASGIApp) -> None:
        """Dispatch directly through the wrapped downstream app."""
        await self(next_app)(scope, receive, send)


async def _resolve_principal_authorization(
    resolver: AuthorizationResolver[UserT], principal: Principal[UserT]
) -> AuthorizationSnapshot:
    """Resolve application authorization for one principal and normalize failures."""
    try:
        resolution = await resolver.resolve(principal)
    except Exception:  # noqa: BLE001
        raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE) from None
    if isinstance(resolution, VerificationUnavailable):
        raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE)
    if isinstance(resolution, InvalidCredentials):
        raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
    return resolution


def _validate_policy(policy: object) -> None:
    if not isinstance(policy, (PublicPolicy, ExcludePolicy, MechanismPolicy, OptionalPolicy)):
        message = "Authentication policy must be created by a Litestar Security policy helper"
        raise ImproperlyConfiguredException(detail=message)


def _normalize_requirements(
    requirements: Sequence[str | MechanismRequirement], expression: str
) -> tuple[MechanismRequirement, ...]:
    if not requirements:
        message = f"{expression} authentication policy requires at least one mechanism"
        raise ImproperlyConfiguredException(detail=message)
    normalized: list[MechanismRequirement] = []
    names: set[str] = set()
    for requirement in requirements:
        item = mechanism(requirement) if isinstance(requirement, str) else requirement
        if item.name in names:
            message = f"Duplicate mechanism requirement: {item.name}"
            raise ImproperlyConfiguredException(detail=message)
        names.add(item.name)
        normalized.append(item)
    return tuple(normalized)


@dataclass(frozen=True, slots=True)
class _ResolvedAuthentication(Generic[UserT]):
    name: str
    outcome: Authenticated[Any]
    principal: Principal[UserT]


class _AuthenticationEvaluator(Generic[UserT]):
    """Evaluate every presented configured credential in deterministic phases."""

    __slots__ = ("registry",)

    def __init__(self, registry: AuthenticationRegistry[UserT]) -> None:
        self.registry = registry

    async def evaluate(
        self,
        connection: ASGIConnection[Any, Any, Any, Any],
        session: SessionHandle,
        *,
        plan: SecurityRuntimePlan,
        extracted: Sequence[tuple[str, CredentialExtraction[Any]]] | None = None,
    ) -> tuple[Principal[UserT], SecurityContext]:
        """Evaluate one authenticating request without leaking credential details."""
        if not plan.authenticate:
            return Principal[UserT].anonymous(), SecurityContext(session=session)
        participants = self._participant_names(plan.participant_names)
        extracted = tuple(extracted) if extracted is not None else self.extract(connection)
        outcomes, invalid = await self._authenticate(extracted, connection)
        self._raise_terminal(outcomes, invalid=invalid)
        resolved = await self._resolve(outcomes)

        principal = resolved[0].principal if resolved else Principal[UserT].anonymous()
        if resolved and any(result.principal.id != principal.id for result in resolved[1:]):
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        if plan.alternatives:
            successful = frozenset(result.name for result in resolved)
            satisfied = any(
                all(requirement.name in successful for requirement in alternative) for alternative in plan.alternatives
            )
            if not satisfied:
                if plan.allow_anonymous and not resolved:
                    return principal, SecurityContext(session=session)
                raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        elif plan.required and not any(result.name in participants for result in resolved):
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        if not resolved:
            return principal, SecurityContext(session=session)

        authenticated = tuple(result.outcome for result in resolved)
        authorization = await self._resolve_authorization(principal, authenticated)
        return principal, SecurityContext(
            session=session,
            evidence=tuple(outcome.evidence for outcome in authenticated),
            authorization=authorization,
            restrictions=tuple(outcome.restrictions for outcome in authenticated),
        )

    def extract(
        self, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> tuple[tuple[str, CredentialExtraction[Any]], ...]:
        """Extract every configured credential slot exactly once."""
        extracted: list[tuple[str, CredentialExtraction[Any]]] = []
        for slot_name in self.registry.slot_names:
            try:
                extraction = self.registry.get_slot(slot_name).extract(connection)
            except Exception:  # noqa: BLE001
                raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE) from None
            extracted.append((slot_name, extraction))
        return tuple(extracted)

    async def _resolve_authorization(
        self, principal: Principal[UserT], outcomes: Sequence[Authenticated[Any]]
    ) -> AuthorizationSnapshot:
        resolver = self.registry.authorization_resolver
        snapshot = (
            self._merge_authorization(outcomes)
            if resolver is None
            else await _resolve_principal_authorization(resolver, principal)
        )
        return resolve_authorization(snapshot, tuple(outcome.restrictions for outcome in outcomes))

    def _participant_names(self, participant_names: AbstractSet[str] | None) -> frozenset[str]:
        if participant_names is None:
            return frozenset(self.registry.default_mechanism_names)
        return frozenset(normalize_name(name, "Authentication participant") for name in participant_names)

    async def _authenticate(
        self, extracted: Sequence[tuple[str, CredentialExtraction[Any]]], connection: ASGIConnection[Any, Any, Any, Any]
    ) -> tuple[list[tuple[str, AuthenticationOutcome[Any]]], bool]:
        invalid = any(isinstance(extraction, InvalidCredentials) for _, extraction in extracted)
        outcomes: list[tuple[str, AuthenticationOutcome[Any]]] = []
        for slot_name, extraction in extracted:
            if not isinstance(extraction, PresentedCredential):
                continue
            mechanism = self.registry.get_mechanism_for_slot(slot_name)
            if mechanism is None:
                invalid = True
                continue
            try:
                outcome = await mechanism.authenticator.authenticate(extraction.value, connection)
            except Exception:  # noqa: BLE001
                raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE) from None
            name = normalize_name(mechanism.authenticator.name, "Authentication mechanism name")
            if isinstance(outcome, NoCredentials):
                invalid = True
            else:
                outcomes.append((name, outcome))
        return outcomes, invalid

    @staticmethod
    def _raise_terminal(outcomes: Sequence[tuple[str, AuthenticationOutcome[Any]]], *, invalid: bool) -> None:
        if any(isinstance(outcome, VerificationUnavailable) for _, outcome in outcomes):
            raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE)
        if invalid or any(isinstance(outcome, InvalidCredentials) for _, outcome in outcomes):
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)

    async def _resolve(
        self, outcomes: Sequence[tuple[str, AuthenticationOutcome[Any]]]
    ) -> list[_ResolvedAuthentication[UserT]]:
        resolutions: list[tuple[str, Authenticated[Any], IdentityResolution[UserT]]] = []
        for name, outcome in outcomes:
            authenticated = cast("Authenticated[Any]", outcome)
            mechanism = self.registry.get_mechanism(name)
            try:
                resolution = await mechanism.resolver.resolve(authenticated.claims)
            except Exception:  # noqa: BLE001
                raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE) from None
            resolutions.append((name, authenticated, resolution))
        if any(isinstance(resolution, VerificationUnavailable) for _, _, resolution in resolutions):
            raise ServiceUnavailableException(detail=_AUTHENTICATION_UNAVAILABLE)
        if any(isinstance(resolution, InvalidCredentials) for _, _, resolution in resolutions):
            raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
        resolved: list[_ResolvedAuthentication[UserT]] = []
        for name, authenticated, resolution in resolutions:
            if isinstance(resolution, NoCredentials):
                continue
            principal = cast("Principal[UserT]", resolution)
            if not principal.is_authenticated:
                raise NotAuthorizedException(detail=_AUTHENTICATION_REQUIRED)
            resolved.append(_ResolvedAuthentication(name=name, outcome=authenticated, principal=principal))
        return resolved

    @staticmethod
    def _merge_authorization(outcomes: Sequence[Authenticated[Any]]) -> AuthorizationSnapshot:
        scopes: set[str] = set()
        roles: set[str] = set()
        capabilities: set[str] = set()
        tenant_roles: dict[str, set[str]] = {}
        tenant_ids: set[str] = set()
        resources: set[ResourcePermission] = set()
        attributes: dict[str, object] = {}
        for outcome in outcomes:
            scopes.update(outcome.grants.scopes)
            roles.update(outcome.grants.roles)
            capabilities.update(outcome.grants.capabilities)
            for tenant_id, grants in outcome.grants.tenant_roles.items():
                tenant_roles.setdefault(tenant_id, set()).update(grants)
            tenant_ids.update(outcome.grants.tenant_ids)
            resources.update(outcome.grants.resources)
            attributes.update(outcome.grants.attributes)
        return AuthorizationSnapshot(
            scopes=frozenset(scopes),
            roles=frozenset(roles),
            capabilities=frozenset(capabilities),
            tenant_roles={tenant_id: frozenset(grants) for tenant_id, grants in tenant_roles.items()},
            tenant_ids=frozenset(tenant_ids),
            resources=frozenset(resources),
            attributes=attributes,
        )
