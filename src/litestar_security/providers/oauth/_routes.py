"""Native Litestar route bundle for interactive OAuth provider lifecycles."""

import asyncio
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from logging import getLogger
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Literal, Protocol, cast, runtime_checkable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from litestar import Controller, Request, Response, Router, get, post
from litestar.datastructures import CacheControlHeader, Cookie
from litestar.di import NamedDependency
from litestar.exceptions import (
    ClientException,
    HTTPException,
    ImproperlyConfiguredException,
    NotAuthorizedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.exceptions.responses import create_exception_response
from litestar.openapi.datastructures import ResponseSpec
from litestar.params import FromPath, FromQuery, JSONBody, QueryParameter, SkipValidation, URLEncodedBody
from litestar.response import Redirect
from litestar.status_codes import (
    HTTP_200_OK,
    HTTP_302_FOUND,
    HTTP_303_SEE_OTHER,
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_409_CONFLICT,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_503_SERVICE_UNAVAILABLE,
)
from litestar.stores.base import Store

from litestar_security._compat import make_provider, resolve_exception_handler, resolve_exception_handlers
from litestar_security._docs import ROUTE_TAGS, RouteDocs, apply_route_docs, raised_denial
from litestar_security._dto import apply_wire_dtos
from litestar_security._internal import GENERATED_ROUTE_OPT_KEY, FrozenDict, scope_state
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._validation import is_aware_datetime, normalize_route_prefix, strict_text
from litestar_security.accounts import (
    AccountStore,
    CredentialStore,
    RateLimited,
    RateLimitGuard,
    SecurityEvent,
    SessionStore,
    StepUpCredential,
    trusted_client_key,
)
from litestar_security.accounts._internal import new_event_id
from litestar_security.accounts._operations import OUTCOME_REVOKED, REFRESH_REVOKE, SESSION_REVOKE
from litestar_security.accounts._sessions import request_transport_binding
from litestar_security.accounts._stores import is_async_callback
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable, public, required
from litestar_security.context import AuthenticationEvidence, Principal
from litestar_security.providers.oauth._accounts import (
    AccountLinkError,
    LinkedProviderAccount,
    OAuthAccountError,
    OAuthAccountService,
    OAuthLinkHook,
    OAuthLinkProof,
    UnlinkStatus,
)
from litestar_security.providers.oauth._apple import (
    APPLE_ISSUER,
    AppleOAuthProvider,
    AppleUserProfile,
    parse_apple_user,
)
from litestar_security.providers.oauth._provider import (
    OAuthProvider,
    OAuthProviderError,
    OAuthReauthenticationProvider,
    OAuthResponseMode,
    ProviderGrant,
    ProviderIdentity,
)
from litestar_security.providers.oauth._transactions import (
    OAUTH_BINDING_COOKIE_NAME,
    InvalidOAuthCallback,
    OAuthOperation,
    OAuthRedirectPolicy,
    OAuthTransaction,
    OAuthTransactionService,
    OAuthTransactionUnavailable,
    SecretStr,
    frontchannel_marker_key,
    oauth_binding_cookie,
)
from litestar_security.schema import WirePolicy, WireStruct

if TYPE_CHECKING:
    from litestar_security._crypto import SecretKeyRing
    from litestar_security.accounts import LocalAuthService, StepUpService
    from litestar_security.providers.jwt import JWTClaims, JWTVerifier


__all__ = (
    "OIDC_FRONTCHANNEL_LOGOUT",
    "OAuthAuthorization",
    "OAuthCallbackOutcome",
    "OAuthConfig",
    "OAuthConfirmation",
    "OAuthController",
    "OAuthFormPostCallback",
    "OAuthLifecycle",
    "OAuthLifecycleService",
    "OAuthLink",
    "OAuthLocalTransport",
    "OAuthLogout",
    "OAuthOperationSummary",
    "OAuthProviderRegistration",
    "OAuthReauthenticationOutcome",
    "OAuthRevalidationOutcome",
    "OAuthScopeUpgrade",
    "OAuthStepUp",
    "OAuthStepUpAuthorization",
    "OAuthStepUpAuthorizer",
    "OIDCBackchannelLogout",
    "OIDCLogoutIdentity",
    "OIDCLogoutLifecycleService",
    "OIDCLogoutTokenConsumer",
    "OIDCReauthenticationPolicy",
    "StepUpOAuthAuthorizer",
    "build_oauth_routes",
)

OIDC_FRONTCHANNEL_LOGOUT = "oidc.logout.frontchannel"
"""Rate-limit operation name consumed by each front-channel logout attempt."""

_LOGGER = getLogger(__name__)
_OAUTH_PROVIDERS_TAG = ROUTE_TAGS["oauth.providers"].name
_OIDC_LOGOUT_TAG = ROUTE_TAGS["oidc.logout"].name
_MAXIMUM_TCP_PORT = 65_535
_MAXIMUM_SECURITY_EPOCH = 9_223_372_036_854_775_807
_MAXIMUM_REAUTHENTICATION_AGE = 600
_CALLBACK_RETURN_TO_STATE_KEY = "litestar_security.oauth.callback_return_to"
_OIDC_LOGOUT_NAMESPACE = "oidc_logout"
_DEFAULT_SESSION_TTL = timedelta(days=14)
_OAUTH_RESPONSE_MODES: frozenset[OAuthResponseMode] = frozenset({"query", "form_post"})
_ACCESS_DENIED_ERRORS: frozenset[str] = frozenset({"access_denied", "user_cancelled_authorize"})


class OAuthOperationSummary(WireStruct, frozen=True, kw_only=True, omit_defaults=True):
    """Secret-free provider lifecycle response.

    Each identifier has its own member, and a response carries only the members
    its operation actually resolved. Linking reports the provider account it
    bound, establishing a local session reports the local account, and a logout
    reports how many sessions it revoked.
    """

    detail: str
    provider_account_id: str | None = None
    account_id: str | None = None
    revoked_sessions: int | None = None


class OAuthLink(WireStruct, frozen=True, kw_only=True):
    """Purpose-bound link request."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    step_up_grant: str
    return_to: str = "/"


class OAuthScopeUpgrade(WireStruct, frozen=True, kw_only=True):
    """Incremental provider-scope request."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    provider_account_id: str
    scopes: frozenset[str]
    step_up_grant: str
    return_to: str = "/"


class OAuthStepUp(WireStruct, frozen=True, kw_only=True):
    """Provider-account action requiring fresh step-up."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    step_up_grant: str


class OAuthConfirmation(WireStruct, frozen=True, kw_only=True):
    """Provider confirmation redirect request."""

    return_to: str = "/"


class OAuthFormPostCallback(WireStruct, frozen=True, kw_only=True, forbid_unknown_fields=False):
    """OAuth ``form_post`` callback decoded from an ``application/x-www-form-urlencoded`` POST."""

    __wire_casing__: ClassVar[bool] = False
    """The provider posts specification-defined OAuth form fields, so no wire policy may rename them."""
    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"state", "code", "id_token", "user"})

    state: str | None = None
    code: str | None = None
    error: str | None = None
    error_description: str | None = None
    id_token: str | None = None
    user: str | None = None


class OIDCBackchannelLogout(WireStruct, frozen=True, kw_only=True):
    """OIDC back-channel logout token form, decoded from a form-encoded body."""

    __wire_casing__: ClassVar[bool] = False
    """The provider sends the member name the specification defines, so no policy may rename it."""
    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"logout_token"})

    logout_token: str


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuthAuthorization:
    """Authorization redirect and dedicated browser-binding cookie."""

    url: str
    binding_cookie: Cookie


@dataclass(frozen=True, slots=True)
class OAuthCallbackOutcome:
    """Presentation-neutral result of one consumed OAuth callback."""

    operation: OAuthOperation
    return_to: str
    identity: ProviderIdentity
    linked: LinkedProviderAccount
    authenticated_at: datetime
    provisioned: bool


class OAuthRevalidationOutcome(WireStruct, frozen=True, kw_only=True):
    """Exact linked-provider possession result without a freshness claim."""

    account_id: str
    provider: str
    provider_account_id: str


class OAuthReauthenticationOutcome(WireStruct, frozen=True, kw_only=True):
    """Exact OIDC freshness result containing one purpose-bound credential."""

    account_id: str
    provider: str
    provider_account_id: str
    credential: StepUpCredential


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuthLogout:
    """Local logout confirmation plus optional validated provider redirect."""

    detail: str = "Logged out."
    redirect_url: str | None = None

    def __repr__(self) -> str:
        """Redact a redirect that may contain an OIDC id-token hint."""
        redirect = "None" if self.redirect_url is None else "<redacted>"
        return f"{type(self).__name__}(detail={self.detail!r}, redirect_url={redirect})"


_OAUTH_PUBLIC_RESPONSES = {
    HTTP_400_BAD_REQUEST: raised_denial("The provider request is invalid."),
    HTTP_401_UNAUTHORIZED: raised_denial("The provider exchange was rejected."),
    HTTP_503_SERVICE_UNAVAILABLE: raised_denial("The provider is unavailable."),
}
"""Raised denial specifications leaving OAuthOperationSummary on returned statuses."""


_OAUTH_AUTHENTICATED_RESPONSES = {
    **_OAUTH_PUBLIC_RESPONSES,
    HTTP_401_UNAUTHORIZED: raised_denial("Authentication or step-up is required."),
}


_OIDC_FRONTCHANNEL_RESPONSES = {
    **_OAUTH_PUBLIC_RESPONSES,
    HTTP_429_TOO_MANY_REQUESTS: raised_denial("The request exceeded its rate limit."),
}


@dataclass(frozen=True, slots=True)
class OIDCReauthenticationPolicy:
    """Provider freshness and assurance requirements for one local purpose."""

    max_age: int = 0
    acr_values: frozenset[str] = frozenset()
    amr_values: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Require bounded age and immutable nonblank assurance values."""
        if (
            self.max_age.__class__ is not int
            or not 0 <= self.max_age <= _MAXIMUM_REAUTHENTICATION_AGE
            or self.acr_values.__class__ is not frozenset
            or any(not value.strip() for value in self.acr_values)
            or self.amr_values.__class__ is not frozenset
            or any(not value.strip() for value in self.amr_values)
        ):
            message = "OIDC reauthentication policy is invalid"
            raise ImproperlyConfiguredException(detail=message)


@dataclass(frozen=True, slots=True)
class OAuthProviderRegistration:
    """Static routing and protocol metadata for one interactive provider."""

    provider: OAuthProvider
    redirect_uri: str
    default_scopes: frozenset[str]
    expected_issuer: str | None = None
    include_nonce: bool = False
    end_session_endpoint: str | None = None
    post_logout_redirect_uri: str | None = None
    retain_tokens: bool = False
    response_mode: OAuthResponseMode = "query"
    reauthentication: Mapping[str, OIDCReauthenticationPolicy] = field(
        default_factory=dict[str, OIDCReauthenticationPolicy]
    )

    def __post_init__(self) -> None:
        """Require immutable registration metadata matching the provider."""
        provider_obj = cast("object", self.provider)
        response_mode_value = cast("object", self.response_mode)
        if (
            not isinstance(provider_obj, OAuthProvider)
            or not self._exact_https_url(self.redirect_uri)
            or self.default_scopes.__class__ is not frozenset
            or not self.default_scopes
            or any(not scope.strip() for scope in self.default_scopes)
            or (self.expected_issuer is not None and not self._exact_https_url(self.expected_issuer))
            or self.include_nonce.__class__ is not bool
            or (self.end_session_endpoint is not None and not self._exact_https_url(self.end_session_endpoint))
            or (self.post_logout_redirect_uri is not None and not self._exact_https_url(self.post_logout_redirect_uri))
            or ((self.end_session_endpoint is None) != (self.post_logout_redirect_uri is None))
            or self.retain_tokens.__class__ is not bool
            or response_mode_value.__class__ is not str
            or response_mode_value not in _OAUTH_RESPONSE_MODES
            or not isinstance(cast("object", self.reauthentication), Mapping)
        ):
            message = "OAuth provider registration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        if isinstance(provider_obj, AppleOAuthProvider) and provider_obj.oauth is None:
            message = "Apple provider registration requires a configured client_secret"
            raise ImproperlyConfiguredException(detail=message)
        provider_config = getattr(getattr(provider_obj, "oauth", None), "config", None)
        provider_response_mode = getattr(provider_config, "response_mode", None)
        if provider_response_mode is not None and provider_response_mode != self.response_mode:
            message = "OAuth provider registration response_mode must match provider configuration"
            raise ImproperlyConfiguredException(detail=message)
        policies = dict(self.reauthentication)
        if any(
            not purpose.strip() or policy.__class__ is not OIDCReauthenticationPolicy
            for purpose, policy in policies.items()
        ):
            message = "OAuth provider reauthentication policy is invalid"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "reauthentication", FrozenDict(policies))

    @classmethod
    def oidc(
        cls, *, provider: OAuthProvider, redirect_uri: str, post_logout_redirect_uri: str | None = None
    ) -> "OAuthProviderRegistration":
        """Derive an OIDC registration from one validated provider.

        Args:
            provider: Configured OIDC provider exposing validated metadata.
            redirect_uri: Exact application callback URI.
            post_logout_redirect_uri: Fixed return URI for provider logout.

        Returns:
            An immutable registration with nonce, issuer, scopes, logout, and retention derived.

        Raises:
            ImproperlyConfiguredException: If the provider is not a configured OIDC provider.
        """
        oidc = cast("Any", provider)
        metadata = getattr(oidc, "metadata", None)
        oauth = getattr(oidc, "oauth", None)
        config = getattr(oauth, "config", None)
        if metadata is None or config is None:
            message = "OIDC provider registration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        end_session_endpoint = getattr(metadata, "end_session_endpoint", None)
        response_mode = cast("OAuthResponseMode", getattr(config, "response_mode", "query"))
        return cls(
            provider=provider,
            redirect_uri=redirect_uri,
            default_scopes=config.allowed_scopes,
            expected_issuer=metadata.issuer,
            include_nonce=True,
            end_session_endpoint=end_session_endpoint if post_logout_redirect_uri is not None else None,
            post_logout_redirect_uri=post_logout_redirect_uri,
            retain_tokens=bool(getattr(oidc, "retain_tokens_by_default", True)),
            response_mode=response_mode,
        )

    @classmethod
    def apple(
        cls, *, provider: OAuthProvider, redirect_uri: str, retain_tokens: bool = False
    ) -> "OAuthProviderRegistration":
        """Derive a Sign in with Apple registration from a configured :class:`AppleOAuthProvider`.

        Args:
            provider: Configured web-capable :class:`AppleOAuthProvider`.
            redirect_uri: Exact application callback URI registered in Apple Developer.
            retain_tokens: Whether to persist Apple tokens after login or linking.

        Returns:
            An immutable registration configured with Apple's issuer, nonce binding,
            allowlisted scopes, and ``response_mode``.

        Raises:
            ImproperlyConfiguredException: If ``provider`` is not a web-capable
                :class:`AppleOAuthProvider`.
        """
        provider_obj: object = provider
        if not isinstance(provider_obj, AppleOAuthProvider) or provider_obj.oauth is None:
            message = "Apple provider registration requires a web-capable AppleOAuthProvider"
            raise ImproperlyConfiguredException(detail=message)
        config = provider_obj.oauth.config
        return cls(
            provider=provider,
            redirect_uri=redirect_uri,
            default_scopes=config.allowed_scopes,
            expected_issuer=APPLE_ISSUER,
            include_nonce=True,
            retain_tokens=retain_tokens,
            response_mode=config.response_mode,
        )

    @staticmethod
    def _exact_https_url(value: str) -> bool:
        if value.__class__ is not str or value != value.strip() or "*" in value or "\\" in value:
            return False
        try:
            split = urlsplit(value)
            port = split.port
        except ValueError:
            return False
        return (
            split.scheme == "https"
            and bool(split.netloc)
            and split.hostname is not None
            and split.username is None
            and split.password is None
            and not split.query
            and not split.fragment
            and (port is None or 1 <= port <= _MAXIMUM_TCP_PORT)
        )


@dataclass(frozen=True, slots=True)
class OAuthStepUpAuthorization:
    """Authoritative account epoch and transport binding from consumed step-up."""

    security_epoch: int
    session_binding: str | None


@dataclass(frozen=True, slots=True)
class OIDCLogoutIdentity:
    """Verified logout-token identity whose ``jti`` awaits store consumption."""

    provider: str
    issuer: str
    subject: str | None
    session_id: str | None
    token_id: str
    expires_at: datetime


@runtime_checkable
class OIDCLogoutTokenConsumer(Protocol):
    """Verify logout-token signature, claims, and events, yielding its ``jti``."""

    async def consume(self, provider: str, logout_token: str, *, now: datetime) -> OIDCLogoutIdentity:
        """Return one verified logout identity without consuming its ``jti``."""
        ...  # pragma: no cover


@runtime_checkable
class OAuthStepUpAuthorizer(Protocol):
    """Consume purpose-bound grants and expose current authoritative epochs."""

    async def authorize(
        self, *, grant: str, account_id: str, purpose: str, request: Request[Any, Any, Any]
    ) -> OAuthStepUpAuthorization:
        """Consume one exact step-up grant for the current transport."""
        ...  # pragma: no cover

    async def current_security_epoch(self, account_id: str) -> int:
        """Return the current authoritative account security epoch."""
        ...  # pragma: no cover

    @property
    def session_binding(self) -> Callable[[Request[Any, Any, Any]], str | None]:
        """Return the current transport binding extractor used by callback validation."""
        ...  # pragma: no cover

    async def issue(
        self,
        *,
        account_id: str,
        purpose: str,
        authenticated_at: datetime,
        acr: str | None,
        amr: tuple[str, ...],
        request: Request[Any, Any, Any],
    ) -> StepUpCredential:
        """Issue one purpose-bound credential from provider freshness evidence."""
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class StepUpOAuthAuthorizer:
    """Adapt ``StepUpService`` grants to OAuth lifecycle authorization."""

    service: "StepUpService"
    current_epoch: Callable[[str], Awaitable[int | None]]
    transport_binding: Callable[[Request[Any, Any, Any]], bytes | None]
    session_binding: Callable[[Request[Any, Any, Any]], str | None]

    def __post_init__(self) -> None:
        """Require the concrete service and application-owned callbacks."""
        if (
            not callable(getattr(self.service, "consume", None))
            or not callable(self.current_epoch)
            or not callable(self.transport_binding)
            or not callable(self.session_binding)
        ):
            message = "OAuth step-up authorizer configuration is invalid"
            raise ImproperlyConfiguredException(detail=message)

    @classmethod
    def from_step_up_service(
        cls,
        service: "StepUpService",
        *,
        epochs: AccountStore[Any],
        transport_binding: Callable[[Request[Any, Any, Any]], bytes | None] | None = None,
        session_binding: Callable[[Request[Any, Any, Any]], str | None] | None = None,
    ) -> "StepUpOAuthAuthorizer":
        """Build an OAuth step-up authorizer from ``StepUpService`` and ``AccountStore``.

        Args:
            service: Step-up grant service shared with the generated step-up route.
            epochs: Authoritative account store providing ``current_epoch``.
            transport_binding: Optional request-to-transport binding extractor.
                Defaults to the generated step-up route's derivation
                (``Authorization`` header, then attached Litestar session
                identity or payload, then raw ``Cookie`` header), returning
                ``None`` when absent so authorization fails closed.
            session_binding: Optional callback-session binding extractor.
                Defaults to returning ``None``.

        Returns:
            A validated ``StepUpOAuthAuthorizer`` bound to ``service`` and ``epochs``.

        Raises:
            ImproperlyConfiguredException: If ``epochs`` does not implement
                ``AccountStore`` or any dependency is invalid.
        """
        if not isinstance(cast("object", epochs), AccountStore):
            message = "OAuth step-up authorizer epochs must implement AccountStore"
            raise ImproperlyConfiguredException(detail=message)
        return cls(
            service=service,
            current_epoch=epochs.current_epoch,
            transport_binding=cls._default_transport_binding if transport_binding is None else transport_binding,
            session_binding=cls._default_session_binding if session_binding is None else session_binding,
        )

    @staticmethod
    def _default_transport_binding(request: Request[Any, Any, Any]) -> bytes | None:
        binding = request_transport_binding(request)
        return binding or None

    @staticmethod
    def _default_session_binding(_request: Request[Any, Any, Any]) -> str | None:
        return None

    async def authorize(
        self, *, grant: str, account_id: str, purpose: str, request: Request[Any, Any, Any]
    ) -> OAuthStepUpAuthorization:
        """Consume one exact step-up grant for the current OAuth operation.

        Args:
            grant: One-time step-up grant presented by the authenticated account.
            account_id: Account the grant must belong to.
            purpose: Exact OAuth operation the grant authorizes.
            request: Request from which application callbacks derive bindings.

        Returns:
            The current epoch and optional callback-session binding.

        Raises:
            NotAuthorizedException: If the grant or transport binding is absent or invalid.
            ServiceUnavailableException: If the epoch or step-up service is unavailable.
        """
        security_epoch = await self.current_security_epoch(account_id)
        binding = self._transport_binding(request)
        try:
            result = await self.service.consume(
                grant,
                principal_id=account_id,
                security_epoch=security_epoch,
                purpose=purpose,
                transport_binding=binding,
            )
        except Exception:  # noqa: BLE001
            raise self._step_up_unavailable() from None
        if isinstance(result, InvalidCredentials):
            raise NotAuthorizedException(detail="Fresh step-up authentication required")
        if isinstance(result, VerificationUnavailable):
            raise self._step_up_unavailable()
        try:
            session_binding = self.session_binding(request)
        except Exception:  # noqa: BLE001
            raise self._step_up_unavailable() from None
        if session_binding is not None and (session_binding.__class__ is not str or not session_binding):
            raise self._step_up_unavailable()
        return OAuthStepUpAuthorization(security_epoch=security_epoch, session_binding=session_binding)

    async def current_security_epoch(self, account_id: str) -> int:
        """Return the application callback's current valid epoch.

        Args:
            account_id: Account whose security epoch must be read.

        Returns:
            The current valid non-negative security epoch.

        Raises:
            ServiceUnavailableException: If the callback fails or returns no valid epoch.
        """
        try:
            epoch = await self.current_epoch(account_id)
        except Exception:  # noqa: BLE001
            raise self._step_up_unavailable() from None
        if not isinstance(epoch, int) or isinstance(epoch, bool):
            raise self._step_up_unavailable()
        if epoch < 0 or epoch > _MAXIMUM_SECURITY_EPOCH:
            raise self._step_up_unavailable()
        return epoch

    async def issue(
        self,
        *,
        account_id: str,
        purpose: str,
        authenticated_at: datetime,
        acr: str | None,
        amr: tuple[str, ...],
        request: Request[Any, Any, Any],
    ) -> StepUpCredential:
        """Issue one transport-bound grant from verified OIDC freshness evidence."""
        epoch = await self.current_security_epoch(account_id)
        binding = self._transport_binding(request)
        evidence = AuthenticationEvidence(
            mechanism="oidc-reauthentication",
            slot="oauth.callback",
            authenticated_at=authenticated_at,
            expires_at=authenticated_at + timedelta(minutes=15),
            methods=frozenset({"oidc"}),
            traits=frozenset({"provider-reauthentication"}),
            acr=acr,
            amr=amr,
        )
        result = await self.service.issue(
            principal_id=account_id, security_epoch=epoch, purpose=purpose, transport_binding=binding, evidence=evidence
        )
        if isinstance(result, InvalidCredentials):
            raise NotAuthorizedException(detail="Fresh step-up authentication required")
        if isinstance(result, VerificationUnavailable):
            raise self._step_up_unavailable()
        return result

    def _transport_binding(self, request: Request[Any, Any, Any]) -> bytes:
        try:
            binding = self.transport_binding(request)
        except Exception:  # noqa: BLE001
            raise self._step_up_unavailable() from None
        if binding is None or binding.__class__ is not bytes or not binding:
            raise NotAuthorizedException(detail="Fresh step-up authentication required")
        return binding

    @staticmethod
    def _step_up_unavailable() -> ServiceUnavailableException:
        return ServiceUnavailableException(detail="Step-up authentication is unavailable")


@runtime_checkable
class OAuthLocalTransport(Protocol):
    """Establish and revoke the configured local authentication transport."""

    async def establish(
        self,
        *,
        account_id: str,
        identity: ProviderIdentity,
        request: Request[Any, Any, Any],
        authenticated_at: datetime,
    ) -> OAuthOperationSummary | Response[Any]:
        """Establish a session, token pair, or explicit hybrid transport."""
        ...  # pragma: no cover

    async def logout(self, *, account_id: str, request: Request[Any, Any, Any]) -> None:
        """Invalidate the configured local transport."""
        ...  # pragma: no cover


@runtime_checkable
class OAuthLifecycle(Protocol):
    """Application boundary used identically by generated or custom controllers."""

    @property
    def provider_names(self) -> frozenset[str]:
        """Return the exact configured interactive provider names."""
        ...  # pragma: no cover

    async def begin(
        self,
        *,
        provider: str,
        operation: OAuthOperation,
        account_id: str | None,
        provider_account_id: str | None,
        return_to: str,
        scopes: frozenset[str] | None,
        step_up_grant: str | None,
        request: Request[Any, Any, Any],
    ) -> OAuthAuthorization:
        """Create one transaction and return its safe redirect."""
        ...  # pragma: no cover

    async def complete_callback(
        self, *, provider: str, code: str, state: str, request: Request[Any, Any, Any]
    ) -> OAuthCallbackOutcome | OAuthReauthenticationOutcome | OAuthRevalidationOutcome:
        """Consume a callback and commit provider-account state without presentation adaptation.

        The generated callback route redirects a failure or a revalidation to
        the transaction's ``return_to`` only when
        :class:`OAuthLifecycleService` consumed the transaction. With another
        implementation those cases use ``failure_redirect`` or answer with JSON.
        """
        ...  # pragma: no cover

    async def cancel_callback(self, *, provider: str, state: str, request: Request[Any, Any, Any]) -> str:
        """Consume a callback the provider answered with an error and return its stored ``return_to``."""
        ...  # pragma: no cover

    async def establish_login(
        self, outcome: OAuthCallbackOutcome, *, request: Request[Any, Any, Any]
    ) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
        """Establish the configured local transport for a completed login."""
        ...  # pragma: no cover

    async def revalidate(
        self, *, provider: str, account_id: str, return_to: str, request: Request[Any, Any, Any]
    ) -> OAuthAuthorization:
        """Begin exact linked-provider possession confirmation."""
        ...  # pragma: no cover

    async def reauthenticate(
        self, *, provider: str, purpose: str, account_id: str, return_to: str, request: Request[Any, Any, Any]
    ) -> OAuthAuthorization:
        """Begin capability-gated OIDC freshness verification."""
        ...  # pragma: no cover

    async def unlink(
        self,
        *,
        provider: str,
        provider_account_id: str,
        account_id: str,
        step_up_grant: str,
        request: Request[Any, Any, Any],
    ) -> OAuthOperationSummary:
        """Atomically unlink a provider account."""
        ...  # pragma: no cover

    async def revoke(
        self, *, provider: str, account_id: str, step_up_grant: str, request: Request[Any, Any, Any]
    ) -> OAuthOperationSummary:
        """Locally delete and attempt upstream revocation."""
        ...  # pragma: no cover

    async def logout(self, *, provider: str, account_id: str, request: Request[Any, Any, Any]) -> OAuthLogout:
        """Complete local logout independently of provider availability."""
        ...  # pragma: no cover


class OAuthLifecycleService:
    """Concrete OAuth transaction, provider, account, and local-login workflow."""

    __slots__ = ("_closed", "_registrations", "accounts", "clock", "local", "step_up", "transactions")

    def __init__(
        self,
        *,
        registrations: tuple[OAuthProviderRegistration, ...],
        transactions: OAuthTransactionService,
        accounts: OAuthAccountService,
        local: OAuthLocalTransport,
        step_up: OAuthStepUpAuthorizer | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        """Build one application-lifecycle-owned OAuth service graph."""
        names = tuple(registration.provider.name for registration in registrations)
        if (
            not registrations
            or len(names) != len(set(names))
            or transactions.__class__ is not OAuthTransactionService
            or accounts.__class__ is not OAuthAccountService
            or not isinstance(cast("object", local), OAuthLocalTransport)
            or (step_up is not None and not isinstance(cast("object", step_up), OAuthStepUpAuthorizer))
            or not callable(clock)
        ):
            message = "OAuth lifecycle service configuration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        self._registrations = {registration.provider.name: registration for registration in registrations}
        for registration in registrations:
            configured = transactions.redirects.callback_uris.get(registration.provider.name)
            if configured is None or registration.redirect_uri not in configured:
                message = "OAuth provider callback URI is not allowed by the redirect policy"
                raise ImproperlyConfiguredException(detail=message)
        self._closed = False
        self.transactions = transactions
        self.accounts = accounts
        self.local = local
        self.step_up = step_up
        self.clock = clock

    @property
    def provider_names(self) -> frozenset[str]:
        """Return configured provider names."""
        return frozenset(self._registrations)

    @property
    def response_modes(self) -> frozenset[OAuthResponseMode]:
        """Return all callback response modes configured across registered providers."""
        return frozenset(registration.response_mode for registration in self._registrations.values())

    async def begin(
        self,
        *,
        provider: str,
        operation: OAuthOperation,
        account_id: str | None,
        provider_account_id: str | None,
        return_to: str,
        scopes: frozenset[str] | None,
        step_up_grant: str | None,
        request: Request[Any, Any, Any],
    ) -> OAuthAuthorization:
        """Consume required step-up and create one bound authorization transaction."""
        registration = self._registration(provider)
        requested_scopes = registration.default_scopes | (scopes or frozenset())
        if operation is OAuthOperation.SCOPE_UPGRADE:
            if account_id is None or provider_account_id is None or not scopes:
                raise OAuthAccountError
            linked = await self.accounts.resolve_provider_account(account_id, provider)
            if linked is None or linked.provider_account_id != provider_account_id:
                raise OAuthAccountError
            missing_scopes = scopes.difference(linked.grant.scopes)
            if not missing_scopes:
                raise OAuthAccountError
            requested_scopes |= linked.grant.scopes
        authorization: OAuthStepUpAuthorization | None = None
        if operation is not OAuthOperation.LOGIN:
            if account_id is None or step_up_grant is None:
                raise NotAuthorizedException(detail="Fresh step-up authentication required")
            purpose = "oauth-link" if operation is OAuthOperation.LINK else "oauth-scope-upgrade"
            authorization = await self._authorize(step_up_grant, account_id, purpose, request)
        cookie_value = request.cookies.get(OAUTH_BINDING_COOKIE_NAME)
        existing_binding = SecretStr(cookie_value) if cookie_value else None
        start = await self.transactions.start(
            operation=operation,
            provider=provider,
            redirect_uri=registration.redirect_uri,
            return_to=return_to,
            requested_scopes=requested_scopes,
            now=self._now(),
            include_nonce=registration.include_nonce,
            expected_issuer=registration.expected_issuer,
            account_id=account_id,
            session_binding=(
                authorization.session_binding if authorization is not None else self._session_binding(request)
            ),
            browser_binding=existing_binding,
            security_epoch=authorization.security_epoch if authorization is not None else None,
            provider_account_id=provider_account_id,
        )
        return OAuthAuthorization(
            url=registration.provider.build_authorization_url(start),
            binding_cookie=self._binding_cookie_for(registration, start.browser_binding),
        )

    async def complete_callback(
        self,
        *,
        provider: str,
        code: str,
        state: str,
        request: Request[Any, Any, Any],
        response_mode: OAuthResponseMode = "query",
        user_payload: str | None = None,
    ) -> OAuthCallbackOutcome | OAuthReauthenticationOutcome | OAuthRevalidationOutcome:
        """Consume a callback and commit account state without presenting HTTP or establishing a session."""
        if not code:
            raise InvalidOAuthCallback
        registration = self._registration(provider)
        if registration.response_mode != response_mode:
            raise InvalidOAuthCallback
        transaction = await self._consume(provider, state, request)
        parsed_user = self._parse_user_payload(user_payload)
        now = self._now()
        tokens = await registration.provider.exchange_code(code=SecretStr(code), transaction=transaction, now=now)
        provider_obj: object = registration.provider
        if parsed_user is not None and isinstance(provider_obj, AppleOAuthProvider):
            identity = await provider_obj.resolve_identity(tokens, transaction=transaction, now=now, user=parsed_user)
        else:
            identity = await registration.provider.resolve_identity(tokens, transaction=transaction, now=now)
        if transaction.operation in {OAuthOperation.REVALIDATE, OAuthOperation.REAUTHENTICATE}:
            return await self._complete_confirmation(transaction, registration, identity, now=now, request=request)
        grant = ProviderGrant(scopes=tokens.scopes, expires_at=tokens.expires_at)
        provisioned = False
        if transaction.operation is OAuthOperation.LOGIN:
            login = await self.accounts.login(
                identity, grant, tokens, retain_tokens=registration.retain_tokens, now=now
            )
            linked = login.linked
            provisioned = login.provisioned
        else:
            proof = await self._callback_proof(
                transaction.account_id, transaction.security_epoch, transaction.operation
            )
            if transaction.operation is OAuthOperation.LINK:
                linked = await self.accounts.link(
                    proof, identity, grant, tokens, retain_tokens=registration.retain_tokens, now=now
                )
            else:
                if transaction.provider_account_id is None:
                    raise OAuthAccountError
                linked = await self.accounts.apply_scope_upgrade(
                    proof,
                    transaction.provider_account_id,
                    identity,
                    grant,
                    tokens,
                    required_scopes=transaction.requested_scopes,
                    retain_tokens=registration.retain_tokens,
                    now=now,
                )
        return OAuthCallbackOutcome(
            operation=transaction.operation,
            return_to=transaction.return_to,
            identity=identity,
            linked=linked,
            authenticated_at=now,
            provisioned=provisioned,
        )

    async def cancel_callback(
        self, *, provider: str, state: str, request: Request[Any, Any, Any], response_mode: OAuthResponseMode = "query"
    ) -> str:
        """Consume a callback the provider answered with an error.

        The transaction is single-use and browser-bound, so a refused
        authorization cannot be replayed and only the browser that began it
        learns where it was headed.

        Args:
            provider: The configured provider name from the callback path.
            state: The ``state`` parameter the provider returned.
            request: The callback request carrying the browser binding.
            response_mode: The callback HTTP delivery mode (``"query"`` or ``"form_post"``).

        Returns:
            The transaction's validated ``return_to``.
        """
        registration = self._registration(provider)
        if registration.response_mode != response_mode:
            raise InvalidOAuthCallback
        transaction = await self._consume(provider, state, request)
        return transaction.return_to

    async def revalidate(
        self, *, provider: str, account_id: str, return_to: str, request: Request[Any, Any, Any]
    ) -> OAuthAuthorization:
        """Begin exact linked-provider possession confirmation without freshness semantics."""
        return await self._begin_confirmation(
            provider=provider,
            account_id=account_id,
            operation=OAuthOperation.REVALIDATE,
            purpose=None,
            return_to=return_to,
            request=request,
        )

    async def reauthenticate(
        self, *, provider: str, purpose: str, account_id: str, return_to: str, request: Request[Any, Any, Any]
    ) -> OAuthAuthorization:
        """Begin configured OIDC reauthentication for one exact purpose."""
        return await self._begin_confirmation(
            provider=provider,
            account_id=account_id,
            operation=OAuthOperation.REAUTHENTICATE,
            purpose=purpose,
            return_to=return_to,
            request=request,
        )

    async def establish_login(
        self, outcome: OAuthCallbackOutcome, *, request: Request[Any, Any, Any]
    ) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
        """Establish the configured local transport for a completed login only."""
        if outcome.__class__ is not OAuthCallbackOutcome or outcome.operation is not OAuthOperation.LOGIN:
            raise OAuthAccountError
        return await self.local.establish(
            account_id=outcome.linked.account_id,
            identity=outcome.identity,
            request=request,
            authenticated_at=outcome.authenticated_at,
        )

    async def aclose(self) -> None:
        """Close each lifecycle-owned provider exactly once."""
        if self._closed:
            return
        self._closed = True
        closers = tuple(
            cast("Callable[[], Awaitable[None]]", closer)
            for registration in self._registrations.values()
            if callable(closer := getattr(registration.provider, "aclose", None))
        )
        results = await asyncio.gather(*(closer() for closer in closers), return_exceptions=True)
        if any(isinstance(result, BaseException) for result in results):
            message = "OAuth provider shutdown failed"
            raise ImproperlyConfiguredException(detail=message)

    async def unlink(
        self,
        *,
        provider: str,
        provider_account_id: str,
        account_id: str,
        step_up_grant: str,
        request: Request[Any, Any, Any],
    ) -> OAuthOperationSummary:
        """Consume step-up and atomically unlink one account-owned provider identity."""
        self._registration(provider)
        authorization = await self._authorize(step_up_grant, account_id, "oauth-unlink", request)
        proof = self._proof(account_id, "oauth-unlink", authorization.security_epoch, authorization.security_epoch)
        result = await self.accounts.unlink(proof, provider, provider_account_id, now=self._now())
        detail = "Unlinked." if result.status is UnlinkStatus.UNLINKED else "Provider account not unlinked."
        return OAuthOperationSummary(detail=detail, provider_account_id=result.provider_account_id)

    async def revoke(
        self, *, provider: str, account_id: str, step_up_grant: str, request: Request[Any, Any, Any]
    ) -> OAuthOperationSummary:
        """Consume step-up and revoke the exact account-owned provider grant."""
        registration = self._registration(provider)
        await self._authorize(step_up_grant, account_id, "oauth-provider-token-management", request)
        linked = await self.accounts.resolve_provider_account(account_id, provider)
        if linked is None:
            raise OAuthAccountError
        await self.accounts.revoke(linked.provider_account_id, registration.provider, now=self._now())
        return OAuthOperationSummary(detail="Revoked.", provider_account_id=linked.provider_account_id)

    async def logout(self, *, provider: str, account_id: str, request: Request[Any, Any, Any]) -> OAuthLogout:
        """Complete local logout before returning an optional fixed RP redirect."""
        registration = self._registration(provider)
        await self.local.logout(account_id=account_id, request=request)
        if registration.end_session_endpoint is None:
            return OAuthLogout()
        parameters: dict[str, str] = {"post_logout_redirect_uri": cast("str", registration.post_logout_redirect_uri)}
        try:
            linked = await self.accounts.resolve_provider_account(account_id, provider)
            stored = (
                await self.accounts.get_tokens(linked.provider_account_id, now=self._now())
                if linked is not None
                else None
            )
        except Exception:  # noqa: BLE001
            stored = None
        if stored is not None and stored.tokens.id_token is not None:
            parameters["id_token_hint"] = stored.tokens.id_token.get_secret_value()
        separator = "&" if "?" in registration.end_session_endpoint else "?"
        return OAuthLogout(redirect_url=f"{registration.end_session_endpoint}{separator}{urlencode(parameters)}")

    async def _begin_confirmation(
        self,
        *,
        provider: str,
        account_id: str,
        operation: OAuthOperation,
        purpose: str | None,
        return_to: str,
        request: Request[Any, Any, Any],
    ) -> OAuthAuthorization:
        registration = self._registration(provider)
        linked = await self.accounts.resolve_provider_account(account_id, provider)
        if linked is None or self.step_up is None:
            raise NotAuthorizedException(detail="Provider confirmation is unavailable")
        policy = registration.reauthentication.get(purpose or "")
        if operation is OAuthOperation.REAUTHENTICATE:
            if policy is None or not isinstance(cast("object", registration.provider), OAuthReauthenticationProvider):
                raise NotAuthorizedException(detail="Provider reauthentication is not configured")
            maximum_age = policy.max_age
        else:
            maximum_age = None
        epoch = await self.step_up.current_security_epoch(account_id)
        cookie_value = request.cookies.get(OAUTH_BINDING_COOKIE_NAME)
        start = await self.transactions.start(
            operation=operation,
            provider=provider,
            redirect_uri=registration.redirect_uri,
            return_to=return_to,
            requested_scopes=registration.default_scopes,
            now=self._now(),
            include_nonce=registration.include_nonce,
            expected_issuer=registration.expected_issuer,
            account_id=account_id,
            session_binding=self._session_binding(request),
            browser_binding=SecretStr(cookie_value) if cookie_value else None,
            security_epoch=epoch,
            provider_account_id=linked.provider_account_id,
            step_up_purpose=purpose,
            maximum_authentication_age=maximum_age,
        )
        url = (
            cast("OAuthReauthenticationProvider", registration.provider).build_reauthentication_url(
                start, max_age=cast("int", maximum_age)
            )
            if operation is OAuthOperation.REAUTHENTICATE
            else registration.provider.build_authorization_url(start)
        )
        return OAuthAuthorization(url=url, binding_cookie=self._binding_cookie_for(registration, start.browser_binding))

    async def _complete_confirmation(
        self,
        transaction: OAuthTransaction,
        registration: OAuthProviderRegistration,
        identity: ProviderIdentity,
        *,
        now: datetime,
        request: Request[Any, Any, Any],
    ) -> OAuthReauthenticationOutcome | OAuthRevalidationOutcome:
        if (
            transaction.account_id is None
            or transaction.provider_account_id is None
            or transaction.security_epoch is None
            or self.step_up is None
        ):
            raise OAuthAccountError
        current_epoch = await self.step_up.current_security_epoch(transaction.account_id)
        linked = await self.accounts.resolve_provider_account(transaction.account_id, transaction.provider)
        if (
            current_epoch != transaction.security_epoch
            or linked is None
            or linked.provider_account_id != transaction.provider_account_id
            or (identity.provider, identity.issuer, identity.subject)
            != (linked.provider, linked.issuer, linked.subject)
        ):
            raise OAuthAccountError
        if transaction.operation is OAuthOperation.REVALIDATE:
            return OAuthRevalidationOutcome(
                account_id=transaction.account_id,
                provider=transaction.provider,
                provider_account_id=linked.provider_account_id,
            )
        purpose = transaction.step_up_purpose
        policy = registration.reauthentication.get(purpose or "")
        authenticated_at = identity.authenticated_at
        maximum_age = transaction.maximum_authentication_age
        if (
            purpose is None
            or policy is None
            or maximum_age is None
            or authenticated_at is None
            or authenticated_at > now
            or now - authenticated_at > timedelta(seconds=maximum_age)
            or (policy.acr_values and identity.acr not in policy.acr_values)
            or not policy.amr_values.issubset(identity.amr)
        ):
            raise OAuthAccountError
        credential = await self.step_up.issue(
            account_id=transaction.account_id,
            purpose=purpose,
            authenticated_at=authenticated_at,
            acr=identity.acr,
            amr=identity.amr,
            request=request,
        )
        return OAuthReauthenticationOutcome(
            account_id=transaction.account_id,
            provider=transaction.provider,
            provider_account_id=linked.provider_account_id,
            credential=credential,
        )

    async def _consume(self, provider: str, state: str, request: Request[Any, Any, Any]) -> OAuthTransaction:
        """Consume one transaction and record its destination for the generated callback."""
        if not state:
            raise InvalidOAuthCallback
        transaction = await self.transactions.consume(
            state=state,
            browser_binding=request.cookies.get(OAUTH_BINDING_COOKIE_NAME, ""),
            provider=provider,
            operation=None,
            session_binding=self._session_binding(request),
            now=self._now(),
        )
        self._record_return_to(request, transaction.return_to)
        return transaction

    @staticmethod
    def _record_return_to(request: Request[Any, Any, Any], return_to: str) -> None:
        scope_state(request.scope)[_CALLBACK_RETURN_TO_STATE_KEY] = return_to

    @staticmethod
    def _binding_cookie_for(registration: OAuthProviderRegistration, binding: SecretStr) -> Cookie:
        if registration.response_mode == "form_post":
            return oauth_binding_cookie(binding, samesite="none")
        return oauth_binding_cookie(binding, samesite="lax")

    @staticmethod
    def _parse_user_payload(user_payload: str | None) -> AppleUserProfile | None:
        if user_payload is None or user_payload == "":
            return None
        try:
            return parse_apple_user(user_payload)
        except ValueError:
            raise InvalidOAuthCallback from None

    def _registration(self, provider: str) -> OAuthProviderRegistration:
        registration = self._registrations.get(provider)
        if registration is None:
            raise NotAuthorizedException(detail="OAuth provider is not configured")
        return registration

    async def _authorize(
        self, grant: str, account_id: str, purpose: str, request: Request[Any, Any, Any]
    ) -> OAuthStepUpAuthorization:
        if self.step_up is None:
            raise NotAuthorizedException(detail="Fresh step-up authentication required")
        return await self.step_up.authorize(grant=grant, account_id=account_id, purpose=purpose, request=request)

    async def _callback_proof(
        self, account_id: str | None, security_epoch: int | None, operation: OAuthOperation
    ) -> OAuthLinkProof:
        if account_id is None or security_epoch is None or self.step_up is None:
            raise OAuthAccountError
        current_epoch = await self.step_up.current_security_epoch(account_id)
        purpose = "oauth-link" if operation is OAuthOperation.LINK else "oauth-scope-upgrade"
        return self._proof(account_id, purpose, current_epoch, security_epoch)

    @staticmethod
    def _proof(account_id: str, purpose: str, current_epoch: int, transaction_epoch: int) -> OAuthLinkProof:
        return OAuthLinkProof(
            account_id=account_id,
            purpose=purpose,
            security_epoch=current_epoch,
            transaction_account_id=account_id,
            transaction_security_epoch=transaction_epoch,
            consumed=True,
        )

    def _session_binding(self, request: Request[Any, Any, Any]) -> str | None:
        return self.step_up.session_binding(request) if self.step_up is not None else None

    def _now(self) -> datetime:
        return _aware_utc_now(self.clock, message="OAuth lifecycle clock must return aware time")


class OIDCLogoutLifecycleService:
    """Concrete verified OIDC front- and back-channel local logout workflow."""

    __slots__ = (
        "_store",
        "client_key",
        "clock",
        "consumer",
        "event_ids",
        "provider_issuers",
        "rate_limits",
        "sessions",
        "store",
    )

    def __init__(
        self,
        *,
        provider_issuers: Mapping[str, str],
        consumer: OIDCLogoutTokenConsumer,
        sessions: SessionStore[Any],
        store: Store | _SecurityStore,
        rate_limits: RateLimitGuard | None = None,
        client_key: Callable[[Request[Any, Any, Any]], str | None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        event_ids: Callable[[], str] = new_event_id,
    ) -> None:
        """Build one fixed-issuer logout service.

        Args:
            provider_issuers: Exact configured issuer per provider.
            consumer: Logout-token verifier that yields a verified identity and ``jti``.
            sessions: Durable session store supporting external OIDC revocation.
            store: Litestar store holding single-use ``jti`` and front-channel markers.
            rate_limits: Optional budget consumed by each front-channel attempt.
            client_key: Trusted client identity extractor for the rate-limit
                client bucket, defaulting to the peer address without trusting
                any forwarding header.
            clock: Source of the current aware time.
            event_ids: Factory producing unique security event identifiers.
        """
        if (
            not provider_issuers
            or any(
                not provider.strip() or not issuer.startswith("https://")
                for provider, issuer in provider_issuers.items()
            )
            or not isinstance(cast("object", consumer), OIDCLogoutTokenConsumer)
            or not isinstance(cast("object", sessions), SessionStore)
            or (rate_limits is not None and rate_limits.__class__ is not RateLimitGuard)
            or (client_key is not None and not callable(client_key))
            or not callable(clock)
            or not callable(event_ids)
        ):
            message = "OIDC logout service configuration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        self._store = coerce_store(store, clock=clock, label="OIDC logout store")
        self.provider_issuers = dict(provider_issuers)
        self.consumer = consumer
        self.sessions = sessions
        self.store = store
        self.rate_limits = rate_limits
        self.client_key = trusted_client_key if client_key is None else client_key
        self.clock = clock
        self.event_ids = event_ids

    @property
    def provider_names(self) -> frozenset[str]:
        """Return providers supporting OIDC logout."""
        return frozenset(self.provider_issuers)

    async def register_frontchannel_marker(
        self, provider: str, issuer: str, session_id: str, *, binding: str, ttl: timedelta
    ) -> None:
        """Record a front-channel logout ownership marker for one browser binding."""
        configured_issuer = self._issuer(provider)
        if issuer != configured_issuer or not strict_text(session_id) or not strict_text(binding):
            message = "OIDC front-channel logout marker parameters are invalid"
            raise ImproperlyConfiguredException(detail=message)
        if ttl.__class__ is not timedelta or ttl <= timedelta():
            message = "OIDC front-channel logout marker TTL must be positive"
            raise ImproperlyConfiguredException(detail=message)
        await self._store.put(
            _OIDC_LOGOUT_NAMESPACE,
            frontchannel_marker_key(provider, issuer, session_id, binding),
            b"1",
            ttl=ttl,
            overwrite=True,
        )

    async def backchannel(self, provider: str, logout_token: str) -> OAuthOperationSummary:
        """Verify a logout token, claim its ``jti``, then revoke matching sessions."""
        configured_issuer = self._issuer(provider)
        now = self._now()
        identity = await self.consumer.consume(provider, logout_token, now=now)
        if (
            identity.provider != provider
            or identity.issuer != configured_issuer
            or not is_aware_datetime(identity.expires_at)
            or identity.expires_at <= now
        ):
            raise NotAuthorizedException(detail="OIDC logout token is invalid")
        try:
            claimed = await self._store.put(
                _OIDC_LOGOUT_NAMESPACE,
                f"jti:{provider}:{identity.token_id}",
                b"1",
                ttl=identity.expires_at - now,
                overwrite=False,
            )
        except Exception:  # noqa: BLE001
            raise ServiceUnavailableException(detail="OIDC logout is unavailable") from None
        if not claimed:
            raise NotAuthorizedException(detail="OIDC logout token is invalid")
        event = self._event(
            now, operation=SESSION_REVOKE, outcome=OUTCOME_REVOKED, mechanism=f"oidc:{provider}:backchannel"
        )
        try:
            revoked = await self.sessions.revoke_by_external_sid(
                provider=provider,
                issuer=identity.issuer,
                subject=identity.subject,
                external_sid=identity.session_id,
                event=event,
            )
        except Exception:  # noqa: BLE001
            raise ServiceUnavailableException(detail="OIDC logout is unavailable") from None
        return OAuthOperationSummary(detail="OIDC sessions revoked.", revoked_sessions=revoked)

    async def frontchannel(
        self, provider: str, issuer: str, session_id: str, *, request: Request[Any, Any, Any]
    ) -> OAuthOperationSummary:
        """Revoke one exact provider-session mapping the caller's binding owns.

        Args:
            provider: Configured provider route segment.
            issuer: The ``iss`` query value, which must equal the configured issuer.
            session_id: The ``sid`` query value naming the provider session.
            request: The request whose browser-binding cookie proves ownership.

        Returns:
            The revoked-session count response.

        Raises:
            NotAuthorizedException: If the issuer, session id, binding, ownership,
                or replay marker is rejected. Every refusal shares one shape.
            TooManyRequestsException: If the attempt exhausted its budget. The
                budget is consumed before any validation, so a rejected sid pays
                exactly as much as a revoking one.
            ServiceUnavailableException: If the session store or the limiter is
                unavailable. An outage never removes the limit or the binding.
        """
        if self.rate_limits is not None:
            limited = await self.rate_limits.check(
                OIDC_FRONTCHANNEL_LOGOUT,
                client_key=self._client_key_for(request),
                identifier=session_id.strip() or None,
            )
            if isinstance(limited, RateLimited):
                headers = {"Retry-After": str(limited.retry_after)} if limited.retry_after is not None else None
                raise TooManyRequestsException(detail="Too many requests", headers=headers)
            if limited is not None:
                raise ServiceUnavailableException(detail="OIDC logout is unavailable")
        configured_issuer = self._issuer(provider)
        binding = request.cookies.get(OAUTH_BINDING_COOKIE_NAME)
        if issuer != configured_issuer or not session_id.strip() or binding is None or not binding.strip():
            raise NotAuthorizedException(detail="OIDC logout request is invalid")
        now = self._now()
        try:
            marker = await self._store.pop(
                _OIDC_LOGOUT_NAMESPACE, frontchannel_marker_key(provider, issuer, session_id, binding)
            )
        except Exception:  # noqa: BLE001
            raise ServiceUnavailableException(detail="OIDC logout is unavailable") from None
        if marker is None:
            raise NotAuthorizedException(detail="OIDC logout request is invalid")
        event = self._event(
            now, operation=SESSION_REVOKE, outcome=OUTCOME_REVOKED, mechanism=f"oidc:{provider}:frontchannel"
        )
        try:
            revoked = await self.sessions.revoke_by_external_sid(
                provider=provider, issuer=issuer, external_sid=session_id, event=event
            )
        except Exception:  # noqa: BLE001
            raise ServiceUnavailableException(detail="OIDC logout is unavailable") from None
        return OAuthOperationSummary(detail="OIDC sessions revoked.", revoked_sessions=revoked)

    def _event(self, occurred_at: datetime, *, operation: str, outcome: str, mechanism: str) -> SecurityEvent:
        event_id = self.event_ids()
        if not strict_text(event_id):
            raise ServiceUnavailableException(detail="OIDC logout is unavailable")
        return SecurityEvent(
            event_id=event_id.strip(),
            occurred_at=occurred_at,
            operation=operation,
            outcome=outcome,
            mechanism=mechanism,
        )

    def _issuer(self, provider: str) -> str:
        issuer = self.provider_issuers.get(provider)
        if issuer is None:
            raise NotAuthorizedException(detail="OIDC logout provider is not configured")
        return issuer

    def _client_key_for(self, request: Request[Any, Any, Any]) -> str | None:
        """Return the client bucket key, degrading to sid-only limiting when extraction fails."""
        try:
            return self.client_key(request)
        except Exception:  # noqa: BLE001
            _LOGGER.error("OIDC logout client key extractor failed")  # noqa: TRY400
            return None

    def _now(self) -> datetime:
        return _aware_utc_now(self.clock, message="OIDC logout clock must return aware time")


class OAuthConfig:
    """Interactive provider route configuration and service graph."""

    __slots__ = (
        "_route_handlers",
        "allowed_return_to",
        "callback_redirect",
        "docs",
        "failure_redirect",
        "oauth_service",
        "oidc_logout_verifiers",
        "oidc_service",
        "on_oauth_link",
        "providers",
        "provision_unknown",
        "redirects",
        "register_routes",
        "response_modes",
        "route_prefix",
        "transport",
    )

    def __init__(
        self,
        *,
        oauth_service: OAuthLifecycle | None = None,
        providers: Sequence[OAuthProviderRegistration] | None = None,
        oidc_service: OIDCLogoutLifecycleService | None = None,
        oidc_logout_verifiers: "Mapping[str, JWTVerifier[JWTClaims]] | None" = None,
        allowed_return_to: Sequence[str] = ("/",),
        redirects: OAuthRedirectPolicy | None = None,
        provision_unknown: bool = False,
        transport: Literal["session", "tokens"] | None = None,
        on_oauth_link: OAuthLinkHook | None = None,
        route_prefix: str = "/auth",
        register_routes: bool = True,
        callback_redirect: bool = True,
        failure_redirect: str | None = None,
        response_mode: OAuthResponseMode | Collection[OAuthResponseMode] | None = None,
        docs: "RouteDocs | None" = None,
    ) -> None:
        """Validate provider uniqueness and generated-route ownership.

        Args:
            oauth_service: Shared route and custom-controller service.
            providers: Declarative provider registrations bound later via :meth:`bind_runtime`.
            oidc_service: Optional verified OIDC logout workflow.
            oidc_logout_verifiers: Declarative per-provider JWT verifiers for OIDC logout.
            allowed_return_to: Relative or same-origin destinations allowed when ``redirects`` is omitted.
            redirects: Explicit OAuth redirect policy overriding derived callback and return destinations.
            provision_unknown: Whether unknown OAuth identities provision new accounts on login.
            transport: Optional explicit local transport (``"session"`` or ``"tokens"``).
            on_oauth_link: Optional async hook invoked post-commit when an account is linked.
            route_prefix: Absolute non-root mount path.
            register_routes: Whether the plugin installs generated routes.
            callback_redirect: Whether the generated callback answers the
                browser with a ``303`` redirect to the transaction's
                ``return_to``, adding ``?error=<reason>`` on failure. Token
                logins and OIDC reauthentication still answer with JSON
                because their bodies carry credentials that must not travel
                in a URL.
            failure_redirect: Same-site path the callback redirects to, with
                ``?error=<reason>``, when a failure happens before the
                transaction is resolved. Without it such failures answer with
                the classified JSON error.
            response_mode: Callback delivery mode or modes mounted on the
                generated ``/callback`` route (``"query"``, ``"form_post"``, or
                both). When omitted, modes are derived from
                :attr:`OAuthLifecycleService.response_modes`, defaulting to
                ``{"query"}`` for custom :class:`OAuthLifecycle` implementations.
            docs: Application-owned OpenAPI documentation for the generated
                routes: tag renames, tag descriptions, and optional operation-id
                and route-name transforms.

        Raises:
            ImproperlyConfiguredException: If any input is invalid.
        """
        if (oauth_service is None) == (providers is None):
            message = "OAuth configuration requires exactly one of oauth_service or providers"
            raise ImproperlyConfiguredException(detail=message)
        normalized_prefix = normalize_route_prefix(route_prefix, label="OAuth route prefix")
        self._validate_route_options(
            register_routes=register_routes,
            callback_redirect=callback_redirect,
            failure_redirect=failure_redirect,
            docs=docs,
        )
        if oauth_service is not None:
            names, service_modes = self._validate_bound_service(oauth_service, oidc_logout_verifiers)
            registrations: tuple[OAuthProviderRegistration, ...] = ()
            frozen_return_to: tuple[str, ...] = ()
            frozen_verifiers: Mapping[str, JWTVerifier[JWTClaims]] | None = None
        else:
            registrations, names, frozen_return_to, frozen_verifiers, service_modes = self._validate_declarative_config(
                providers=providers,
                allowed_return_to=allowed_return_to,
                redirects=redirects,
                provision_unknown=provision_unknown,
                transport=transport,
                on_oauth_link=on_oauth_link,
                oidc_logout_verifiers=oidc_logout_verifiers,
                oidc_service=oidc_service,
            )
        if oidc_service is not None and (
            oidc_service.__class__ is not OIDCLogoutLifecycleService or not oidc_service.provider_names.issubset(names)
        ):
            message = "OIDC logout providers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        resolved_modes = self._normalize_response_modes(response_mode, service_modes)
        self.docs = RouteDocs() if docs is None else docs
        self.callback_redirect = callback_redirect
        self.failure_redirect = failure_redirect
        self.oauth_service = oauth_service
        self.providers = registrations
        self.allowed_return_to = frozen_return_to
        self.redirects = redirects
        self.provision_unknown = provision_unknown
        self.transport = transport
        self.oidc_logout_verifiers = frozen_verifiers
        self.on_oauth_link = on_oauth_link
        self.oidc_service = oidc_service
        self.route_prefix = normalized_prefix
        self.register_routes = register_routes
        self.response_modes = resolved_modes
        self._route_handlers: dict[tuple[WirePolicy, str], tuple[Router, ...]] = {}

    @classmethod
    def _validate_route_options(
        cls, *, register_routes: bool, callback_redirect: bool, failure_redirect: str | None, docs: "RouteDocs | None"
    ) -> None:
        if cast("object", register_routes).__class__ is not bool:
            message = "OAuth route registration flag is invalid"
            raise ImproperlyConfiguredException(detail=message)
        if cast("object", callback_redirect).__class__ is not bool:
            message = "OAuth callback redirect flag is invalid"
            raise ImproperlyConfiguredException(detail=message)
        if failure_redirect is not None and not cls._same_site_path(failure_redirect):
            message = "OAuth failure redirect must be a same-site absolute path"
            raise ImproperlyConfiguredException(detail=message)
        if docs is not None and docs.__class__ is not RouteDocs:
            message = "OAuth documentation metadata must be RouteDocs"
            raise ImproperlyConfiguredException(detail=message)

    @staticmethod
    def _validate_bound_service(
        oauth_service: OAuthLifecycle, oidc_logout_verifiers: "Mapping[str, JWTVerifier[JWTClaims]] | None"
    ) -> tuple[frozenset[str], frozenset[OAuthResponseMode] | None]:
        if not isinstance(cast("object", oauth_service), OAuthLifecycle):
            message = "OAuth route service is invalid"
            raise ImproperlyConfiguredException(detail=message)
        names = oauth_service.provider_names
        if not names:
            message = "OAuth providers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        if oidc_logout_verifiers is not None:
            message = "OAuth configuration cannot combine oidc_logout_verifiers with oauth_service"
            raise ImproperlyConfiguredException(detail=message)
        service_modes = oauth_service.response_modes if isinstance(oauth_service, OAuthLifecycleService) else None
        return names, service_modes

    @classmethod
    def _validate_declarative_config(
        cls,
        *,
        providers: Sequence[OAuthProviderRegistration] | None,
        allowed_return_to: Sequence[str],
        redirects: OAuthRedirectPolicy | None,
        provision_unknown: bool,
        transport: Literal["session", "tokens"] | None,
        on_oauth_link: OAuthLinkHook | None,
        oidc_logout_verifiers: "Mapping[str, JWTVerifier[JWTClaims]] | None",
        oidc_service: OIDCLogoutLifecycleService | None,
    ) -> tuple[
        tuple[OAuthProviderRegistration, ...],
        frozenset[str],
        tuple[str, ...],
        "Mapping[str, JWTVerifier[JWTClaims]] | None",
        frozenset[OAuthResponseMode],
    ]:
        registrations = cls._validate_registrations(providers)
        names = frozenset(registration.provider.name for registration in registrations)
        frozen_return_to = cls._validate_return_to(allowed_return_to)
        if redirects is not None and redirects.__class__ is not OAuthRedirectPolicy:
            message = "OAuth redirect policy is invalid"
            raise ImproperlyConfiguredException(detail=message)
        transport_value: object = transport
        if provision_unknown.__class__ is not bool or transport_value not in {None, "session", "tokens"}:
            message = "OAuth declarative configuration is invalid"
            raise ImproperlyConfiguredException(detail=message)
        if on_oauth_link is not None and not is_async_callback(cast("object", on_oauth_link)):
            message = "OAuth link hook must be an async callable"
            raise ImproperlyConfiguredException(detail=message)
        frozen_verifiers = cls._validate_logout_verifiers(oidc_logout_verifiers, names=names, oidc_service=oidc_service)
        service_modes: frozenset[OAuthResponseMode] = frozenset(
            registration.response_mode for registration in registrations
        )
        return registrations, names, frozen_return_to, frozen_verifiers, service_modes

    def bind_runtime(
        self,
        *,
        secret: "SecretKeyRing",
        store: Store | _SecurityStore,
        accounts: AccountStore[Any],
        credentials: CredentialStore,
        sessions: SessionStore[Any] | None = None,
        local_auth: "LocalAuthService[Any] | None" = None,
        step_up: "StepUpService | None" = None,
        rate_limits: RateLimitGuard | None = None,
    ) -> "OAuthConfig":
        """Build and return a runtime-bound copy from a declarative ``OAuthConfig(providers=...)``.

        Args:
            secret: Application key ring deriving AEAD keys and transaction peppers.
            store: Shared Litestar store for transactions, front-channel markers, and ``jti`` replay guards.
            accounts: Consolidated account and security-epoch store.
            credentials: Consolidated credential store shared across login methods.
            sessions: Optional durable session store required when ``oidc_logout_verifiers`` is set.
            local_auth: Local authentication service used to establish sessions or tokens after OAuth login.
            step_up: Optional step-up service enabling link, unlink, scope upgrade, and reauthentication.
            rate_limits: Optional rate-limit guard passed to the derived ``OIDCLogoutLifecycleService``.

        Returns:
            A bound :class:`OAuthConfig` ready to build generated routes.

        Raises:
            ImproperlyConfiguredException: If already bound or required runtime collaborators are missing.
        """
        if self.oauth_service is not None:
            message = "OAuth runtime is already bound"
            raise ImproperlyConfiguredException(detail=message)
        if local_auth is None:
            message = "OAuth runtime binding requires local_auth"
            raise ImproperlyConfiguredException(detail=message)
        security_store = coerce_store(store, label="OAuth store")
        resolved_redirects = (
            self.redirects
            if self.redirects is not None
            else OAuthRedirectPolicy(
                callback_uris={
                    registration.provider.name: frozenset({registration.redirect_uri})
                    for registration in self.providers
                },
                return_to=frozenset(self.allowed_return_to),
            )
        )
        transactions = OAuthTransactionService(
            store=security_store,
            protector=secret.aead("oauth-tx"),
            pepper=secret.pepper("oauth-tx"),
            redirects=resolved_redirects,
        )
        account_service = OAuthAccountService(
            accounts=accounts,
            credentials=credentials,
            protector=secret.aead("oauth-tokens"),
            provision_unknown=self.provision_unknown,
            on_oauth_link=self.on_oauth_link,
        )
        step_up_authorizer = (
            StepUpOAuthAuthorizer.from_step_up_service(step_up, epochs=accounts) if step_up is not None else None
        )
        from litestar_security.providers.oauth._local import OAuthLocalAuthTransport  # noqa: PLC0415

        token_logout: Callable[[str], Awaitable[None]] | None = None
        if local_auth.refresh_tokens is not None:
            refresh_service = local_auth.refresh_tokens

            async def _revoke_tokens(account_id: str) -> None:
                occurred_at = _aware_utc_now(refresh_service.clock, message="Refresh clock must return aware time")
                await refresh_service.store.revoke_for_account(
                    account_id,
                    event=SecurityEvent(
                        event_id=new_event_id(),
                        occurred_at=occurred_at,
                        operation=REFRESH_REVOKE,
                        outcome=OUTCOME_REVOKED,
                        account_id=account_id,
                        mechanism="oauth:logout",
                    ),
                )

            token_logout = _revoke_tokens
        session_ttl = (
            timedelta(seconds=local_auth.session_auth.binding.max_age)
            if local_auth.session_auth is not None
            else _DEFAULT_SESSION_TTL
        )
        local_transport = OAuthLocalAuthTransport(
            local_auth_service=local_auth,
            transport=self.transport,
            token_logout=token_logout,
            store=security_store,
            session_ttl=session_ttl,
        )
        lifecycle = OAuthLifecycleService(
            registrations=self.providers,
            transactions=transactions,
            accounts=account_service,
            local=local_transport,
            step_up=step_up_authorizer,
        )
        resolved_oidc = self.oidc_service
        if self.oidc_logout_verifiers is not None:
            if sessions is None:
                message = "OIDC logout requires a SessionStore"
                raise ImproperlyConfiguredException(detail=message)
            from litestar_security.providers.oidc._logout import OIDCJWTLogoutTokenConsumer  # noqa: PLC0415

            provider_issuers: dict[str, str] = {}
            for provider_name in self.oidc_logout_verifiers:
                matching = next((reg for reg in self.providers if reg.provider.name == provider_name), None)
                if matching is None or matching.expected_issuer is None:
                    message = "OIDC logout verifier provider must declare an expected_issuer"
                    raise ImproperlyConfiguredException(detail=message)
                provider_issuers[provider_name] = matching.expected_issuer
            resolved_oidc = OIDCLogoutLifecycleService(
                provider_issuers=provider_issuers,
                consumer=OIDCJWTLogoutTokenConsumer(verifiers=self.oidc_logout_verifiers),
                sessions=sessions,
                store=security_store,
                rate_limits=rate_limits,
            )
        return OAuthConfig(
            oauth_service=lifecycle,
            oidc_service=resolved_oidc,
            route_prefix=self.route_prefix,
            register_routes=self.register_routes,
            callback_redirect=self.callback_redirect,
            failure_redirect=self.failure_redirect,
            response_mode=self.response_modes,
            docs=self.docs,
        )

    def build_route_handlers(
        self, *, wire: "WirePolicy | None" = None, dependency_scope: str = "app"
    ) -> tuple[Router, ...]:
        """Build and cache generated OAuth routes.

        One router is cached per wire policy and dependency scope rather than
        one overall, so a router stays a pure function of the configuration
        that caches it and two applications sharing this configuration with
        different casing each get their own.

        Args:
            wire: How the generated bodies are spelled on the wire. Defaults to
                the field names as Python spells them, with unknown members
                rejected.
            dependency_scope: Lifetime scope for singleton service providers.

        Returns:
            One router, or an empty tuple when ``register_routes`` is ``False``.
            The same object is returned for every call naming the same policy.
        """
        if not self.register_routes:
            return ()
        if self.oauth_service is None:
            message = "OAuth configuration must call bind_runtime before building routes"
            raise ImproperlyConfiguredException(detail=message)
        policy = WirePolicy() if wire is None else wire
        cache_key = (policy, dependency_scope)
        cached = self._route_handlers.get(cache_key)
        if cached is None:
            cached = self._route_handlers[cache_key] = (
                build_oauth_routes(self, policy, dependency_scope=dependency_scope),
            )
        return cached

    @staticmethod
    def _validate_registrations(
        providers: Sequence[OAuthProviderRegistration] | None,
    ) -> tuple[OAuthProviderRegistration, ...]:
        raw: object = providers
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
            message = "OAuth providers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        registrations = tuple(cast("Sequence[object]", raw))
        if not registrations or any(item.__class__ is not OAuthProviderRegistration for item in registrations):
            message = "OAuth providers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        typed = cast("tuple[OAuthProviderRegistration, ...]", registrations)
        names = tuple(registration.provider.name for registration in typed)
        if len(names) != len(set(names)):
            message = "OAuth providers must have unique names"
            raise ImproperlyConfiguredException(detail=message)
        return typed

    @staticmethod
    def _validate_return_to(allowed_return_to: Sequence[str]) -> tuple[str, ...]:
        raw = cast("object", allowed_return_to)
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
            message = "OAuth allowed_return_to is invalid"
            raise ImproperlyConfiguredException(detail=message)
        items = tuple(cast("Sequence[object]", raw))
        if not items or any(not strict_text(item) for item in items):
            message = "OAuth allowed_return_to is invalid"
            raise ImproperlyConfiguredException(detail=message)
        return cast("tuple[str, ...]", items)

    @staticmethod
    def _validate_logout_verifiers(
        verifiers: "Mapping[str, JWTVerifier[JWTClaims]] | None",
        *,
        names: frozenset[str],
        oidc_service: OIDCLogoutLifecycleService | None,
    ) -> "Mapping[str, JWTVerifier[JWTClaims]] | None":
        if verifiers is None:
            return None
        if oidc_service is not None:
            message = "OAuth configuration cannot combine oidc_logout_verifiers with oidc_service"
            raise ImproperlyConfiguredException(detail=message)
        raw = cast("object", verifiers)
        if not isinstance(raw, Mapping) or not verifiers:
            message = "OIDC logout verifiers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        if any(not strict_text(name) or name not in names for name in verifiers):
            message = "OIDC logout verifiers are invalid"
            raise ImproperlyConfiguredException(detail=message)
        return FrozenDict(dict(verifiers))

    @staticmethod
    def _normalize_response_modes(
        response_mode: OAuthResponseMode | Collection[OAuthResponseMode] | None,
        service_modes: frozenset[OAuthResponseMode] | None,
    ) -> frozenset[OAuthResponseMode]:
        raw_mode = cast("object", response_mode)
        if raw_mode is None:
            resolved: frozenset[OAuthResponseMode] = (
                service_modes if service_modes is not None else frozenset({"query"})
            )
        elif raw_mode.__class__ is str:
            if raw_mode == "query":
                query_modes: frozenset[OAuthResponseMode] = frozenset({"query"})
                resolved = query_modes
            elif raw_mode == "form_post":
                form_post_modes: frozenset[OAuthResponseMode] = frozenset({"form_post"})
                resolved = form_post_modes
            else:
                message = "OAuth response_mode must be 'query' or 'form_post'"
                raise ImproperlyConfiguredException(detail=message)
        elif isinstance(raw_mode, Collection) and not isinstance(raw_mode, (bytes, bytearray)):
            items = tuple(cast("Collection[object]", raw_mode))
            if not items or any(item.__class__ is not str or item not in _OAUTH_RESPONSE_MODES for item in items):
                message = "OAuth response_mode entries must be 'query' or 'form_post'"
                raise ImproperlyConfiguredException(detail=message)
            resolved = frozenset(cast("tuple[OAuthResponseMode, ...]", items))
        else:
            message = "OAuth response_mode is invalid"
            raise ImproperlyConfiguredException(detail=message)
        if service_modes is not None and not service_modes.issubset(resolved):
            message = "OAuth response_mode must cover all registered provider response modes"
            raise ImproperlyConfiguredException(detail=message)
        return resolved

    @staticmethod
    def _same_site_path(value: object) -> bool:
        if not isinstance(value, str):
            return False
        return (
            value.startswith("/")
            and not value.startswith("//")
            and value == value.strip()
            and not any(character in value for character in "\\#\r\n\t")
        )


def build_oauth_routes(
    config: OAuthConfig, wire: "WirePolicy | None" = None, *, dependency_scope: str = "app"
) -> Router:
    """Build native generated OAuth lifecycle routes.

    Args:
        config: Validated provider route configuration.
        wire: How the request and response bodies are spelled. Defaults to the
            field names as Python spells them, with unknown members rejected.
        dependency_scope: Lifetime scope for singleton service providers.

    Returns:
        One no-store router.
    """
    if config.oauth_service is None:
        message = "OAuth configuration must call bind_runtime before building routes"
        raise ImproperlyConfiguredException(detail=message)
    oauth_service = config.oauth_service

    def provide_oauth_service() -> OAuthLifecycle:
        return oauth_service

    callback_redirects = _CallbackRedirects(enabled=config.callback_redirect, failure_redirect=config.failure_redirect)

    def provide_callback_redirects() -> _CallbackRedirects:
        return callback_redirects

    oidc_dependencies: dict[str, Any] = {}
    if config.oidc_service is not None:

        def provide_oidc_service() -> OIDCLogoutLifecycleService:
            return cast("OIDCLogoutLifecycleService", config.oidc_service)

        oidc_dependencies["oidc_service"] = make_provider(
            provide_oidc_service, key="oidc_service", scope=dependency_scope, sync_to_thread=False
        )

    route_handlers: list[type[Controller]] = [OAuthController]
    if "query" in config.response_modes:
        route_handlers.append(_OAuthQueryCallbackController)
    if "form_post" in config.response_modes:
        route_handlers.append(_OAuthFormPostCallbackController)
    if config.oidc_service is not None:
        route_handlers.append(_OIDCLogoutController)

    return apply_wire_dtos(
        apply_route_docs(
            Router(
                path=config.route_prefix,
                route_handlers=route_handlers,
                cache_control=CacheControlHeader(no_store=True),
                response_headers={"Pragma": "no-cache"},
                opt={GENERATED_ROUTE_OPT_KEY: True},
                exception_handlers=_oauth_exception_handlers(),
                dependencies={
                    "oauth_service": make_provider(
                        provide_oauth_service, key="oauth_service", scope=dependency_scope, sync_to_thread=False
                    ),
                    "oauth_callback_redirects": make_provider(
                        provide_callback_redirects,
                        key="oauth_callback_redirects",
                        scope=dependency_scope,
                        sync_to_thread=False,
                    ),
                    **oidc_dependencies,
                },
            ),
            config.docs,
        ),
        WirePolicy() if wire is None else wire,
    )


def _oauth_exception_handlers() -> (
    "dict[int | type[Exception], Callable[[Request[Any, Any, Any], Any], Response[Any]]]"
):
    """Classify each OAuth domain failure as the HTTP error it means.

    Classification has to happen somewhere the domain exception is still
    visible, and a router-level exception handler is the only layer Litestar
    offers that sees it: user middleware is installed *outside* the route's own
    ``ExceptionHandlerMiddleware``, so a failure raised by a handler never
    reaches it.

    What each entry must not do is answer the request itself. Litestar resolves
    one flattened handler map per route and calls a single winner, so a handler
    that builds the response here wins over every application-level handler for
    the resulting HTTP error - an application publishing its own error format
    would receive it on every route except its OAuth ones. Each entry therefore
    classifies and then hands the mapped exception to whichever handler the
    application would have used, falling back to Litestar's own rendering when
    the application configured none.

    Subclasses precede their base classes so MRO resolution maps
    ``InvalidOAuthCallback`` to ``401``, ``OAuthProviderError`` (including
    ``InvalidProviderGrantError``) and ``OAuthTransactionUnavailable`` to
    ``503``, ``AccountLinkError`` to ``409``, and ``OAuthAccountError`` to
    ``400``.

    Returns:
        The handler map registered on the generated OAuth router.
    """

    def _classified(request: Request[Any, Any, Any], mapped: HTTPException) -> Response[Any]:
        """Delegate ``mapped`` to an application handler or Litestar's default renderer."""
        handlers = resolve_exception_handlers(request.route_handler)
        application_handler = resolve_exception_handler(handlers, mapped)
        if application_handler is not None:
            return cast("Response[Any]", application_handler(request, mapped))
        return create_exception_response(request=request, exc=mapped)

    def _invalid_callback(request: Request[Any, Any, Any], exc: InvalidOAuthCallback) -> Response[Any]:
        return _classified(request, NotAuthorizedException(detail=str(exc)))

    def _provider_unavailable(request: Request[Any, Any, Any], exc: OAuthProviderError) -> Response[Any]:
        headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after is not None else None
        mapped = ServiceUnavailableException(detail="OAuth provider is unavailable", headers=headers)
        return _classified(request, mapped)

    def _store_unavailable(request: Request[Any, Any, Any], exc: OAuthTransactionUnavailable) -> Response[Any]:
        return _classified(request, ServiceUnavailableException(detail=str(exc)))

    def _link_conflict(request: Request[Any, Any, Any], exc: AccountLinkError) -> Response[Any]:
        return _classified(request, HTTPException(detail=str(exc), status_code=HTTP_409_CONFLICT))

    def _account_denied(request: Request[Any, Any, Any], exc: OAuthAccountError) -> Response[Any]:
        return _classified(request, ClientException(detail=str(exc)))

    return {
        InvalidOAuthCallback: _invalid_callback,
        OAuthProviderError: _provider_unavailable,
        OAuthTransactionUnavailable: _store_unavailable,
        AccountLinkError: _link_conflict,
        OAuthAccountError: _account_denied,
    }


@dataclass(frozen=True, slots=True)
class _CallbackRedirects:
    """Where the generated callback sends the browser."""

    enabled: bool
    failure_redirect: str | None


_CALLBACK_FAILURES = (
    InvalidOAuthCallback,
    OAuthProviderError,
    OAuthTransactionUnavailable,
    OAuthAccountError,
    NotAuthorizedException,
    ServiceUnavailableException,
)
"""Failures the generated callback turns into an ``?error=`` redirect.

Only the failures the reason codes name are listed. Any other error, such as a
server fault or a throttled request, keeps its own HTTP status and reaches the
application's exception handlers.
"""


class OAuthController(Controller):
    path = "/oauth/{provider:str}"
    tags = (_OAUTH_PROVIDERS_TAG,)

    @get(
        "/login",
        name="oauth.login",
        operation_id="OAuthLogin",
        summary="Begin provider login",
        description=(
            "Start a public login transaction and redirect to the provider. A dedicated browser-binding "
            "cookie is set so the callback can only be completed by the browser that began the flow."
        ),
        response_description="A redirect to the provider authorization endpoint.",
        status_code=HTTP_302_FOUND,
        responses=_OAUTH_PUBLIC_RESPONSES,
        auth=public(),
    )
    async def login(
        self,
        provider: FromPath[str],
        request: Request[Any, Any, Any],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
        return_to: FromQuery[str] = "/",
    ) -> Redirect:
        """Create a public login transaction."""
        result = await oauth_service.begin(
            provider=provider,
            operation=OAuthOperation.LOGIN,
            account_id=None,
            provider_account_id=None,
            return_to=return_to,
            scopes=None,
            step_up_grant=None,
            request=request,
        )
        return self._authorization_response(result)

    @post(
        "/revalidate",
        name="oauth.revalidate",
        operation_id="OAuthRevalidate",
        summary="Confirm a linked provider identity",
        description="Confirm possession of the exact linked provider identity without asserting freshness.",
        response_description="A redirect to provider authorization.",
        status_code=HTTP_302_FOUND,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def revalidate(
        self,
        provider: FromPath[str],
        data: JSONBody[OAuthConfirmation],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> Redirect:
        """Begin linked-provider possession confirmation."""
        return self._authorization_response(
            await oauth_service.revalidate(
                provider=provider, account_id=self._account_id(principal), return_to=data.return_to, request=request
            )
        )

    @post(
        "/reauthenticate/{purpose:str}",
        name="oauth.reauthenticate",
        operation_id="OAuthReauthenticate",
        summary="Reauthenticate with an OIDC provider",
        description="Request configured signed freshness and assurance for one exact step-up purpose.",
        response_description="A redirect to provider authentication.",
        status_code=HTTP_302_FOUND,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def reauthenticate(  # noqa: PLR0917
        self,
        provider: FromPath[str],
        purpose: FromPath[str],
        data: JSONBody[OAuthConfirmation],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> Redirect:
        """Begin capability-gated OIDC provider reauthentication."""
        return self._authorization_response(
            await oauth_service.reauthenticate(
                provider=provider,
                purpose=purpose,
                account_id=self._account_id(principal),
                return_to=data.return_to,
                request=request,
            )
        )

    @post(
        "/link",
        name="oauth.link",
        operation_id="OAuthLink",
        summary="Link a provider account",
        description="Start a step-up-authorized transaction that links a provider identity to the caller's account.",
        response_description="A redirect to the provider authorization endpoint.",
        status_code=HTTP_302_FOUND,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def link(
        self,
        provider: FromPath[str],
        data: JSONBody[OAuthLink],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> Redirect:
        """Begin an authenticated provider link."""
        result = await oauth_service.begin(
            provider=provider,
            operation=OAuthOperation.LINK,
            account_id=self._account_id(principal),
            provider_account_id=None,
            return_to=data.return_to,
            scopes=None,
            step_up_grant=data.step_up_grant,
            request=request,
        )
        return self._authorization_response(result)

    @post(
        "/links/{provider_account_id:str}/unlink",
        name="oauth.unlink",
        operation_id="OAuthUnlink",
        summary="Unlink a provider account",
        description=(
            "Unlink one provider identity after exact step-up. An unlink that would leave the account with "
            "no login method is refused."
        ),
        response_description="The unlink outcome.",
        status_code=HTTP_200_OK,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def unlink(
        self,
        *,
        provider: FromPath[str],
        provider_account_id: FromPath[str],
        data: JSONBody[OAuthStepUp],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> OAuthOperationSummary:
        """Unlink one provider identity without removing the final login method."""
        return await oauth_service.unlink(
            provider=provider,
            provider_account_id=provider_account_id,
            account_id=self._account_id(principal),
            step_up_grant=data.step_up_grant,
            request=request,
        )

    @post(
        "/scopes",
        name="oauth.scopes",
        operation_id="OAuthScopeUpgrade",
        summary="Request additional provider scopes",
        description="Start a step-up-authorized transaction that requests further scopes for a linked account.",
        response_description="A redirect to the provider authorization endpoint.",
        status_code=HTTP_302_FOUND,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def scopes(
        self,
        provider: FromPath[str],
        data: JSONBody[OAuthScopeUpgrade],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> Redirect:
        """Begin allowlisted incremental provider consent."""
        result = await oauth_service.begin(
            provider=provider,
            operation=OAuthOperation.SCOPE_UPGRADE,
            account_id=self._account_id(principal),
            provider_account_id=data.provider_account_id,
            return_to=data.return_to,
            scopes=data.scopes,
            step_up_grant=data.step_up_grant,
            request=request,
        )
        return self._authorization_response(result)

    @post(
        "/revoke",
        name="oauth.revoke",
        operation_id="OAuthRevoke",
        summary="Revoke stored provider tokens",
        description=(
            "Delete the locally stored provider tokens for the caller. The deletion is local and final "
            "regardless of whether the upstream revocation call succeeds."
        ),
        response_description="The revocation outcome.",
        status_code=HTTP_200_OK,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def revoke(
        self,
        provider: FromPath[str],
        data: JSONBody[OAuthStepUp],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> OAuthOperationSummary:
        """Delete local provider tokens regardless of upstream retry state."""
        return await oauth_service.revoke(
            provider=provider, account_id=self._account_id(principal), step_up_grant=data.step_up_grant, request=request
        )

    @post(
        "/logout",
        name="oauth.logout",
        operation_id="OAuthLogout",
        summary="Log out of the provider session",
        description=(
            "End the local session and, when the provider registration supplies an end-session endpoint, "
            "redirect onward to it."
        ),
        response_description="The logout outcome, or a redirect to the provider end-session endpoint.",
        status_code=HTTP_200_OK,
        responses=_OAUTH_AUTHENTICATED_RESPONSES,
        auth=required(),
    )
    async def logout(
        self,
        provider: FromPath[str],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
    ) -> Response[OAuthOperationSummary]:
        """Complete local logout, then optionally redirect to a validated RP endpoint.

        Uses ``Response`` rather than ``litestar.response.Redirect`` so the
        ``302`` response retains the logout summary as its JSON body.
        """
        result = await oauth_service.logout(provider=provider, account_id=self._account_id(principal), request=request)
        if result.redirect_url is not None:
            return Response(
                content=OAuthOperationSummary(detail=result.detail),
                status_code=HTTP_302_FOUND,
                headers={"Location": result.redirect_url},
            )
        return Response(content=OAuthOperationSummary(detail=result.detail), status_code=HTTP_200_OK)

    @staticmethod
    def _account_id(principal: Principal[Any]) -> str:
        if not principal.is_authenticated:
            raise NotAuthorizedException(detail="Authentication required")
        return cast("str", principal.id)

    @staticmethod
    def _authorization_response(result: OAuthAuthorization) -> Redirect:
        return Redirect(result.url, status_code=HTTP_302_FOUND, cookies=[result.binding_cookie])


class _OAuthQueryCallbackController(Controller):
    path = "/oauth/{provider:str}"
    tags = (_OAUTH_PROVIDERS_TAG,)

    @get(
        "/callback",
        name="oauth.callback",
        operation_id="OAuthCallback",
        summary="Complete a provider transaction",
        description=(
            "Consume one transaction-bound callback and establish the configured local transport. The "
            "stored transaction, its browser binding, and the parameters the provider returned must all agree. "
            "The browser is redirected to the transaction's return destination, with an error reason on failure; "
            "token logins and OIDC reauthentication answer with JSON instead."
        ),
        response_description="The issued token pair, the reauthentication credential, or a JSON operation summary.",
        status_code=HTTP_200_OK,
        responses={
            **_OAUTH_PUBLIC_RESPONSES,
            HTTP_303_SEE_OTHER: ResponseSpec(
                data_container=None,
                description="A redirect to the transaction's return destination.",
                generate_examples=False,
            ),
        },
        auth=public(),
    )
    async def callback(  # noqa: PLR0917
        self,
        provider: FromPath[str],
        request: Request[Any, Any, Any],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
        oauth_callback_redirects: NamedDependency[SkipValidation[_CallbackRedirects]],
        oauth_state: Annotated[str | None, QueryParameter(name="state", include_in_schema=False)] = None,
        code: FromQuery[str | None] = None,
        error: FromQuery[str | None] = None,
    ) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
        """Consume a transaction-bound callback and issue local authentication."""
        return await _handle_oauth_callback(
            provider=provider,
            code=code or "",
            state=oauth_state or "",
            error=error,
            request=request,
            oauth_service=oauth_service,
            redirects=oauth_callback_redirects,
            response_mode="query",
        )


class _OAuthFormPostCallbackController(Controller):
    path = "/oauth/{provider:str}"
    tags = (_OAUTH_PROVIDERS_TAG,)

    @post(
        "/callback",
        name="oauth.callback.form_post",
        operation_id="OAuthFormPostCallback",
        summary="Complete a form_post provider transaction",
        description=(
            "Consume one transaction-bound application/x-www-form-urlencoded callback and establish the configured "
            "local transport. The stored transaction, its browser binding, and the form fields the provider posted "
            "must all agree. The browser is redirected to the transaction's return destination, with an error reason "
            "on failure; token logins and OIDC reauthentication answer with JSON instead."
        ),
        response_description="The issued token pair, the reauthentication credential, or a JSON operation summary.",
        status_code=HTTP_200_OK,
        responses={
            **_OAUTH_PUBLIC_RESPONSES,
            HTTP_303_SEE_OTHER: ResponseSpec(
                data_container=None,
                description="A redirect to the transaction's return destination.",
                generate_examples=False,
            ),
        },
        auth=public(),
    )
    async def callback_form_post(
        self,
        provider: FromPath[str],
        data: URLEncodedBody[OAuthFormPostCallback],
        request: Request[Any, Any, Any],
        oauth_service: NamedDependency[SkipValidation[OAuthLifecycle]],
        oauth_callback_redirects: NamedDependency[SkipValidation[_CallbackRedirects]],
    ) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
        """Consume a transaction-bound form_post callback and issue local authentication."""
        return await _handle_oauth_callback(
            provider=provider,
            code=data.code or "",
            state=data.state or "",
            error=data.error,
            request=request,
            oauth_service=oauth_service,
            redirects=oauth_callback_redirects,
            response_mode="form_post",
            user_payload=data.user,
        )


async def _handle_oauth_callback(
    *,
    provider: str,
    code: str,
    state: str,
    error: str | None,
    request: Request[Any, Any, Any],
    oauth_service: OAuthLifecycle,
    redirects: _CallbackRedirects,
    response_mode: OAuthResponseMode,
    user_payload: str | None = None,
) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
    try:
        if error:
            if isinstance(oauth_service, OAuthLifecycleService):
                return_to = await oauth_service.cancel_callback(
                    provider=provider, state=state, request=request, response_mode=response_mode
                )
            else:
                return_to = await oauth_service.cancel_callback(provider=provider, state=state, request=request)
            if not redirects.enabled:
                raise InvalidOAuthCallback
            reason = "access_denied" if error in _ACCESS_DENIED_ERRORS else "provider_error"
            return _callback_redirect(return_to, reason)
        if isinstance(oauth_service, OAuthLifecycleService):
            outcome = await oauth_service.complete_callback(
                provider=provider,
                code=code,
                state=state,
                request=request,
                response_mode=response_mode,
                user_payload=user_payload,
            )
        else:
            outcome = await oauth_service.complete_callback(provider=provider, code=code, state=state, request=request)
        return await _present_callback_outcome(
            outcome, request=request, oauth_service=oauth_service, redirect=redirects.enabled
        )
    except _CALLBACK_FAILURES as exc:
        destination = _recorded_return_to(request) or redirects.failure_redirect
        if not redirects.enabled or destination is None:
            raise
        return _callback_redirect(destination, _callback_failure_reason(exc))


async def _present_callback_outcome(
    outcome: OAuthCallbackOutcome | OAuthReauthenticationOutcome | OAuthRevalidationOutcome,
    *,
    request: Request[Any, Any, Any],
    oauth_service: OAuthLifecycle,
    redirect: bool,
) -> OAuthOperationSummary | OAuthReauthenticationOutcome | OAuthRevalidationOutcome | Response[Any]:
    if isinstance(outcome, OAuthReauthenticationOutcome):
        return outcome
    if isinstance(outcome, OAuthRevalidationOutcome):
        destination = _recorded_return_to(request)
        return _callback_redirect(destination) if redirect and destination is not None else outcome
    if outcome.operation is OAuthOperation.LOGIN:
        established = await oauth_service.establish_login(outcome, request=request)
        if redirect and isinstance(established, OAuthOperationSummary):
            return _callback_redirect(outcome.return_to)
        return established
    if redirect:
        return _callback_redirect(outcome.return_to)
    detail = "Linked." if outcome.operation is OAuthOperation.LINK else "Scopes updated."
    return OAuthOperationSummary(detail=detail, provider_account_id=outcome.linked.provider_account_id)


def _callback_redirect(destination: str, error: str | None = None) -> Redirect:
    if error is not None:
        split = urlsplit(destination)
        query = [(key, value) for key, value in parse_qsl(split.query, keep_blank_values=True) if key != "error"]
        query.append(("error", error))
        destination = urlunsplit(split._replace(query=urlencode(query)))
    return Redirect(destination, status_code=HTTP_303_SEE_OTHER)


def _recorded_return_to(request: Request[Any, Any, Any]) -> str | None:
    return cast("str | None", scope_state(request.scope).get(_CALLBACK_RETURN_TO_STATE_KEY))


def _callback_failure_reason(exc: Exception) -> str:
    if isinstance(exc, AccountLinkError):
        return "account_conflict"
    if isinstance(exc, OAuthAccountError):
        return "account_error"
    if isinstance(exc, OAuthProviderError):
        return "provider_error"
    if isinstance(exc, (OAuthTransactionUnavailable, ServiceUnavailableException)):
        return "unavailable"
    return "invalid_callback"


class _OIDCLogoutController(Controller):
    path = "/oidc/{provider:str}"
    tags = (_OIDC_LOGOUT_TAG,)

    @get(
        "/frontchannel-logout",
        name="oidc.logout.frontchannel",
        operation_id="OIDCFrontchannelLogout",
        summary="Front-channel logout",
        description=(
            "Revoke the local sessions that the caller's browser binding owns for one exact issuer and "
            "provider session identifier. The revocation consumes a one-shot marker, so a repeated request "
            "is rejected."
        ),
        response_description="How many local sessions were revoked.",
        status_code=HTTP_200_OK,
        responses=_OIDC_FRONTCHANNEL_RESPONSES,
        auth=public(),
    )
    async def frontchannel_logout(
        self,
        provider: FromPath[str],
        issuer: Annotated[str, QueryParameter(name="iss")],
        session_id: Annotated[str, QueryParameter(name="sid")],
        request: Request[Any, Any, Any],
        oidc_service: NamedDependency[SkipValidation[OIDCLogoutLifecycleService]],
    ) -> OAuthOperationSummary:
        """Revoke local sessions the caller's binding owns for one exact issuer and sid."""
        return await oidc_service.frontchannel(provider, issuer, session_id, request=request)

    @post(
        "/backchannel-logout",
        name="oidc.logout.backchannel",
        operation_id="OIDCBackchannelLogout",
        summary="Back-channel logout",
        description=(
            "Verify a logout token, consume its identifier so it cannot be replayed, and revoke the local "
            "sessions it maps to."
        ),
        response_description="How many local sessions were revoked.",
        status_code=HTTP_200_OK,
        responses=_OAUTH_PUBLIC_RESPONSES,
        auth=public(),
    )
    async def backchannel_logout(
        self,
        provider: FromPath[str],
        data: URLEncodedBody[OIDCBackchannelLogout],
        oidc_service: NamedDependency[SkipValidation[OIDCLogoutLifecycleService]],
    ) -> OAuthOperationSummary:
        """Verify a logout token, consume its jti, and revoke mapped sessions."""
        return await oidc_service.backchannel(provider, data.logout_token)


def _aware_utc_now(clock: Callable[[], datetime], *, message: str) -> datetime:
    value = clock()
    if value.tzinfo is None or value.utcoffset() is None:
        raise ImproperlyConfiguredException(detail=message)
    return value.astimezone(timezone.utc)
