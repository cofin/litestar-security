"""Configuration for the Litestar Security plugin."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from inspect import iscoroutinefunction
from typing import TYPE_CHECKING, Any, Generic, Literal, TypeVar, cast

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._docs import RouteDocs
from litestar_security._internal import FrozenDict, exact_bytes, exact_str, strict_text
from litestar_security._store import coerce_store, resolve_security_store
from litestar_security._validation import normalize_route_prefix
from litestar_security.authentication import (
    AuthenticationMechanism,
    AuthenticationPolicy,
    AuthorizationResolver,
    CredentialSlot,
)
from litestar_security.headers import SecurityHeadersConfig
from litestar_security.schema import WirePolicy
from litestar_security.websocket import WebSocketSecurityConfig

if TYPE_CHECKING:
    from litestar.stores.base import Store

    from litestar_security._crypto import SecretKeyRing, SecretProtector
    from litestar_security._store import _SecurityStore
    from litestar_security.accounts import (
        AccountStore,
        AttestationTrustMapper,
        CredentialStore,
        InvitationStore,
        LocalAuthConfig,
        NotifyCallback,
        RecoveryCodePepper,
        RefreshStore,
        SecurityEventSink,
        SessionStore,
        TOTPPolicy,
    )
    from litestar_security.accounts._auth_service import LoginHook, RegisterHook
    from litestar_security.accounts.controllers._mfa import StepUpFactor
    from litestar_security.providers._http import HTTPTransport
    from litestar_security.providers.api_key import APIKeyConfig
    from litestar_security.providers.iap import GoogleIAPConfig
    from litestar_security.providers.jwks import JWKSProvider
    from litestar_security.providers.jwt import BearerSource, LocalJWKSConfig
    from litestar_security.providers.oauth import OAuthConfig, ProtectedResourceConfig
    from litestar_security.providers.oauth._accounts import OAuthLinkHook

__all__ = ("ExternalCSRF", "MFAConfig", "PasskeyConfig", "RaisedErrorSchema", "SecurityConfig")

UserT = TypeVar("UserT")
_BEARER_PAIR_LENGTH = 2


def _empty_step_up_factors() -> "FrozenDict[str, StepUpFactor]":
    return FrozenDict()


def _empty_step_up_purposes() -> FrozenDict[str, frozenset[str]]:
    return FrozenDict()


@dataclass(frozen=True, slots=True)
class RaisedErrorSchema:
    """Declare how application exception handling renders raised route errors.

    Args:
        schema: The body type application exception handlers serialize.
        media_type: The response content type used for that serialized body.

    Raises:
        ImproperlyConfiguredException: If ``schema`` is not a type or
            ``media_type`` is not a non-blank string.
    """

    schema: type[object]
    media_type: str

    def __post_init__(self) -> None:
        """Validate and normalize the application-owned response declaration."""
        if not isinstance(cast("object", self.schema), type):
            message = "Raised-error schema must be a type"
            raise ImproperlyConfiguredException(detail=message)
        media_type = cast("object", self.media_type)
        if not exact_str(media_type) or not media_type.strip():
            message = "Raised-error media type must be a non-blank string"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "media_type", media_type.strip())


@dataclass(frozen=True, slots=True)
class ExternalCSRF:
    """Declare a named application-owned CSRF coverage validator."""

    name: str
    validate: Callable[[str, str, AuthenticationPolicy], bool] = field(repr=False)

    def __post_init__(self) -> None:
        """Normalize the integration name."""
        name_value = cast("object", self.name)
        if not exact_str(name_value):
            message = "External CSRF integration name must be text"
            raise ImproperlyConfiguredException(detail=message)
        name = name_value.strip()
        if not name:
            message = "External CSRF integration name must not be blank"
            raise ImproperlyConfiguredException(detail=message)
        validator = cast("object", self.validate)
        if not callable(validator):
            message = "External CSRF validation hook must be callable"
            raise ImproperlyConfiguredException(detail=message)
        if iscoroutinefunction(validator):
            message = "External CSRF validation hook must be synchronous"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "name", name)


@dataclass(frozen=True, slots=True)
class MFAConfig:
    """Configure MFA capabilities without selecting a persistence technology."""

    credentials: "CredentialStore | None" = field(default=None, repr=False)
    store: "Store | _SecurityStore | None" = field(default=None, repr=False)
    secret_protector: "SecretProtector | None" = field(default=None, repr=False)
    recovery_peppers: "Sequence[RecoveryCodePepper]" = field(default=(), repr=False)
    policy: "TOTPPolicy | None" = None
    events: "SecurityEventSink | None" = field(default=None, repr=False)
    require_at_login: bool | Literal["enrolled"] = False
    step_up_factors: "Mapping[str, StepUpFactor]" = field(default_factory=_empty_step_up_factors)
    step_up_purposes: Mapping[str, frozenset[str]] = field(default_factory=_empty_step_up_purposes)
    route_prefix: str = "/auth"
    issuer: str = "Litestar Security"
    register_routes: bool = True
    docs: RouteDocs = field(default_factory=RouteDocs, repr=False)
    mfa_service: object | None = field(init=False, default=None, repr=False, compare=False)
    step_up_service: object | None = field(init=False, default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate deferred MFA settings and build services when ports are bound."""
        object.__setattr__(self, "route_prefix", normalize_route_prefix(self.route_prefix, label="MFA route prefix"))
        register_routes_value = cast("object", self.register_routes)
        if register_routes_value.__class__ is not bool:
            msg = "MFA route registration must be boolean"
            raise ImproperlyConfiguredException(detail=msg)
        if self.docs.__class__ is not RouteDocs:
            msg = "MFA documentation metadata must be RouteDocs"
            raise ImproperlyConfiguredException(detail=msg)
        require_at_login_value = cast("object", self.require_at_login)
        if require_at_login_value.__class__ is not bool and require_at_login_value != "enrolled":
            msg = "MFA require_at_login must be boolean or 'enrolled'"
            raise ImproperlyConfiguredException(detail=msg)
        peppers_value = cast("object", self.recovery_peppers)
        if isinstance(peppers_value, (str, bytes)) or not isinstance(peppers_value, Sequence):
            msg = "MFA recovery_peppers must be a sequence of RecoveryCodePepper"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(self, "recovery_peppers", tuple(cast("Sequence[object]", peppers_value)))
        object.__setattr__(self, "step_up_factors", _validate_step_up_factors(self.step_up_factors))
        object.__setattr__(self, "step_up_purposes", _validate_step_up_purposes(self.step_up_purposes))
        resolved_store = coerce_store(self.store, label="MFA store") if self.store is not None else None
        if resolved_store is not None or self.credentials is not None or self.secret_protector is not None:
            from litestar_security.accounts import MFAService, StepUpService  # noqa: PLC0415

            if resolved_store is not None:
                object.__setattr__(self, "step_up_service", StepUpService(resolved_store))
            if self.credentials is not None and resolved_store is not None and self.secret_protector is not None:
                mfa_service_kwargs: dict[str, object] = {
                    "credentials": self.credentials,
                    "store": resolved_store,
                    "secret_protector": self.secret_protector,
                    "issuer": self.issuer,
                    "recovery_peppers": self.recovery_peppers,
                }
                if self.policy is not None:
                    mfa_service_kwargs["policy"] = self.policy
                if self.events is not None:
                    mfa_service_kwargs["events"] = self.events
                object.__setattr__(self, "mfa_service", MFAService(**cast("Any", mfa_service_kwargs)))

    def bind_runtime(
        self,
        *,
        credentials: "CredentialStore | None" = None,
        store: "Store | _SecurityStore | None" = None,
        secret: "SecretKeyRing | None" = None,
        events: "SecurityEventSink | None" = None,
    ) -> "MFAConfig":
        """Return a bound MFA configuration using shared runtime collaborators for unset fields.

        Args:
            credentials: Shared credential store when unset on this config.
            store: Shared Litestar store when unset on this config.
            secret: Shared key ring deriving ``totp-secret`` and ``recovery-codes`` keys when unset.
            events: Shared security event sink when unset on this config.

        Returns:
            A bound :class:`MFAConfig` with initialized ``mfa_service`` and ``step_up_service``.

        Raises:
            ImproperlyConfiguredException: If required stores, secret material, or peppers remain missing.
        """
        from litestar_security._crypto import SecretKeyRing  # noqa: PLC0415
        from litestar_security.accounts import RecoveryCodePepper  # noqa: PLC0415

        if secret is not None and not isinstance(cast("object", secret), SecretKeyRing):
            msg = "MFA runtime binding secret must be a SecretKeyRing"
            raise ImproperlyConfiguredException(detail=msg)
        resolved_credentials = self.credentials if self.credentials is not None else credentials
        resolved_store = self.store if self.store is not None else store
        resolved_protector = self.secret_protector
        if resolved_protector is None and secret is not None:
            resolved_protector = secret.aead("totp-secret")
        resolved_peppers = tuple(self.recovery_peppers)
        if not resolved_peppers and secret is not None:
            resolved_peppers = tuple(
                RecoveryCodePepper(key.key_version, key.key) for key in secret.key_versions("recovery-codes")
            )
        if resolved_credentials is None:
            msg = "MFA runtime binding requires a CredentialStore"
            raise ImproperlyConfiguredException(detail=msg)
        if resolved_store is None:
            msg = "MFA runtime binding requires a Litestar Store"
            raise ImproperlyConfiguredException(detail=msg)
        if resolved_protector is None:
            msg = "MFA runtime binding requires a SecretProtector or SecretKeyRing"
            raise ImproperlyConfiguredException(detail=msg)
        is_require_active = self.require_at_login is True or self.require_at_login == "enrolled"
        if (self.register_routes or is_require_active) and not resolved_peppers:
            msg = "Generated MFA routes and MFA login require recovery-code peppers"
            raise ImproperlyConfiguredException(detail=msg)
        return MFAConfig(
            credentials=resolved_credentials,
            store=resolved_store,
            secret_protector=resolved_protector,
            recovery_peppers=resolved_peppers,
            policy=self.policy,
            events=self.events if self.events is not None else events,
            require_at_login=self.require_at_login,
            step_up_factors=self.step_up_factors,
            step_up_purposes=self.step_up_purposes,
            route_prefix=self.route_prefix,
            issuer=self.issuer,
            register_routes=self.register_routes,
            docs=self.docs,
        )


@dataclass(frozen=True, slots=True)
class PasskeyConfig:
    """Configure exact WebAuthn relying-party and persistence boundaries."""

    rp_id: str
    origins: Sequence[str]
    credentials: "CredentialStore | None" = field(default=None, repr=False)
    store: "Store | _SecurityStore | None" = field(default=None, repr=False)
    rp_name: str = "Litestar Security"
    algorithms: Sequence[int] = (-8, -7, -257)
    challenge_ttl: timedelta = timedelta(minutes=5)
    allow_insecure_localhost: bool = False
    worker_timeout: float = 10.0
    attestation_trust: "AttestationTrustMapper | None" = field(default=None, repr=False)
    events: "SecurityEventSink | None" = field(default=None, repr=False)
    route_prefix: str = "/auth"
    register_routes: bool = True
    docs: RouteDocs = field(default_factory=RouteDocs, repr=False)
    discoverable_authentication: bool = True
    passkey_service: object | None = field(init=False, default=None, repr=False, compare=False)
    step_up_service: object | None = field(init=False, default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Freeze relying-party origins and build services when ports are bound."""
        object.__setattr__(self, "origins", tuple(self.origins))
        object.__setattr__(self, "algorithms", tuple(self.algorithms))
        object.__setattr__(
            self, "route_prefix", normalize_route_prefix(self.route_prefix, label="Passkey route prefix")
        )
        register_routes_value = cast("object", self.register_routes)
        if register_routes_value.__class__ is not bool:
            msg = "Passkey route registration must be boolean"
            raise ImproperlyConfiguredException(detail=msg)
        if self.docs.__class__ is not RouteDocs:
            msg = "Passkey documentation metadata must be RouteDocs"
            raise ImproperlyConfiguredException(detail=msg)
        resolved_store = coerce_store(self.store, label="Passkey store") if self.store is not None else None
        if resolved_store is not None or self.credentials is not None:
            from litestar_security.accounts import PasskeyService, StepUpService  # noqa: PLC0415

            if resolved_store is not None:
                object.__setattr__(self, "step_up_service", StepUpService(resolved_store))
            if self.credentials is not None and resolved_store is not None:
                passkey_service_kwargs: dict[str, object] = {
                    "credentials": self.credentials,
                    "store": resolved_store,
                    "rp_id": self.rp_id,
                    "rp_name": self.rp_name,
                    "origins": self.origins,
                    "algorithms": self.algorithms,
                    "challenge_ttl": self.challenge_ttl,
                    "allow_insecure_localhost": self.allow_insecure_localhost,
                    "worker_timeout": self.worker_timeout,
                    "attestation_trust": self.attestation_trust,
                    "discoverable_authentication": self.discoverable_authentication,
                }
                if self.events is not None:
                    passkey_service_kwargs["events"] = self.events
                object.__setattr__(self, "passkey_service", PasskeyService(**cast("Any", passkey_service_kwargs)))

    def bind_runtime(
        self,
        *,
        credentials: "CredentialStore | None" = None,
        store: "Store | _SecurityStore | None" = None,
        events: "SecurityEventSink | None" = None,
    ) -> "PasskeyConfig":
        """Return a bound passkey configuration using shared runtime collaborators for unset fields.

        Args:
            credentials: Shared credential store when unset on this config.
            store: Shared Litestar store when unset on this config.
            events: Shared security event sink when unset on this config.

        Returns:
            A bound :class:`PasskeyConfig` with initialized ``passkey_service`` and ``step_up_service``.

        Raises:
            ImproperlyConfiguredException: If required stores remain missing.
        """
        resolved_credentials = self.credentials if self.credentials is not None else credentials
        resolved_store = self.store if self.store is not None else store
        if resolved_credentials is None:
            msg = "Passkey runtime binding requires a CredentialStore"
            raise ImproperlyConfiguredException(detail=msg)
        if resolved_store is None:
            msg = "Passkey runtime binding requires a Litestar Store"
            raise ImproperlyConfiguredException(detail=msg)
        return PasskeyConfig(
            rp_id=self.rp_id,
            origins=self.origins,
            credentials=resolved_credentials,
            store=resolved_store,
            rp_name=self.rp_name,
            algorithms=self.algorithms,
            challenge_ttl=self.challenge_ttl,
            allow_insecure_localhost=self.allow_insecure_localhost,
            worker_timeout=self.worker_timeout,
            attestation_trust=self.attestation_trust,
            events=self.events if self.events is not None else events,
            route_prefix=self.route_prefix,
            register_routes=self.register_routes,
            docs=self.docs,
            discoverable_authentication=self.discoverable_authentication,
        )


@dataclass(slots=True)
class SecurityConfig(Generic[UserT]):
    """Configure the per-application security runtime."""

    slots: Sequence[CredentialSlot[Any]] = ()
    mechanisms: Sequence[AuthenticationMechanism[Any, Any, UserT]] = ()
    max_openapi_combinations: int = 32
    external_csrf: ExternalCSRF | None = None
    csrf_exempt_header_credentials: bool = field(default=False, kw_only=True)
    exclude_opt_key: str = "exclude_from_auth"
    exclude: Sequence[str] | str | None = None
    require_default: bool = False
    secret: "SecretKeyRing | bytes | None" = field(default=None, repr=False)
    store: "str | Store | None" = field(default=None, repr=False)
    accounts: "AccountStore[UserT] | None" = field(default=None, repr=False)
    credentials: "CredentialStore | None" = field(default=None, repr=False)
    sessions: "SessionStore[UserT] | None" = field(default=None, repr=False)
    refresh_tokens: "RefreshStore | None" = field(default=None, repr=False)
    invitations: "InvitationStore | None" = field(default=None, repr=False)
    local_auth: "LocalAuthConfig[UserT] | None" = None
    local_jwks: "LocalJWKSConfig | None" = None
    oauth: "OAuthConfig | None" = None
    protected_resource: "ProtectedResourceConfig | None" = None
    mfa: MFAConfig | None = None
    passkeys: PasskeyConfig | None = None
    api_key: "APIKeyConfig | None" = None
    iap: "GoogleIAPConfig[UserT] | Sequence[GoogleIAPConfig[UserT]]" = ()
    bearer: "BearerSource | Sequence[BearerSource] | None" = None
    http_client: "HTTPTransport | None" = field(default=None, repr=False)
    headers: SecurityHeadersConfig | None = None
    websocket: WebSocketSecurityConfig = field(default_factory=WebSocketSecurityConfig)
    authorization_resolver: AuthorizationResolver[UserT] | None = field(default=None, repr=False)
    jwks_providers: Sequence["JWKSProvider"] = ()
    jwks_warmup_failure: Literal["fail_startup", "lazy"] = "fail_startup"
    wire: WirePolicy = field(default_factory=WirePolicy)
    raised_error_schema: RaisedErrorSchema | None = None
    on_notify: "NotifyCallback | None" = field(default=None, repr=False)
    on_login: "LoginHook[UserT] | None" = field(default=None, repr=False)
    on_register: "RegisterHook[UserT] | None" = field(default=None, repr=False)
    on_oauth_link: "OAuthLinkHook | None" = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Validate and freeze ordered authentication collections and shared runtime defaults."""
        self._validate_basics()
        self.secret = self._normalize_secret(self.secret)
        if self.store is not None:
            resolve_security_store(self.store)
        self._validate_stores()
        self._validate_http_client()
        self._validate_hooks()
        self._validate_protected_resource()
        self.exclude = self._exclude_patterns(self.exclude)
        self.exclude_opt_key = self._exclusion_opt_key(self.exclude_opt_key)
        self.slots = tuple(self.slots)
        self.mechanisms = tuple(self.mechanisms)
        self._autobind_websocket_epoch()
        self.iap = cast("GoogleIAPConfig[UserT] | Sequence[GoogleIAPConfig[UserT]]", self._iap_configs(self.iap))
        normalized_bearer = self._normalize_bearer_sources(self.bearer)
        self.bearer = normalized_bearer
        self.jwks_providers = self._collect_jwks_providers(normalized_bearer)
        warmup_failure: object = self.jwks_warmup_failure
        if warmup_failure not in {"fail_startup", "lazy"}:
            msg = "JWKS warmup failure mode must be 'fail_startup' or 'lazy'"
            raise ImproperlyConfiguredException(detail=msg)
        self.wire_policy()

    def _validate_basics(self) -> None:
        if self.max_openapi_combinations < 1:
            msg = "max_openapi_combinations must be positive"
            raise ImproperlyConfiguredException(detail=msg)
        external_csrf = cast("object | None", self.external_csrf)
        if external_csrf is not None and not isinstance(external_csrf, ExternalCSRF):
            msg = "External CSRF configuration must be an ExternalCSRF assertion"
            raise ImproperlyConfiguredException(detail=msg)
        if cast("object", self.csrf_exempt_header_credentials).__class__ is not bool:
            msg = "Header credential CSRF exemption must be a boolean"
            raise ImproperlyConfiguredException(detail=msg)
        headers = cast("object | None", self.headers)
        if headers is not None and not isinstance(headers, SecurityHeadersConfig):
            msg = "Browser security headers must be a SecurityHeadersConfig"
            raise ImproperlyConfiguredException(detail=msg)
        raised_error_schema = cast("object | None", self.raised_error_schema)
        if raised_error_schema is not None and not isinstance(raised_error_schema, RaisedErrorSchema):
            msg = "Raised-error schema must be a RaisedErrorSchema declaration"
            raise ImproperlyConfiguredException(detail=msg)

    def _autobind_websocket_epoch(self) -> None:
        accounts_source = self.accounts if self.accounts is not None else getattr(self.local_auth, "accounts", None)
        current_epoch = getattr(accounts_source, "current_epoch", None)
        if self.websocket.current_security_epoch is None and callable(current_epoch):
            self.websocket = replace(self.websocket, current_security_epoch=current_epoch)

    def _collect_jwks_providers(self, normalized_bearer: "Sequence[BearerSource]") -> "tuple[JWKSProvider, ...]":
        jwks_providers = list(self.jwks_providers)
        for provider in (*(entry.jwks for entry in self.iap_configs), *self._bearer_jwks_providers(normalized_bearer)):
            if all(existing is not provider for existing in jwks_providers):
                jwks_providers.append(provider)
        return tuple(jwks_providers)

    @property
    def iap_configs(self) -> "tuple[GoogleIAPConfig[UserT], ...]":
        """Return every configured Google IAP mechanism in registration order."""
        iap_value = cast("object", self.iap)
        if isinstance(iap_value, Sequence) and not isinstance(iap_value, (str, bytes)):
            return tuple(cast("Sequence[GoogleIAPConfig[UserT]]", iap_value))
        return (cast("GoogleIAPConfig[UserT]", iap_value),)

    @property
    def bearer_sources(self) -> "tuple[BearerSource, ...]":
        """Return every configured bearer source in registration order."""
        return self._normalize_bearer_sources(self.bearer)

    def wire_policy(self) -> WirePolicy:
        """Return the wire convention every generated route body is built with.

        Returns:
            The validated :class:`WirePolicy` value.

        Raises:
            ImproperlyConfiguredException: If ``wire`` is not a :class:`WirePolicy`.
        """
        if not isinstance(cast("object", self.wire), WirePolicy):
            msg = "Wire policy must be a WirePolicy"
            raise ImproperlyConfiguredException(detail=msg)
        return self.wire

    @staticmethod
    def _normalize_secret(value: object) -> "SecretKeyRing | None":
        if value is None:
            return None
        from litestar_security._crypto import SecretKeyRing  # noqa: PLC0415

        if isinstance(value, SecretKeyRing):
            return value
        if exact_bytes(value):
            return SecretKeyRing.from_secret(value)
        msg = "Security secret must be a SecretKeyRing or at least 32 bytes"
        raise ImproperlyConfiguredException(detail=msg)

    def _validate_stores(self) -> None:
        if all(
            store is None
            for store in (self.accounts, self.credentials, self.sessions, self.refresh_tokens, self.invitations)
        ):
            return
        from litestar_security.accounts import (  # noqa: PLC0415
            AccountStore,
            CredentialStore,
            InvitationStore,
            RefreshStore,
            SessionStore,
        )

        checks: tuple[tuple[str, object, type[Any]], ...] = (
            ("accounts", cast("object", self.accounts), AccountStore),
            ("credentials", cast("object", self.credentials), CredentialStore),
            ("sessions", cast("object", self.sessions), SessionStore),
            ("refresh_tokens", cast("object", self.refresh_tokens), RefreshStore),
            ("invitations", cast("object", self.invitations), InvitationStore),
        )
        for name, value, protocol in checks:
            if value is not None and not isinstance(value, protocol):
                msg = f"Security {name} store must implement {protocol.__name__}"
                raise ImproperlyConfiguredException(detail=msg)

    def _validate_http_client(self) -> None:
        if self.http_client is None:
            return
        from litestar_security.providers._http import HTTPTransport  # noqa: PLC0415

        if not isinstance(cast("object", self.http_client), HTTPTransport):
            msg = "Security HTTP client must implement HTTPTransport"
            raise ImproperlyConfiguredException(detail=msg)

    def _validate_hooks(self) -> None:
        hooks: tuple[tuple[str, object], ...] = (
            ("on_notify", self.on_notify),
            ("on_login", self.on_login),
            ("on_register", self.on_register),
            ("on_oauth_link", self.on_oauth_link),
        )
        if all(callback is None for _, callback in hooks):
            return
        from litestar_security.accounts._stores import is_async_callback  # noqa: PLC0415

        for name, callback in hooks:
            if callback is not None and not is_async_callback(callback):
                msg = f"Security {name} hook must be an async callback"
                raise ImproperlyConfiguredException(detail=msg)

    def _validate_protected_resource(self) -> None:
        if self.protected_resource is None:
            return
        from litestar_security.providers.oauth import ProtectedResourceConfig  # noqa: PLC0415

        if not isinstance(cast("object", self.protected_resource), ProtectedResourceConfig):
            msg = "Protected resource metadata must be a ProtectedResourceConfig"
            raise ImproperlyConfiguredException(detail=msg)

    @staticmethod
    def _iap_configs(value: object) -> object:
        if value is None:
            msg = "Google IAP configurations must be GoogleIAPConfig values with distinct names and header names"
            raise ImproperlyConfiguredException(detail=msg)
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)) and not value:
            return ()
        from litestar_security.providers.iap import GoogleIAPConfig  # noqa: PLC0415

        if isinstance(value, GoogleIAPConfig):
            return (cast("object", value),)
        entries = (
            tuple(cast("Sequence[object]", value))
            if isinstance(value, Sequence) and not isinstance(value, (str, bytes))
            else ()
        )
        configs: list[GoogleIAPConfig[Any]] = [entry for entry in entries if isinstance(entry, GoogleIAPConfig)]
        if (
            not entries
            or len(configs) != len(entries)
            or len({config.name for config in configs}) != len(entries)
            or len({config.header_name.lower() for config in configs}) != len(entries)
        ):
            msg = "Google IAP configurations must be GoogleIAPConfig values with distinct names and header names"
            raise ImproperlyConfiguredException(detail=msg)
        return entries

    @staticmethod
    def _is_valid_bearer_entry(candidate: object) -> bool:
        from litestar_security.providers.jwt._bearer import BearerTokenSlot, OpaqueTokenSlot  # noqa: PLC0415
        from litestar_security.providers.jwt._claims import JWTValidationConfig  # noqa: PLC0415
        from litestar_security.providers.jwt._opaque import OpaqueTokenVerifier  # noqa: PLC0415
        from litestar_security.providers.jwt._verification import JWTVerifier  # noqa: PLC0415

        def is_item(obj: object) -> bool:
            if isinstance(obj, (BearerTokenSlot, OpaqueTokenSlot)) or callable(
                getattr(obj, "build_slot_and_resolver", None)
            ):
                return True
            if isinstance(getattr(obj, "config", None), JWTValidationConfig) and isinstance(obj, JWTVerifier):
                return True
            return isinstance(obj, OpaqueTokenVerifier)

        if is_item(candidate):
            return True
        if not isinstance(candidate, tuple):
            return False
        pair = cast("tuple[object, ...]", candidate)
        return (
            len(pair) == _BEARER_PAIR_LENGTH
            and is_item(pair[0])
            and not is_item(pair[1])
            and callable(getattr(pair[1], "resolve", None))
        )

    @classmethod
    def _normalize_bearer_sources(cls, value: object) -> "tuple[BearerSource, ...]":
        raw: object = value
        if value is None:
            return ()
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)) and not value:
            return ()
        if cls._is_valid_bearer_entry(raw):
            return (cast("BearerSource", raw),)
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            entries = tuple(cast("Sequence[object]", value))
            if all(cls._is_valid_bearer_entry(entry) for entry in entries):
                return cast("tuple[BearerSource, ...]", entries)
        msg = "Bearer sources must be a bearer slot, verifier, (source, resolver) pair, or sequence of them"
        raise ImproperlyConfiguredException(detail=msg)

    @staticmethod
    def _bearer_jwks_providers(sources: "Sequence[BearerSource]") -> "tuple[JWKSProvider, ...]":
        if not sources:
            return ()
        from litestar_security.providers.oidc import ServiceTokenConfig  # noqa: PLC0415

        providers: list[JWKSProvider] = []
        for entry in sources:
            item = cast("object", entry[0] if isinstance(entry, tuple) else entry)
            if isinstance(item, ServiceTokenConfig):
                providers.append(item.jwks)
        return tuple(providers)

    @staticmethod
    def _exclusion_opt_key(value: object) -> str:
        if not exact_str(value) or not value.strip():
            msg = "Route exclusion opt key must be non-blank text"
            raise ImproperlyConfiguredException(detail=msg)
        return value.strip()

    @staticmethod
    def _exclude_patterns(value: object) -> tuple[str, ...] | str | None:
        if value is None or isinstance(value, str):
            return value
        if isinstance(value, Sequence):
            given = tuple(cast("Sequence[object]", value))
            patterns = tuple(pattern for pattern in given if isinstance(pattern, str))
            if len(patterns) == len(given):
                return patterns
        msg = "Route exclusion patterns must be text or a sequence of text"
        raise ImproperlyConfiguredException(detail=msg)


def _validate_step_up_factors(value: object) -> "FrozenDict[str, StepUpFactor]":
    if not isinstance(value, Mapping):
        msg = "MFA step_up_factors must be a mapping of factor names to async callbacks"
        raise ImproperlyConfiguredException(detail=msg)
    mapping = cast("Mapping[object, object]", value)
    if not mapping:
        return FrozenDict()
    from litestar_security.accounts._stores import is_async_callback  # noqa: PLC0415

    validated: dict[str, StepUpFactor] = {}
    for factor_name, callback in mapping.items():
        if not strict_text(factor_name):
            msg = "Step-up factor name must be non-blank text"
            raise ImproperlyConfiguredException(detail=msg)
        if not is_async_callback(callback):
            msg = f"Step-up factor {factor_name!r} must be an async callback"
            raise ImproperlyConfiguredException(detail=msg)
        validated[factor_name] = cast("StepUpFactor", callback)
    return FrozenDict(validated)


def _validate_step_up_purposes(value: object) -> FrozenDict[str, frozenset[str]]:
    if not isinstance(value, Mapping):
        msg = "MFA step_up_purposes must be a mapping of purpose names to frozensets of method names"
        raise ImproperlyConfiguredException(detail=msg)
    mapping = cast("Mapping[object, object]", value)
    if not mapping:
        return FrozenDict()
    validated: dict[str, frozenset[str]] = {}
    for purpose, methods in mapping.items():
        if not strict_text(purpose):
            msg = "Step-up purpose name must be non-blank text"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(methods, frozenset) or not all(
            strict_text(method) for method in cast("frozenset[object]", methods)
        ):
            msg = f"Step-up purpose {purpose!r} methods must be a frozenset of non-blank strings"
            raise ImproperlyConfiguredException(detail=msg)
        validated[purpose] = cast("frozenset[str]", methods)
    return FrozenDict(validated)
