"""Explicit session, token, and hybrid local-authentication profiles."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import timedelta
from hashlib import sha256
from hmac import digest as hmac_digest
from typing import TYPE_CHECKING, Any, Generic, TypeVar, cast

from litestar import Router
from litestar.connection import ASGIConnection
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._crypto import SecretKeyRing
from litestar_security._docs import LOCAL_TAG_KEYS, RouteDocs, resolve_tags
from litestar_security._store import _SecurityStore, coerce_store, resolve_security_store
from litestar_security._validation import normalize_route_prefix
from litestar_security.accounts._access_tokens import (
    DEFAULT_ACCESS_TOKEN_LIFETIME,
    DEFAULT_LOCAL_CLIENT_ID,
    LocalAccessTokenIssuer,
    LocalAccessVerifier,
    LocalBearerIdentityResolver,
    validate_access_token_lifetime,
)
from litestar_security.accounts._auth_service import LocalAuthService, LoginHook, RegisterHook, trusted_client_key
from litestar_security.accounts._login import PasswordLoginService, PasswordReauthenticationService
from litestar_security.accounts._mfa import MFAService
from litestar_security.accounts._mfa_login import MFALoginService
from litestar_security.accounts._passwords import Argon2PasswordHasher, PasswordHasher, PasswordPolicy
from litestar_security.accounts._purpose_tokens import PurposeTokenCodec
from litestar_security.accounts._rate_limits import RateLimiter, RateLimitGuard, StoreRateLimiter
from litestar_security.accounts._receipts import RefreshReceiptKey, RefreshReceiptSealer
from litestar_security.accounts._records import (
    LocalAuthMode,
    NoOpSecurityEventSink,
    RegistrationMode,
    SecurityEventSink,
)
from litestar_security.accounts._recovery import PasswordChangeService, RecoveryTokenService
from litestar_security.accounts._refresh import RefreshStore, RefreshTokenService
from litestar_security.accounts._refresh_tokens import RefreshTokenCodec
from litestar_security.accounts._registration import RegistrationService, VerificationTokenService
from litestar_security.accounts._sessions import NativeSessionAuth, SessionBindingConfig, SessionStore
from litestar_security.accounts._stores import (
    AccountStore,
    CredentialStore,
    InvitationStore,
    NotifyCallback,
    RegistrationPolicy,
    is_async_callback,
)
from litestar_security.providers.jwt import BearerSlotSelector, BearerTokenSlot, JWTValidationConfig, LocalKeyRing
from litestar_security.schema import WirePolicy

if TYPE_CHECKING:
    from litestar.openapi.spec import Tag
    from litestar.stores.registry import StoreRegistry

    from litestar_security.config import MFAConfig

__all__ = (
    "LocalAuth",
    "LocalAuthConfig",
    "LocalAuthSecrets",
    "LocalAuthService",
    "LoginHook",
    "RegisterHook",
    "trusted_client_key",
)

UserT = TypeVar("UserT")
_DISABLED_REGISTRATION = RegistrationPolicy.disabled()
_RATE_LIMIT_PEPPER_LABEL = b"litestar-security/rate-limit/pepper"
_MFA_LOGIN_PEPPER_LABEL = b"litestar-security/mfa-login-challenge/pepper"


@dataclass(frozen=True, slots=True)
class LocalAuthSecrets:
    """Explicit stable cryptographic inputs for local lifecycle routes."""

    purpose_tokens: PurposeTokenCodec = field(repr=False)
    refresh_codec: RefreshTokenCodec | None = field(default=None, repr=False)
    refresh_receipts: RefreshReceiptSealer | None = field(default=None, repr=False)
    rate_limit_pepper: bytes = field(init=False, repr=False, compare=False)
    mfa_login_pepper: bytes = field(init=False, repr=False, compare=False)

    @classmethod
    def session(cls, *, purpose_token_pepper: bytes) -> "LocalAuthSecrets":
        """Build the stable secrets required by session-only local authentication.

        Args:
            purpose_token_pepper: The pepper for verification, recovery, and
                invitation token digests. At least 32 bytes.

        Returns:
            Secrets sufficient for a session profile.
        """
        return cls(purpose_tokens=PurposeTokenCodec(purpose_token_pepper))

    @classmethod
    def tokens(
        cls,
        *,
        purpose_token_pepper: bytes,
        refresh_token_pepper: bytes,
        active_receipt_key_id: str,
        active_receipt_key: bytes,
        retained_receipt_keys: tuple[RefreshReceiptKey, ...] = (),
    ) -> "LocalAuthSecrets":
        """Build the stable secrets required by token or hybrid local authentication.

        Args:
            purpose_token_pepper: The pepper for verification, recovery, and
                invitation token digests. At least 32 bytes.
            refresh_token_pepper: The pepper for refresh-token digests. At least 32 bytes.
            active_receipt_key_id: The identifier of the key sealing new receipts.
            active_receipt_key: The key sealing new receipts.
            retained_receipt_keys: Superseded keys kept so receipts sealed before a
                rotation can still be opened.

        Returns:
            Secrets sufficient for a token or hybrid profile.
        """
        return cls(
            purpose_tokens=PurposeTokenCodec(purpose_token_pepper),
            refresh_codec=RefreshTokenCodec(refresh_token_pepper),
            refresh_receipts=RefreshReceiptSealer(
                active_key=RefreshReceiptKey(active_receipt_key_id, active_receipt_key),
                retained_keys=retained_receipt_keys,
            ),
        )

    @classmethod
    def from_keyring(cls, ring: SecretKeyRing, *, tokens: bool = False) -> "LocalAuthSecrets":
        """Derive local authentication secrets from a versioned ``SecretKeyRing``.

        Args:
            ring: The master secret key ring providing HKDF-derived keys.
            tokens: When ``True``, also derive refresh-token and receipt keys.

        Returns:
            Secrets derived with domain-separated purposes.
        """
        if not isinstance(cast("object", ring), SecretKeyRing):
            msg = "Local authentication secret ring must be a SecretKeyRing"
            raise ImproperlyConfiguredException(detail=msg)
        if cast("object", tokens).__class__ is not bool:
            msg = "Local authentication tokens flag must be boolean"
            raise ImproperlyConfiguredException(detail=msg)
        purpose_tokens = PurposeTokenCodec(ring.pepper("purpose-tokens"))
        if not tokens:
            return cls(purpose_tokens=purpose_tokens)
        receipt_keys = ring.key_versions("refresh-receipts")
        return cls(
            purpose_tokens=purpose_tokens,
            refresh_codec=RefreshTokenCodec(ring.pepper("refresh-tokens")),
            refresh_receipts=RefreshReceiptSealer(
                active_key=RefreshReceiptKey(receipt_keys[0].key_version, receipt_keys[0].key),
                retained_keys=tuple(RefreshReceiptKey(key.key_version, key.key) for key in receipt_keys[1:]),
            ),
        )

    def __post_init__(self) -> None:
        """Require exact codecs, a complete optional refresh pair, and derived peppers.

        ``rate_limit_pepper`` and ``mfa_login_pepper`` are derived via
        domain-separated HMAC from ``purpose_tokens.pepper`` so common setups do
        not need separate static peppers while keeping each derived key unusable
        for purpose-token verification.
        """
        if self.purpose_tokens.__class__ is not PurposeTokenCodec:
            msg = "Local authentication purpose tokens must be a PurposeTokenCodec"
            raise ImproperlyConfiguredException(detail=msg)
        has_refresh_codec = self.refresh_codec is not None
        has_refresh_receipts = self.refresh_receipts is not None
        if has_refresh_codec != has_refresh_receipts:
            msg = "Local authentication refresh codec and receipts must be configured together"
            raise ImproperlyConfiguredException(detail=msg)
        if has_refresh_codec and self.refresh_codec.__class__ is not RefreshTokenCodec:
            msg = "Local authentication refresh codec must be a RefreshTokenCodec"
            raise ImproperlyConfiguredException(detail=msg)
        if has_refresh_receipts and self.refresh_receipts.__class__ is not RefreshReceiptSealer:
            msg = "Local authentication refresh receipts must be a RefreshReceiptSealer"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(
            self, "rate_limit_pepper", hmac_digest(self.purpose_tokens.pepper, _RATE_LIMIT_PEPPER_LABEL, sha256)
        )
        object.__setattr__(
            self, "mfa_login_pepper", hmac_digest(self.purpose_tokens.pepper, _MFA_LOGIN_PEPPER_LABEL, sha256)
        )


@dataclass(frozen=True, slots=True)
class LocalAuthConfig(Generic[UserT]):
    """Explicit local-authentication transport and capability selection."""

    mode: LocalAuthMode
    accounts: AccountStore[UserT] | None = field(default=None, repr=False)
    secrets: LocalAuthSecrets | None = field(default=None, repr=False)
    registration: RegistrationPolicy = _DISABLED_REGISTRATION
    route_prefix: str = "/auth"
    register_routes: bool = True
    credentials: CredentialStore | None = field(default=None, repr=False)
    sessions: SessionStore[UserT] | None = field(default=None, repr=False)
    refresh_tokens: RefreshStore | None = field(default=None, repr=False)
    invitations: InvitationStore | None = field(default=None, repr=False)
    store: str | Store | _SecurityStore | None = field(default=None, repr=False)
    secret: SecretKeyRing | bytes | None = field(default=None, repr=False)
    binding: SessionBindingConfig | None = field(default=None, repr=False)
    key_ring: LocalKeyRing | None = field(default=None, repr=False)
    token_audience: str | None = None
    token_client_id: str = DEFAULT_LOCAL_CLIENT_ID
    access_token_lifetime: timedelta = DEFAULT_ACCESS_TOKEN_LIFETIME
    revoke_access_tokens: bool = True
    password_hasher: PasswordHasher = field(default_factory=Argon2PasswordHasher, repr=False, compare=False)
    password_policy: PasswordPolicy = field(default_factory=PasswordPolicy, repr=False)
    session_auth: NativeSessionAuth[UserT] | None = field(default=None, repr=False, compare=False)
    rate_limiter: RateLimiter | None = field(default=None, repr=False, compare=False)
    events: SecurityEventSink = field(default_factory=NoOpSecurityEventSink, repr=False, compare=False)
    client_key: "Callable[[ASGIConnection[Any, Any, Any, Any]], str | None]" = field(
        default=trusted_client_key, repr=False, compare=False
    )
    on_notify: NotifyCallback | None = field(default=None, repr=False, compare=False)
    on_login: LoginHook[UserT] | None = field(default=None, repr=False, compare=False)
    on_register: RegisterHook[UserT] | None = field(default=None, repr=False, compare=False)
    docs: RouteDocs = field(default_factory=RouteDocs, repr=False)
    access_token_revocation: Store | _SecurityStore | None = field(default=None, repr=False, compare=False)
    rate_limits: RateLimitGuard = field(init=False, repr=False, compare=False)
    password_login: PasswordLoginService[UserT] = field(init=False, repr=False, compare=False)
    access_token_issuer: LocalAccessTokenIssuer[UserT] | None = field(
        init=False, default=None, repr=False, compare=False
    )
    bearer_slot: BearerTokenSlot | None = field(init=False, default=None, repr=False, compare=False)
    bearer_resolver: LocalBearerIdentityResolver[UserT] | None = field(
        init=False, default=None, repr=False, compare=False
    )
    local_auth_service: LocalAuthService[UserT] = field(init=False, repr=False, compare=False)
    mfa_login: "MFALoginService | None" = field(init=False, default=None, repr=False, compare=False)
    _store: _SecurityStore | None = field(init=False, default=None, repr=False, compare=False)
    _revocation_store: _SecurityStore | None = field(init=False, default=None, repr=False, compare=False)
    _default_rate_limiter: bool = field(init=False, default=False, repr=False, compare=False)
    _bound: bool = field(init=False, default=False, repr=False, compare=False)
    _mfa_login_config: object | None = field(init=False, default=None, repr=False, compare=False)
    _route_handlers: "dict[tuple[WirePolicy, str], tuple[Router, ...]]" = field(
        init=False, default_factory=dict[tuple[WirePolicy, str], "tuple[Router, ...]"], repr=False, compare=False
    )

    def __post_init__(self) -> None:
        """Validate transport-specific values, derive secrets, and assemble bound services."""
        self._validate_static_options()
        ring = self._resolve_secret_ring()
        self._resolve_crypto(ring)
        self._validate_mode_options()
        self._validate_and_resolve_stores()
        self._configure_rate_limit_ports()
        if not self._has_complete_runtime():
            object.__setattr__(self, "_bound", False)
            return
        object.__setattr__(self, "_bound", True)
        secrets = cast("LocalAuthSecrets", self.secrets)
        accounts = cast("AccountStore[UserT]", self.accounts)
        credentials = cast("CredentialStore", self.credentials)
        object.__setattr__(
            self,
            "rate_limits",
            RateLimitGuard(
                limiter=cast("RateLimiter", self.rate_limiter), pepper=secrets.rate_limit_pepper, events=self.events
            ),
        )
        object.__setattr__(
            self,
            "password_login",
            PasswordLoginService(
                accounts=accounts,
                credentials=credentials,
                hasher=self.password_hasher,
                rate_limits=self.rate_limits,
                events=self.events,
            ),
        )
        self._configure_session_auth()
        self._configure_token_auth()
        self._configure_services()

    def _validate_static_options(self) -> None:
        if self.mode.__class__ is not LocalAuthMode:
            msg = "Local authentication mode must be a LocalAuthMode"
            raise ImproperlyConfiguredException(detail=msg)
        if self.registration.__class__ is not RegistrationPolicy:
            msg = "Local authentication registration must be a RegistrationPolicy"
            raise ImproperlyConfiguredException(detail=msg)
        if self.docs.__class__ is not RouteDocs:
            msg = "Local authentication documentation metadata must be RouteDocs"
            raise ImproperlyConfiguredException(detail=msg)
        if cast("object", self.register_routes).__class__ is not bool:
            msg = "Local authentication route registration must be boolean"
            raise ImproperlyConfiguredException(detail=msg)
        if cast("object", self.revoke_access_tokens).__class__ is not bool:
            msg = "Local authentication revoke_access_tokens must be boolean"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "password_hasher"), PasswordHasher):
            msg = "Local authentication password_hasher must implement PasswordHasher"
            raise ImproperlyConfiguredException(detail=msg)
        if self.password_policy.__class__ is not PasswordPolicy:
            msg = "Local authentication password policy must be PasswordPolicy"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(
            self, "route_prefix", normalize_route_prefix(self.route_prefix, label="Local authentication route prefix")
        )
        for callback, name in (
            (object.__getattribute__(self, "on_notify"), "on_notify"),
            (object.__getattribute__(self, "on_login"), "on_login"),
            (object.__getattribute__(self, "on_register"), "on_register"),
        ):
            if callback is not None and not is_async_callback(callback):
                msg = f"Local authentication {name} must be an async callback"
                raise ImproperlyConfiguredException(detail=msg)

    def _resolve_secret_ring(self) -> SecretKeyRing | None:
        secret_value: object = object.__getattribute__(self, "secret")
        if secret_value is None:
            return None
        if isinstance(secret_value, SecretKeyRing):
            return secret_value
        if isinstance(secret_value, bytes) and secret_value.__class__ is bytes:
            return SecretKeyRing.from_secret(secret_value)
        msg = "Local authentication secret must be a SecretKeyRing or at least 32 bytes"
        raise ImproperlyConfiguredException(detail=msg)

    def _resolve_crypto(self, ring: SecretKeyRing | None) -> None:
        secrets_value: object = object.__getattribute__(self, "secrets")
        if secrets_value is not None:
            if secrets_value.__class__ is not LocalAuthSecrets:
                msg = "Local authentication secrets must be LocalAuthSecrets"
                raise ImproperlyConfiguredException(detail=msg)
        elif ring is not None:
            uses_tokens = self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}
            object.__setattr__(self, "secrets", LocalAuthSecrets.from_keyring(ring, tokens=uses_tokens))
        self._resolve_binding(ring)
        self._validate_secrets_for_mode()

    def _resolve_binding(self, ring: SecretKeyRing | None) -> None:
        binding_value: object = object.__getattribute__(self, "binding")
        if binding_value is not None:
            if not isinstance(binding_value, SessionBindingConfig):
                msg = "Session local authentication requires explicit binding configuration"
                raise ImproperlyConfiguredException(detail=msg)
            return
        if self.mode not in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID}:
            return
        if ring is not None:
            object.__setattr__(self, "binding", SessionBindingConfig(pepper=ring.pepper("session-binding")))
        elif self.secrets is not None:
            msg = "Session local authentication requires explicit binding configuration"
            raise ImproperlyConfiguredException(detail=msg)

    def _validate_secrets_for_mode(self) -> None:
        secrets = self.secrets
        if secrets is None:
            return
        if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}:
            if secrets.refresh_codec is None or secrets.refresh_receipts is None:
                msg = "Token local authentication requires explicit refresh codec and receipt keys"
                raise ImproperlyConfiguredException(detail=msg)
        elif secrets.refresh_codec is not None or secrets.refresh_receipts is not None:
            msg = "Session-only local authentication cannot configure refresh-token secrets"
            raise ImproperlyConfiguredException(detail=msg)

    def _validate_mode_options(self) -> None:
        if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}:
            audience = self.token_audience.strip() if isinstance(self.token_audience, str) else ""
            if not isinstance(self.key_ring, LocalKeyRing) or not audience:
                msg = "Token local authentication requires an explicit key ring and audience"
                raise ImproperlyConfiguredException(detail=msg)
            client_id_value: object = object.__getattribute__(self, "token_client_id")
            client_id = client_id_value.strip() if isinstance(client_id_value, str) else ""
            if not client_id:
                msg = "Token local authentication client id must be non-empty text"
                raise ImproperlyConfiguredException(detail=msg)
            validate_access_token_lifetime(self.access_token_lifetime)
            object.__setattr__(self, "token_audience", audience)
            object.__setattr__(self, "token_client_id", client_id)
        else:
            if self.access_token_revocation is not None:
                msg = "Session-only local authentication cannot configure access-token revocation"
                raise ImproperlyConfiguredException(detail=msg)
            if self.refresh_tokens is not None:
                msg = "Session-only local authentication cannot configure refresh tokens"
                raise ImproperlyConfiguredException(detail=msg)
        if self.mode is LocalAuthMode.TOKENS:
            if self.session_auth is not None:
                msg = "Token-only local authentication cannot configure native session authentication"
                raise ImproperlyConfiguredException(detail=msg)
            if self.sessions is not None:
                msg = "Token-only local authentication cannot configure sessions"
                raise ImproperlyConfiguredException(detail=msg)

    def _validate_and_resolve_stores(self) -> None:
        accounts: object = object.__getattribute__(self, "accounts")
        if accounts is not None and not isinstance(accounts, AccountStore):
            msg = "Local authentication accounts must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)
        if accounts is not None:
            raw_accounts: object = cast("object", accounts)
            if self.credentials is None and isinstance(raw_accounts, CredentialStore):
                object.__setattr__(self, "credentials", raw_accounts)
            if (
                self.sessions is None
                and self.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID}
                and isinstance(raw_accounts, SessionStore)
            ):
                object.__setattr__(self, "sessions", raw_accounts)
            if (
                self.refresh_tokens is None
                and self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}
                and isinstance(raw_accounts, RefreshStore)
            ):
                object.__setattr__(self, "refresh_tokens", raw_accounts)
            if (
                self.invitations is None
                and self.registration.mode is RegistrationMode.INVITE_ONLY
                and isinstance(raw_accounts, InvitationStore)
            ):
                object.__setattr__(self, "invitations", raw_accounts)
        checks: tuple[tuple[object, type[Any], str], ...] = (
            (cast("object", self.credentials), CredentialStore, "credentials must implement CredentialStore"),
            (cast("object", self.sessions), SessionStore, "sessions must implement SessionStore"),
            (cast("object", self.refresh_tokens), RefreshStore, "refresh_tokens must implement RefreshStore"),
            (cast("object", self.invitations), InvitationStore, "invitations must implement InvitationStore"),
        )
        for value, protocol, label in checks:
            if value is not None and not isinstance(value, protocol):
                msg = f"Local authentication {label}"
                raise ImproperlyConfiguredException(detail=msg)
        store_value: object = object.__getattribute__(self, "store")
        revocation_value: object = object.__getattribute__(self, "access_token_revocation")
        self._resolve_short_lived_stores(store_value, revocation_value)

    def _resolve_short_lived_stores(self, store_value: object, revocation_value: object) -> None:
        if store_value is not None:
            object.__setattr__(
                self, "_store", resolve_security_store(cast("str | Store | _SecurityStore", store_value))
            )
        if revocation_value is not None:
            object.__setattr__(
                self,
                "_revocation_store",
                coerce_store(
                    cast("Store | _SecurityStore", revocation_value), label="Local access-token revocation store"
                ),
            )

    def _missing_runtime_fields(self) -> tuple[str, ...]:
        missing: list[str] = []
        if self.accounts is None:
            missing.append("accounts")
        if self.credentials is None:
            missing.append("credentials")
        if self.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID} and self.sessions is None:
            missing.append("sessions")
        if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID} and self.refresh_tokens is None:
            missing.append("refresh_tokens")
        if self.registration.mode is RegistrationMode.INVITE_ONLY and self.invitations is None:
            missing.append("invitations")
        if self._store is None:
            missing.append("store")
        if self.secrets is None:
            missing.append("secrets")
        if self.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID} and self.binding is None:
            missing.append("binding")
        return tuple(missing)

    def _has_complete_runtime(self) -> bool:
        return not self._missing_runtime_fields()

    def bind_runtime(
        self,
        *,
        accounts: AccountStore[UserT] | None = None,
        credentials: CredentialStore | None = None,
        sessions: SessionStore[UserT] | None = None,
        refresh_tokens: RefreshStore | None = None,
        invitations: InvitationStore | None = None,
        store: str | Store | _SecurityStore | None = None,
        secret: SecretKeyRing | bytes | None = None,
    ) -> "LocalAuthConfig[UserT]":
        """Return a fully bound copy using supplied runtime stores and secrets for unset fields.

        Args:
            accounts: Shared account store when not set on this profile.
            credentials: Shared credential store when not set on this profile.
            sessions: Shared session store when not set on this profile.
            refresh_tokens: Shared refresh store when not set on this profile.
            invitations: Shared invitation store when not set on this profile.
            store: Shared Litestar store, store registry name, or internal
                security store when not set on this profile.
            secret: Shared ``SecretKeyRing`` or raw master secret when not set on this profile.

        Returns:
            A bound :class:`LocalAuthConfig` instance ready for plugin startup.

        Raises:
            ImproperlyConfiguredException: If routes or MFA login are already bound,
                or required runtime stores or secrets remain missing.
        """
        if self._route_handlers or self._mfa_login_config is not None:
            msg = "Local authentication runtime must bind before routes or MFA login are configured"
            raise ImproperlyConfiguredException(detail=msg)
        bound = LocalAuthConfig(
            mode=self.mode,
            accounts=self.accounts if self.accounts is not None else accounts,
            secrets=self.secrets,
            registration=self.registration,
            route_prefix=self.route_prefix,
            register_routes=self.register_routes,
            credentials=self.credentials if self.credentials is not None else credentials,
            sessions=(
                self.sessions
                if self.sessions is not None
                else (sessions if self.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID} else None)
            ),
            refresh_tokens=(
                self.refresh_tokens
                if self.refresh_tokens is not None
                else (refresh_tokens if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID} else None)
            ),
            invitations=self.invitations if self.invitations is not None else invitations,
            store=self.store if self.store is not None else store,
            secret=self.secret if self.secret is not None else secret,
            binding=self.binding,
            key_ring=self.key_ring,
            token_audience=self.token_audience,
            token_client_id=self.token_client_id,
            access_token_lifetime=self.access_token_lifetime,
            revoke_access_tokens=self.revoke_access_tokens,
            password_hasher=self.password_hasher,
            password_policy=self.password_policy,
            session_auth=self.session_auth,
            rate_limiter=None if self._default_rate_limiter else self.rate_limiter,
            events=self.events,
            client_key=self.client_key,
            on_notify=self.on_notify,
            on_login=self.on_login,
            on_register=self.on_register,
            docs=self.docs,
            access_token_revocation=self.access_token_revocation,
        )
        missing = bound._missing_runtime_fields()
        if missing:
            msg = f"Local authentication runtime is missing required bindings: {', '.join(missing)}"
            raise ImproperlyConfiguredException(detail=msg)
        return bound

    def _configure_session_auth(self) -> None:
        if self.mode not in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID}:
            return
        binding = cast("SessionBindingConfig", self.binding)
        accounts = cast("AccountStore[UserT]", self.accounts)
        sessions = cast("SessionStore[UserT]", self.sessions)
        session_auth = self.session_auth
        if session_auth is None:
            object.__setattr__(
                self, "session_auth", NativeSessionAuth[UserT](accounts=accounts, sessions=sessions, binding=binding)
            )
        elif (
            id(session_auth.accounts) != id(accounts)
            or id(session_auth.sessions) != id(sessions)
            or session_auth.binding is not binding
        ):
            msg = "Custom native session authentication must share the configured accounts and binding"
            raise ImproperlyConfiguredException(detail=msg)

    def _configure_rate_limit_ports(self) -> None:
        """Validate audit/client-key ports and attach ``StoreRateLimiter`` by default."""
        if not isinstance(object.__getattribute__(self, "events"), SecurityEventSink):
            msg = "Local authentication events must implement SecurityEventSink"
            raise ImproperlyConfiguredException(detail=msg)
        if not callable(object.__getattribute__(self, "client_key")):
            msg = "Local authentication client key extractor must be callable"
            raise ImproperlyConfiguredException(detail=msg)
        limiter_value: object = object.__getattribute__(self, "rate_limiter")
        if limiter_value is None:
            object.__setattr__(self, "_default_rate_limiter", True)
            limiter_value = StoreRateLimiter(store=self._store) if self._store is not None else StoreRateLimiter()
        elif not isinstance(limiter_value, RateLimiter):
            msg = "Local authentication rate limiter must implement RateLimiter"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(self, "rate_limiter", limiter_value)

    def bind_rate_limit_store(self, stores: "StoreRegistry") -> None:
        """Resolve the bundled limiter's store from the application registry.

        Called once during startup. A limiter the application supplied owns its own
        backend and is left alone.

        Args:
            stores: The application store registry. An unregistered limiter store
                name yields Litestar's in-memory default.
        """
        limiter = self.rate_limiter
        if not isinstance(limiter, StoreRateLimiter):
            return
        if limiter.store is None:
            limiter.bind(stores.get(limiter.store_name))
        elif isinstance(limiter.store, _SecurityStore) and not limiter.store.is_bound:
            limiter.store.bind(stores.get(limiter.store.store_name))

    def bind_mfa_login(self, mfa: "MFAConfig") -> None:
        """Bind one opt-in MFA-login challenge service before route generation.

        Args:
            mfa: The MFA configuration providing the MFA service.

        Raises:
            ImproperlyConfiguredException: If unbound, late, conflicting, or incomplete.
        """
        if not self._bound:
            msg = "Local authentication runtime must be bound before binding MFA login"
            raise ImproperlyConfiguredException(detail=msg)
        if mfa.require_at_login is not True and mfa.require_at_login != "enrolled":
            msg = "MFA login binding requires an MFAConfig with require_at_login enabled"
            raise ImproperlyConfiguredException(detail=msg)
        current = self.mfa_login
        if current is not None:
            if self._mfa_login_config is mfa:
                return
            msg = "Local authentication MFA login is already bound to a different MFA configuration"
            raise ImproperlyConfiguredException(detail=msg)
        if self._route_handlers:
            msg = "Local authentication MFA login must bind before route handlers are cached"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(mfa.mfa_service, MFAService):
            msg = "MFA login binding requires a configured MFAService"
            raise ImproperlyConfiguredException(detail=msg)
        secrets = cast("LocalAuthSecrets", self.secrets)
        store = cast("_SecurityStore", self._store)
        credentials = cast("CredentialStore", self.credentials)
        service = MFALoginService(
            store=store, mfa=mfa.mfa_service, pepper=secrets.mfa_login_pepper, credentials=credentials
        )
        object.__setattr__(self, "mfa_login", service)
        object.__setattr__(self, "_mfa_login_config", mfa)
        object.__setattr__(
            self,
            "local_auth_service",
            replace(self.local_auth_service, mfa_login=service, mfa_require_at_login=mfa.require_at_login),
        )

    def _configure_token_auth(self) -> None:
        if self.mode not in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}:
            return
        accounts = cast("AccountStore[UserT]", self.accounts)
        store = cast("_SecurityStore", self._store)
        key_ring = cast("LocalKeyRing", self.key_ring)
        audience = cast("str", self.token_audience)
        validation = JWTValidationConfig(
            issuer=key_ring.issuer,
            audiences=frozenset({audience}),
            algorithms=frozenset(key.algorithm for key in key_ring.all_verification_keys),
            required_claims=frozenset({"se"}),
            maximum_lifetime=self.access_token_lifetime,
        )
        verifier = LocalAccessVerifier(
            config=validation, verifier=key_ring.build_verifier(validation, mechanism_name="bearer", slot_name="local")
        )
        revocation = (
            self._revocation_store
            if self._revocation_store is not None
            else (store if self.revoke_access_tokens else None)
        )
        bearer_resolver = LocalBearerIdentityResolver(accounts=accounts, revocation=revocation)
        object.__setattr__(
            self,
            "access_token_issuer",
            LocalAccessTokenIssuer(
                signer=key_ring.build_signer(),
                issuer=key_ring.issuer,
                audience=audience,
                client_id=self.token_client_id,
                lifetime=self.access_token_lifetime,
            ),
        )
        object.__setattr__(self, "bearer_resolver", bearer_resolver)
        object.__setattr__(
            self,
            "bearer_slot",
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({key_ring.issuer}), audiences=frozenset({audience})),
                verifier=verifier,
                resolver=bearer_resolver,
            ),
        )

    def _configure_services(self) -> None:
        accounts = cast("AccountStore[UserT]", self.accounts)
        credentials = cast("CredentialStore", self.credentials)
        store = cast("_SecurityStore", self._store)
        secrets = cast("LocalAuthSecrets", self.secrets)
        sessions = self.sessions if self.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID} else None
        refresh_store = self.refresh_tokens if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID} else None
        password_reauthentication = PasswordReauthenticationService(
            accounts=accounts, credentials=credentials, hasher=self.password_hasher, events=self.events
        )
        password_change = PasswordChangeService(
            accounts=accounts,
            credentials=credentials,
            hasher=self.password_hasher,
            sessions=sessions,
            refresh_tokens=refresh_store,
            password_policy=self.password_policy,
        )
        verification = VerificationTokenService(
            accounts=accounts,
            store=store,
            tokens=secrets.purpose_tokens,
            on_notify=self.on_notify,
            rate_limits=self.rate_limits,
        )
        recovery = RecoveryTokenService(
            accounts=accounts,
            credentials=credentials,
            store=store,
            tokens=secrets.purpose_tokens,
            hasher=self.password_hasher,
            on_notify=self.on_notify,
            sessions=sessions,
            refresh_tokens=refresh_store,
            rate_limits=self.rate_limits,
            password_policy=self.password_policy,
        )
        effective_registration_policy = (
            self.registration.password_policy if self.registration.password_policy is not None else self.password_policy
        )
        registration = (
            RegistrationService(
                accounts=accounts,
                credentials=credentials,
                store=store,
                tokens=secrets.purpose_tokens,
                hasher=self.password_hasher,
                registration=self.registration,
                invitations=self.invitations,
                on_notify=self.on_notify,
                password_policy=effective_registration_policy,
                rate_limits=self.rate_limits,
            )
            if self.registration.mode is not RegistrationMode.DISABLED
            else None
        )
        refresh_tokens = None
        if self.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}:
            access_token_issuer = self.access_token_issuer
            refresh_codec = secrets.refresh_codec
            refresh_receipts = secrets.refresh_receipts
            if (
                access_token_issuer is None
                or refresh_store is None
                or refresh_codec is None
                or refresh_receipts is None
            ):  # pragma: no cover - mode invariants
                msg = "Token local authentication services are incomplete"
                raise ImproperlyConfiguredException(detail=msg)
            refresh_tokens = RefreshTokenService(
                accounts=accounts,
                store=refresh_store,
                codec=refresh_codec,
                receipts=refresh_receipts,
                access_tokens=access_token_issuer,
                rate_limits=self.rate_limits,
            )
        object.__setattr__(
            self,
            "local_auth_service",
            LocalAuthService(
                accounts=accounts,
                credentials=credentials,
                password_login=self.password_login,
                password_reauthentication=password_reauthentication,
                password_change=password_change,
                verification=verification,
                recovery=recovery,
                registration=registration,
                session_auth=self.session_auth,
                refresh_tokens=refresh_tokens,
                rate_limits=self.rate_limits,
                client_key=self.client_key,
                on_login=self.on_login,
                on_register=self.on_register,
            ),
        )

    def build_route_handlers(
        self, *, wire: "WirePolicy | None" = None, dependency_scope: str = "app"
    ) -> tuple[Router, ...]:
        """Build and cache the standard end-user route tree.

        One router is cached per wire policy and dependency scope rather than
        one overall, so a router stays a pure function of the configuration
        that caches it. Two applications sharing this configuration with
        different casing each get their own, and neither finds the other's
        already built.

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
        if not self._bound:
            msg = "Local authentication runtime must be bound before building routes"
            raise ImproperlyConfiguredException(detail=msg)
        policy = WirePolicy() if wire is None else wire
        cache_key = (policy, dependency_scope)
        cached = self._route_handlers.get(cache_key)
        if cached is None:
            from litestar_security.accounts.controllers import build_local_auth_routes  # noqa: PLC0415

            cached = self._route_handlers[cache_key] = (
                build_local_auth_routes(self, policy, dependency_scope=dependency_scope),
            )
        return cached

    def openapi_tags(self) -> "tuple[Tag, ...]":
        """Return the documented tag groups the generated routes are filed under.

        Returns:
            The effective tags after this profile's documentation metadata is
            applied, or an empty tuple when no routes are generated.
        """
        if not self.register_routes:
            return ()
        return resolve_tags(LOCAL_TAG_KEYS, self.docs)


class LocalAuth:
    """Construct explicit session, token, or hybrid local-auth profiles."""

    @classmethod
    def session(
        cls,
        *,
        accounts: AccountStore[UserT] | None = None,
        credentials: CredentialStore | None = None,
        sessions: SessionStore[UserT] | None = None,
        invitations: InvitationStore | None = None,
        store: str | Store | _SecurityStore | None = None,
        secret: SecretKeyRing | bytes | None = None,
        secrets: LocalAuthSecrets | None = None,
        binding: SessionBindingConfig | None = None,
        session_auth: NativeSessionAuth[UserT] | None = None,
        password_hasher: PasswordHasher | None = None,
        password_policy: PasswordPolicy | None = None,
        registration: RegistrationPolicy = _DISABLED_REGISTRATION,
        route_prefix: str = "/auth",
        register_routes: bool = True,
        docs: RouteDocs | None = None,
        rate_limiter: RateLimiter | None = None,
        events: SecurityEventSink | None = None,
        client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] = trusted_client_key,
        on_notify: NotifyCallback | None = None,
        on_login: LoginHook[UserT] | None = None,
        on_register: RegisterHook[UserT] | None = None,
    ) -> "LocalAuthConfig[UserT]":
        """Select native-session local authentication.

        Stores and secrets may be omitted here when shared via ``SecurityConfig``
        and supplied later through :meth:`LocalAuthConfig.bind_runtime`.
        """
        return LocalAuthConfig(
            mode=LocalAuthMode.SESSION,
            accounts=accounts,
            credentials=credentials,
            sessions=sessions,
            invitations=invitations,
            store=store,
            secret=secret,
            secrets=secrets,
            binding=binding,
            session_auth=session_auth,
            password_hasher=Argon2PasswordHasher() if password_hasher is None else password_hasher,
            password_policy=PasswordPolicy() if password_policy is None else password_policy,
            registration=registration,
            route_prefix=route_prefix,
            register_routes=register_routes,
            docs=RouteDocs() if docs is None else docs,
            rate_limiter=rate_limiter,
            events=NoOpSecurityEventSink() if events is None else events,
            client_key=client_key,
            on_notify=on_notify,
            on_login=on_login,
            on_register=on_register,
        )

    @classmethod
    def tokens(
        cls,
        *,
        accounts: AccountStore[UserT] | None = None,
        credentials: CredentialStore | None = None,
        refresh_tokens: RefreshStore | None = None,
        invitations: InvitationStore | None = None,
        store: str | Store | _SecurityStore | None = None,
        secret: SecretKeyRing | bytes | None = None,
        secrets: LocalAuthSecrets | None = None,
        key_ring: LocalKeyRing | None = None,
        token_audience: str | None = None,
        token_client_id: str = DEFAULT_LOCAL_CLIENT_ID,
        access_token_lifetime: timedelta = DEFAULT_ACCESS_TOKEN_LIFETIME,
        revoke_access_tokens: bool = True,
        access_token_revocation: Store | _SecurityStore | None = None,
        password_hasher: PasswordHasher | None = None,
        password_policy: PasswordPolicy | None = None,
        registration: RegistrationPolicy = _DISABLED_REGISTRATION,
        route_prefix: str = "/auth",
        register_routes: bool = True,
        docs: RouteDocs | None = None,
        rate_limiter: RateLimiter | None = None,
        events: SecurityEventSink | None = None,
        client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] = trusted_client_key,
        on_notify: NotifyCallback | None = None,
        on_login: LoginHook[UserT] | None = None,
        on_register: RegisterHook[UserT] | None = None,
    ) -> "LocalAuthConfig[UserT]":
        """Select bearer access/refresh-token local authentication.

        Stores and secrets may be omitted here when shared via ``SecurityConfig``
        and supplied later through :meth:`LocalAuthConfig.bind_runtime`.
        """
        default_hasher = (
            Argon2PasswordHasher(worker_limits=key_ring.worker_limits)
            if password_hasher is None and isinstance(key_ring, LocalKeyRing)
            else (Argon2PasswordHasher() if password_hasher is None else password_hasher)
        )
        return LocalAuthConfig(
            mode=LocalAuthMode.TOKENS,
            accounts=accounts,
            credentials=credentials,
            refresh_tokens=refresh_tokens,
            invitations=invitations,
            store=store,
            secret=secret,
            secrets=secrets,
            key_ring=key_ring,
            token_audience=token_audience,
            token_client_id=token_client_id,
            access_token_lifetime=access_token_lifetime,
            revoke_access_tokens=revoke_access_tokens,
            access_token_revocation=access_token_revocation,
            password_hasher=default_hasher,
            password_policy=PasswordPolicy() if password_policy is None else password_policy,
            registration=registration,
            route_prefix=route_prefix,
            register_routes=register_routes,
            docs=RouteDocs() if docs is None else docs,
            rate_limiter=rate_limiter,
            events=NoOpSecurityEventSink() if events is None else events,
            client_key=client_key,
            on_notify=on_notify,
            on_login=on_login,
            on_register=on_register,
        )

    @classmethod
    def hybrid(
        cls,
        *,
        accounts: AccountStore[UserT] | None = None,
        credentials: CredentialStore | None = None,
        sessions: SessionStore[UserT] | None = None,
        refresh_tokens: RefreshStore | None = None,
        invitations: InvitationStore | None = None,
        store: str | Store | _SecurityStore | None = None,
        secret: SecretKeyRing | bytes | None = None,
        secrets: LocalAuthSecrets | None = None,
        binding: SessionBindingConfig | None = None,
        key_ring: LocalKeyRing | None = None,
        token_audience: str | None = None,
        token_client_id: str = DEFAULT_LOCAL_CLIENT_ID,
        access_token_lifetime: timedelta = DEFAULT_ACCESS_TOKEN_LIFETIME,
        revoke_access_tokens: bool = True,
        access_token_revocation: Store | _SecurityStore | None = None,
        session_auth: NativeSessionAuth[UserT] | None = None,
        password_hasher: PasswordHasher | None = None,
        password_policy: PasswordPolicy | None = None,
        registration: RegistrationPolicy = _DISABLED_REGISTRATION,
        route_prefix: str = "/auth",
        register_routes: bool = True,
        docs: RouteDocs | None = None,
        rate_limiter: RateLimiter | None = None,
        events: SecurityEventSink | None = None,
        client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] = trusted_client_key,
        on_notify: NotifyCallback | None = None,
        on_login: LoginHook[UserT] | None = None,
        on_register: RegisterHook[UserT] | None = None,
    ) -> "LocalAuthConfig[UserT]":
        """Select distinct native-session and bearer-token local transports.

        Stores and secrets may be omitted here when shared via ``SecurityConfig``
        and supplied later through :meth:`LocalAuthConfig.bind_runtime`.
        """
        default_hasher = (
            Argon2PasswordHasher(worker_limits=key_ring.worker_limits)
            if password_hasher is None and isinstance(key_ring, LocalKeyRing)
            else (Argon2PasswordHasher() if password_hasher is None else password_hasher)
        )
        return LocalAuthConfig(
            mode=LocalAuthMode.HYBRID,
            accounts=accounts,
            credentials=credentials,
            sessions=sessions,
            refresh_tokens=refresh_tokens,
            invitations=invitations,
            store=store,
            secret=secret,
            secrets=secrets,
            binding=binding,
            key_ring=key_ring,
            token_audience=token_audience,
            token_client_id=token_client_id,
            access_token_lifetime=access_token_lifetime,
            revoke_access_tokens=revoke_access_tokens,
            access_token_revocation=access_token_revocation,
            session_auth=session_auth,
            password_hasher=default_hasher,
            password_policy=PasswordPolicy() if password_policy is None else password_policy,
            registration=registration,
            route_prefix=route_prefix,
            register_routes=register_routes,
            docs=RouteDocs() if docs is None else docs,
            rate_limiter=rate_limiter,
            events=NoOpSecurityEventSink() if events is None else events,
            client_key=client_key,
            on_notify=on_notify,
            on_login=on_login,
            on_register=on_register,
        )
