"""Sign in with Apple OAuth provider, ES256 client-secret signer, native exchange, and webhook verifier."""

import json
from base64 import urlsafe_b64encode
from collections.abc import Callable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import partial
from hashlib import sha256
from hmac import compare_digest
from inspect import iscoroutinefunction
from typing import ClassVar, NoReturn, cast

import httpx2
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.exceptions import PyJWTError
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._internal import FrozenDict
from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.config import WorkerLimits
from litestar_security.providers._internal import (
    AddressResolver,
    JSONValue,
    raise_config,
    reject_non_finite,
    unique_object,
    validate_depth,
)
from litestar_security.providers.jwks import JWKSProvider, JWKSSource
from litestar_security.providers.jwt import (
    JWTClaims,
    JWTValidationConfig,
    JWTVerifier,
    VerificationKey,
    parse_unverified_jwt_route,
)
from litestar_security.providers.jwt._claims import normalize_audiences, normalize_claims
from litestar_security.providers.jwt._internal import is_strict_identifier
from litestar_security.providers.jwt._keys import prepared_verification_key
from litestar_security.providers.jwt._verification import verify_signature
from litestar_security.providers.jwt._workers import run_worker
from litestar_security.providers.oauth._provider import (
    OAuthClientAuth,
    OAuthClientSecretFactory,
    OAuthEndpointConfig,
    OAuthHTTPPolicy,
    OAuthProviderClient,
    OAuthProviderError,
    OAuthResponseMode,
    ProviderIdentity,
    ProviderTokenSet,
)
from litestar_security.providers.oauth._transactions import (
    OAuthTransaction,
    OAuthTransactionStart,
    SecretStr,
    aware_utc,
)
from litestar_security.schema import WireStruct
from litestar_security.workers import NoOpSecurityMetrics

__all__ = (
    "APPLE_AUTHORIZATION_ENDPOINT",
    "APPLE_DEFAULT_SCOPES",
    "APPLE_ISSUER",
    "APPLE_JWKS_URI",
    "APPLE_PRIVATE_RELAY_DOMAIN",
    "APPLE_REVOCATION_ENDPOINT",
    "APPLE_TOKEN_ENDPOINT",
    "AppleClientSecretSigner",
    "AppleNativeExchange",
    "AppleNativeExchangeOutcome",
    "AppleNativeUser",
    "AppleOAuthProvider",
    "AppleServerNotification",
    "AppleServerNotificationEventType",
    "AppleServerNotificationPayload",
    "AppleServerNotificationVerifier",
    "AppleUserName",
    "AppleUserProfile",
    "apple_jwks_source",
    "is_private_relay_email",
    "parse_apple_user",
)

APPLE_ISSUER = "https://appleid.apple.com"
APPLE_AUTHORIZATION_ENDPOINT = "https://appleid.apple.com/auth/authorize"
APPLE_TOKEN_ENDPOINT = "https://appleid.apple.com/auth/token"  # noqa: S105 - public OAuth endpoint URL
APPLE_REVOCATION_ENDPOINT = "https://appleid.apple.com/auth/revoke"
APPLE_JWKS_URI = "https://appleid.apple.com/auth/keys"
APPLE_PRIVATE_RELAY_DOMAIN = "privaterelay.appleid.com"
APPLE_DEFAULT_SCOPES: frozenset[str] = frozenset({"name", "email"})

_APPLE_ALLOWED_SCOPES = frozenset({"openid", "name", "email"})
_APPLE_FORM_POST_SCOPES = frozenset({"name", "email"})
_APPLE_SIGNING_ALGORITHM = "RS256"
_APPLE_CLIENT_SECRET_ALGORITHM = "ES256"  # noqa: S105 - standard JWS algorithm name
_MAXIMUM_CLIENT_SECRET_LIFETIME = timedelta(days=180)
_DEFAULT_CLIENT_SECRET_LIFETIME = timedelta(minutes=5)
_DEFAULT_ID_TOKEN_LIFETIME = timedelta(hours=24)
_DEFAULT_CLOCK_SKEW = timedelta(seconds=30)
_DEFAULT_NOTIFICATION_MAX_AGE = timedelta(hours=24)
_MAXIMUM_TOKEN_BYTES = 16_384
_MAXIMUM_USER_JSON_BYTES = 4_096
_MAXIMUM_USER_JSON_DEPTH = 4
_MAXIMUM_EVENT_JSON_BYTES = 8_192
_MAXIMUM_EVENT_JSON_DEPTH = 4
_MAXIMUM_NAME_LENGTH = 256
_MAXIMUM_EMAIL_LENGTH = 320
_MAXIMUM_TIMESTAMP = 253_402_300_799
_MILLISECOND_TIMESTAMP_FLOOR = 1_000_000_000_000
_MAXIMUM_MILLISECOND_TIMESTAMP = _MAXIMUM_TIMESTAMP * 1_000
_REAL_USER_STATUSES = frozenset({0, 1, 2})
_FORBIDDEN_JOSE_HEADERS = frozenset({"b64", "crit", "jku", "jwk", "x5c", "x5t", "x5t#S256", "x5u"})
_ASCII_CONTROL_LIMIT = 32
_ASCII_DELETE = 127
_INVALID = InvalidCredentials()


def apple_jwks_source() -> JWKSSource:
    """Return the pinned Apple Sign-In JWKS source for ``CachedJWKSProvider``.

    Returns:
        A :class:`~litestar_security.providers.jwks.JWKSSource` pinned to
        ``https://appleid.apple.com``, ``https://appleid.apple.com/auth/keys``,
        and ``RS256``.
    """
    return JWKSSource(issuer=APPLE_ISSUER, jwks_uri=APPLE_JWKS_URI, algorithms=frozenset({_APPLE_SIGNING_ALGORITHM}))


def is_private_relay_email(email: str | None) -> bool:
    """Return whether an email address belongs to Apple's Private Relay domain.

    Args:
        email: Optional email address string.

    Returns:
        ``True`` when ``email`` is a single-``@`` address whose domain matches
        ``privaterelay.appleid.com`` case-insensitively.
    """
    if email is None or email.__class__ is not str or not email or any(ch.isspace() for ch in email):
        return False
    local, separator, domain = email.partition("@")
    if not separator or not local or "@" in domain:
        return False
    return domain.casefold() == APPLE_PRIVATE_RELAY_DOMAIN


@dataclass(frozen=True, slots=True)
class AppleClientSecretSigner:
    """Mint short-lived ``ES256`` client-secret JWTs from an Apple ``.p8`` key."""

    team_id: str
    key_id: str
    client_id: str
    private_key: bytes | str = field(repr=False)
    lifetime: timedelta = _DEFAULT_CLIENT_SECRET_LIFETIME
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc), repr=False, compare=False)
    _prepared_key: ec.EllipticCurvePrivateKey = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate Apple identifiers, bounded lifetime, and P-256 ``.p8`` private key."""
        if (
            not _strict_identifier_text(self.team_id)
            or not _strict_identifier_text(self.key_id)
            or not _strict_identifier_text(self.client_id)
        ):
            raise_config("Apple client secret signer requires non-blank team_id, key_id, and client_id")
        if (
            not isinstance(self.lifetime, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance] - runtime boundary check
            or not timedelta(seconds=1) <= self.lifetime <= _MAXIMUM_CLIENT_SECRET_LIFETIME
        ):
            raise_config("Apple client secret lifetime must be between 1 second and 180 days")
        if not callable(self.clock):
            raise_config("Apple client secret signer clock must be callable")
        key_bytes = self._normalize_key_bytes(self.private_key)
        prepared = self._load_p256_private_key(key_bytes)
        object.__setattr__(self, "private_key", key_bytes)
        object.__setattr__(self, "_prepared_key", prepared)

    def __call__(self) -> SecretStr:
        """Mint one short-lived ``ES256`` client secret for ``self.client_id``."""
        return self.mint()

    def mint(self, *, client_id: str | None = None, now: datetime | None = None) -> SecretStr:
        """Sign one Apple client-secret JWT for the configured or overridden client ID.

        Args:
            client_id: Optional Services ID or native Bundle ID used as ``sub``.
                Defaults to ``self.client_id``.
            now: Optional timezone-aware signing time. Defaults to ``self.clock()``.

        Returns:
            A redacted :class:`SecretStr` holding the compact ``ES256`` JWT.

        Raises:
            ValueError: If ``client_id`` or ``now`` is invalid.
        """
        subject = self.client_id if client_id is None else client_id
        if not _strict_identifier_text(subject):
            message = "Apple client_id must be a non-empty identifier"
            raise ValueError(message)
        current_time = aware_utc(self.clock() if now is None else now)
        issued_at = int(current_time.timestamp())
        expires_at = int((current_time + self.lifetime).timestamp())
        payload: dict[str, object] = {
            "iss": self.team_id,
            "iat": issued_at,
            "exp": expires_at,
            "aud": APPLE_ISSUER,
            "sub": subject,
        }
        encoded = jwt.encode(
            payload, self._prepared_key, algorithm=_APPLE_CLIENT_SECRET_ALGORITHM, headers={"kid": self.key_id}
        )
        return SecretStr(encoded)

    def for_client(self, client_id: str) -> "AppleClientSecretSigner":
        """Return a sibling signer sharing this ``.p8`` key for another Apple client ID.

        Args:
            client_id: Services ID or native App Bundle ID to bind as ``sub``.

        Returns:
            A new frozen :class:`AppleClientSecretSigner` bound to ``client_id``.
        """
        return AppleClientSecretSigner(
            team_id=self.team_id,
            key_id=self.key_id,
            client_id=client_id,
            private_key=self.private_key,
            lifetime=self.lifetime,
            clock=self.clock,
        )

    @staticmethod
    def _normalize_key_bytes(value: bytes | str) -> bytes:
        raw = cast("object", value)
        if isinstance(raw, str) and raw.__class__ is str:
            if not raw.strip():
                raise_config("Apple .p8 private key must not be empty")
            try:
                return raw.encode("ascii")
            except UnicodeEncodeError:
                raise_config("Apple .p8 private key must be ASCII PEM")
        if isinstance(raw, bytes) and raw.__class__ is bytes:
            if not raw.strip():
                raise_config("Apple .p8 private key must not be empty")
            return raw
        raise ImproperlyConfiguredException(detail="Apple .p8 private key must be PEM bytes or string")

    @staticmethod
    def _load_p256_private_key(key_bytes: bytes) -> ec.EllipticCurvePrivateKey:
        try:
            loaded = serialization.load_pem_private_key(key_bytes, password=None)
        except (TypeError, ValueError):
            raise_config("Invalid Apple ES256 .p8 private key")
        if not isinstance(loaded, ec.EllipticCurvePrivateKey) or not isinstance(loaded.curve, ec.SECP256R1):
            raise_config("Apple client secret signing requires an ES256 P-256 private key")
        return loaded


@dataclass(frozen=True, slots=True)
class AppleUserName:
    """First-login name components returned by Sign in with Apple."""

    first_name: str | None = None
    middle_name: str | None = None
    last_name: str | None = None

    def __post_init__(self) -> None:
        """Validate optional name parts without control characters."""
        for value in (self.first_name, self.middle_name, self.last_name):
            if value is not None and not _valid_profile_text(value, maximum=_MAXIMUM_NAME_LENGTH):
                message = "Apple user name part is invalid"
                raise ValueError(message)

    @property
    def full_name(self) -> str | None:
        """Join present name parts in display order."""
        parts = tuple(part for part in (self.first_name, self.middle_name, self.last_name) if part is not None)
        return " ".join(parts) if parts else None


@dataclass(frozen=True, slots=True)
class AppleUserProfile:
    """Optional first-login user profile from Apple ``form_post`` or native iOS."""

    name: AppleUserName | None = None
    email: str | None = None

    def __post_init__(self) -> None:
        """Validate optional name object and email format."""
        if self.name is not None and self.name.__class__ is not AppleUserName:
            message = "Apple user profile name must be AppleUserName"
            raise ValueError(message)
        if self.email is not None and not _valid_email_text(self.email):
            message = "Apple user profile email is invalid"
            raise ValueError(message)

    @property
    def display_name(self) -> str | None:
        """Return the formatted full name when any name component is present."""
        return None if self.name is None else self.name.full_name


def parse_apple_user(payload: str | Mapping[str, object]) -> AppleUserProfile:
    """Parse Apple's optional first-login ``user`` JSON form field.

    Apple sends ``user`` only on a user's first authorization, encoded as JSON
    matching ``{"name": {"firstName": "...", "lastName": "..."}, "email": "..."}``.
    Because this payload is unsigned form input, callers should treat its name
    fields as profile hints and rely on the verified ``id_token`` for
    authoritative ``email`` and ``email_verified`` claims.

    Args:
        payload: Raw JSON text from Apple's ``form_post`` ``user`` parameter or
            an already-decoded JSON object mapping.

    Returns:
        A validated immutable :class:`AppleUserProfile`.

    Raises:
        ValueError: If ``payload`` exceeds bounds, is malformed JSON, or
            contains invalid field types.
    """
    document = _load_apple_user_document(payload)
    name_value = document.get("name")
    parsed_name: AppleUserName | None = None
    if name_value is not None:
        if not isinstance(name_value, Mapping):
            message = "Apple user name must be an object"
            raise ValueError(message)
        name_map = cast("Mapping[str, object]", name_value)
        first = _normalize_optional_name(name_map.get("firstName"))
        middle = _normalize_optional_name(name_map.get("middleName"))
        last = _normalize_optional_name(name_map.get("lastName"))
        if first is not None or middle is not None or last is not None:
            parsed_name = AppleUserName(first_name=first, middle_name=middle, last_name=last)

    email = _normalize_optional_email(document.get("email"))
    return AppleUserProfile(name=parsed_name, email=email)


class AppleNativeUser(WireStruct, frozen=True, kw_only=True):
    """Optional first-login profile fields submitted by a native iOS client."""

    first_name: str | None = None
    middle_name: str | None = None
    last_name: str | None = None
    email: str | None = None

    def to_profile(self) -> AppleUserProfile:
        """Convert this wire payload into a validated :class:`AppleUserProfile`.

        Returns:
            The normalized profile, stripping empty name parts to ``None``.

        Raises:
            ValueError: If any field violates profile text or email bounds.
        """
        first = _normalize_optional_name(self.first_name)
        middle = _normalize_optional_name(self.middle_name)
        last = _normalize_optional_name(self.last_name)
        name = (
            AppleUserName(first_name=first, middle_name=middle, last_name=last)
            if any(part is not None for part in (first, middle, last))
            else None
        )
        return AppleUserProfile(name=name, email=_normalize_optional_email(self.email))


class AppleNativeExchange(WireStruct, frozen=True, kw_only=True):
    """Native ``ASAuthorizationAppleIDProvider`` credential exchange payload."""

    identity_token: str
    authorization_code: str | None = None
    nonce: str | None = None
    raw_nonce: str | None = None
    user: AppleNativeUser | None = None

    def __repr__(self) -> str:
        """Redact identity token, authorization code, and nonce material."""
        code_repr = "None" if self.authorization_code is None else "<redacted>"
        nonce_repr = "None" if self.nonce is None else "<redacted>"
        raw_nonce_repr = "None" if self.raw_nonce is None else "<redacted>"
        user_repr = "None" if self.user is None else "<present>"
        return (
            f"{type(self).__name__}(identity_token=<redacted>, authorization_code={code_repr}, "
            f"nonce={nonce_repr}, raw_nonce={raw_nonce_repr}, user={user_repr})"
        )


@dataclass(frozen=True, slots=True)
class AppleNativeExchangeOutcome:
    """Verified outcome of one native Sign in with Apple credential exchange."""

    identity: ProviderIdentity
    audience: str
    authenticated_at: datetime
    tokens: ProviderTokenSet | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Require a verified identity, matched audience, aware timestamp, and valid optional tokens."""
        if (
            self.identity.__class__ is not ProviderIdentity
            or not _strict_identifier_text(self.audience)
            or not _aware_time(self.authenticated_at)
            or (self.tokens is not None and self.tokens.__class__ is not ProviderTokenSet)
        ):
            message = "Apple native exchange outcome is invalid"
            raise ValueError(message)


class AppleServerNotificationEventType(str, Enum):
    """Apple Sign-In Server-to-Server notification event types."""

    EMAIL_DISABLED = "email-disabled"
    EMAIL_ENABLED = "email-enabled"
    CONSENT_REVOKED = "consent-revoked"
    ACCOUNT_DELETE = "account-delete"


class AppleServerNotificationPayload(WireStruct, frozen=True, kw_only=True, forbid_unknown_fields=False):
    """Signed webhook envelope posted by Apple Server-to-Server notifications."""

    __wire_casing__: ClassVar[bool] = False

    payload: str

    def __repr__(self) -> str:
        """Redact the signed notification JWS."""
        return f"{type(self).__name__}(payload=<redacted>)"


@dataclass(frozen=True, slots=True)
class AppleServerNotification:
    """Verified Apple Server-to-Server account-change notification."""

    event_type: AppleServerNotificationEventType
    subject: str
    event_time: datetime
    token_id: str
    issuer: str
    audiences: frozenset[str]
    issued_at: datetime
    expires_at: datetime | None = None
    email: str | None = None
    is_private_email: bool | None = None
    raw_event: Mapping[str, object] = field(default_factory=lambda: FrozenDict({}), repr=False)

    def __post_init__(self) -> None:
        """Freeze event claims and validate required notification metadata."""
        if (
            self.event_type.__class__ is not AppleServerNotificationEventType
            or not _strict_identifier_text(self.subject)
            or not _aware_time(self.event_time)
            or not _strict_identifier_text(self.token_id)
            or not _strict_identifier_text(self.issuer)
            or not self.audiences
            or not _aware_time(self.issued_at)
            or (self.expires_at is not None and not _aware_time(self.expires_at))
            or (self.email is not None and not _valid_email_text(self.email))
            or (self.is_private_email is not None and self.is_private_email.__class__ is not bool)
            or not isinstance(cast("object", self.raw_event), Mapping)
        ):
            message = "Apple server notification is invalid"
            raise ValueError(message)
        object.__setattr__(self, "audiences", frozenset(self.audiences))
        object.__setattr__(self, "raw_event", _freeze_mapping(self.raw_event))


@dataclass(frozen=True, slots=True)
class AppleServerNotificationVerifier:
    """Verify Apple Sign-In Server-to-Server notification JWT webhooks."""

    audiences: frozenset[str] | str
    jwks: JWKSProvider
    jwks_uri: str = APPLE_JWKS_URI
    issuer: str = APPLE_ISSUER
    clock_skew: timedelta = _DEFAULT_CLOCK_SKEW
    maximum_age: timedelta | None = _DEFAULT_NOTIFICATION_MAX_AGE
    worker_limits: WorkerLimits = field(default_factory=WorkerLimits, repr=False, compare=False)
    maximum_token_bytes: int = _MAXIMUM_TOKEN_BYTES

    def __post_init__(self) -> None:
        """Validate issuer, audiences, JWKS provider, and bounded verification settings."""
        audiences = _normalize_audiences_config(self.audiences, subject="Apple notification")
        if not isinstance(cast("object", self.jwks), JWKSProvider):
            raise_config("Apple notification verifier requires a JWKSProvider")
        if not _strict_identifier_text(self.issuer) or not _strict_identifier_text(self.jwks_uri):
            raise_config("Apple notification verifier requires valid issuer and jwks_uri")
        if not isinstance(self.clock_skew, timedelta) or self.clock_skew < timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance] - runtime boundary check
            raise_config("Apple notification verifier clock_skew must not be negative")
        if self.maximum_age is not None and (
            not isinstance(self.maximum_age, timedelta) or self.maximum_age <= timedelta(0)  # pyright: ignore[reportUnnecessaryIsInstance] - runtime boundary check
        ):
            raise_config("Apple notification verifier maximum_age must be positive")
        if not isinstance(cast("object", self.worker_limits), WorkerLimits):
            raise_config("Apple notification verifier worker_limits must be WorkerLimits")
        if self.maximum_token_bytes.__class__ is not int or self.maximum_token_bytes <= 0:
            raise_config("Apple notification verifier maximum_token_bytes must be positive")
        object.__setattr__(self, "audiences", audiences)

    async def verify(
        self, payload: str | AppleServerNotificationPayload, *, now: datetime | None = None
    ) -> AppleServerNotification | InvalidCredentials | VerificationUnavailable:
        """Verify an Apple Server-to-Server notification JWS against Apple's JWKS.

        Args:
            payload: Compact JWS string or :class:`AppleServerNotificationPayload`.
            now: Optional timezone-aware verification timestamp. Defaults to UTC now.

        Returns:
            A verified :class:`AppleServerNotification`, :class:`InvalidCredentials`
            for any rejected signature or claim, or :class:`VerificationUnavailable`
            if JWKS fetching or crypto execution is unavailable.
        """
        raw_token = payload.payload if isinstance(payload, AppleServerNotificationPayload) else payload
        if raw_token.__class__ is not str or not raw_token:
            return _INVALID
        verification_time = _optional_aware_now(now)
        if verification_time is None:
            return _INVALID
        verified = await _verify_apple_jws(
            raw_token,
            jwks=self.jwks,
            issuer=self.issuer,
            jwks_uri=self.jwks_uri,
            worker_limits=self.worker_limits,
            now=verification_time,
            maximum_token_bytes=self.maximum_token_bytes,
        )
        if isinstance(verified, (InvalidCredentials, VerificationUnavailable)):
            return verified
        return self._parse_notification_claims(verified, now=verification_time)

    def _parse_notification_claims(  # noqa: PLR0911 - explicit fail-closed returns per claim check
        self, payload: Mapping[str, JSONValue], *, now: datetime
    ) -> AppleServerNotification | InvalidCredentials:
        issuer = payload.get("iss")
        if issuer != self.issuer:
            return _INVALID
        accepted_audiences = cast("frozenset[str]", self.audiences)
        presented_audiences = normalize_audiences(payload.get("aud"))
        if presented_audiences is None or not presented_audiences.intersection(accepted_audiences):
            return _INVALID
        token_id = payload.get("jti")
        if not isinstance(token_id, str) or not is_strict_identifier(token_id):
            return _INVALID
        issued_at = _parse_unix_seconds(payload.get("iat"))
        if issued_at is None or issued_at > now + self.clock_skew:
            return _INVALID
        if self.maximum_age is not None and now - issued_at > self.maximum_age + self.clock_skew:
            return _INVALID
        exp_value = payload.get("exp")
        expires_at: datetime | None = None
        if exp_value is not None:
            expires_at = _parse_unix_seconds(exp_value)
            if expires_at is None or expires_at <= issued_at or expires_at <= now - self.clock_skew:
                return _INVALID
        event_document = self._parse_events_claim(payload.get("events"))
        if event_document is None:
            return _INVALID
        return self._build_notification(
            event_document,
            token_id=token_id,
            issuer=self.issuer,
            audiences=presented_audiences,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    @staticmethod
    def _parse_events_claim(value: object) -> Mapping[str, object] | None:
        loaded: object
        if isinstance(value, str):
            if not value.strip() or len(value.encode("utf-8")) > _MAXIMUM_EVENT_JSON_BYTES:
                return None
            try:
                loaded = json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
            except (RecursionError, ValueError):
                return None
        elif isinstance(value, Mapping):
            loaded = cast("Mapping[str, object]", value)
        else:
            return None
        if not isinstance(loaded, Mapping):
            return None
        try:
            validate_depth(cast("JSONValue", loaded), maximum=_MAXIMUM_EVENT_JSON_DEPTH)
        except ValueError:
            return None
        return cast("Mapping[str, object]", loaded)

    @staticmethod
    def _build_notification(  # noqa: PLR0913 - verified top-level claims stay explicit
        event: Mapping[str, object],
        *,
        token_id: str,
        issuer: str,
        audiences: frozenset[str],
        issued_at: datetime,
        expires_at: datetime | None,
    ) -> AppleServerNotification | InvalidCredentials:
        event_type_raw = event.get("type")
        if event_type_raw.__class__ is not str:
            return _INVALID
        try:
            event_type = AppleServerNotificationEventType(event_type_raw)
        except ValueError:
            return _INVALID
        subject = event.get("sub")
        event_time = _parse_event_timestamp(event.get("event_time"))
        if not _strict_identifier_text(subject) or event_time is None:
            return _INVALID
        try:
            email = _normalize_optional_email(event.get("email"))
            private_claim = _parse_apple_optional_bool(event.get("is_private_email"))
        except ValueError:
            return _INVALID
        if private_claim is None and email is not None:
            is_private: bool | None = is_private_relay_email(email)
        elif private_claim is not None:
            is_private = private_claim or is_private_relay_email(email)
        else:
            is_private = None
        return AppleServerNotification(
            event_type=event_type,
            subject=cast("str", subject),
            event_time=event_time,
            token_id=token_id,
            issuer=issuer,
            audiences=audiences,
            issued_at=issued_at,
            expires_at=expires_at,
            email=email,
            is_private_email=is_private,
            raw_event=event,
        )


class AppleOAuthProvider:
    """Sign in with Apple provider supporting web ``form_post`` OAuth and native iOS exchange."""

    __slots__ = (
        "_client_id",
        "_client_secret",
        "_clock_skew",
        "_jwks",
        "_maximum_id_token_lifetime",
        "_native_client_ids",
        "_native_client_secrets",
        "_validation_config",
        "_verifier",
        "_worker_limits",
        "name",
        "oauth",
    )

    def __init__(  # noqa: PLR0913 - explicit trust, native audience, and HTTP transport seams
        self,
        *,
        client_id: str,
        client_secret: SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner | None = None,
        jwks: JWKSProvider | None = None,
        verifier: JWTVerifier[JWTClaims] | None = None,
        native_client_ids: frozenset[str] = frozenset(),
        native_client_secrets: Mapping[str, SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner]
        | None = None,
        scopes: frozenset[str] = APPLE_DEFAULT_SCOPES,
        response_mode: OAuthResponseMode = "form_post",
        clock_skew: timedelta = _DEFAULT_CLOCK_SKEW,
        maximum_id_token_lifetime: timedelta | None = _DEFAULT_ID_TOKEN_LIFETIME,
        worker_limits: WorkerLimits | None = None,
        policy: OAuthHTTPPolicy | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        resolver: AddressResolver | None = None,
    ) -> None:
        """Create a Sign in with Apple provider.

        Args:
            client_id: Apple Services ID (for web OAuth) or App Bundle ID (for native-only apps).
            client_secret: Optional static :class:`SecretStr`, synchronous factory, or
                :class:`AppleClientSecretSigner`. Required for web OAuth code exchange,
                refresh, revocation, and native ``authorization_code`` exchange; omit
                only for stateless native ``identity_token`` verification.
            jwks: Shared :class:`~litestar_security.providers.jwks.JWKSProvider`
                configured with :func:`apple_jwks_source`. Mutually exclusive with ``verifier``.
            verifier: Explicit ``JWTVerifier[JWTClaims]`` pinned to ``https://appleid.apple.com``.
                Mutually exclusive with ``jwks``.
            native_client_ids: Additional App Bundle IDs accepted by
                :meth:`verify_identity_token` and :meth:`exchange_native`.
            native_client_secrets: Optional per-Bundle-ID client secret overrides when
                ``client_secret`` is not an :class:`AppleClientSecretSigner`.
            scopes: Allowlisted Apple scopes (subset of ``{"openid", "name", "email"}``).
            response_mode: Web OAuth response mode; must be ``"form_post"`` when
                ``"name"`` or ``"email"`` scope is allowed.
            clock_skew: Permitted clock skew when validating Apple ID tokens.
            maximum_id_token_lifetime: Maximum accepted ``exp - iat`` lifetime on
                Apple ID tokens. Defaults to 24 hours.
            worker_limits: Bounded crypto-worker budget when using ``jwks``.
            policy: Bounded outbound HTTP policy for Apple's token and revocation endpoints.
            transport: Optional application or test ``httpx2`` transport.
            resolver: Optional asynchronous DNS resolver for outbound endpoint pinning.

        Raises:
            ImproperlyConfiguredException: If trust anchors, client secrets, scopes,
                or response mode are inconsistent.
        """
        self._validate_trust_and_client_config(
            client_id=client_id,
            client_secret=client_secret,
            jwks=jwks,
            verifier=verifier,
            native_client_ids=native_client_ids,
            worker_limits=worker_limits,
        )
        normalized_scopes = self._validate_scopes_and_response_mode(scopes, response_mode)
        normalized_native_secrets = self._validate_native_secrets(native_client_secrets, native_client_ids, client_id)
        if client_secret is None and normalized_native_secrets:
            raise_config("Apple native_client_secrets requires client_secret to enable token endpoint requests")

        accepted_audiences = frozenset({client_id}) | native_client_ids
        workers = WorkerLimits() if worker_limits is None else worker_limits

        if verifier is not None:
            self._validate_custom_verifier(verifier, accepted_audiences)
            validation_config = verifier.config
        else:
            validation_config = JWTValidationConfig(
                issuer=APPLE_ISSUER,
                audiences=accepted_audiences,
                algorithms=frozenset({_APPLE_SIGNING_ALGORITHM}),
                required_claims=frozenset({"iss", "sub", "aud", "exp", "iat"}),
                access_token_profile=False,
                subject_required=True,
                clock_skew=clock_skew,
                maximum_lifetime=maximum_id_token_lifetime,
                token_types=frozenset({"jwt"}),
            )

        self.name = "apple"
        self._client_id = client_id
        self._client_secret = client_secret
        self._jwks = jwks
        self._verifier = verifier
        self._native_client_ids = native_client_ids
        self._native_client_secrets = normalized_native_secrets
        self._clock_skew = clock_skew
        self._maximum_id_token_lifetime = maximum_id_token_lifetime
        self._worker_limits = workers
        self._validation_config = validation_config
        self.oauth: OAuthProviderClient | None = (
            OAuthProviderClient(
                OAuthEndpointConfig(
                    name="apple",
                    client_id=client_id,
                    client_secret=client_secret,
                    client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
                    authorization_endpoint=APPLE_AUTHORIZATION_ENDPOINT,
                    token_endpoint=APPLE_TOKEN_ENDPOINT,
                    revocation_endpoint=APPLE_REVOCATION_ENDPOINT,
                    allowed_scopes=normalized_scopes,
                    required_scopes=frozenset(),
                    response_mode=response_mode,
                    use_pkce=False,
                ),
                policy=policy,
                transport=transport,
                resolver=resolver,
            )
            if client_secret is not None
            else None
        )

    @property
    def issuer(self) -> str:
        """Return Apple's fixed OIDC issuer."""
        return APPLE_ISSUER

    @property
    def client_id(self) -> str:
        """Return the primary Services ID or Bundle ID."""
        return self._client_id

    @property
    def native_audiences(self) -> frozenset[str]:
        """Return all audiences accepted by native iOS verification."""
        return frozenset({self._client_id}) | self._native_client_ids

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Build Apple's authorization URL with ``response_mode`` and nonce bindings.

        Args:
            start: The ephemeral transaction start values.

        Returns:
            The fixed Apple authorization endpoint with bound query parameters.

        Raises:
            OAuthProviderError: If the provider is native-only or closed.
        """
        return self._require_oauth().build_authorization_url(start)

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Exchange one web callback authorization code at Apple's token endpoint.

        Args:
            code: The callback authorization code.
            transaction: The atomically consumed transaction.
            now: The authoritative response time.

        Returns:
            Validated Apple provider tokens including ``id_token``.

        Raises:
            OAuthProviderError: If the provider is native-only or exchange fails.
        """
        return await self._require_oauth().exchange_code(code=code, transaction=transaction, now=now)

    async def resolve_identity(
        self,
        tokens: ProviderTokenSet,
        *,
        transaction: OAuthTransaction,
        now: datetime | None = None,
        user: AppleUserProfile | Mapping[str, object] | str | None = None,
    ) -> ProviderIdentity:
        """Verify Apple's ``id_token`` and bind its claims to the consumed transaction.

        Args:
            tokens: Provider token set returned by :meth:`exchange_code`.
            transaction: Consumed transaction containing issuer and nonce bindings.
            now: Authoritative verification timestamp.
            user: Optional first-login user profile from Apple's ``form_post``
                ``user`` form field.

        Returns:
            An immutable normalized :class:`ProviderIdentity`.

        Raises:
            OAuthProviderError: If verification, nonce binding, or claim parsing fails.
        """
        if (
            tokens.__class__ is not ProviderTokenSet
            or tokens.id_token is None
            or transaction.__class__ is not OAuthTransaction
            or transaction.provider != self.name
            or transaction.expected_issuer != APPLE_ISSUER
            or transaction.nonce is None
        ):
            _raise_provider()
        parsed_user = self._coerce_user_profile(user)
        verification_time = _verification_time(now)
        claims = await self._verify_id_token(
            tokens.id_token.get_secret_value(), audiences=frozenset({self._client_id}), now=verification_time
        )
        self._validate_authorized_party(
            claims.raw.get("azp"), audiences=claims.audiences, accepted=frozenset({self._client_id})
        )
        self._validate_nonce(claims.raw.get("nonce"), transaction.nonce.get_secret_value())
        return self._build_identity(claims, user=parsed_user)

    async def verify_identity_token(  # noqa: PLR0913 - native verification parameters remain explicit
        self,
        identity_token: SecretStr | str,
        *,
        audiences: frozenset[str] | None = None,
        nonce: SecretStr | str | None = None,
        raw_nonce: SecretStr | str | None = None,
        user: AppleUserProfile | AppleNativeUser | Mapping[str, object] | str | None = None,
        now: datetime | None = None,
    ) -> ProviderIdentity:
        """Verify a native Apple ``identity_token`` without a browser redirect flow.

        Args:
            identity_token: Compact JWS returned by ``ASAuthorizationAppleIDCredential``.
            audiences: Optional subset of configured audiences to accept. Defaults
                to :attr:`native_audiences`.
            nonce: Optional expected exact ``nonce`` claim value. Mutually exclusive
                with ``raw_nonce``.
            raw_nonce: Optional pre-hash native nonce; hashed with SHA-256 hex to
                match Apple's Swift Sign-In convention. Mutually exclusive with ``nonce``.
            user: Optional first-login profile name from the native client.
            now: Authoritative verification timestamp.

        Returns:
            A verified immutable :class:`ProviderIdentity`.

        Raises:
            OAuthProviderError: If verification, audience matching, or nonce matching fails.
        """
        outcome = await self.exchange_native(
            identity_token=identity_token,
            authorization_code=None,
            audiences=audiences,
            nonce=nonce,
            raw_nonce=raw_nonce,
            user=user,
            now=now,
        )
        return outcome.identity

    async def exchange_native(  # noqa: PLR0913 - native exchange parameters remain explicit
        self,
        *,
        identity_token: SecretStr | str,
        authorization_code: SecretStr | str | None = None,
        audiences: frozenset[str] | None = None,
        nonce: SecretStr | str | None = None,
        raw_nonce: SecretStr | str | None = None,
        user: AppleUserProfile | AppleNativeUser | Mapping[str, object] | str | None = None,
        now: datetime | None = None,
    ) -> AppleNativeExchangeOutcome:
        """Verify a native Apple Sign-In payload and optionally exchange its authorization code.

        Args:
            identity_token: Compact JWS returned by ``ASAuthorizationAppleIDProvider``.
            authorization_code: Optional short-lived authorization code exchanged at
                ``https://appleid.apple.com/auth/token`` using the matched Bundle ID
                without a ``redirect_uri``.
            audiences: Optional subset of :attr:`native_audiences` to accept.
            nonce: Optional expected exact ``nonce`` claim. Mutually exclusive with ``raw_nonce``.
            raw_nonce: Optional raw nonce hashed with lowercase SHA-256 hex before
                comparison against the token's ``nonce`` claim.
            user: Optional first-login user profile supplied by the native client.
            now: Authoritative verification timestamp.

        Returns:
            :class:`AppleNativeExchangeOutcome` containing the verified identity,
            matched audience, timestamp, and exchanged tokens when ``authorization_code``
            was supplied.

        Raises:
            OAuthProviderError: If token verification, nonce binding, ``c_hash``
                checking, or authorization-code exchange fails.
        """
        token_text = _unwrap_non_empty_secret(identity_token)
        accepted_audiences = self._resolve_native_audiences(audiences)
        expected_nonce = self._resolve_expected_nonce(nonce=nonce, raw_nonce=raw_nonce)
        parsed_user = self._coerce_user_profile(user)
        verification_time = _verification_time(now)

        claims = await self._verify_id_token(token_text, audiences=accepted_audiences, now=verification_time)
        matched_audiences = claims.audiences.intersection(accepted_audiences)
        if len(matched_audiences) != 1:
            _raise_provider()
        matched_audience = next(iter(matched_audiences))
        self._validate_authorized_party(
            claims.raw.get("azp"), audiences=claims.audiences, accepted=frozenset({matched_audience})
        )
        if expected_nonce is not None:
            self._validate_nonce(claims.raw.get("nonce"), expected_nonce)

        tokens: ProviderTokenSet | None = None
        if authorization_code is not None:
            code_text = _unwrap_non_empty_secret(authorization_code)
            self._validate_code_hash(claims.raw.get("c_hash"), code_text)
            secret = self._resolve_secret_for_audience(matched_audience, now=verification_time)
            tokens = await self._require_oauth().exchange_authorization_code(
                code=SecretStr(code_text),
                client_id=matched_audience,
                client_secret=secret,
                scopes=frozenset(),
                now=verification_time,
            )
            if tokens.id_token is not None:
                exchanged_claims = await self._verify_id_token(
                    tokens.id_token.get_secret_value(), audiences=frozenset({matched_audience}), now=verification_time
                )
                if exchanged_claims.subject != claims.subject or matched_audience not in exchanged_claims.audiences:
                    _raise_provider()

        identity = self._build_identity(claims, user=parsed_user)
        return AppleNativeExchangeOutcome(
            identity=identity, audience=matched_audience, authenticated_at=verification_time, tokens=tokens
        )

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Refresh an Apple credential through ``https://appleid.apple.com/auth/token``.

        Args:
            refresh_token: The stored Apple refresh token.
            current_scopes: Existing granted scopes when Apple omits ``scope``.
            now: Authoritative response time.

        Returns:
            The validated refreshed token set.
        """
        return await self._require_oauth().refresh(refresh_token, current_scopes=current_scopes, now=now)

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Revoke an Apple access or refresh token at ``https://appleid.apple.com/auth/revoke``.

        Args:
            token: The Apple token to revoke.
            token_type_hint: Optional ``"access_token"`` or ``"refresh_token"`` hint.
        """
        await self._require_oauth().revoke(token, token_type_hint=token_type_hint)

    async def aclose(self) -> None:
        """Close the owned Apple HTTP client when configured."""
        if self.oauth is not None:
            await self.oauth.aclose()

    def _require_oauth(self) -> OAuthProviderClient:
        if self.oauth is None:
            _raise_provider()
        return self.oauth

    async def _verify_id_token(self, token: str, *, audiences: frozenset[str], now: datetime) -> JWTClaims:
        if self._verifier is not None:
            outcome = await self._verifier.verify(token, now=now)
            if not isinstance(outcome, Authenticated):
                _raise_provider()
            claims = outcome.claims
            if claims.issuer != APPLE_ISSUER or claims.subject is None or not claims.audiences.intersection(audiences):
                _raise_provider()
            return claims
        verified = await _verify_apple_jws(
            token,
            jwks=cast("JWKSProvider", self._jwks),
            issuer=APPLE_ISSUER,
            jwks_uri=APPLE_JWKS_URI,
            worker_limits=self._worker_limits,
            now=now,
            maximum_token_bytes=_MAXIMUM_TOKEN_BYTES,
        )
        if isinstance(verified, (InvalidCredentials, VerificationUnavailable)):
            _raise_provider()
        claims_outcome = normalize_claims(verified, self._validation_config, now=now, audiences=audiences)
        if isinstance(claims_outcome, InvalidCredentials) or claims_outcome.subject is None:
            _raise_provider()
        return claims_outcome

    def _build_identity(self, claims: JWTClaims, *, user: AppleUserProfile | None) -> ProviderIdentity:
        raw = cast("Mapping[str, object]", claims.raw)
        try:
            email = _normalize_optional_email(raw.get("email"))
            email_verified = _parse_apple_bool(raw.get("email_verified"), default=False)
            private_claim = _parse_apple_optional_bool(raw.get("is_private_email"))
        except ValueError:
            _raise_provider()
        if email_verified and email is None:
            _raise_provider()
        private_relay = is_private_relay_email(email)
        is_private_email = bool(private_claim) or private_relay
        nonce_supported = raw.get("nonce_supported")
        if nonce_supported is not None and nonce_supported.__class__ is not bool:
            _raise_provider()
        real_user_status = raw.get("real_user_status")
        if real_user_status is not None and (
            real_user_status.__class__ is not int or real_user_status not in _REAL_USER_STATUSES
        ):
            _raise_provider()
        acr = _optional_strict_text(raw.get("acr"))
        amr = _authentication_methods(raw.get("amr"))
        authenticated_at = _authentication_time(raw.get("auth_time"))

        normalized_claims: dict[str, object] = dict(raw)
        normalized_claims["email_verified"] = email_verified
        normalized_claims["is_private_email"] = is_private_email
        normalized_claims["is_private_relay_email"] = private_relay
        display_name: str | None = None
        if user is not None and user.name is not None:
            display_name = user.display_name
            user_name_claims: dict[str, object] = {}
            if user.name.first_name is not None:
                user_name_claims["first_name"] = user.name.first_name
            if user.name.middle_name is not None:
                user_name_claims["middle_name"] = user.name.middle_name
            if user.name.last_name is not None:
                user_name_claims["last_name"] = user.name.last_name
            if user_name_claims:
                normalized_claims["apple_user"] = user_name_claims

        return ProviderIdentity(
            provider=self.name,
            issuer=APPLE_ISSUER,
            subject=cast("str", claims.subject),
            display_name=display_name,
            email=email,
            email_verified=email_verified,
            raw_claims=normalized_claims,
            acr=acr,
            amr=amr,
            authenticated_at=authenticated_at,
        )

    def _resolve_native_audiences(self, audiences: frozenset[str] | None) -> frozenset[str]:
        allowed = self.native_audiences
        if audiences is None:
            return allowed
        if audiences.__class__ is not frozenset or not audiences or not audiences.issubset(allowed):
            _raise_provider()
        return audiences

    def _resolve_secret_for_audience(self, audience: str, *, now: datetime) -> SecretStr:
        configured = self._native_client_secrets.get(audience)
        if configured is not None:
            return self._resolve_one_secret(configured, audience=audience, now=now)
        if isinstance(self._client_secret, AppleClientSecretSigner):
            try:
                return self._client_secret.mint(client_id=audience, now=now)
            except Exception:  # noqa: BLE001 - sanitize signer failures at the provider boundary
                raise OAuthProviderError from None
        if audience == self._client_id and self._client_secret is not None:
            return self._resolve_one_secret(self._client_secret, audience=audience, now=now)
        raise OAuthProviderError

    @staticmethod
    def _resolve_one_secret(
        source: SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner, *, audience: str, now: datetime
    ) -> SecretStr:
        try:
            if isinstance(source, AppleClientSecretSigner):
                return source.mint(client_id=audience, now=now)
            if callable(source):
                resolved = source()
                if resolved.__class__ is not SecretStr:
                    _raise_provider()
                return resolved
        except OAuthProviderError:
            raise
        except Exception:  # noqa: BLE001 - sanitize client secret factory failures
            raise OAuthProviderError from None
        return source

    @staticmethod
    def _coerce_user_profile(
        user: AppleUserProfile | AppleNativeUser | Mapping[str, object] | str | None,
    ) -> AppleUserProfile | None:
        if user is None:
            return None
        raw = cast("object", user)
        if isinstance(raw, AppleUserProfile):
            return raw
        try:
            if isinstance(raw, AppleNativeUser):
                return raw.to_profile()
            if isinstance(raw, str):
                return parse_apple_user(raw)
            if isinstance(raw, Mapping):
                return parse_apple_user(cast("Mapping[str, object]", raw))
        except ValueError:
            raise OAuthProviderError from None
        raise OAuthProviderError

    @staticmethod
    def _resolve_expected_nonce(*, nonce: SecretStr | str | None, raw_nonce: SecretStr | str | None) -> str | None:
        if nonce is not None and raw_nonce is not None:
            _raise_provider()
        if raw_nonce is not None:
            raw_text = _unwrap_non_empty_secret(raw_nonce)
            return sha256(raw_text.encode("utf-8")).hexdigest()
        if nonce is not None:
            return _unwrap_non_empty_secret(nonce)
        return None

    @staticmethod
    def _validate_authorized_party(value: object, *, audiences: frozenset[str], accepted: frozenset[str]) -> None:
        if len(audiences) > 1 and (not isinstance(value, str) or value not in accepted):
            _raise_provider()
        if value is not None and (not isinstance(value, str) or value not in accepted):
            _raise_provider()

    @staticmethod
    def _validate_nonce(value: object, expected: str) -> None:
        if not _strict_identifier_text(value):
            _raise_provider()
        actual_digest = sha256(cast("str", value).encode("utf-8")).digest()
        expected_digest = sha256(expected.encode("utf-8")).digest()
        if not compare_digest(actual_digest, expected_digest):
            _raise_provider()

    @staticmethod
    def _validate_code_hash(value: object, code: str) -> None:
        if value is None:
            return
        if not isinstance(value, str) or value.__class__ is not str or not value:
            _raise_provider()
        try:
            code_bytes = code.encode("ascii")
            presented_bytes = value.encode("ascii")
        except UnicodeEncodeError:
            _raise_provider()
        expected = urlsafe_b64encode(sha256(code_bytes).digest()[:16]).rstrip(b"=")
        if not compare_digest(presented_bytes, expected):
            _raise_provider()

    @staticmethod
    def _validate_custom_verifier(verifier: object, accepted_audiences: frozenset[str]) -> None:
        if not isinstance(verifier, JWTVerifier):
            raise_config("Apple OAuth provider verifier must implement JWTVerifier")
        config = verifier.config
        if (
            config.issuer != APPLE_ISSUER
            or config.access_token_profile
            or not config.subject_required
            or _APPLE_SIGNING_ALGORITHM not in config.algorithms
            or not config.audiences.intersection(accepted_audiences)
        ):
            raise_config("Apple OAuth verifier configuration is inconsistent")

    @staticmethod
    def _validate_trust_and_client_config(  # noqa: PLR0913 - explicit startup configuration inputs
        *,
        client_id: str,
        client_secret: SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner | None,
        jwks: JWKSProvider | None,
        verifier: JWTVerifier[JWTClaims] | None,
        native_client_ids: frozenset[str],
        worker_limits: WorkerLimits | None,
    ) -> None:
        if not _strict_identifier_text(client_id):
            raise_config("Apple OAuth client_id must not be blank")
        if (jwks is None) == (verifier is None):
            raise_config("Apple OAuth provider requires exactly one of jwks or verifier")
        if verifier is not None and worker_limits is not None:
            raise_config("Apple OAuth provider does not accept worker_limits when verifier is provided")
        if jwks is not None and not isinstance(cast("object", jwks), JWKSProvider):
            raise_config("Apple OAuth provider jwks must implement JWKSProvider")
        if worker_limits is not None and not isinstance(cast("object", worker_limits), WorkerLimits):
            raise_config("Apple OAuth provider worker_limits must be WorkerLimits")
        if native_client_ids.__class__ is not frozenset or any(
            not _strict_identifier_text(bundle_id) for bundle_id in native_client_ids
        ):
            raise_config("Apple native_client_ids must be a frozenset of non-blank identifiers")
        if isinstance(client_secret, AppleClientSecretSigner) and client_secret.client_id != client_id:
            raise_config("AppleClientSecretSigner.client_id must match AppleOAuthProvider.client_id")
        if client_secret is not None and not _valid_secret_input(client_secret):
            raise_config("Apple client_secret must be SecretStr, AppleClientSecretSigner, or a sync callable")

    @staticmethod
    def _validate_scopes_and_response_mode(scopes: frozenset[str], response_mode: OAuthResponseMode) -> frozenset[str]:
        normalized_scopes = frozenset(scopes)
        if not normalized_scopes or not normalized_scopes.issubset(_APPLE_ALLOWED_SCOPES):
            raise_config("Apple OAuth scopes must be a non-empty subset of openid, name, and email")
        if response_mode not in {"query", "form_post"}:
            raise_config("Apple OAuth response_mode must be 'query' or 'form_post'")
        if response_mode == "query" and normalized_scopes.intersection(_APPLE_FORM_POST_SCOPES):
            raise_config("Apple OAuth requires response_mode='form_post' when requesting name or email scopes")
        return normalized_scopes

    @staticmethod
    def _validate_native_secrets(
        native_client_secrets: Mapping[str, SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner] | None,
        native_client_ids: frozenset[str],
        client_id: str,
    ) -> Mapping[str, SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner]:
        if native_client_secrets is None:
            return FrozenDict({})
        if not isinstance(cast("object", native_client_secrets), Mapping):
            raise_config("Apple native_client_secrets must be a mapping")
        allowed = native_client_ids | {client_id}
        normalized: dict[str, SecretStr | OAuthClientSecretFactory | AppleClientSecretSigner] = {}
        for audience, secret in native_client_secrets.items():
            if audience not in allowed or not _valid_secret_input(secret):
                raise_config("Apple native_client_secrets entries must match configured audiences and secret types")
            if isinstance(secret, AppleClientSecretSigner) and secret.client_id != audience:
                raise_config("Apple native_client_secrets signer client_id must match its audience key")
            normalized[audience] = secret
        return FrozenDict(normalized)


async def _verify_apple_jws(  # noqa: PLR0913 - explicit JWKS and worker verification boundary
    token: str,
    *,
    jwks: JWKSProvider,
    issuer: str,
    jwks_uri: str,
    worker_limits: WorkerLimits,
    now: datetime,
    maximum_token_bytes: int,
) -> Mapping[str, JSONValue] | InvalidCredentials | VerificationUnavailable:
    route = parse_unverified_jwt_route(token, maximum_token_bytes=maximum_token_bytes)
    if isinstance(route, InvalidCredentials):
        return route
    key_id = _validate_apple_header(route.header)
    if isinstance(key_id, InvalidCredentials):
        return key_id
    selection = cast("object", await jwks.select_key(issuer, jwks_uri, key_id, _APPLE_SIGNING_ALGORITHM, now=now))
    if not isinstance(selection, VerificationKey):
        return (
            selection
            if isinstance(selection, (InvalidCredentials, VerificationUnavailable))
            else VerificationUnavailable()
        )
    verify = partial(verify_signature, token, prepared_verification_key(selection), _APPLE_SIGNING_ALGORITHM)
    try:
        await run_worker(
            verify,
            limiter=worker_limits.crypto_limiter,
            worker_timeout=worker_limits.timeout,
            metrics=NoOpSecurityMetrics(),
            operation_metric="security.jwt.verify_duration",
        )
    except (PyJWTError, TypeError, ValueError):
        return _INVALID
    except Exception:  # noqa: BLE001 - unexpected crypto worker failure fails closed as unavailable
        return VerificationUnavailable()
    return route.payload


def _load_apple_user_document(payload: str | Mapping[str, object]) -> Mapping[str, object]:
    raw_payload = cast("object", payload)
    if isinstance(raw_payload, str) and raw_payload.__class__ is str:
        if not raw_payload.strip():
            message = "Apple user payload must not be blank"
            raise ValueError(message)
        if len(raw_payload.encode("utf-8")) > _MAXIMUM_USER_JSON_BYTES:
            message = "Apple user payload exceeds maximum size"
            raise ValueError(message)
        try:
            loaded = cast(
                "JSONValue", json.loads(raw_payload, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
            )
        except (RecursionError, ValueError) as exc:
            message = "Apple user payload is not valid JSON"
            raise ValueError(message) from exc
        if loaded.__class__ is not dict:
            message = "Apple user payload must be a JSON object"
            raise ValueError(message)
        try:
            validate_depth(loaded, maximum=_MAXIMUM_USER_JSON_DEPTH)
        except ValueError as exc:
            message = "Apple user payload exceeds maximum nesting depth"
            raise ValueError(message) from exc
        return cast("Mapping[str, object]", loaded)
    if isinstance(raw_payload, Mapping):
        try:
            validate_depth(cast("JSONValue", raw_payload), maximum=_MAXIMUM_USER_JSON_DEPTH)
        except ValueError as exc:
            message = "Apple user payload exceeds maximum nesting depth"
            raise ValueError(message) from exc
        return cast("Mapping[str, object]", raw_payload)
    message = "Apple user payload must be a JSON string or mapping"
    raise ValueError(message)


def _validate_apple_header(header: Mapping[str, JSONValue]) -> str | InvalidCredentials:
    if header.get("alg") != _APPLE_SIGNING_ALGORITHM:
        return _INVALID
    if _FORBIDDEN_JOSE_HEADERS.intersection(header):
        return _INVALID
    if "typ" in header:
        token_type = header["typ"]
        if not isinstance(token_type, str) or token_type.lower() != "jwt":
            return _INVALID
    key_id = header.get("kid")
    if not isinstance(key_id, str) or not is_strict_identifier(key_id):
        return _INVALID
    return key_id


def _normalize_audiences_config(value: frozenset[str] | str, *, subject: str) -> frozenset[str]:
    raw = cast("object", value)
    if isinstance(raw, str) and raw.__class__ is str:
        if not _strict_identifier_text(raw):
            raise_config(f"{subject} audiences must not be blank")
        return frozenset({raw})
    if isinstance(raw, AbstractSet):
        items = tuple(cast("AbstractSet[object]", raw))
        if not items or any(not _strict_identifier_text(item) for item in items):
            raise_config(f"{subject} audiences must contain non-blank identifiers")
        return frozenset(cast("tuple[str, ...]", items))
    raise ImproperlyConfiguredException(detail=f"{subject} audiences must be a string or set of strings")


def _parse_apple_bool(value: object, *, default: bool) -> bool:
    parsed = _parse_apple_optional_bool(value)
    return default if parsed is None else parsed


def _parse_apple_optional_bool(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool) and value.__class__ is bool:
        return value
    if isinstance(value, str) and value.__class__ is str:
        if value == "true":
            return True
        if value == "false":
            return False
    message = "Apple boolean claim must be a bool or 'true'/'false' string"
    raise ValueError(message)


def _normalize_optional_name(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value.__class__ is not str:
        message = "Apple user name part must be a string"
        raise ValueError(message)
    cleaned = value.strip()
    if not cleaned:
        return None
    if not _valid_profile_text(cleaned, maximum=_MAXIMUM_NAME_LENGTH):
        message = "Apple user name part is invalid"
        raise ValueError(message)
    return cleaned


def _normalize_optional_email(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value.__class__ is not str:
        message = "Apple email must be a string"
        raise ValueError(message)
    cleaned = value.strip()
    if not cleaned:
        return None
    if not _valid_email_text(cleaned):
        message = "Apple email is invalid"
        raise ValueError(message)
    return cleaned


def _valid_profile_text(value: str, *, maximum: int) -> bool:
    return (
        value.__class__ is str
        and bool(value.strip())
        and len(value) <= maximum
        and all(ord(ch) >= _ASCII_CONTROL_LIMIT and ord(ch) != _ASCII_DELETE for ch in value)
    )


def _valid_email_text(value: str) -> bool:
    if (
        value.__class__ is not str
        or not value
        or len(value) > _MAXIMUM_EMAIL_LENGTH
        or any(ch.isspace() or ord(ch) < _ASCII_CONTROL_LIMIT or ord(ch) == _ASCII_DELETE for ch in value)
    ):
        return False
    local, separator, domain = value.partition("@")
    return bool(separator and local and domain and "@" not in domain)


def _parse_unix_seconds(value: object) -> datetime | None:
    if not isinstance(value, int) or value.__class__ is not int:
        return None
    if not 0 <= value <= _MAXIMUM_TIMESTAMP:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _parse_event_timestamp(value: object) -> datetime | None:
    if not isinstance(value, int) or value.__class__ is not int:
        return None
    if 0 <= value <= _MAXIMUM_TIMESTAMP:
        return _parse_unix_seconds(value)
    if _MILLISECOND_TIMESTAMP_FLOOR <= value <= _MAXIMUM_MILLISECOND_TIMESTAMP:
        try:
            return datetime.fromtimestamp(value / 1_000, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _optional_aware_now(value: datetime | None) -> datetime | None:
    now = datetime.now(timezone.utc) if value is None else value
    if not _aware_time(now):
        return None
    return now.astimezone(timezone.utc)


def _verification_time(value: datetime | None) -> datetime:
    resolved = _optional_aware_now(value)
    if resolved is None:
        _raise_provider()
    return resolved


def _unwrap_non_empty_secret(value: SecretStr | str) -> str:
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    if value.__class__ is str and value.strip():
        return value
    raise OAuthProviderError


def _valid_secret_input(value: object) -> bool:
    return value.__class__ is SecretStr or (callable(value) and not iscoroutinefunction(value))


def _strict_identifier_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.__class__ is str
        and is_strict_identifier(value)
        and not any(ch.isspace() for ch in value)
    )


def _optional_strict_text(value: object) -> str | None:
    if value is None:
        return None
    if not _strict_identifier_text(value):
        _raise_provider()
    return cast("str", value)


def _authentication_methods(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        _raise_provider()
    methods = cast("list[object] | tuple[object, ...]", value)
    if any(not _strict_identifier_text(method) for method in methods) or len(methods) != len(
        set(cast("list[str] | tuple[str, ...]", methods))
    ):
        _raise_provider()
    return tuple(cast("list[str] | tuple[str, ...]", methods))


def _authentication_time(value: object) -> datetime | None:
    if value is None:
        return None
    parsed = _parse_unix_seconds(value)
    if parsed is None:
        _raise_provider()
    return parsed


def _aware_time(value: object) -> bool:
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


def _freeze_mapping(value: Mapping[str, object]) -> Mapping[str, object]:
    return FrozenDict({key: _freeze_value(item) for key, item in value.items()})


def _freeze_value(value: object) -> object:
    if isinstance(value, Mapping):
        mapping = cast("Mapping[str, object]", value)
        return FrozenDict({key: _freeze_value(item) for key, item in mapping.items()})
    if isinstance(value, (list, tuple)):
        items = cast("list[object] | tuple[object, ...]", value)
        return tuple(_freeze_value(item) for item in items)
    return value


def _raise_provider() -> NoReturn:
    raise OAuthProviderError
