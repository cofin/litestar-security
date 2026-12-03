"""Authoritative verification of Google IAP signed assertions."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Generic, Literal, TypeAlias, TypeVar, cast
from urllib.parse import urlsplit

from litestar.connection import ASGIConnection
from litestar.exceptions import ImproperlyConfiguredException
from litestar.openapi.spec import SecurityScheme

from litestar_security._internal import FrozenDict
from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    AuthenticationOutcome,
    CredentialExtraction,
    CredentialSlot,
    IdentityResolver,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
)
from litestar_security.config import WorkerLimits
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers._internal import DynamicVerifierCache, JSONValue
from litestar_security.providers.jwks import JWKSProvider
from litestar_security.providers.jwks._verification import verify_jwks_jwt
from litestar_security.providers.jwt import JWTClaims, JWTValidationConfig, PyJWTVerifier
from litestar_security.providers.jwt._internal import is_strict_identifier

__all__ = (
    "GoogleIAPAudienceResolver",
    "GoogleIAPClaims",
    "GoogleIAPConfig",
    "GoogleIAPExternalIdentity",
    "GoogleIAPRequestAudience",
    "GoogleIAPWorkforceIdentity",
)


UserT = TypeVar("UserT")

GoogleIAPAudienceResolver: TypeAlias = Callable[[ASGIConnection[Any, Any, Any, Any]], str | frozenset[str]]
"""Return the audience one request's assertion must carry.

Called synchronously once per presented assertion, so it must not block.
"""

_IAP_ISSUER = "https://cloud.google.com/iap"
_IAP_JWKS_URI = "https://www.gstatic.com/iap/verify/public_key-jwk"
_IAP_HEADER = "X-Goog-IAP-JWT-Assertion"
_IAP_MECHANISM_NAME = "google-iap"
_IAP_SCHEME_NAME = "GoogleIAP"
_IAP_SUBJECT_PREFIX = "accounts.google.com:"
_REQUEST_AUDIENCE_PLACEHOLDER = "urn:litestar-security:iap:request-derived-audience"
_HTTPS_PREFIX = "https://"
_TYPED_CLAIM_NAMES = frozenset({
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "nbf",
    "jti",
    "email",
    "azp",
    "hd",
    "google",
    "gcip",
    "identity_source",
    "workforce_identity",
    "iam_principal",
})
_SPIFFE_URI_PREFIXES = (
    "principal://agents.global.",
    "principalSet://agents.global.",
    "principal://agents-nonprod.global.",
    "principalSet://agents-nonprod.global.",
    "spiffe://",
)
_SERVICE_ACCOUNT_DOMAIN = "gserviceaccount.com"
_SERVICE_ACCOUNT_DOMAIN_SUFFIX = ".gserviceaccount.com"
_MAXIMUM_ASSERTION_BYTES = 16_384
_MAXIMUM_ASSERTION_LIFETIME = timedelta(minutes=10)
_MAXIMUM_SIGN_IN_ATTRIBUTES = 32
_MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH = 1_024
_MAXIMUM_ACCESS_LEVELS = 64


@dataclass(frozen=True, slots=True)
class GoogleIAPExternalIdentity:
    """Validated external Identity Platform identity nested in an IAP assertion."""

    subject: str
    email: str | None = None
    email_verified: bool | None = None
    sign_in_provider: str | None = None
    tenant: str | None = None
    sign_in_attributes: Mapping[str, str] = field(default_factory=lambda: FrozenDict({}))


@dataclass(frozen=True, slots=True)
class GoogleIAPWorkforceIdentity:
    """Validated Workforce Identity Federation block nested in an IAP assertion."""

    iam_principal: str
    workforce_pool_name: str | None = None


@dataclass(frozen=True, slots=True)
class GoogleIAPClaims:
    """Verified IAP identity fields offered to the application resolver.

    ``subject`` is ``None`` only when the mechanism was configured with
    ``subject_required=False`` and the assertion carried no ``sub``.
    ``additional_claims`` holds the verified top-level claims named by
    ``GoogleIAPConfig.additional_claim_names`` and nothing else.
    """

    subject: str | None = None
    email: str | None = None
    authorized_party: str | None = None
    hosted_domain: str | None = None
    access_levels: tuple[str, ...] = ()
    device_id: str | None = None
    external_identity: GoogleIAPExternalIdentity | None = None
    identity_source: str | None = None
    workforce_identity: GoogleIAPWorkforceIdentity | None = None
    iam_principal: str | None = None
    additional_claims: Mapping[str, JSONValue] = field(default_factory=lambda: FrozenDict({}))

    @property
    def normalized_subject(self) -> str | None:
        """Return ``subject`` with the leading ``accounts.google.com:`` prefix stripped."""
        return None if self.subject is None else self.subject.removeprefix(_IAP_SUBJECT_PREFIX)

    @property
    def spiffe_id(self) -> str | None:
        """Return the SPIFFE or Google Cloud Agent Identity principal URI when present.

        Recognizes production (``agents.global.``) and nonprod (``agents-nonprod.global.``)
        ``principal://`` and ``principalSet://`` URIs alongside ``spiffe://`` URIs,
        read from ``iam_principal`` first and ``normalized_subject`` second.
        Returns ``None`` when ``external_identity`` is present (GCIP assertions)
        or when neither value is a well-formed SPIFFE / Agent Identity URI.
        """
        if self.external_identity is not None:
            return None
        for candidate in (self.iam_principal, self.normalized_subject):
            if candidate is not None and self._is_agent_principal_uri(candidate):
                return candidate
        return None

    @property
    def is_service_account(self) -> bool:
        """Return ``True`` when the assertion represents a Google Cloud service account."""
        if self.external_identity is not None or self.hosted_domain is not None or self.email is None:
            return False
        if self._contains_control_or_whitespace(self.email):
            return False
        local_part, separator, domain = self.email.partition("@")
        if not local_part or separator != "@" or "@" in domain:
            return False
        normalized_domain = domain.lower()
        return normalized_domain == _SERVICE_ACCOUNT_DOMAIN or normalized_domain.endswith(
            _SERVICE_ACCOUNT_DOMAIN_SUFFIX
        )

    @property
    def is_agent_identity(self) -> bool:
        """Return ``True`` when the assertion represents a SPIFFE or Agent Identity principal."""
        return self.spiffe_id is not None

    @property
    def is_machine_principal(self) -> bool:
        """Return ``True`` when the assertion represents a service account or agent identity."""
        return self.is_service_account or self.is_agent_identity

    @staticmethod
    def _contains_control_or_whitespace(value: str) -> bool:
        """Return ``True`` when ``value`` contains whitespace or non-printable control characters."""
        return any(not character.isprintable() or character.isspace() for character in value)

    @classmethod
    def _is_agent_principal_uri(cls, candidate: str) -> bool:
        """Return ``True`` when ``candidate`` is a well-formed SPIFFE or Agent Identity URI."""
        if (
            not candidate.startswith(_SPIFFE_URI_PREFIXES)
            or "?" in candidate
            or "#" in candidate
            or cls._contains_control_or_whitespace(candidate)
        ):
            return False
        _, _, remainder = candidate.partition("://")
        authority, slash, workload_path = remainder.partition("/")
        return not (
            not authority
            or authority.startswith(".")
            or authority.endswith(".")
            or slash != "/"
            or any(segment in {"", ".", ".."} for segment in workload_path.split("/"))
        )


@dataclass(frozen=True, slots=True)
class GoogleIAPRequestAudience:
    """Expect ``aud`` to equal a configured origin followed by the request path.

    Use as ``GoogleIAPConfig.audience`` when the assertion's audience is the
    called URL without its query string or fragment. Each origin is
    ``https://host[:port]`` and comes from configuration, never from the
    ``Host`` or ``X-Forwarded-*`` request headers, so an assertion issued for
    another service cannot be replayed by naming that service's host. The path
    is the raw request path, and the comparison is an exact string match.
    """

    origins: str | frozenset[str]

    def __post_init__(self) -> None:
        """Normalize the origins and reject anything other than a bare HTTPS origin."""
        given = cast("object", self.origins)
        origins = frozenset({given}) if isinstance(given, str) else given
        if (
            not isinstance(origins, (frozenset, set))
            or not origins
            or any(not self._valid_origin(origin) for origin in cast("frozenset[object]", origins))
        ):
            raise ImproperlyConfiguredException(detail="Google IAP request audience origins are invalid")
        object.__setattr__(self, "origins", frozenset(cast("frozenset[str]", origins)))

    def __call__(self, connection: ASGIConnection[Any, Any, Any, Any]) -> frozenset[str]:
        """Return every configured origin joined to the raw request path.

        Args:
            connection: The incoming connection.

        Returns:
            The accepted audiences, or an empty set when the request path is
            not plain ASCII, which rejects the assertion.
        """
        scope = cast("Mapping[str, object]", connection.scope)
        raw_path = scope.get("raw_path")
        if isinstance(raw_path, bytes) and raw_path:
            try:
                path = raw_path.partition(b"?")[0].decode("ascii")
            except UnicodeDecodeError:
                return frozenset()
        else:
            path = cast("str", scope.get("path", ""))
        if not path.startswith("/") or not is_strict_identifier(path) or "#" in path:
            return frozenset()
        return frozenset(f"{origin}{path}" for origin in cast("frozenset[str]", self.origins))

    @staticmethod
    def _valid_origin(value: object) -> bool:
        if not isinstance(value, str) or not is_strict_identifier(value) or not value.startswith(_HTTPS_PREFIX):
            return False
        try:
            parts = urlsplit(value)
            port = parts.port
        except ValueError:
            return False
        del port
        return bool(
            parts.hostname
            and parts.username is None
            and parts.password is None
            and parts.netloc == value[len(_HTTPS_PREFIX) :]
            and not parts.path
            and not parts.query
            and not parts.fragment
            and "?" not in value
            and "#" not in value
            and not any(character.isspace() for character in value)
        )


@dataclass(frozen=True, slots=True)
class GoogleIAPConfig(Generic[UserT]):
    """Pinned trust configuration for Google IAP signed assertions.

    The defaults verify the standard IAP assertion header. Every option below
    that widens them is explicit and applies to this one mechanism only:

    * ``issuer`` accepts one alternate ``https`` issuer. The mechanism still
      accepts exactly that ``iss``, so an assertion signed by the same key set
      for another issuer is rejected.
    * ``audience`` accepts a callable, such as :class:`GoogleIAPRequestAudience`,
      when the expected audience depends on the request.
    * ``name`` names the credential slot and mechanism, so several IAP
      configurations can be registered together.
    * ``subject_required=False`` accepts an assertion with no ``sub``. The
      identity resolver then receives ``subject=None`` and decides from the
      other verified claims.
    * ``additional_claim_names`` copies the named verified top-level claims
      into ``GoogleIAPClaims.additional_claims``.
    """

    audience: str | frozenset[str] | GoogleIAPAudienceResolver
    identity_resolver: IdentityResolver[GoogleIAPClaims, UserT]
    jwks: JWKSProvider
    issuer: str = _IAP_ISSUER
    header_name: str = _IAP_HEADER
    clock_skew: timedelta = timedelta(seconds=30)
    worker_limits: WorkerLimits = field(default_factory=WorkerLimits, repr=False, compare=False)
    name: str = _IAP_MECHANISM_NAME
    subject_required: bool = True
    additional_claim_names: frozenset[str] = frozenset()
    _validation: JWTValidationConfig = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Normalize the audience and reject configurable trust downgrades."""
        audience = cast("object", self.audience)
        request_derived = callable(audience)
        audiences = (
            frozenset({_REQUEST_AUDIENCE_PLACEHOLDER}) if request_derived else self._normalized_audiences(audience)
        )
        claim_names = self._normalized_claim_names(self.additional_claim_names)
        resolver = cast("object", self.identity_resolver)
        jwks = cast("object", self.jwks)
        if (
            audiences is None
            or claim_names is None
            or not self._valid_issuer(self.issuer)
            or not self._valid_header_name(self.header_name)
            or not self._valid_name(self.name)
            or self.subject_required.__class__ is not bool
            or self.clock_skew.__class__ is not timedelta
            or self.clock_skew < timedelta(0)
            or not isinstance(cast("object", self.worker_limits), WorkerLimits)
            or not callable(getattr(resolver, "resolve", None))
            or not isinstance(jwks, JWKSProvider)
        ):
            raise ImproperlyConfiguredException(detail="Google IAP configuration is invalid")
        required_claims = frozenset({"iss", "aud", "iat", "exp"})
        validation = JWTValidationConfig(
            issuer=self.issuer,
            audiences=audiences,
            algorithms=frozenset({"ES256"}),
            required_claims=required_claims.union({"sub"}) if self.subject_required else required_claims,
            access_token_profile=False,
            subject_required=self.subject_required,
            clock_skew=self.clock_skew,
            token_types=frozenset({"JWT"}),
        )
        if not request_derived:
            object.__setattr__(self, "audience", audiences)
        object.__setattr__(self, "additional_claim_names", claim_names)
        object.__setattr__(self, "_validation", validation)

    def build(
        self, *, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    ) -> "tuple[CredentialSlot[str], AuthenticationMechanism[str, GoogleIAPClaims, UserT]]":
        """Build this configuration's IAP assertion slot and authoritative mechanism.

        Args:
            clock: Time source used for key freshness and claim validation.

        Returns:
            The signed-header slot and paired IAP mechanism.
        """
        if not callable(clock):
            raise ImproperlyConfiguredException(detail="Google IAP clock must be callable")
        slot = _GoogleIAPSlot(header_name=self.header_name, name=self.name)
        authenticator = _GoogleIAPAuthenticator(
            config=self, validation=self._validation, clock=clock, name=self.name, slot=self.name
        )
        return slot, AuthenticationMechanism(
            authenticator=authenticator,
            resolver=self.identity_resolver,
            scheme_name=_IAP_SCHEME_NAME if self.name == _IAP_MECHANISM_NAME else self.name,
            security_scheme=SecurityScheme(
                type="apiKey",
                name=self.header_name,
                security_scheme_in="header",
                description=(
                    "Assertion header injected by Google IAP; normal API clients must not supply this value manually."
                ),
            ),
        )

    @staticmethod
    def _valid_header_name(value: object) -> bool:
        if not isinstance(value, str) or not value or value != value.strip():
            return False
        return all(
            character.isascii() and (character.isalnum() or character in "!#$%&'*+-.^_`|~") for character in value
        )

    @staticmethod
    def _valid_name(value: object) -> bool:
        return isinstance(value, str) and is_strict_identifier(value)

    @staticmethod
    def _valid_issuer(value: object) -> bool:
        if value == _IAP_ISSUER:
            return True
        if not isinstance(value, str) or not is_strict_identifier(value) or not value.startswith(_HTTPS_PREFIX):
            return False
        try:
            parts = urlsplit(value)
            port = parts.port
        except ValueError:
            return False
        del port
        return bool(
            parts.hostname
            and parts.username is None
            and parts.password is None
            and not parts.query
            and not parts.fragment
            and "?" not in value
            and "#" not in value
            and not any(character.isspace() for character in value)
        )

    @staticmethod
    def _normalized_audiences(value: object) -> frozenset[str] | None:
        audiences = frozenset({value}) if isinstance(value, str) else value
        if (
            not isinstance(audiences, (frozenset, set))
            or not audiences
            or any(
                not isinstance(item, str) or not item.strip() or item == _REQUEST_AUDIENCE_PLACEHOLDER
                for item in cast("frozenset[object]", audiences)
            )
        ):
            return None
        return frozenset(cast("frozenset[str]", audiences))

    @staticmethod
    def _normalized_claim_names(value: object) -> frozenset[str] | None:
        if not isinstance(value, (frozenset, set, tuple, list)):
            return None
        names = frozenset(cast("frozenset[object]", value))
        if any(
            not isinstance(name, str) or not is_strict_identifier(name) or name in _TYPED_CLAIM_NAMES for name in names
        ):
            return None
        return cast("frozenset[str]", names)


@dataclass(slots=True)
class _GoogleIAPSlot:
    header_name: str
    name: str = _IAP_MECHANISM_NAME

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[str]:
        expected = self.header_name.lower().encode("ascii")
        values = tuple(value for name, value in connection.scope["headers"] if name.lower() == expected)
        if not values:
            return NoCredentials()
        if len(values) != 1 or not values[0] or len(values[0]) > _MAXIMUM_ASSERTION_BYTES:
            return InvalidCredentials()
        try:
            return PresentedCredential(values[0].decode("ascii"))
        except (AttributeError, UnicodeDecodeError):
            return InvalidCredentials()


@dataclass(slots=True)
class _GoogleIAPAuthenticator(Generic[UserT]):
    config: GoogleIAPConfig[UserT]
    validation: JWTValidationConfig
    clock: Callable[[], datetime] = field(repr=False)
    name: str = _IAP_MECHANISM_NAME
    slot: str = _IAP_MECHANISM_NAME
    participates_by_default: bool = True
    _verifiers: DynamicVerifierCache[PyJWTVerifier] = field(
        default_factory=DynamicVerifierCache[PyJWTVerifier], init=False, repr=False, compare=False
    )

    async def authenticate(
        self, credential: str, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> AuthenticationOutcome[GoogleIAPClaims]:
        audiences: frozenset[str] | None = None
        audience_resolver = cast("object", self.config.audience)
        if callable(audience_resolver):
            try:
                resolved_audience: object = audience_resolver(connection)
            except Exception:  # noqa: BLE001 - application port failures become one sanitized outcome
                return VerificationUnavailable()
            audiences = self._resolved_audiences(resolved_audience)
            if audiences is None:
                return InvalidCredentials()
        outcome = await verify_jwks_jwt(
            credential,
            config=self.validation,
            jwks=self.config.jwks,
            jwks_uri=_IAP_JWKS_URI,
            verifiers=self._verifiers,
            mechanism_name=self.name,
            slot_name=self.slot,
            worker_limits=self.config.worker_limits,
            now=self.clock(),
            maximum_token_bytes=_MAXIMUM_ASSERTION_BYTES,
            audiences=audiences,
        )
        if not isinstance(outcome, Authenticated):
            return outcome
        claims = outcome.claims
        if claims.expires_at - claims.issued_at > _MAXIMUM_ASSERTION_LIFETIME + (self.config.clock_skew * 2):
            return InvalidCredentials()
        subject = claims.subject
        email = self._optional_claim(claims, "email")
        authorized_party = self._optional_claim(claims, "azp")
        hosted_domain = self._optional_claim(claims, "hd")
        google = self._google_claims(claims.raw.get("google"))
        external_identity = self._external_identity(claims.raw.get("gcip"))
        identity_source = self._bounded_text(claims.raw.get("identity_source"))
        iam_principal = self._bounded_text(claims.raw.get("iam_principal"))
        workforce_identity = self._workforce_identity(claims.raw.get("workforce_identity"))
        if (
            (subject is None and self.config.subject_required)
            or email is False
            or authorized_party is False
            or hosted_domain is False
            or google is None
            or external_identity is False
            or identity_source is False
            or iam_principal is False
            or workforce_identity is False
        ):
            return InvalidCredentials()
        access_levels, device_id = google
        additional_claims = {
            name: claims.raw[name] for name in sorted(self.config.additional_claim_names) if name in claims.raw
        }
        return Authenticated(
            claims=GoogleIAPClaims(
                subject=subject,
                email=cast("str | None", email),
                authorized_party=cast("str | None", authorized_party),
                hosted_domain=cast("str | None", hosted_domain),
                access_levels=access_levels,
                device_id=device_id,
                external_identity=external_identity,
                identity_source=identity_source,
                workforce_identity=workforce_identity,
                iam_principal=iam_principal,
                additional_claims=FrozenDict(additional_claims),
            ),
            evidence=AuthenticationEvidence(
                mechanism=self.name,
                slot=self.slot,
                authenticated_at=claims.issued_at,
                expires_at=claims.expires_at,
                methods=frozenset({"iap"}),
                traits=frozenset({"federated"}),
            ),
        )

    @staticmethod
    def _resolved_audiences(value: object) -> frozenset[str] | None:
        audiences = frozenset({value}) if isinstance(value, str) else value
        if (
            not isinstance(audiences, (frozenset, set))
            or not audiences
            or any(
                not isinstance(item, str) or not is_strict_identifier(item) or item == _REQUEST_AUDIENCE_PLACEHOLDER
                for item in cast("frozenset[object]", audiences)
            )
        ):
            return None
        return frozenset(cast("frozenset[str]", audiences))

    @staticmethod
    def _bounded_text(value: object) -> str | Literal[False] | None:
        if value is None:
            return None
        if (
            not isinstance(value, str)
            or not value
            or len(value) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
            or any(not character.isprintable() or character.isspace() for character in value)
        ):
            return False
        return value

    @classmethod
    def _workforce_identity(cls, value: object) -> GoogleIAPWorkforceIdentity | Literal[False] | None:
        if value is None:
            return None
        if not isinstance(value, Mapping):
            return False
        claims = cast("Mapping[str, object]", value)
        iam_principal = cls._bounded_text(claims.get("iam_principal"))
        workforce_pool_name = cls._bounded_text(claims.get("workforce_pool_name"))
        if not iam_principal or workforce_pool_name is False:
            return False
        return GoogleIAPWorkforceIdentity(iam_principal=iam_principal, workforce_pool_name=workforce_pool_name)

    @staticmethod
    def _google_claims(value: object) -> tuple[tuple[str, ...], str | None] | None:
        if value is None:
            return (), None
        if not isinstance(value, Mapping):
            return None
        claims = cast("Mapping[str, object]", value)
        access_levels = claims.get("access_levels", [])
        device_id = claims.get("device_id")
        typed_access_levels = cast("Sequence[object]", access_levels)
        if (
            not isinstance(access_levels, Sequence)
            or isinstance(access_levels, (str, bytes))
            or len(typed_access_levels) > _MAXIMUM_ACCESS_LEVELS
            or any(
                not isinstance(item, str) or not item or len(item) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
                for item in typed_access_levels
            )
            or (
                device_id is not None
                and (
                    not isinstance(device_id, str)
                    or not device_id
                    or len(device_id) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
                )
            )
        ):
            return None
        return tuple(cast("Sequence[str]", access_levels)), device_id

    @staticmethod
    def _external_identity(value: object) -> GoogleIAPExternalIdentity | Literal[False] | None:
        if value is None:
            return None
        if not isinstance(value, Mapping):
            return False
        claims = cast("Mapping[str, object]", value)
        subject = claims.get("sub")
        email = claims.get("email")
        email_verified = claims.get("email_verified")
        provider = claims.get("sign_in_provider")
        tenant = claims.get("tenant")
        attributes = claims.get("sign_in_attributes", {})
        typed_attributes = cast("Mapping[object, object]", attributes)
        optional_text = (email, provider, tenant)
        if (
            not isinstance(subject, str)
            or not subject
            or len(subject) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
            or any(
                item is not None
                and (not isinstance(item, str) or not item or len(item) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH)
                for item in optional_text
            )
            or (email_verified is not None and email_verified.__class__ is not bool)
            or not isinstance(attributes, Mapping)
            or len(typed_attributes) > _MAXIMUM_SIGN_IN_ATTRIBUTES
            or any(
                not isinstance(key, str)
                or not key
                or not isinstance(item, str)
                or len(key) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
                or len(item) > _MAXIMUM_SIGN_IN_ATTRIBUTE_LENGTH
                for key, item in typed_attributes.items()
            )
        ):
            return False
        typed_email_verified = email_verified if isinstance(email_verified, bool) else None
        return GoogleIAPExternalIdentity(
            subject=subject,
            email=cast("str | None", email),
            email_verified=typed_email_verified,
            sign_in_provider=cast("str | None", provider),
            tenant=cast("str | None", tenant),
            sign_in_attributes=FrozenDict(dict(cast("Mapping[str, str]", attributes))),
        )

    @staticmethod
    def _optional_claim(claims: JWTClaims, name: str) -> str | bool | None:
        value = claims.raw.get(name)
        if value is None:
            return None
        if not isinstance(value, str) or not value:
            return False
        return value
