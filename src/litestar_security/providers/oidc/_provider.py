"""OIDC provider lifecycle layered over OAuth and a distinct JWT verifier."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import cast

from litestar_security._internal import exact_bool, strict_trimmed_text
from litestar_security.authentication import Authenticated
from litestar_security.providers._http import HTTPBackend, HTTPTransport, HTTPTransportInput, _bind_default_transport
from litestar_security.providers._internal import AddressResolver, raise_config
from litestar_security.providers.jwks import JWKSJWTVerifier, JWKSProvider
from litestar_security.providers.jwt import JWTClaims, JWTValidationConfig, JWTVerifier
from litestar_security.providers.oauth import (
    OAuthClientAuth,
    OAuthEndpointConfig,
    OAuthHTTPPolicy,
    OAuthProviderClient,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from litestar_security.providers.oauth._provider import (
    parse_authentication_methods,
    parse_authentication_time,
    raise_provider,
    validate_authorized_party,
    validate_nonce,
)
from litestar_security.providers.oidc._discovery import OIDCDiscoveryClient, OIDCMetadata
from litestar_security.workers import WorkerLimits

__all__ = (
    "OIDCProvider",
    "discover_google_oidc_provider",
    "discover_oidc_provider",
    "google_oidc_provider",
    "keycloak_oidc_provider",
    "oidc_provider",
)


_GOOGLE_ISSUER = "https://accounts.google.com"
_DEFAULT_SCOPES = frozenset({"openid", "email", "profile"})
_ID_TOKEN_TYPES = frozenset({"jwt"})
_MAXIMUM_REAUTHENTICATION_AGE = 600
_MAXIMUM_TOKEN_BYTES = 16_384


@dataclass(frozen=True, slots=True)
class OIDCProvider:
    """OIDC code-flow provider with an independently configured ID-token verifier."""

    oauth: OAuthProviderClient
    metadata: OIDCMetadata
    verifier: JWTVerifier[JWTClaims]
    retain_tokens_by_default: bool = True

    def __post_init__(self) -> None:
        """Pin discovery, OAuth endpoints, and JWT trust to one issuer/client."""
        verifier_value = cast("object", self.verifier)
        if not isinstance(verifier_value, JWTVerifier):
            raise_config("OIDC provider requires a JWT verifier")
        config = verifier_value.config
        if (
            self.oauth.__class__ is not OAuthProviderClient
            or self.metadata.__class__ is not OIDCMetadata
            or self.metadata.authorization_endpoint is None
            or self.metadata.token_endpoint is None
            or self.oauth.config.authorization_endpoint != self.metadata.authorization_endpoint
            or self.oauth.config.token_endpoint != self.metadata.token_endpoint
            or config.issuer != self.metadata.issuer
            or config.audiences != frozenset({self.oauth.config.client_id})
            or config.access_token_profile
            or config.token_types != _ID_TOKEN_TYPES
            or not config.algorithms
            or not config.algorithms.issubset(self.metadata.algorithms)
            or "openid" not in self.oauth.config.required_scopes
            or self.retain_tokens_by_default.__class__ is not bool
        ):
            raise_config("OIDC provider trust configuration is inconsistent")

    @property
    def name(self) -> str:
        """Return the configured provider name."""
        return self.oauth.name

    @property
    def issuer(self) -> str:
        """Return the exact discovered issuer."""
        return self.metadata.issuer

    @property
    def end_session_endpoint(self) -> str | None:
        """Return the validated provider logout endpoint when advertised."""
        return self.metadata.end_session_endpoint

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Build the OAuth authorization URL.

        Args:
            start: The bound transaction start values.

        Returns:
            The fixed provider authorization URL.
        """
        return self.oauth.build_authorization_url(start)

    def build_reauthentication_url(self, start: OAuthTransactionStart, *, max_age: int) -> str:
        """Build a forced-authentication request using OIDC ``max_age``.

        Args:
            start: The bound authorization transaction.
            max_age: Maximum accepted signed authentication age, including zero.

        Returns:
            The authorization URL with the reserved ``max_age`` parameter.

        Raises:
            OAuthProviderError: If the age is invalid or provider state is inconsistent.
        """
        if max_age.__class__ is not int or not 0 <= max_age <= _MAXIMUM_REAUTHENTICATION_AGE:
            raise_provider()
        return f"{self.oauth.build_authorization_url(start)}&max_age={max_age}"

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Exchange a code through the composed OAuth client.

        Args:
            code: The provider authorization code.
            transaction: The consumed transaction.
            now: The authoritative response time.

        Returns:
            The validated provider token set.
        """
        return await self.oauth.exchange_code(code=code, transaction=transaction, now=now)

    async def resolve_identity(
        self, tokens: ProviderTokenSet, *, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderIdentity:
        """Verify the ID token and bind its claims to the consumed transaction.

        Args:
            tokens: The provider token response containing an ID token.
            transaction: The consumed transaction containing issuer and nonce bindings.
            now: The authoritative verification time.

        Returns:
            An immutable normalized provider identity.

        Raises:
            OAuthProviderError: If verification or any OIDC binding fails.
        """
        if (
            tokens.__class__ is not ProviderTokenSet
            or tokens.id_token is None
            or transaction.__class__ is not OAuthTransaction
            or transaction.provider != self.name
            or transaction.expected_issuer != self.issuer
            or transaction.nonce is None
        ):
            raise_provider()
        verification_time = self._verification_time(now)
        outcome = await self.verifier.verify(tokens.id_token.get_secret_value(), now=verification_time)
        if not isinstance(outcome, Authenticated):
            raise_provider()
        claims = outcome.claims
        raw = cast("Mapping[str, object]", claims.raw)
        if (
            claims.issuer != self.issuer
            or claims.subject is None
            or self.oauth.config.client_id not in claims.audiences
        ):
            raise_provider()
        validate_authorized_party(
            raw.get("azp"), audiences=claims.audiences, accepted=frozenset({self.oauth.config.client_id})
        )
        validate_nonce(raw.get("nonce"), transaction.nonce)
        display_name = self._optional_text(raw.get("name"))
        if display_name is None:
            display_name = self._optional_text(raw.get("preferred_username"))
        email = self._optional_text(raw.get("email"))
        email_verified = self._boolean(raw.get("email_verified", False))
        if email_verified and email is None:
            raise_provider()
        acr = self._optional_text(raw.get("acr"))
        amr = parse_authentication_methods(raw.get("amr"))
        authenticated_at = parse_authentication_time(raw.get("auth_time"))
        return ProviderIdentity(
            provider=self.name,
            issuer=claims.issuer,
            subject=claims.subject,
            display_name=display_name,
            email=email,
            email_verified=email_verified,
            raw_claims=raw,
            acr=acr,
            amr=amr,
            authenticated_at=authenticated_at,
        )

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Refresh provider credentials.

        Args:
            refresh_token: The protected refresh credential.
            current_scopes: Existing granted scopes when the provider omits them.
            now: The authoritative response time.

        Returns:
            The rotated token set.
        """
        return await self.oauth.refresh(refresh_token, current_scopes=current_scopes, now=now)

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Revoke a provider credential.

        Args:
            token: The credential to revoke.
            token_type_hint: Its optional standardized kind.
        """
        await self.oauth.revoke(token, token_type_hint=token_type_hint)

    def _bind_default_transport(self, transport: HTTPTransport) -> None:
        self.oauth._bind_default_transport(transport)  # noqa: SLF001
        _bind_default_transport(self.verifier, transport)
        jwks = getattr(self.verifier, "jwks", None)
        if jwks is not None:
            _bind_default_transport(jwks, transport)

    async def aclose(self) -> None:
        """Close the owned OAuth transport."""
        await self.oauth.aclose()

    @staticmethod
    def _boolean(value: object) -> bool:
        if not exact_bool(value):
            raise_provider()
        return value

    @staticmethod
    def _optional_text(value: object) -> str | None:
        if value is None:
            return None
        if not strict_trimmed_text(value, reject_controls=False):
            raise_provider()
        return value

    @staticmethod
    def _verification_time(value: datetime | None) -> datetime:
        now = value or datetime.now(timezone.utc)
        if now.tzinfo is None or now.utcoffset() is None:
            raise_provider()
        return now.astimezone(timezone.utc)


async def discover_oidc_provider(
    *,
    name: str,
    issuer: str,
    client_id: str,
    client_secret: SecretStr | None,
    discovery: OIDCDiscoveryClient,
    jwks: JWKSProvider,
    scopes: frozenset[str] = _DEFAULT_SCOPES,
    client_auth: OAuthClientAuth = OAuthClientAuth.CLIENT_SECRET_BASIC,
    worker_limits: WorkerLimits | None = None,
    http_policy: OAuthHTTPPolicy | None = None,
    transport: HTTPTransportInput | None = None,
    resolver: AddressResolver | None = None,
    http_backend: HTTPBackend | None = None,
) -> OIDCProvider:
    """Discover and construct OIDC over application-owned shared resources.

    Args:
        name: Stable local provider name.
        issuer: Exact issuer allowed by the discovery client.
        client_id: Registered OIDC client identifier.
        client_secret: Protected client secret when required.
        discovery: Shared application-owned discovery client.
        jwks: Shared application-owned JWKS provider.
        scopes: Allowlisted provider scopes.
        client_auth: Token endpoint client authentication method.
        worker_limits: Shared bounded crypto-worker budget.
        http_policy: Bounded OAuth transport policy.
        transport: Optional test or application transport for the OAuth client.
        resolver: Optional asynchronous endpoint address resolver for the OAuth client.
        http_backend: Optional HTTP client backend selector for the OAuth client.

    Returns:
        A discovered provider whose OAuth client is owned by the result.

    Raises:
        ImproperlyConfiguredException: If shared resources or trust inputs are invalid.
        OIDCDiscoveryError: If discovery fails.
    """
    metadata, verifier = await _discover_verifier(
        issuer=issuer, client_id=client_id, discovery=discovery, jwks=jwks, worker_limits=worker_limits
    )
    return oidc_provider(
        name=name,
        client_id=client_id,
        client_secret=client_secret,
        metadata=metadata,
        verifier=verifier,
        scopes=scopes,
        client_auth=client_auth,
        http_policy=http_policy,
        transport=transport,
        resolver=resolver,
        http_backend=http_backend,
    )


async def discover_google_oidc_provider(
    *,
    client_id: str,
    client_secret: SecretStr,
    discovery: OIDCDiscoveryClient,
    jwks: JWKSProvider,
    scopes: frozenset[str] = _DEFAULT_SCOPES,
    offline_access: bool = False,
    worker_limits: WorkerLimits | None = None,
    http_policy: OAuthHTTPPolicy | None = None,
    transport: HTTPTransportInput | None = None,
    resolver: AddressResolver | None = None,
    http_backend: HTTPBackend | None = None,
) -> OIDCProvider:
    """Discover Google's exact issuer using caller-owned shared resources."""
    metadata, verifier = await _discover_verifier(
        issuer=_GOOGLE_ISSUER, client_id=client_id, discovery=discovery, jwks=jwks, worker_limits=worker_limits
    )
    return google_oidc_provider(
        client_id=client_id,
        client_secret=client_secret,
        metadata=metadata,
        verifier=verifier,
        scopes=scopes,
        offline_access=offline_access,
        http_policy=http_policy,
        transport=transport,
        resolver=resolver,
        http_backend=http_backend,
    )


def oidc_provider(
    *,
    name: str,
    client_id: str,
    client_secret: SecretStr | None,
    metadata: OIDCMetadata,
    verifier: JWTVerifier[JWTClaims] | None = None,
    jwks: JWKSProvider | None = None,
    worker_limits: WorkerLimits | None = None,
    scopes: frozenset[str] = _DEFAULT_SCOPES,
    client_auth: OAuthClientAuth = OAuthClientAuth.CLIENT_SECRET_BASIC,
    revocation_endpoint: str | None = None,
    extra_authorization_parameters: Mapping[str, str] | None = None,
    http_policy: OAuthHTTPPolicy | None = None,
    transport: HTTPTransportInput | None = None,
    resolver: AddressResolver | None = None,
    http_backend: HTTPBackend | None = None,
) -> OIDCProvider:
    """Construct a generic OIDC provider from validated discovery metadata.

    Args:
        name: Stable local provider name.
        client_id: Registered OIDC client identifier.
        client_secret: Protected client secret, if required.
        metadata: Validated discovery result.
        verifier: Distinct verifier pinned to the issuer and client. Mutually exclusive with ``jwks``.
        jwks: Shared JWKS provider used to construct a ``JWKSJWTVerifier``. Mutually exclusive with ``verifier``.
        worker_limits: Bounded crypto-worker budget when constructing a verifier from ``jwks``.
        scopes: Allowed request scopes; ``openid`` is always required.
        client_auth: Token-endpoint client authentication method.
        revocation_endpoint: Optional fixed revocation endpoint.
        extra_authorization_parameters: Optional fixed authorization parameters.
        http_policy: Bounded OAuth transport policy.
        transport: Optional test or application transport for the OAuth client.
        resolver: Optional asynchronous endpoint address resolver for the OAuth client.
        http_backend: Optional HTTP client backend selector for the OAuth client.

    Returns:
        A configured OIDC lifecycle provider.

    Raises:
        ImproperlyConfiguredException: If required discovery endpoints are absent or verifier inputs conflict.
    """
    if metadata.authorization_endpoint is None or metadata.token_endpoint is None:
        raise_config("OIDC provider requires authorization and token endpoints")
    allowed_scopes = frozenset(scopes)
    if "openid" not in allowed_scopes:
        raise_config("OIDC provider requires the openid scope")
    resolved_verifier = _resolve_oidc_verifier(
        metadata=metadata, client_id=client_id, verifier=verifier, jwks=jwks, worker_limits=worker_limits
    )
    oauth = OAuthProviderClient(
        OAuthEndpointConfig(
            name=name,
            client_id=client_id,
            client_secret=client_secret,
            client_auth=client_auth,
            authorization_endpoint=metadata.authorization_endpoint,
            token_endpoint=metadata.token_endpoint,
            revocation_endpoint=revocation_endpoint,
            allowed_scopes=allowed_scopes,
            required_scopes=frozenset({"openid"}),
            extra_authorization_parameters=extra_authorization_parameters or {},
        ),
        policy=http_policy,
        transport=transport,
        resolver=resolver,
        http_backend=http_backend,
    )
    return OIDCProvider(oauth=oauth, metadata=metadata, verifier=resolved_verifier)


def google_oidc_provider(
    *,
    client_id: str,
    client_secret: SecretStr,
    metadata: OIDCMetadata,
    verifier: JWTVerifier[JWTClaims] | None = None,
    jwks: JWKSProvider | None = None,
    worker_limits: WorkerLimits | None = None,
    scopes: frozenset[str] = _DEFAULT_SCOPES,
    offline_access: bool = False,
    http_policy: OAuthHTTPPolicy | None = None,
    transport: HTTPTransportInput | None = None,
    resolver: AddressResolver | None = None,
    http_backend: HTTPBackend | None = None,
) -> OIDCProvider:
    """Construct Google's pinned OIDC profile.

    Args:
        client_id: Registered Google client identifier.
        client_secret: Protected Google client secret.
        metadata: Validated Google discovery result.
        verifier: ID-token verifier pinned to Google and the client. Mutually exclusive with ``jwks``.
        jwks: Shared JWKS provider used to construct a ``JWKSJWTVerifier``. Mutually exclusive with ``verifier``.
        worker_limits: Bounded crypto-worker budget when constructing a verifier from ``jwks``.
        scopes: Allowed Google scopes.
        offline_access: Request refresh access while the user is absent.
        http_policy: Bounded OAuth transport policy.
        transport: Optional test or application transport for the OAuth client.
        resolver: Optional asynchronous endpoint address resolver for the OAuth client.
        http_backend: Optional HTTP client backend selector for the OAuth client.

    Returns:
        The Google OIDC provider.

    Raises:
        ImproperlyConfiguredException: If discovery does not name Google's exact issuer or verifier inputs conflict.
    """
    if metadata.issuer != _GOOGLE_ISSUER:
        raise_config("Google OIDC issuer is invalid")
    configured = oidc_provider(
        name="google",
        client_id=client_id,
        client_secret=client_secret,
        metadata=metadata,
        verifier=verifier,
        jwks=jwks,
        worker_limits=worker_limits,
        scopes=scopes,
        revocation_endpoint=metadata.revocation_endpoint,
        extra_authorization_parameters={"access_type": "offline"} if offline_access else None,
        http_policy=http_policy,
        transport=transport,
        resolver=resolver,
        http_backend=http_backend,
    )
    return OIDCProvider(
        oauth=configured.oauth,
        metadata=configured.metadata,
        verifier=configured.verifier,
        retain_tokens_by_default=offline_access,
    )


def keycloak_oidc_provider(
    *,
    base_url: str,
    realm: str,
    client_id: str,
    client_secret: SecretStr | None,
    metadata: OIDCMetadata,
    verifier: JWTVerifier[JWTClaims] | None = None,
    jwks: JWKSProvider | None = None,
    worker_limits: WorkerLimits | None = None,
    scopes: frozenset[str] = _DEFAULT_SCOPES,
    client_auth: OAuthClientAuth = OAuthClientAuth.CLIENT_SECRET_BASIC,
    http_policy: OAuthHTTPPolicy | None = None,
    transport: HTTPTransportInput | None = None,
    resolver: AddressResolver | None = None,
    http_backend: HTTPBackend | None = None,
) -> OIDCProvider:
    """Construct a Keycloak provider pinned to one exact realm issuer.

    Args:
        base_url: Exact HTTPS Keycloak base URL.
        realm: Exact realm path segment.
        client_id: Registered Keycloak client identifier.
        client_secret: Protected client secret, if required.
        metadata: Validated realm discovery result.
        verifier: ID-token verifier pinned to the realm and client. Mutually exclusive with ``jwks``.
        jwks: Shared JWKS provider used to construct a ``JWKSJWTVerifier``. Mutually exclusive with ``verifier``.
        worker_limits: Bounded crypto-worker budget when constructing a verifier from ``jwks``.
        scopes: Allowed Keycloak scopes.
        client_auth: Token-endpoint client authentication method.
        http_policy: Bounded OAuth transport policy.
        transport: Optional test or application transport for the OAuth client.
        resolver: Optional asynchronous endpoint address resolver for the OAuth client.
        http_backend: Optional HTTP client backend selector for the OAuth client.

    Returns:
        The realm-pinned Keycloak OIDC provider.

    Raises:
        ImproperlyConfiguredException: If the realm issuer is not exact or verifier inputs conflict.
    """
    if (
        not strict_trimmed_text(base_url, reject_controls=False)
        or base_url.endswith("/")
        or not strict_trimmed_text(realm, reject_controls=False)
        or "/" in realm
        or metadata.issuer != f"{base_url}/realms/{realm}"
    ):
        raise_config("Keycloak OIDC realm issuer is invalid")
    return oidc_provider(
        name="keycloak",
        client_id=client_id,
        client_secret=client_secret,
        metadata=metadata,
        verifier=verifier,
        jwks=jwks,
        worker_limits=worker_limits,
        scopes=scopes,
        client_auth=client_auth,
        http_policy=http_policy,
        transport=transport,
        resolver=resolver,
        http_backend=http_backend,
    )


def _build_oidc_jwks_verifier(
    *, metadata: OIDCMetadata, client_id: str, jwks: JWKSProvider, worker_limits: WorkerLimits | None
) -> JWKSJWTVerifier:
    workers = WorkerLimits() if worker_limits is None else worker_limits
    return JWKSJWTVerifier(
        config=JWTValidationConfig(
            issuer=metadata.issuer,
            audiences=frozenset({client_id}),
            algorithms=metadata.algorithms,
            required_claims=frozenset({"iss", "sub", "aud", "exp", "iat"}),
            access_token_profile=False,
            token_types=_ID_TOKEN_TYPES,
        ),
        jwks=jwks,
        jwks_uri=metadata.jwks_uri,
        mechanism_name="oidc",
        slot_name="oauth.id-token",
        worker_limits=workers,
        maximum_token_bytes=_MAXIMUM_TOKEN_BYTES,
    )


def _resolve_oidc_verifier(
    *,
    metadata: OIDCMetadata,
    client_id: str,
    verifier: JWTVerifier[JWTClaims] | None,
    jwks: JWKSProvider | None,
    worker_limits: WorkerLimits | None,
) -> JWTVerifier[JWTClaims]:
    if verifier is not None and jwks is not None:
        raise_config("OIDC provider requires exactly one of verifier or jwks")
    if verifier is not None:
        if worker_limits is not None:
            raise_config("OIDC provider does not accept worker_limits when verifier is provided")
        return verifier
    if jwks is None:
        raise_config("OIDC provider requires exactly one of verifier or jwks")
    return _build_oidc_jwks_verifier(metadata=metadata, client_id=client_id, jwks=jwks, worker_limits=worker_limits)


async def _discover_verifier(
    *,
    issuer: str,
    client_id: str,
    discovery: OIDCDiscoveryClient,
    jwks: JWKSProvider,
    worker_limits: WorkerLimits | None,
) -> tuple[OIDCMetadata, JWKSJWTVerifier]:
    if not isinstance(cast("object", discovery), OIDCDiscoveryClient) or not isinstance(
        cast("object", jwks), JWKSProvider
    ):
        raise_config("OIDC discovery factory requires shared discovery and JWKS resources")
    metadata = await discovery.discover(issuer)
    verifier = _build_oidc_jwks_verifier(metadata=metadata, client_id=client_id, jwks=jwks, worker_limits=worker_limits)
    return metadata, verifier
