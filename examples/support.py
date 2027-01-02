"""Deterministic local-only support objects for the runnable examples."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from litestar.middleware.session.client_side import CookieBackendConfig

from litestar_security import SecretKeyRing
from litestar_security.accounts import (
    LocalAuth,
    LocalAuthConfig,
    PasswordVerificationOutcome,
    PasswordVerificationStatus,
    RegistrationPolicy,
    SessionBindingConfig,
)
from litestar_security.authentication import InvalidCredentials
from litestar_security.context import AuthorizationSnapshot, Principal
from litestar_security.providers.api_key import APIKeyClaims, APIKeyConfig
from litestar_security.providers.iap import GoogleIAPClaims, GoogleIAPConfig
from litestar_security.providers.jwt import LocalKeyRing, SigningKey
from litestar_security.providers.oauth import (
    GitHubOAuthProvider,
    OAuthClientAuth,
    OAuthConfig,
    OAuthProviderRegistration,
    SecretStr,
)
from litestar_security.providers.oidc import (
    OIDCMetadata,
    ServiceTokenConfig,
    google_oidc_provider,
    keycloak_oidc_provider,
)
from litestar_security.testing import FakeOAuthHTTPTransport, InMemorySecurityBackend
from litestar_security.websocket import WebSocketSecurityConfig

if TYPE_CHECKING:
    from litestar_security.providers.jwks import JWKSProvider

__all__ = (
    "build_api_tenant_config",
    "build_iap_config",
    "build_local_auth",
    "build_oauth_config",
    "build_websocket_config",
    "example_backend",
    "example_secret_keyring",
    "example_session_config",
)

_MASTER_SECRET = b"e" * 32
_API_KEY_PEPPER = b"a" * 32
_IAP_AUDIENCE = "/projects/123/global/backendServices/456"
_EXAMPLE_ORIGIN = "https://127.0.0.1:8000"
_KEYCLOAK_BASE_URL = "https://keycloak.example"
_KEYCLOAK_REALM = "litestar-security-example"
_CLIENT_PLACEHOLDER = "example-placeholder-value"


class _UnavailableJWKS:
    async def select_key(
        self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
    ) -> InvalidCredentials:
        del issuer, jwks_uri, kid, algorithm, now
        return InvalidCredentials()

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


class _ExampleIdentityResolver:
    async def resolve(self, claims: APIKeyClaims | GoogleIAPClaims) -> Principal[object]:
        subject = getattr(claims, "subject_id", None) or getattr(claims, "subject", None)
        return Principal(id=cast("str", subject), user=object())


def example_backend() -> InMemorySecurityBackend:
    """Return an isolated application-owned in-memory security backend."""
    return InMemorySecurityBackend()


def example_secret_keyring() -> SecretKeyRing:
    """Return the deterministic development-only secret key ring."""
    return SecretKeyRing.from_secret(_MASTER_SECRET)


def build_iap_config() -> GoogleIAPConfig[object]:
    """Build the deterministic exact-audience IAP trust boundary."""
    return GoogleIAPConfig(
        audience=_IAP_AUDIENCE,
        identity_resolver=_ExampleIdentityResolver(),
        jwks=cast("JWKSProvider", _UnavailableJWKS()),
    )


def build_oauth_config(mode: str) -> OAuthConfig:
    """Build declarative OAuth/OIDC routes backed by an offline HTTP transport."""
    transport = FakeOAuthHTTPTransport(())
    placeholder = SecretStr(_CLIENT_PLACEHOLDER)
    if mode == "google-oauth":
        metadata = OIDCMetadata(
            issuer="https://accounts.google.com",
            jwks_uri="https://www.googleapis.com/oauth2/v3/certs",
            authorization_endpoint="https://accounts.google.com/o/oauth2/v2/auth",
            token_endpoint="https://oauth2.googleapis.com/token",  # noqa: S106
            end_session_endpoint=None,
            algorithms=frozenset({"RS256"}),
            revocation_endpoint="https://oauth2.googleapis.com/revoke",
        )
        google_provider = google_oidc_provider(
            client_id="example-google-client",
            client_secret=placeholder,
            metadata=metadata,
            jwks=cast("JWKSProvider", _UnavailableJWKS()),
            transport=transport,
        )
        registration = OAuthProviderRegistration.oidc(
            provider=google_provider, redirect_uri=f"{_EXAMPLE_ORIGIN}/auth/oauth/google/callback"
        )
        return OAuthConfig(providers=(registration,))
    if mode == "github-oauth":
        github_provider = GitHubOAuthProvider(
            client_id="example-github-client", client_secret=placeholder, transport=transport
        )
        registration = OAuthProviderRegistration(
            provider=github_provider,
            redirect_uri=f"{_EXAMPLE_ORIGIN}/auth/oauth/github/callback",
            default_scopes=frozenset({"read:user", "user:email"}),
            expected_issuer="https://github.com",
        )
        return OAuthConfig(providers=(registration,))
    if mode == "keycloak":
        issuer = f"{_KEYCLOAK_BASE_URL}/realms/{_KEYCLOAK_REALM}"
        metadata = OIDCMetadata(
            issuer=issuer,
            jwks_uri=f"{issuer}/protocol/openid-connect/certs",
            authorization_endpoint=f"{issuer}/protocol/openid-connect/auth",
            token_endpoint=f"{issuer}/protocol/openid-connect/token",
            end_session_endpoint=f"{issuer}/protocol/openid-connect/logout",
            algorithms=frozenset({"RS256"}),
        )
        keycloak_provider = keycloak_oidc_provider(
            base_url=_KEYCLOAK_BASE_URL,
            realm=_KEYCLOAK_REALM,
            client_id="litestar-security-example",
            client_secret=None,
            client_auth=OAuthClientAuth.NONE,
            metadata=metadata,
            jwks=cast("JWKSProvider", _UnavailableJWKS()),
            transport=transport,
        )
        registration = OAuthProviderRegistration.oidc(
            provider=keycloak_provider,
            redirect_uri=f"{_EXAMPLE_ORIGIN}/auth/oauth/keycloak/callback",
            post_logout_redirect_uri=f"{_EXAMPLE_ORIGIN}/",
        )
        return OAuthConfig(providers=(registration,))
    message = f"Unsupported OAuth example mode: {mode}"
    raise ValueError(message)


def build_api_tenant_config(
    *, backend: InMemorySecurityBackend | None = None
) -> tuple[APIKeyConfig, ServiceTokenConfig]:
    """Build API-key and userless workload-JWT boundaries for the API example."""
    resolved_backend = example_backend() if backend is None else backend
    jwks = cast("JWKSProvider", _UnavailableJWKS())
    return (
        APIKeyConfig(
            store=resolved_backend.api_keys, pepper=_API_KEY_PEPPER, identity_resolver=_ExampleIdentityResolver()
        ),
        ServiceTokenConfig(
            issuer="https://workload.example",
            audiences=frozenset({"tenant-api"}),
            allowed_algorithms=frozenset({"ES256"}),
            jwks=jwks,
            jwks_uri="https://workload.example/jwks",
        ),
    )


class _ExampleSnapshotRefresher:
    async def refresh(
        self, *, principal: Principal[object], previous: AuthorizationSnapshot, route_name: str
    ) -> AuthorizationSnapshot:
        del principal, route_name
        return previous


def build_websocket_config() -> WebSocketSecurityConfig:
    """Build exact-origin WebSocket policy with bounded snapshot refresh."""
    return WebSocketSecurityConfig(
        allowed_origins=frozenset({"http://testserver.local"}),
        refresh_interval=timedelta(seconds=30),
        snapshot_refresher=_ExampleSnapshotRefresher(),
    )


@dataclass(frozen=True, slots=True)
class _ExamplePasswordHasher:
    async def hash(self, password: str) -> str:
        return f"example-hash:{password}"

    async def verify(self, encoded_hash: str | None, password: str) -> PasswordVerificationOutcome:
        return PasswordVerificationOutcome(
            PasswordVerificationStatus.VERIFIED
            if encoded_hash == f"example-hash:{password}"
            else PasswordVerificationStatus.INVALID
        )


def example_session_config() -> CookieBackendConfig:
    """Build the explicit insecure-loopback session configuration.

    Returns:
        A native Litestar client-side session configuration.
    """
    return CookieBackendConfig(secret=bytes(range(16)), key="example-session", max_age=600, secure=False, httponly=True)


def build_local_auth(
    mode: str, *, backend: InMemorySecurityBackend | None = None, secret: SecretKeyRing | None = None
) -> LocalAuthConfig[object]:
    """Build one explicit local-auth transport profile.

    Args:
        mode: ``local-session``, ``local-token``, or ``local-hybrid``.
        backend: Optional shared in-memory security backend.
        secret: Optional shared secret key ring.

    Returns:
        The selected local-auth profile.

    Raises:
        ValueError: If ``mode`` is not a local-auth example mode.
    """
    resolved_backend = example_backend() if backend is None else backend
    resolved_secret = example_secret_keyring() if secret is None else secret
    registration = RegistrationPolicy.public(require_verification=False)
    hasher = _ExamplePasswordHasher()
    binding = SessionBindingConfig(
        pepper=resolved_secret.pepper("session-binding"),
        cookie_name="example-binding",
        secure=False,
        allow_insecure=True,
        max_age=600,
    )
    if mode == "local-session":
        return LocalAuth.session(
            accounts=resolved_backend.accounts,
            credentials=resolved_backend.credentials,
            sessions=resolved_backend.sessions,
            store=resolved_backend.store,
            secret=resolved_secret,
            binding=binding,
            password_hasher=hasher,
            registration=registration,
            route_prefix="/auth",
        )
    if mode in {"local-token", "local-hybrid"}:
        private_key = Ed25519PrivateKey.generate().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_ring = LocalKeyRing(
            issuer="http://127.0.0.1:8000",
            active_signing_key=SigningKey(key_id="example", algorithm="EdDSA", private_key=private_key),
        )
        if mode == "local-token":
            return LocalAuth.tokens(
                accounts=resolved_backend.accounts,
                credentials=resolved_backend.credentials,
                refresh_tokens=resolved_backend.refresh_tokens,
                store=resolved_backend.store,
                secret=resolved_secret,
                key_ring=key_ring,
                token_audience="litestar-security-example",  # noqa: S106
                password_hasher=hasher,
                registration=registration,
                route_prefix="/auth",
            )
        return LocalAuth.hybrid(
            accounts=resolved_backend.accounts,
            credentials=resolved_backend.credentials,
            sessions=resolved_backend.sessions,
            refresh_tokens=resolved_backend.refresh_tokens,
            store=resolved_backend.store,
            secret=resolved_secret,
            binding=binding,
            key_ring=key_ring,
            token_audience="litestar-security-example",  # noqa: S106
            password_hasher=hasher,
            registration=registration,
            route_prefix="/auth",
        )
    message = f"Unsupported local example mode: {mode}"
    raise ValueError(message)
