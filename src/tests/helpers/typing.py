"""Positive strict-typing fixture for the public typing helpers."""

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, cast

from litestar import Controller, Litestar, Router, get
from litestar.di import NamedDependency

if sys.version_info >= (3, 11):
    from typing import assert_type
else:
    from typing_extensions import assert_type

from litestar_security import (
    CSRF_REQUIRED_OPT_KEY,
    AuthenticationPolicy,
    AuthorizationPredicate,
    CurrentUser,
    IdentityResolution,
    IdentityResolver,
    LitestarSessionHandle,
    NoCredentials,
    NullSessionHandle,
    Principal,
    RateLimitRule,
    RouteSecurity,
    SecurityContext,
    all_of,
    any_of,
    exclude,
    mechanism,
    optional,
    public,
    required,
    requires_any_of,
    requires_authenticated,
    requires_scope,
)
from litestar_security.providers import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    GoogleIAPAudienceResolver,
    GoogleIAPClaims,
    GoogleIAPConfig,
    GoogleIAPRequestAudience,
    GoogleIAPWorkforceIdentity,
    HttpxJWKSFetcher,
    JWKSJWTVerifier,
    JWKSProvider,
    JWTClaims,
    JWTValidationConfig,
    JWTVerifier,
    OIDCMetadata,
    OpaqueTokenClaims,
    OpaqueTokenSlot,
    OpaqueTokenValidationConfig,
    OpaqueTokenVerifier,
    SyncOpaqueTokenVerifier,
    normalize_opaque_verifier,
)
from litestar_security.providers.oauth import (
    GOOGLE_ISSUER,
    GOOGLE_TOKENINFO_ENDPOINT,
    GOOGLE_USERINFO_ENDPOINT,
    AppleClientSecretSigner,
    AppleNativeExchange,
    AppleNativeExchangeOutcome,
    AppleNativeUser,
    AppleOAuthProvider,
    AppleServerNotification,
    AppleServerNotificationPayload,
    AppleServerNotificationVerifier,
    AppleUserProfile,
    CachedOpaqueTokenVerifier,
    GoogleTokenInfoVerifier,
    OAuthFormPostCallback,
    OAuthIntrospectionVerifier,
    OAuthProviderRegistration,
    OpaqueTokenCachePolicy,
    SecretStr,
    apple_jwks_source,
    aware_utc,
    is_private_relay_email,
    oauth_transaction_associated_data,
    parse_apple_user,
)

if TYPE_CHECKING:
    from litestar.types import Scope


@dataclass(frozen=True)
class User:
    """Application user used by the fixture."""

    id: str


async def handler(
    principal: NamedDependency[Principal[User]], security_context: NamedDependency[SecurityContext]
) -> None:
    """Use one signature for every principal/session state."""
    assert_type(principal, Principal[User])
    assert_type(security_context, SecurityContext)


def narrow_current_user(current_user: CurrentUser[User], principal: Principal[User]) -> None:
    """Prove current-user injection narrows while the principal remains honest."""
    assert_type(current_user, User)
    assert_type(principal.user, User | None)


def jwks_verifier_contract(config: JWTValidationConfig, jwks: JWKSProvider) -> JWTVerifier[JWTClaims]:
    """Prove JWKSJWTVerifier satisfies the generic JWTVerifier[JWTClaims] protocol."""
    fetcher = HttpxJWKSFetcher(allow_loopback_http=True)
    assert_type(fetcher, HttpxJWKSFetcher)
    untyped_config = JWTValidationConfig(
        issuer="https://issuer.example",
        audiences=frozenset({"api"}),
        algorithms=frozenset({"RS256"}),
        allow_missing_token_type=True,
    )
    assert_type(untyped_config.allow_missing_token_type, bool)
    selector = BearerSlotSelector(
        issuers=frozenset({"https://issuer.example"}), audiences=frozenset({"api"}), allow_missing_token_type=True
    )
    assert_type(selector.allow_missing_token_type, bool)
    verifier = JWKSJWTVerifier(config=config, jwks=jwks, jwks_uri="https://issuer.example/.well-known/jwks.json")
    assert_type(verifier, JWKSJWTVerifier)
    return verifier


def oauth_store_helper_contract(state_digest: bytes, binding_digest: bytes, now: datetime) -> tuple[bytes, datetime]:
    """Prove public OAuth store helpers type-check cleanly."""
    aad = oauth_transaction_associated_data(state_digest, binding_digest, "google", purpose="pkce")
    normalized = aware_utc(now)
    assert_type(aad, bytes)
    assert_type(normalized, datetime)
    return aad, normalized


async def apple_provider_contract(
    signer: AppleClientSecretSigner,
    jwks: JWKSProvider,
    exchange: AppleNativeExchange,
    webhook: AppleServerNotificationPayload,
) -> tuple[OAuthProviderRegistration, AppleNativeExchangeOutcome, AppleUserProfile]:
    """Prove Sign in with Apple and form_post contracts type-check cleanly."""
    source = apple_jwks_source()
    assert_type(source.issuer, str)
    assert_type(is_private_relay_email("a@privaterelay.appleid.com"), bool)
    profile = parse_apple_user('{"name":{"firstName":"Ada"}}')
    assert_type(profile, AppleUserProfile)
    callback = OAuthFormPostCallback(state="state", code="code", user='{"name":{"firstName":"Ada"}}')
    assert_type(callback.user, str | None)
    assert_type(exchange.user, AppleNativeUser | None)
    provider = AppleOAuthProvider(
        client_id="com.example.web", client_secret=signer, jwks=jwks, native_client_ids=frozenset({"com.example.ios"})
    )
    registration = OAuthProviderRegistration.apple(
        provider=provider, redirect_uri="https://app.example/auth/oauth/apple/callback"
    )
    outcome = await provider.exchange_native(
        identity_token=exchange.identity_token,
        authorization_code=exchange.authorization_code,
        nonce=exchange.nonce,
        raw_nonce=exchange.raw_nonce,
        user=exchange.user,
    )
    verifier = AppleServerNotificationVerifier(audiences="com.example.web", jwks=jwks)
    notification = await verifier.verify(webhook)
    if isinstance(notification, AppleServerNotification):
        assert_type(notification.subject, str)
    return registration, outcome, profile


def iap_claims_contract(claims: GoogleIAPClaims) -> IdentityResolution[User]:
    """Prove optional IAP identity fields are honest and a resolver may contribute no identity."""
    assert_type(claims.subject, str | None)
    assert_type(claims.normalized_subject, str | None)
    assert_type(claims.iam_principal, str | None)
    assert_type(claims.identity_source, str | None)
    assert_type(claims.workforce_identity, GoogleIAPWorkforceIdentity | None)
    identity = claims.iam_principal or claims.normalized_subject
    if identity is None:
        return NoCredentials()
    return Principal(id=identity, user=User(id=identity))


def iap_audience_contract(
    resolver: IdentityResolver[GoogleIAPClaims, User], jwks: JWKSProvider
) -> tuple[GoogleIAPConfig[User], ...]:
    """Prove static, request-derived, and custom callable audiences type-check."""
    request_audience: GoogleIAPAudienceResolver = GoogleIAPRequestAudience("https://api.example.com")
    return (
        GoogleIAPConfig(audience="backend", identity_resolver=resolver, jwks=jwks),
        GoogleIAPConfig(audience=frozenset({"backend"}), identity_resolver=resolver, jwks=jwks),
        GoogleIAPConfig(audience=request_audience, identity_resolver=resolver, jwks=jwks, name="second"),
    )


def opaque_bearer_contract(
    jwt_slot: BearerTokenSlot,
    jwt_resolver: IdentityResolver[JWTClaims, User],
    opaque_resolver: IdentityResolver[OpaqueTokenClaims, User],
    sync_verifier: SyncOpaqueTokenVerifier,
    metadata: OIDCMetadata,
) -> tuple[OpaqueTokenVerifier, OpaqueTokenVerifier, str | None, str | None]:
    """Prove opaque verifiers, cache, CompositeBearerConfig overloads, and OIDCMetadata type-check."""
    validation = OpaqueTokenValidationConfig(issuer=GOOGLE_ISSUER, audiences=frozenset({"api"}))
    introspection = OAuthIntrospectionVerifier(
        validation,
        introspection_endpoint="https://idp.example/introspect",
        userinfo_endpoint=GOOGLE_USERINFO_ENDPOINT,
        client_id="rs",
        client_secret=SecretStr("secret"),
    )
    google = GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com", tokeninfo_endpoint=GOOGLE_TOKENINFO_ENDPOINT
    )
    cached: OpaqueTokenVerifier = CachedOpaqueTokenVerifier(google, policy=OpaqueTokenCachePolicy())
    normalized = normalize_opaque_verifier(sync_verifier)
    opaque_slot = OpaqueTokenSlot(name="google", verifier=cached, prefixes=("opaque.",))
    _, jwt_only = CompositeBearerConfig(mechanism_name="jwt", slots=(jwt_slot,)).build(jwt_resolver)
    _, opaque_only = CompositeBearerConfig(mechanism_name="opaque", slots=(opaque_slot,)).build(
        opaque_resolver=opaque_resolver
    )
    _, mixed = CompositeBearerConfig(mechanism_name="bearer", slots=(jwt_slot, opaque_slot)).build(
        jwt_resolver, opaque_resolver=opaque_resolver
    )
    assert_type(jwt_only.resolver, IdentityResolver[JWTClaims, User])
    assert_type(opaque_only.resolver, IdentityResolver[OpaqueTokenClaims, User])
    assert_type(mixed.resolver, IdentityResolver[JWTClaims | OpaqueTokenClaims, User])
    assert_type(introspection, OAuthIntrospectionVerifier)
    assert_type(google.config.issuer, str)
    assert_type(normalized, OpaqueTokenVerifier)
    return cached, introspection, metadata.introspection_endpoint, metadata.userinfo_endpoint


anonymous: Principal[User] = Principal[User].anonymous()
no_session: SecurityContext = SecurityContext(session=NullSessionHandle())
native_scope = cast("Scope", {"type": "http", "session": {}})
native_session: SecurityContext = SecurityContext(session=LitestarSessionHandle(native_scope))

authorization_guard: AuthorizationPredicate = requires_any_of(requires_authenticated(), requires_scope("reports:read"))
public_metadata = {"auth": public()}
csrf_metadata = {CSRF_REQUIRED_OPT_KEY: True}


@get("/handler", auth=optional(required(mechanism("oidc", "reports:read"))), guards=[authorization_guard])
async def secured_handler() -> None:
    """Type-check policy metadata and guards at handler ownership."""


@get("/excluded", auth=exclude())
async def excluded_handler() -> None:
    """Type-check the authentication bypass policy export."""


class OwnedOptController(Controller):
    """Type-check controller ownership."""

    path = "/controller"
    opt = {"auth": all_of("session", "api_key")}  # noqa: RUF012
    guards = (requires_authenticated(),)

    @get("/resource", auth=any_of("session", "api_key"), guards=[requires_scope("resource:read")])
    async def resource(self) -> None:
        """Type-check an owned handler override."""


def route_security_contract() -> tuple[RouteSecurity, RouteSecurity, RouteSecurity, RouteSecurity, RouteSecurity]:
    """Type-check RouteSecurity constructors, merging, and RateLimitRule."""
    policy: AuthenticationPolicy = required("session")
    rate_limit = RateLimitRule(limit=10, window=timedelta(seconds=60), operation="read")
    public_cfg = RouteSecurity.public(rate_limits=(rate_limit,))
    exempt_cfg = RouteSecurity.exempt(headers=False)
    required_cfg = RouteSecurity.required("session", require=(requires_authenticated(),), rate_limits=(rate_limit,))
    optional_cfg = RouteSecurity.optional(policy=policy, replace_require=True)
    merged_cfg = optional_cfg.merge(required_cfg)
    assert_type(public_cfg, RouteSecurity)
    assert_type(exempt_cfg, RouteSecurity)
    assert_type(required_cfg, RouteSecurity)
    assert_type(optional_cfg, RouteSecurity)
    assert_type(merged_cfg, RouteSecurity)
    assert_type(rate_limit, RateLimitRule)
    return public_cfg, exempt_cfg, required_cfg, optional_cfg, merged_cfg


secure_router = Router(
    path="/router",
    route_handlers=[secured_handler],
    opt={"auth": required("session")},
    guards=[requires_authenticated()],
)
typed_app = Litestar(
    route_handlers=[secure_router, OwnedOptController],
    opt={"auth": required()},
    guards=[requires_authenticated()],
    openapi_config=None,
)
