"""Integration tests for plugin ownership, session wiring, and CLI behavior."""

import logging
import sys
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib.metadata import entry_points
from secrets import token_hex
from types import SimpleNamespace
from typing import Any, ClassVar, Literal, cast

import anyio.lowlevel
import click
import httpx
import jwt
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from litestar import (
    Controller,
    Litestar,
    MediaType,
    Request,
    Response,
    Router,
    WebSocket,
    asgi,
    get,
    post,
    route,
    websocket,
)
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.di import NamedDependency
from litestar.enums import HttpMethod, ScopeType
from litestar.exceptions import (
    ClientException,
    HTTPException,
    ImproperlyConfiguredException,
    NotAuthorizedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.middleware import ASGIMiddleware, DefineMiddleware
from litestar.middleware.session.base import BaseSessionBackend, SessionMiddleware
from litestar.middleware.session.client_side import CookieBackendConfig
from litestar.middleware.session.server_side import ServerSideSessionConfig
from litestar.openapi import OpenAPIConfig
from litestar.openapi.plugins import JsonRenderPlugin, SwaggerRenderPlugin
from litestar.openapi.spec import Components, OpenAPIResponse, SecurityScheme
from litestar.plugins import CLIPlugin, InitPlugin, ReceiveRoutePlugin
from litestar.routes import ASGIRoute, BaseRoute, HTTPRoute, WebSocketRoute
from litestar.status_codes import HTTP_200_OK, HTTP_201_CREATED, HTTP_400_BAD_REQUEST, HTTP_503_SERVICE_UNAVAILABLE
from litestar.stores.memory import MemoryStore
from litestar.testing import AsyncTestClient, TestClient
from litestar.types import ASGIApp, Receive, Scope, Send

import litestar_security.accounts as accounts_module
from litestar_security import (
    BaseSecurityStore,
    MFAConfig,
    PasskeyConfig,
    RateLimitRule,
    RouteSecurity,
    SecretKeyRing,
    SecurityConfig,
    SecurityPlugin,
    __version__,
    csp_nonce,
    requires_role,
    requires_scope,
)
from litestar_security._cli import register, security_group
from litestar_security._compat import (
    HAS_CONFIGURABLE_PLUGIN,
    HAS_OWNERSHIP_LAYERS,
    HAS_PROVIDER,
    HAS_TYPE_DEPENDENCY,
    iter_http_handlers,
    resolve_security,
    type_dependency_type,
)
from litestar_security._docs import RouteDocs
from litestar_security._dto import wire_struct
from litestar_security._openapi import OWNED_ROUTE_OPT_KEY
from litestar_security.accounts import (
    Argon2PasswordHasher,
    LifecycleAccepted,
    LocalAccount,
    LocalAuth,
    LocalAuthSecrets,
    LocalCredentials,
    LocalMFAChallenge,
    PasskeyMetadata,
    PasswordReauthenticationProof,
    ProtectedSecret,
    PurposeTokenCodec,
    RecoveryCodeGrant,
    RefreshReceiptKey,
    RefreshReceiptSealer,
    RefreshTokenCodec,
    RegistrationCommand,
    RegistrationPolicy,
    RevokeLoginMethodOutcome,
    RevokeLoginMethodStatus,
    SecurityEvent,
    SessionBindingConfig,
    SessionSummary,
    StepUpCredential,
    TOTPMethod,
    TOTPPolicy,
    TOTPProvisioningGrant,
    WebAuthnOptions,
    build_mfa_routes,
)
from litestar_security.accounts._access_tokens import revoke_access_token
from litestar_security.accounts._mfa_login import MFARequired
from litestar_security.accounts._records import LocalAccountState
from litestar_security.accounts._recovery import build_password_credential
from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    AuthenticationPolicy,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    SecurityMiddlewareWrapper,
    SecurityRuntimePlan,
    VerificationUnavailable,
    all_of,
    any_of,
    at_least,
    exclude,
    mechanism,
    optional,
    public,
    required,
)
from litestar_security.config import ExternalCSRF
from litestar_security.context import AuthenticationEvidence, Principal, SecurityContext
from litestar_security.headers import ContentSecurityPolicy, SecurityHeadersConfig
from litestar_security.plugin import CurrentUser
from litestar_security.providers.api_key import APIKeyConfig
from litestar_security.providers.iap import GoogleIAPClaims, GoogleIAPConfig, GoogleIAPRequestAudience
from litestar_security.providers.jwt import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    JWTValidationConfig,
    LocalJWKSConfig,
    LocalKeyRing,
    OpaqueTokenClaims,
    OpaqueTokenSlot,
    PyJWTVerifier,
    SigningKey,
    VerificationKey,
)
from litestar_security.providers.oauth import OAuthConfig, OAuthProviderRegistration, ProtectedResourceConfig
from litestar_security.providers.oidc import ServiceTokenConfig
from litestar_security.schema import RouteError, WirePolicy
from litestar_security.testing import InMemorySecurityBackend
from litestar_security.websocket import WebSocketConnectTokenIssuer, WebSocketSecurityConfig
from tests.fixtures.accounts import PasswordLogin as AccountPasswordLogin
from tests.fixtures.auth_stubs import (
    build_provider,
    generate_csrf_token,
    http_handler,
    resolved_data_dto,
    resolved_return_dto,
    unwrap_exception,
)
from tests.fixtures.collaborators import AsyncRecordingJWTVerifier, DenyingRateLimitGuard


def test_static_security_headers_cover_success_and_error_responses_without_duplicates() -> None:
    @get("/", sync_to_thread=False)
    def handler() -> None:
        return None

    plugin = SecurityPlugin[object](
        SecurityConfig[object](
            headers=SecurityHeadersConfig(
                static={"X-Content-Type-Options": "nosniff"},
                csp=ContentSecurityPolicy(directives={"default-src": ("'self'",)}),
            )
        )
    )
    app = Litestar(route_handlers=[handler], plugins=[plugin])

    with TestClient(app) as client:
        response = client.get("/")
        missing = client.get("/missing")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"] == "default-src 'self'"
    assert len(response.headers.get_list("x-content-type-options")) == 1
    assert len(response.headers.get_list("content-security-policy")) == 1
    assert missing.status_code == 404
    assert missing.headers["x-content-type-options"] == "nosniff"
    assert missing.headers["content-security-policy"] == "default-src 'self'"
    assert [hook.__name__ for hook in app.before_send] == ["add_static_headers", "apply_route_headers"]


def test_nonce_csp_dependency_matches_fresh_response_header() -> None:
    @get("/", sync_to_thread=False)
    def handler(csp_nonce: csp_nonce) -> str:
        return csp_nonce

    plugin = SecurityPlugin[object](
        SecurityConfig[object](
            headers=SecurityHeadersConfig(
                csp=ContentSecurityPolicy(
                    directives={"default-src": ("'self'",), "script-src": ("'self'",)}, nonce_directives=("script-src",)
                )
            )
        )
    )
    app = Litestar(route_handlers=[handler], plugins=[plugin])

    with TestClient(app) as client:
        first = client.get("/")
        second = client.get("/")

    first_nonce = first.text
    second_nonce = second.text
    assert first_nonce != second_nonce
    assert len(first_nonce) >= 22
    assert f"'nonce-{first_nonce}'" in first.headers["content-security-policy"]
    assert f"'nonce-{second_nonce}'" in second.headers["content-security-policy"]
    assert [hook.__name__ for hook in app.before_send] == ["add_csp_header", "apply_route_headers"]


def test_security_headers_reject_application_ownership_collisions() -> None:
    static_plugin = SecurityPlugin[object](
        SecurityConfig[object](headers=SecurityHeadersConfig(static={"X-Content-Type-Options": "nosniff"}))
    )
    with pytest.raises(ImproperlyConfiguredException, match="Application response header conflicts"):
        static_plugin.on_app_init(AppConfig(response_headers={"X-Content-Type-Options": "unsafe"}))

    matching = static_plugin.on_app_init(AppConfig(response_headers={"X-Content-Type-Options": "nosniff"}))
    assert len(matching.response_headers) == 1

    nonce_plugin = SecurityPlugin[object](
        SecurityConfig[object](
            headers=SecurityHeadersConfig(
                csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",))
            )
        )
    )
    with pytest.raises(ImproperlyConfiguredException, match=r"already owns.*csp_nonce"):
        nonce_plugin.on_app_init(
            AppConfig(
                dependencies={"csp_nonce": build_provider(lambda: "application", key="csp_nonce", sync_to_thread=False)}
            )
        )


async def test_nonce_csp_hook_is_idempotent_and_replaces_response_conflicts() -> None:
    plugin = SecurityPlugin[object](
        SecurityConfig[object](
            headers=SecurityHeadersConfig(
                static={"X-Content-Type-Options": "nosniff"},
                csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",)),
            )
        )
    )
    app_config = plugin.on_app_init(AppConfig())
    assert plugin.on_app_init(app_config) is app_config
    assert [hook.__name__ for hook in app_config.before_send] == [
        "add_static_headers",
        "add_csp_header",
        "apply_route_headers",
    ]
    assert len(plugin._headers_hooks) == 3  # noqa: SLF001
    hook = next(entry for entry in app_config.before_send if entry.__name__ == "add_csp_header")
    scope = cast("Any", {"type": "http"})

    await hook(cast("Any", {"type": "http.response.body"}), scope)
    original_headers: list[tuple[bytes, bytes]] = []
    message = cast("Any", {"type": "http.response.start", "headers": original_headers})
    await hook(message, scope)
    assert original_headers == []
    assert "litestar_security.csp_nonce" not in scope
    assert "litestar_security.csp_nonce" in scope["state"]
    header = message["headers"][0]
    message["headers"] = [*message["headers"], header]
    await hook(message, scope)
    assert message["headers"] == [header]

    message["headers"] = [(header[0], b"script-src 'none'")]
    await hook(message, scope)
    assert message["headers"] == [header]


class _CompilerSlot:
    def __init__(self, name: str) -> None:
        self.name = name

    def extract(self, connection: Any) -> object:
        value = connection.headers.get(f"x-auth-{self.name.removeprefix('slot-')}")
        if value is None:
            return NoCredentials()
        if value != "valid":
            return InvalidCredentials()
        return PresentedCredential("user")


class _CompilerAuthenticator:
    participates_by_default = True

    def __init__(self, name: str, slot: str) -> None:
        self.name = name
        self.slot = slot

    async def authenticate(self, credential: object, _connection: object) -> Authenticated[str]:
        return Authenticated(
            claims=cast("str", credential),
            evidence=AuthenticationEvidence(
                mechanism=self.name, slot=self.slot, authenticated_at=datetime(2026, 7, 26, tzinfo=timezone.utc)
            ),
        )


class _CompilerResolver:
    async def resolve(self, claims: str) -> Principal[object]:
        return Principal(id=claims)


class _ProviderStore:
    async def get(self, _key_id: str) -> None:
        return None

    async def create(self, _record: object) -> None:
        return None

    async def rotate(self, **_kwargs: object) -> None:
        return None

    async def revoke(self, **_kwargs: object) -> None:
        return None


class _ProviderJWKS:
    async def select_key(self, *_args: object, **_kwargs: object) -> InvalidCredentials:
        return InvalidCredentials()

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


def test_chapter_seven_provider_configs_register_native_openapi_schemes() -> None:
    resolver = _CompilerResolver()
    jwks = _ProviderJWKS()
    config = SecurityConfig(
        api_key=APIKeyConfig(store=_ProviderStore(), pepper=b"p" * 32, identity_resolver=resolver),
        iap=GoogleIAPConfig(
            audience="/projects/123/global/backendServices/456",
            identity_resolver=resolver,  # type: ignore[arg-type]
            jwks=jwks,
        ),
        bearer=ServiceTokenConfig(
            issuer="https://id.example.com",
            audiences=frozenset({"service-api"}),
            allowed_algorithms=frozenset({"ES256"}),
            jwks=jwks,
            jwks_uri="https://id.example.com/jwks",
        ),
    )

    @get("/protected")
    async def protected() -> None:
        return None

    plugin = SecurityPlugin(config)
    app = Litestar(
        route_handlers=[protected], openapi_config=OpenAPIConfig(title="Test", version="1.0"), plugins=[plugin]
    )
    with TestClient(app) as client:
        response = client.get("/protected")

    assert response.status_code == 401
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.security_schemes == {
        "APIKey": SecurityScheme(type="apiKey", name="X-API-Key", security_scheme_in="header"),
        "GoogleIAP": SecurityScheme(
            type="apiKey",
            name="X-Goog-IAP-JWT-Assertion",
            security_scheme_in="header",
            description=(
                "Assertion header injected by Google IAP; normal API clients must not supply this value manually."
            ),
        ),
        "bearer": SecurityScheme(type="http", scheme="bearer", bearer_format="JWT"),
    }
    assert app.openapi_schema.paths["/protected"].get.security == [{"APIKey": []}, {"GoogleIAP": []}, {"bearer": []}]
    assert config.jwks_providers == (jwks,)
    reused = AppConfig(openapi_config=None)
    assert plugin.on_app_init(reused) is reused
    assert plugin.on_app_init(reused) is reused
    assert len(reused.lifespan) == 2


_IAP_ALTERNATE_ISSUER = "https://issuer.example.com/assertions"
_IAP_BACKEND_AUDIENCE = "/projects/123/global/backendServices/456"
_IAP_WORKLOAD_PRINCIPAL = "principal://agents.global.org-123456.system.id.goog/resources/agent-1"


class _SignedIAPJWKS:
    def __init__(self) -> None:
        private = ec.generate_private_key(ec.SECP256R1())
        self.private_key = private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        self.key = VerificationKey(
            key_id="iap-key",
            algorithm="ES256",
            key=private.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )

    async def select_key(self, *_args: object, **_kwargs: object) -> VerificationKey:
        return self.key

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None

    def assertion(self, **claims: object) -> str:
        issued_at = datetime.now(timezone.utc)
        payload: dict[str, object] = {
            "iat": int(issued_at.timestamp()),
            "exp": int((issued_at + timedelta(minutes=5)).timestamp()),
        }
        payload.update(claims)
        return jwt.encode(payload, self.private_key, algorithm="ES256", headers={"kid": "iap-key", "typ": "JWT"})


class _FederatedIAPResolver:
    async def resolve(self, claims: GoogleIAPClaims) -> Principal[object] | NoCredentials:
        identity = claims.iam_principal or claims.normalized_subject
        return NoCredentials() if identity is None else Principal(id=identity)


@pytest.mark.parametrize(
    ("proxy_claims", "workload_claims", "swap_headers", "expected_status", "expected_body"),
    [
        ({"sub": "accounts.google.com:person-1"}, None, False, 200, {"id": "person-1", "mechanisms": ["google-iap"]}),
        (
            None,
            {"iam_principal": _IAP_WORKLOAD_PRINCIPAL},
            False,
            200,
            {"id": _IAP_WORKLOAD_PRINCIPAL, "mechanisms": ["workload-assertion"]},
        ),
        (
            {"identity_source": "WORKLOAD_IDENTITY"},
            {"iam_principal": _IAP_WORKLOAD_PRINCIPAL},
            False,
            200,
            {"id": _IAP_WORKLOAD_PRINCIPAL, "mechanisms": ["workload-assertion"]},
        ),
        ({"identity_source": "WORKLOAD_IDENTITY"}, None, False, 401, None),
        ({"sub": "accounts.google.com:person-1"}, {"iam_principal": _IAP_WORKLOAD_PRINCIPAL}, False, 401, None),
        ({"sub": "accounts.google.com:person-1"}, None, True, 401, None),
        (None, {"iam_principal": _IAP_WORKLOAD_PRINCIPAL}, True, 401, None),
        ({"sub": "accounts.google.com:person-1"}, {"iam_principal": _IAP_WORKLOAD_PRINCIPAL}, True, 401, None),
    ],
    ids=[
        "proxy-header-alone",
        "workload-header-alone",
        "proxy-header-without-identity-defers-to-workload-header",
        "proxy-header-without-identity-alone",
        "headers-naming-different-principals",
        "proxy-assertion-in-workload-header",
        "workload-assertion-in-proxy-header",
        "both-assertions-in-the-wrong-headers",
    ],
)
def test_two_iap_mechanisms_verify_their_own_header_issuer_and_audience(
    proxy_claims: dict[str, object] | None,
    workload_claims: dict[str, object] | None,
    swap_headers: bool,  # noqa: FBT001
    expected_status: int,
    expected_body: dict[str, object] | None,
) -> None:
    jwks = _SignedIAPJWKS()
    resolver = _FederatedIAPResolver()
    config = SecurityConfig(
        iap=[
            GoogleIAPConfig(
                audience=_IAP_BACKEND_AUDIENCE,
                identity_resolver=resolver,  # type: ignore[arg-type]
                jwks=jwks,
                subject_required=False,
            ),
            GoogleIAPConfig(
                audience=GoogleIAPRequestAudience("https://api.example.com"),
                identity_resolver=resolver,  # type: ignore[arg-type]
                jwks=jwks,
                issuer=_IAP_ALTERNATE_ISSUER,
                header_name="X-Example-Assertion",
                name="workload-assertion",
                subject_required=False,
            ),
        ]
    )

    @get("/whoami")
    async def whoami(request: Request[Any, Any, Any]) -> dict[str, object]:
        return {"id": request.user.id, "mechanisms": [evidence.mechanism for evidence in request.auth.evidence]}

    app = Litestar(
        route_handlers=[whoami],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(config)],
    )
    assertions: dict[str, str] = {}
    if proxy_claims is not None:
        assertions["proxy"] = jwks.assertion(
            iss="https://cloud.google.com/iap", aud=_IAP_BACKEND_AUDIENCE, **proxy_claims
        )
    if workload_claims is not None:
        assertions["workload"] = jwks.assertion(
            iss=_IAP_ALTERNATE_ISSUER, aud="https://api.example.com/whoami", **workload_claims
        )
    header_names = {"proxy": "X-Goog-IAP-JWT-Assertion", "workload": "X-Example-Assertion"}
    if swap_headers:
        header_names = {"proxy": "X-Example-Assertion", "workload": "X-Goog-IAP-JWT-Assertion"}

    with TestClient(app) as client:
        response = client.get(
            "/whoami?session=1", headers={header_names[kind]: value for kind, value in assertions.items()}
        )

    assert response.status_code == expected_status
    if expected_body is not None:
        assert response.json() == expected_body
    assert app.openapi_schema.components is not None
    assert set(app.openapi_schema.components.security_schemes or {}) == {"GoogleIAP", "workload-assertion"}
    assert app.openapi_schema.paths is not None
    assert app.openapi_schema.paths["/whoami"].get.security == [{"GoogleIAP": []}, {"workload-assertion": []}]
    assert config.jwks_providers == (jwks,)


def _compiler_config(
    *,
    names: tuple[str, ...] = ("a", "b"),
    scheme_names: dict[str, str] | None = None,
    scheme_types: dict[str, Literal["apiKey", "http", "mutualTLS", "oauth2", "openIdConnect"]] | None = None,
    max_openapi_combinations: int = 32,
    session_names: frozenset[str] = frozenset(),
    external_csrf: ExternalCSRF | None = None,
) -> SecurityConfig[object]:
    slots = tuple(_CompilerSlot(name=f"slot-{name}") for name in names)
    mechanisms = tuple(
        AuthenticationMechanism(
            authenticator=_CompilerAuthenticator(name=name, slot=f"slot-{name}"),  # type: ignore[arg-type]
            resolver=_CompilerResolver(),
            scheme_name=(scheme_names or {}).get(name, name),
            security_scheme=SecurityScheme(
                type=(scheme_types or {}).get(name, "http"),
                scheme="bearer" if (scheme_types or {}).get(name, "http") == "http" else None,
                open_id_connect_url=(
                    "https://issuer.example/.well-known/openid-configuration"
                    if (scheme_types or {}).get(name) == "openIdConnect"
                    else None
                ),
            ),
            session_capable=name in session_names,
            header_credential=name not in session_names,
        )
        for name in names
    )
    return SecurityConfig(
        slots=slots,  # type: ignore[arg-type]
        mechanisms=mechanisms,
        max_openapi_combinations=max_openapi_combinations,
        external_csrf=external_csrf,
    )


def _http_plan(app: Litestar, path: str, method: str = "GET") -> SecurityRuntimePlan:
    route_value = next(
        route_value for route_value in app.routes if isinstance(route_value, HTTPRoute) and route_value.path == path
    )
    handler = dict(iter_http_handlers(route_value))[method]
    plugin = app.plugins.get(SecurityPlugin)
    plan = plugin.plan_for(handler)
    assert plan is not None
    return plan


def _operation_security(app: Litestar, path: str) -> list[dict[str, list[str]]] | None:
    operation = app.openapi_schema.paths[path].get
    assert operation is not None
    return cast("list[dict[str, list[str]]] | None", operation.security)


def test_generated_mfa_route_bundle_has_exact_paths_policies_and_secret_free_openapi() -> None:
    router = build_mfa_routes(
        step_up=cast("Any", object()),
        epochs=cast("Any", object()),
        mfa=cast("Any", object()),
        passkeys=cast("Any", object()),
    )
    assert set(router.dependencies) == {"mfa_service"}
    app = Litestar(
        route_handlers=[router],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=OpenAPIConfig(title="MFA", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(names=("session", "bearer"), session_names=frozenset({"session"})))],
    )

    paths = {
        route_value.path
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path.startswith("/auth/")
    }
    assert paths == {
        "/auth/mfa/recovery-codes",
        "/auth/mfa/totp/enroll",
        "/auth/mfa/totp/verify",
        "/auth/mfa/totp/{method_id:str}/remove",
        "/auth/passkeys",
        "/auth/passkeys/authentication/options",
        "/auth/passkeys/authentication/verify",
        "/auth/passkeys/registration/options",
        "/auth/passkeys/registration/verify",
        "/auth/passkeys/{credential_id:str}/remove",
        "/auth/step-up/{purpose:str}",
    }
    assert router.cache_control is not None
    assert router.cache_control.no_store is True
    schema = repr(app.openapi_schema)
    assert "otpauth://" not in schema
    assert "rc_v1_" not in schema
    assert "private credential" not in schema.lower()


class _RouteMFAService:
    failure: str | None = None

    async def verify_totp(self, account_id: str, method_id: str, code: str) -> object:
        del account_id, method_id, code
        if self.failure == "factor":
            return InvalidCredentials()
        return _route_factor_evidence()

    async def consume_recovery_code(self, account_id: str, code: str) -> object:
        del account_id, code
        if self.failure == "factor":
            return InvalidCredentials()
        return _route_factor_evidence()

    async def begin_totp_enrollment(self, account_id: str, *, label: str) -> object:
        del account_id, label
        if self.failure == "enroll":
            return VerificationUnavailable()
        return TOTPProvisioningGrant(
            enrollment_id="enrollment-1",
            method_id="method-1",
            provisioning_uri="otpauth://totp/Example?secret=SECRET",
            expires_at=datetime(2026, 7, 27, 0, 5, tzinfo=timezone.utc),
        )

    async def activate_totp(self, account_id: str, enrollment_id: str, code: str) -> object:
        del enrollment_id, code
        if self.failure == "activate":
            return InvalidCredentials()
        return TOTPMethod(
            method_id="method-1",
            account_id=account_id,
            protected_secret=ProtectedSecret(ciphertext=b"ciphertext", key_version="v1"),
            policy=TOTPPolicy(),
            last_accepted_counter=1,
            created_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
        )

    async def activate_totp_with_recovery_codes(self, account_id: str, enrollment_id: str, code: str) -> object:
        del account_id, enrollment_id, code
        if self.failure == "activate":
            return InvalidCredentials()
        if self.failure == "recovery":
            return VerificationUnavailable()
        return RecoveryCodeGrant(codes=("rc_v1_00000000000000000000000000000000",))

    async def generate_recovery_codes(self, account_id: str) -> object:
        del account_id
        if self.failure == "recovery":
            return VerificationUnavailable()
        return RecoveryCodeGrant(codes=("rc_v1_00000000000000000000000000000000",))

    async def remove_totp_method(self, account_id: str, method_id: str) -> object:
        del account_id, method_id
        if self.failure == "remove":
            return VerificationUnavailable()
        return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.REVOKED)


class _RoutePasskeyService:
    failure: str | None = None

    async def verify_authentication(self, account_id: str | None = None, *, binding: bytes, response: str) -> object:
        del account_id, binding, response
        if self.failure == "authentication":
            return InvalidCredentials()
        return _route_factor_evidence()

    async def authenticate(self, account_id: str | None = None, *, binding: bytes, response: str) -> object:
        del binding, response
        if self.failure == "authentication":
            return InvalidCredentials()
        return accounts_module.VerifiedPasskeyAuthentication(
            account_id=account_id or "user", evidence=_route_factor_evidence()
        )

    async def begin_registration(self, account_id: str, *, user_name: str, binding: bytes) -> object:
        del account_id, user_name, binding
        if self.failure == "options":
            return VerificationUnavailable()
        return _route_options()

    async def verify_registration(self, account_id: str, *, binding: bytes, response: str) -> object:
        del account_id, binding, response
        if self.failure == "registration":
            return InvalidCredentials()
        return SimpleNamespace(credential_id=b"credential")

    async def begin_authentication(self, account_id: str, *, binding: bytes) -> object:
        del account_id, binding
        if self.failure == "options":
            return VerificationUnavailable()
        return _route_options()

    async def list_credentials(self, account_id: str) -> object:
        del account_id
        if self.failure == "list":
            return VerificationUnavailable()
        return (
            PasskeyMetadata(
                credential_id="Y3JlZGVudGlhbA",
                display_name="Laptop",
                backup_eligible=True,
                backup_state=False,
                suspect=False,
                created_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
                last_used_at=None,
            ),
        )

    async def remove_credential(self, account_id: str, credential_id: bytes) -> object:
        del account_id, credential_id
        if self.failure == "remove":
            return VerificationUnavailable()
        return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.REVOKED)


class _RouteStepUpService:
    failure: str | None = None

    async def issue(self, **kwargs: object) -> object:
        del kwargs
        if self.failure == "issue":
            return InvalidCredentials()
        return StepUpCredential(
            token="step-up-grant",  # noqa: S106
            purpose="settings",
            expires_at=datetime(2026, 7, 27, 0, 5, tzinfo=timezone.utc),
        )

    async def consume(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        if self.failure == "consume":
            return InvalidCredentials()
        return _route_factor_evidence()


class _RouteEpochs:
    value: object = 1

    async def current_epoch(self, account_id: str) -> int:
        del account_id
        if isinstance(self.value, BaseException):
            raise self.value
        return cast("int", self.value)


class _RouteLocalAuth:
    failure = False

    class PasswordReauthentication:
        failure = False

        async def verify(self, account_id: str, password: str) -> object:
            del password
            if self.failure:
                return InvalidCredentials()
            return PasswordReauthenticationProof(
                account_id=account_id,
                security_epoch=1,
                authenticated_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
                expires_at=datetime(2026, 7, 27, 0, 5, tzinfo=timezone.utc),
            )

    password_reauthentication = PasswordReauthentication()

    async def verified_login(
        self, request: object, account_id: str, *, transport: str | None, evidence: object
    ) -> object:
        del request, evidence
        if self.failure:
            return InvalidCredentials()
        if transport == "tokens":
            return accounts_module.TokenPair(
                access_token="e30.e30.YQ",  # noqa: S106
                refresh_token="rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",  # noqa: S106
                expires_in=60,
            )
        return LocalAccount(account_id=account_id)


def _route_factor_evidence() -> AuthenticationEvidence:
    return AuthenticationEvidence(
        mechanism="totp",
        slot="mfa",
        authenticated_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
        methods=frozenset({"totp"}),
    )


def _route_options() -> WebAuthnOptions:
    return WebAuthnOptions(
        challenge="challenge",
        json='{"challenge":"challenge"}',
        expires_at=datetime(2026, 7, 27, 0, 5, tzinfo=timezone.utc),
    )


def _generated_mfa_app(
    *, openapi_config: OpenAPIConfig | None = None, rate_limits: object | None = None, client_key: object | None = None
) -> Litestar:
    router = build_mfa_routes(
        step_up=cast("Any", _RouteStepUpService()),
        epochs=cast("Any", _RouteEpochs()),
        mfa=cast("Any", _RouteMFAService()),
        passkeys=cast("Any", _RoutePasskeyService()),
        local_auth=cast("Any", _RouteLocalAuth()),
        rate_limits=cast("Any", rate_limits),
        client_key=cast("Any", client_key),
    )
    return Litestar(
        route_handlers=[router], openapi_config=openapi_config, plugins=[SecurityPlugin(_compiler_config(names=("a",)))]
    )


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/auth/mfa/totp/enroll", {"label": "person@example.com", "step_up_grant": "grant"}),
        ("POST", "/auth/mfa/totp/verify", {"enrollment_id": "enrollment-1", "code": "123456"}),
        ("POST", "/auth/mfa/recovery-codes", {"step_up_grant": "grant"}),
        ("POST", "/auth/passkeys/registration/options", {"user_name": "person@example.com", "step_up_grant": "grant"}),
        ("POST", "/auth/passkeys/registration/verify", {"account_id": "user", "response": "{}"}),
        ("POST", "/auth/passkeys/authentication/options", {"account_id": "user"}),
    ],
    ids=[
        "totp-enroll",
        "totp-verify",
        "recovery-codes",
        "passkey-reg-options",
        "passkey-reg-verify",
        "passkey-auth-options",
    ],
)
def test_generated_mfa_routes_document_the_status_they_actually_return(
    method: str, path: str, payload: dict[str, object]
) -> None:
    app = _generated_mfa_app(openapi_config=OpenAPIConfig(title="Test", version="1.0"))
    authenticated = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        response = client.request(method, path, headers=authenticated, json=payload)

    operation = app.openapi_schema.paths[path].post
    assert operation is not None
    assert operation.responses is not None
    assert response.status_code == int(next(iter(operation.responses)))


def test_generated_mfa_bodies_are_snake_case_on_the_wire() -> None:
    app = _generated_mfa_app()
    authenticated = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        enrolled = client.post(
            "/auth/mfa/totp/enroll",
            headers=authenticated,
            json={"label": "person@example.com", "step_up_grant": "grant"},
        )
        stepped_up = client.post(
            "/auth/step-up/totp-enroll", headers=authenticated, json={"method": "password", "credential": "secret"}
        )
        options = client.post("/auth/passkeys/authentication/options", json={"account_id": "user"})
        rejected_casing = client.post(
            "/auth/mfa/totp/enroll", headers=authenticated, json={"label": "person@example.com", "stepUpGrant": "grant"}
        )

    assert enrolled.status_code == HTTP_201_CREATED, enrolled.text
    assert {"enrollment_id", "method_id", "provisioning_uri", "expires_at"} <= set(enrolled.json())
    assert stepped_up.status_code == HTTP_200_OK, stepped_up.text
    assert {"grant", "purpose", "expires_at"} <= set(stepped_up.json())
    assert options.status_code == HTTP_200_OK, options.text
    assert {"options", "expires_at", "binding"} <= set(options.json())
    assert rejected_casing.status_code == HTTP_400_BAD_REQUEST, rejected_casing.text


def test_generated_mfa_handlers_delegate_every_success_path_and_shape_safe_responses() -> None:
    local_auth = _RouteLocalAuth()
    router = build_mfa_routes(
        step_up=cast("Any", _RouteStepUpService()),
        epochs=cast("Any", _RouteEpochs()),
        mfa=cast("Any", _RouteMFAService()),
        passkeys=cast("Any", _RoutePasskeyService()),
        local_auth=cast("Any", local_auth),
    )
    app = Litestar(
        route_handlers=[router], openapi_config=None, plugins=[SecurityPlugin(_compiler_config(names=("a",)))]
    )
    authenticated = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        local_auth.password_reauthentication.failure = True
        assert (
            client.post(
                "/auth/step-up/recovery-codes", headers=authenticated, json={"method": "password", "credential": "bad"}
            ).status_code
            == 401
        )
        local_auth.password_reauthentication.failure = False
        assert (
            client.post(
                "/auth/step-up/recovery-codes", headers=authenticated, json={"method": "passkey", "credential": "{}"}
            ).status_code
            == HTTP_200_OK
        )
        assert (
            client.post(
                "/auth/step-up/totp-enroll", headers=authenticated, json={"method": "password", "credential": "secret"}
            ).status_code
            == HTTP_200_OK
        )
        assert (
            client.post(
                "/auth/step-up/totp-enroll", headers=authenticated, json={"method": "totp", "credential": "123456"}
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/auth/mfa/totp/enroll",
                headers=authenticated,
                json={"label": "person@example.com", "step_up_grant": "grant"},
            ).status_code
            == HTTP_201_CREATED
        )
        assert (
            client.post(
                "/auth/mfa/totp/verify", headers=authenticated, json={"enrollment_id": "enrollment-1", "code": "123456"}
            ).status_code
            == HTTP_200_OK
        )
        assert (
            client.post(
                "/auth/mfa/totp/method-1/remove", headers=authenticated, json={"step_up_grant": "grant"}
            ).status_code
            == HTTP_200_OK
        )
        assert (
            client.post("/auth/mfa/recovery-codes", headers=authenticated, json={"step_up_grant": "grant"}).status_code
            == HTTP_200_OK
        )
        assert (
            client.post(
                "/auth/passkeys/registration/options",
                headers=authenticated,
                json={"user_name": "person@example.com", "step_up_grant": "grant"},
            ).status_code
            == HTTP_200_OK
        )
        assert (
            client.post(
                "/auth/passkeys/registration/verify",
                headers=authenticated,
                json={"account_id": "user", "response": "{}"},
            ).status_code
            == HTTP_201_CREATED
        )
        authentication_options = client.post("/auth/passkeys/authentication/options", json={"account_id": "user"})
        assert authentication_options.status_code == HTTP_200_OK
        assert (
            client.post(
                "/auth/passkeys/authentication/verify", json={"account_id": "user", "response": "{}"}
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/auth/passkeys/authentication/verify",
                json={"account_id": "user", "response": "{}", "binding": authentication_options.json()["binding"]},
            ).status_code
            == HTTP_200_OK
        )
        inventory = client.get("/auth/passkeys", headers=authenticated)
        assert inventory.status_code == HTTP_200_OK
        assert "public_key" not in inventory.text
        assert (
            client.post(
                "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=authenticated, json={"step_up_grant": "grant"}
            ).status_code
            == HTTP_200_OK
        )
        assert all(response.headers["cache-control"] == "no-store" for response in (inventory,))
        assert inventory.headers["pragma"] == "no-cache"


def test_generated_mfa_handlers_sanitize_service_and_binding_failures() -> None:  # noqa: PLR0915
    mfa = _RouteMFAService()
    passkeys = _RoutePasskeyService()
    step_up = _RouteStepUpService()
    epochs = _RouteEpochs()
    local_auth = _RouteLocalAuth()
    router = build_mfa_routes(
        step_up=cast("Any", step_up),
        epochs=cast("Any", epochs),
        mfa=cast("Any", mfa),
        passkeys=cast("Any", passkeys),
        local_auth=cast("Any", local_auth),
    )
    app = Litestar(
        route_handlers=[router], openapi_config=None, plugins=[SecurityPlugin(_compiler_config(names=("a",)))]
    )
    headers = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        assert (
            client.post(
                "/auth/step-up/totp-enroll", headers=headers, json={"method": "unknown", "credential": "x"}
            ).status_code
            == 401
        )
        passkeys.failure = "authentication"
        assert (
            client.post(
                "/auth/step-up/passkey-remove", headers=headers, json={"method": "passkey", "credential": "{}"}
            ).status_code
            == 401
        )
        passkeys.failure = None
        step_up.failure = "issue"
        assert (
            client.post(
                "/auth/step-up/recovery-codes", headers=headers, json={"method": "password", "credential": "x"}
            ).status_code
            == 401
        )
        step_up.failure = None
        epochs.value = False
        assert (
            client.post(
                "/auth/step-up/passkey-register", headers=headers, json={"method": "passkey", "credential": "{}"}
            ).status_code
            == 503
        )
        epochs.value = 1
        step_up.failure = "consume"
        assert (
            client.post(
                "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "bad"}
            ).status_code
            == 401
        )
        step_up.failure = None
        mfa.failure = "enroll"
        assert (
            client.post(
                "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "grant"}
            ).status_code
            == 503
        )
        mfa.failure = "activate"
        assert (
            client.post(
                "/auth/mfa/totp/verify", headers=headers, json={"enrollment_id": "e1", "code": "123456"}
            ).status_code
            == 401
        )
        mfa.failure = "recovery"
        assert (
            client.post(
                "/auth/mfa/totp/verify", headers=headers, json={"enrollment_id": "e1", "code": "123456"}
            ).status_code
            == 503
        )
        assert (
            client.post("/auth/mfa/recovery-codes", headers=headers, json={"step_up_grant": "grant"}).status_code == 503
        )
        mfa.failure = "remove"
        assert (
            client.post("/auth/mfa/totp/m1/remove", headers=headers, json={"step_up_grant": "grant"}).status_code == 503
        )
        mfa.failure = None
        passkeys.failure = "options"
        assert (
            client.post(
                "/auth/passkeys/registration/options",
                headers=headers,
                json={"user_name": "User", "step_up_grant": "grant"},
            ).status_code
            == 503
        )
        passkeys.failure = "registration"
        assert (
            client.post(
                "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "user", "response": "{}"}
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "other", "response": "{}"}
            ).status_code
            == 401
        )
        passkeys.failure = "options"
        assert client.post("/auth/passkeys/authentication/options", json={"account_id": "user"}).status_code == 503
        passkeys.failure = "authentication"
        assert (
            client.post(
                "/auth/passkeys/authentication/verify",
                json={"account_id": "user", "response": "{}", "binding": "binding"},
            ).status_code
            == 401
        )
        passkeys.failure = None
        local_auth.failure = True
        assert (
            client.post(
                "/auth/passkeys/authentication/verify",
                json={"account_id": "user", "response": "{}", "binding": "binding"},
            ).status_code
            == 401
        )
        local_auth.failure = False
        passkeys.failure = "list"
        assert client.get("/auth/passkeys", headers=headers).status_code == 503
        assert (
            client.post("/auth/passkeys/a/remove", headers=headers, json={"step_up_grant": "grant"}).status_code == 400
        )
        passkeys.failure = "remove"
        assert (
            client.post(
                "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=headers, json={"step_up_grant": "grant"}
            ).status_code
            == 503
        )
        step_up.failure = "consume"
        assert (
            client.post(
                "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=headers, json={"step_up_grant": "bad"}
            ).status_code
            == 401
        )


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/auth/mfa/totp/m1/remove", {"step_up_grant": "bad"}),
        ("POST", "/auth/mfa/recovery-codes", {"step_up_grant": "bad"}),
        ("POST", "/auth/passkeys/registration/options", {"user_name": "User", "step_up_grant": "bad"}),
        ("POST", "/auth/passkeys/Y3JlZGVudGlhbA/remove", {"step_up_grant": "bad"}),
    ],
)
def test_generated_mfa_handlers_reject_invalid_step_up_grant(
    method: str, path: str, payload: dict[str, object]
) -> None:
    step_up = _RouteStepUpService()
    step_up.failure = "consume"
    router = build_mfa_routes(
        step_up=cast("Any", step_up),
        epochs=cast("Any", _RouteEpochs()),
        mfa=cast("Any", _RouteMFAService()),
        passkeys=cast("Any", _RoutePasskeyService()),
        local_auth=cast("Any", _RouteLocalAuth()),
    )
    app = Litestar(
        route_handlers=[router], openapi_config=None, plugins=[SecurityPlugin(_compiler_config(names=("a",)))]
    )
    headers = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        assert client.request(method, path, headers=headers, json=payload).status_code == 401


@pytest.mark.parametrize(
    "purpose", ["totp-enroll", "totp-remove", "recovery-codes", "passkey-register", "passkey-remove"]
)
def test_generated_step_up_purposes_constrain_factors_deny_by_default(purpose: str) -> None:
    app = _generated_mfa_app()
    authenticated = {"x-auth-a": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        strong = client.post(
            f"/auth/step-up/{purpose}", headers=authenticated, json={"method": "password", "credential": "secret"}
        )
        weak = client.post(
            f"/auth/step-up/{purpose}", headers=authenticated, json={"method": "totp", "credential": "123456"}
        )
        unknown = client.post(
            "/auth/step-up/settings", headers=authenticated, json={"method": "password", "credential": "secret"}
        )

    assert strong.status_code == HTTP_200_OK, strong.text
    assert weak.status_code == 401
    assert unknown.status_code == 401


@pytest.mark.parametrize(
    ("method", "path", "payload", "use_auth"),
    [
        ("POST", "/auth/step-up/totp-enroll", {"method": "password", "credential": "x"}, True),
        ("POST", "/auth/mfa/totp/enroll", {"label": "User", "step_up_grant": "grant"}, True),
        ("POST", "/auth/mfa/totp/verify", {"enrollment_id": "e1", "code": "123456"}, True),
        ("POST", "/auth/mfa/totp/m1/remove", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/mfa/recovery-codes", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/Y3JlZGVudGlhbA/remove", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/registration/options", {"user_name": "User", "step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/registration/verify", {"account_id": "user", "response": "{}"}, True),
        ("POST", "/auth/passkeys/authentication/options", {"account_id": "user"}, False),
        ("POST", "/auth/passkeys/authentication/verify", {"account_id": "user", "response": "{}"}, False),
    ],
)
def test_generated_mfa_handlers_apply_shared_rate_limit_before_factor_work(
    method: str, path: str, payload: dict[str, object], *, use_auth: bool
) -> None:
    app = _generated_mfa_app(rate_limits=DenyingRateLimitGuard(), client_key=lambda _request: "client")
    headers = {"x-auth-a": "valid", "authorization": "Bearer transport"} if use_auth else {}

    with TestClient(app) as client:
        response = client.request(method, path, headers=headers, json=payload)

    assert response.status_code == 429
    assert response.headers["retry-after"] == "2"


@pytest.mark.parametrize(
    ("outcome_name", "status", "retry_after"),
    [("unavailable", 503, None), ("rate_limited", 429, "7"), ("invalid", 401, None)],
)
def test_generated_local_route_errors_raise_interceptable_classified_exceptions(
    outcome_name: str, status: int, retry_after: str | None
) -> None:
    outcome: object = {
        "unavailable": VerificationUnavailable(),
        "rate_limited": accounts_module.RateLimited(retry_after=7),
        "invalid": InvalidCredentials(),
    }[outcome_name]

    class Service:
        session_auth = None
        refresh_tokens = None
        registration = None

        async def session_login(self, request: object, data: object) -> object:
            del request, data
            return outcome

    config = SimpleNamespace(
        local_auth_service=Service(),
        mfa_login=None,
        mode=accounts_module.LocalAuthMode.SESSION,
        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
        route_prefix="/identity",
        docs=RouteDocs(),
    )
    intercepted: list[int] = []

    def record(request: Any, exc: HTTPException) -> Response[Any]:
        del request
        intercepted.append(exc.status_code)
        return Response(content={"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    csrf_secret = token_hex()
    app = Litestar(
        route_handlers=[accounts_module.build_local_auth_routes(cast("Any", config))],
        csrf_config=CSRFConfig(secret=csrf_secret),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
        exception_handlers={
            ServiceUnavailableException: record,
            TooManyRequestsException: record,
            NotAuthorizedException: record,
            ClientException: record,
        },
    )

    with TestClient(app) as client:
        csrf_token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", csrf_token)
        response = client.post(
            "/identity/login",
            json={"identifier": "user@example.com", "password": "secret"},
            headers={"x-csrftoken": csrf_token},
        )

    assert response.status_code == status, response.text
    assert response.headers.get("retry-after") == retry_after
    assert intercepted == [status]


def test_generated_credential_bearing_route_errors_raise_unauthorized() -> None:
    """Treat session-revocation failures without a session service as credential-path 401 denials."""

    class Service:
        session_auth = None
        refresh_tokens = None
        registration = None

    config = SimpleNamespace(
        local_auth_service=Service(),
        mfa_login=None,
        mode=accounts_module.LocalAuthMode.SESSION,
        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
        route_prefix="/identity",
        docs=RouteDocs(),
    )
    csrf_secret = token_hex()
    app = Litestar(
        route_handlers=[accounts_module.build_local_auth_routes(cast("Any", config))],
        csrf_config=CSRFConfig(secret=csrf_secret),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
    )

    with TestClient(app) as client:
        csrf_token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", csrf_token)
        revoked = client.request(
            "DELETE", "/identity/sessions/sid", headers={"x-auth-session": "valid", "x-csrftoken": csrf_token}
        )

    assert revoked.status_code == 401, revoked.text


def _assert_mfa_login_responses(operation: Any, success_schema: str) -> None:
    assert operation is not None
    assert operation.responses is not None
    success_content = operation.responses["200"].content
    required_content = operation.responses["403"].content
    assert success_content is not None
    assert required_content is not None
    assert success_content["application/json"].schema is not None
    assert required_content["application/json"].schema is not None
    assert success_content["application/json"].schema.ref == success_schema
    assert required_content["application/json"].schema.ref == "#/components/schemas/LocalMFAChallenge"


def test_generated_mfa_login_routes_are_conditional_typed_and_transport_bound() -> None:
    """MFA-gated password login exposes only the configured completion transports."""

    class Service:
        session_auth = object()
        refresh_tokens = object()
        registration = None

        def __init__(self) -> None:
            self.completions: list[dict[str, object]] = []

        async def session_login(self, _request: object, _data: object) -> MFARequired:
            return MFARequired(
                challenge="challenge-secret",
                account_id="account-1",
                expires_at=datetime(2026, 7, 26, 12, 5, tzinfo=timezone.utc),
                methods=frozenset({"totp", "recovery-code"}),
            )

        async def token_login(self, request: object, data: object) -> MFARequired:
            return await self.session_login(request, data)

        async def complete_mfa_login(self, _request: object, _challenge: str, **kwargs: object) -> object:
            self.completions.append(kwargs)
            if kwargs["transport"] == "session":
                return LocalAccount(account_id="account-1")
            return InvalidCredentials()

    service = Service()
    config = SimpleNamespace(
        local_auth_service=service,
        mfa_login=object(),
        mode=accounts_module.LocalAuthMode.HYBRID,
        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
        route_prefix="/identity",
        docs=RouteDocs(),
    )
    csrf_secret = token_hex()
    app = Litestar(
        route_handlers=[accounts_module.build_local_auth_routes(cast("Any", config))],
        csrf_config=CSRFConfig(secret=csrf_secret),
        openapi_config=OpenAPIConfig(title="MFA login", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(names=("session", "bearer"), session_names=frozenset({"session"})))],
    )
    paths = {route_value.path for route_value in app.routes if isinstance(route_value, HTTPRoute)}
    assert {"/identity/login/mfa", "/identity/token/mfa"} <= paths
    route_handlers = {
        route_value.path: http_handler(route_value, "POST")
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path in {"/identity/login/mfa", "/identity/token/mfa"}
    }
    assert (route_handlers["/identity/login/mfa"].name, route_handlers["/identity/login/mfa"].operation_id) == (
        "local.session.login.mfa",
        "LocalSessionMFALogin",
    )
    assert (route_handlers["/identity/token/mfa"].name, route_handlers["/identity/token/mfa"].operation_id) == (
        "local.token.login.mfa",
        "LocalTokenMFALogin",
    )
    assert _http_plan(app, "/identity/login/mfa", "POST").csrf_required is True
    assert _http_plan(app, "/identity/token/mfa", "POST").csrf_required is False
    _assert_mfa_login_responses(app.openapi_schema.paths["/identity/login"].post, "#/components/schemas/LocalAccount")
    _assert_mfa_login_responses(app.openapi_schema.paths["/identity/token"].post, "#/components/schemas/TokenPair")

    with TestClient(app) as client:
        csrf_token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", csrf_token)
        required = client.post(
            "/identity/login",
            json={"identifier": "person@example.com", "password": "password"},
            headers={"x-csrftoken": csrf_token},
        )
        completed = client.post(
            "/identity/login/mfa",
            json={
                "challenge": "challenge-secret",
                "account_id": "account-1",
                "method": "totp",
                "method_id": "method-1",
                "code": "123456",
            },
            headers={"x-csrftoken": csrf_token},
        )
        token_completed = client.post(
            "/identity/token/mfa",
            json={
                "challenge": "challenge-secret",
                "account_id": "account-1",
                "method": "recovery-code",
                "code": "recovery-secret",
            },
        )

    assert required.status_code == 403
    assert required.headers["cache-control"] == "no-store"
    assert required.headers["pragma"] == "no-cache"
    assert required.json() == {
        "challenge": "challenge-secret",
        "account_id": "account-1",
        "expires_at": "2026-07-26T12:05:00Z",
        "methods": ["recovery-code", "totp"],
        "totp_method_ids": [],
        "code": "mfa_required",
        "detail": "Multi-factor authentication is required.",
    }
    assert completed.status_code == 200
    assert token_completed.status_code == 400
    assert service.completions == [
        {
            "account_id": "account-1",
            "method": "totp",
            "method_id": "method-1",
            "code": "123456",
            "transport": "session",
        },
        {
            "account_id": "account-1",
            "method": "recovery-code",
            "method_id": None,
            "code": "recovery-secret",
            "transport": "tokens",
        },
    ]


def test_session_mfa_completion_translates_a_sanitized_failure() -> None:
    """The public session completion route maps a failed factor to the normal bad-request response."""

    class Service:
        session_auth = object()
        refresh_tokens = None
        registration = None

        async def session_login(self, _request: object, _data: object) -> MFARequired:
            return MFARequired(
                "challenge-secret", "account-1", datetime(2026, 7, 26, tzinfo=timezone.utc), frozenset({"totp"})
            )

        async def complete_mfa_login(self, *_args: object, **_kwargs: object) -> InvalidCredentials:
            return InvalidCredentials()

    csrf_secret = token_hex()
    app = Litestar(
        route_handlers=[
            accounts_module.build_local_auth_routes(
                cast(
                    "Any",
                    SimpleNamespace(
                        local_auth_service=Service(),
                        mfa_login=object(),
                        mode=accounts_module.LocalAuthMode.SESSION,
                        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
                        route_prefix="/identity",
                        docs=RouteDocs(),
                    ),
                )
            )
        ],
        csrf_config=CSRFConfig(secret=csrf_secret),
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
    )
    with TestClient(app) as client:
        csrf_token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", csrf_token)
        response = client.post(
            "/identity/login/mfa",
            json={"challenge": "challenge-secret", "account_id": "account-1", "method": "totp", "code": "123456"},
            headers={"x-csrftoken": csrf_token},
        )

    assert response.status_code == HTTP_400_BAD_REQUEST
    assert "challenge-secret" not in response.text


@pytest.mark.parametrize("mode", ["session", "tokens", "hybrid"])
def test_generated_mfa_completion_routes_follow_local_auth_transport_and_csrf_mode(mode: str) -> None:
    """MFA completion exposes each enabled issuer path and only sessions require native CSRF."""

    class Service:
        session_auth = object() if mode in {"session", "hybrid"} else None
        refresh_tokens = object() if mode in {"tokens", "hybrid"} else None
        registration = None

        def __init__(self) -> None:
            self.transports: list[str] = []

        async def session_login(self, _request: object, _data: object) -> MFARequired:
            return MFARequired(
                challenge="challenge-secret",
                account_id="account-1",
                expires_at=datetime(2026, 7, 26, 12, 5, tzinfo=timezone.utc),
                methods=frozenset({"totp"}),
            )

        async def token_login(self, request: object, data: object) -> MFARequired:
            return await self.session_login(request, data)

        async def complete_mfa_login(self, _request: object, _challenge: str, **kwargs: object) -> object:
            transport = cast("str", kwargs["transport"])
            self.transports.append(transport)
            if transport == "session":
                return LocalAccount(account_id="account-1")
            return accounts_module.TokenPair(
                access_token="e30.e30.YQ",  # noqa: S106
                refresh_token="rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",  # noqa: S106
                expires_in=60,
            )

    service = Service()
    csrf_secret = token_hex()
    session_enabled = mode in {"session", "hybrid"}
    mechanism_names = ("session", "bearer") if mode == "hybrid" else (("session",) if session_enabled else ("bearer",))
    app = Litestar(
        route_handlers=[
            accounts_module.build_local_auth_routes(
                cast(
                    "Any",
                    SimpleNamespace(
                        local_auth_service=service,
                        mfa_login=object(),
                        mode=accounts_module.LocalAuthMode(mode),
                        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
                        route_prefix="/identity",
                        docs=RouteDocs(),
                    ),
                )
            )
        ],
        csrf_config=CSRFConfig(secret=csrf_secret) if session_enabled else None,
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                _compiler_config(
                    names=mechanism_names, session_names=frozenset({"session"}) if session_enabled else frozenset()
                )
            )
        ],
    )
    expected = {"/identity/login/mfa" if session_enabled else "/identity/token/mfa"}
    if mode == "hybrid":
        expected.add("/identity/token/mfa")
    completion_paths = {
        route_value.path
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path.endswith("/mfa")
    }
    assert completion_paths == expected

    with TestClient(app) as client:
        if session_enabled:
            blocked = client.post(
                "/identity/login/mfa",
                json={"challenge": "challenge-secret", "account_id": "account-1", "method": "totp", "code": "123456"},
            )
            assert blocked.status_code == 403
            csrf_token = generate_csrf_token(csrf_secret)
            client.cookies.set("csrftoken", csrf_token)
            session_response = client.post(
                "/identity/login/mfa",
                json={"challenge": "challenge-secret", "account_id": "account-1", "method": "totp", "code": "123456"},
                headers={"x-csrftoken": csrf_token},
            )
            assert session_response.status_code == 200
        if mode in {"tokens", "hybrid"}:
            token_response = client.post(
                "/identity/token/mfa",
                json={"challenge": "challenge-secret", "account_id": "account-1", "method": "totp", "code": "123456"},
            )
            assert token_response.status_code == 200

    expected_transports = ([] if not session_enabled else ["session"]) + ([] if mode == "session" else ["tokens"])
    assert service.transports == expected_transports


def test_generated_token_mfa_completion_surfaces_controlled_login_mfa_rate_limit() -> None:
    """The public token completion route preserves the shared LOGIN_MFA retry signal."""

    class Service:
        session_auth = None
        refresh_tokens = object()
        registration = None

        async def complete_mfa_login(self, *_args: object, **_kwargs: object) -> accounts_module.RateLimited:
            return accounts_module.RateLimited(retry_after=7)

    app = Litestar(
        route_handlers=[
            accounts_module.build_local_auth_routes(
                cast(
                    "Any",
                    SimpleNamespace(
                        local_auth_service=Service(),
                        mfa_login=object(),
                        mode=accounts_module.LocalAuthMode.TOKENS,
                        registration=SimpleNamespace(mode=accounts_module.RegistrationMode.DISABLED),
                        route_prefix="/identity",
                        docs=RouteDocs(),
                    ),
                )
            )
        ],
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("bearer",), session_names=frozenset()))],
    )

    with TestClient(app) as client:
        response = client.post(
            "/identity/token/mfa",
            json={"challenge": "challenge-secret", "account_id": "account-1", "method": "totp", "code": "123456"},
        )

    assert response.status_code == 429
    assert response.headers["retry-after"] == "7"


def _feature_test_ports() -> tuple[InMemorySecurityBackend, object]:
    async def none(*_args: object, **_kwargs: object) -> None:
        return None

    protector = SimpleNamespace(active_key_version="v1", protect=none, unprotect=none)
    return InMemorySecurityBackend(), protector


def test_plugin_mfa_route_registration_validates_ownership_and_is_idempotent() -> None:
    backend, protector = _feature_test_ports()
    disabled = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        register_routes=False,
    )
    app_config = AppConfig()
    SecurityPlugin(SecurityConfig(mfa=disabled))._configure_mfa_routes(app_config)  # noqa: SLF001
    assert app_config.route_handlers == []

    recovery_peppers = (accounts_module.RecoveryCodePepper("v1", b"p" * 32),)
    enabled = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        recovery_peppers=recovery_peppers,
    )
    with pytest.raises(ImproperlyConfiguredException, match="local authentication"):
        SecurityPlugin(SecurityConfig(mfa=enabled))._configure_mfa_routes(AppConfig())  # noqa: SLF001

    local_auth = _local_session_auth(binding=SessionBindingConfig(pepper=b"b" * 32, max_age=600))
    without_step = MFAConfig(recovery_peppers=recovery_peppers)
    with pytest.raises(ImproperlyConfiguredException, match="StepUpStore"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=without_step))._configure_mfa_routes(  # noqa: SLF001
            AppConfig()
        )

    passkeys = PasskeyConfig(
        rp_id="example.com",
        origins=("https://example.com",),
        credentials=backend.credentials,
        store=backend.store,
        route_prefix="/other",
    )
    with pytest.raises(ImproperlyConfiguredException, match="route prefix"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=enabled, passkeys=passkeys))._configure_mfa_routes(  # noqa: SLF001
            AppConfig()
        )
    object.__setattr__(enabled, "step_up_service", object())
    with pytest.raises(ImproperlyConfiguredException, match="StepUpService"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=enabled))._configure_mfa_routes(  # noqa: SLF001
            AppConfig()
        )
    object.__setattr__(enabled, "step_up_service", accounts_module.StepUpService(backend.store))

    passkeys = PasskeyConfig(
        rp_id="example.com", origins=("https://example.com",), credentials=backend.credentials, store=backend.store
    )
    plugin = SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=enabled, passkeys=passkeys))
    app_config = AppConfig()
    plugin._configure_mfa_routes(app_config)  # noqa: SLF001
    plugin._configure_mfa_routes(app_config)  # noqa: SLF001
    assert len(app_config.route_handlers) == 1


async def test_plugin_binds_login_mfa_before_local_route_caching_and_gates_password_login() -> None:
    """The MFA-login service is installed before generated local routes can cache."""
    backend, protector = _feature_test_ports()
    mfa = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"p" * 32),),
        require_at_login=True,
        register_routes=False,
    )
    local_auth = _local_session_auth()
    plugin = SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))

    plugin._configure_mfa_login()  # noqa: SLF001

    assert local_auth.mfa_login is not None
    assert local_auth.local_auth_service.mfa_login is local_auth.mfa_login
    assert local_auth.build_route_handlers() == ()

    account = LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=1,
    )

    service = replace(local_auth.local_auth_service, password_login=cast("Any", AccountPasswordLogin(account)))
    outcome = await service.session_login(
        cast("Any", object()),
        LocalCredentials(identifier="person@example.com", password="password"),  # noqa: S106
    )
    assert isinstance(outcome, MFARequired)


def _routed_local_session_auth() -> Any:
    backend = InMemorySecurityBackend()
    return LocalAuth.session(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        store=backend.store,
        secrets=_local_auth_secrets(),
        binding=SessionBindingConfig(pepper=b"binding-pepper-for-plugin-tests!", max_age=600),
    )


def test_local_auth_caches_one_generated_router_per_wire_policy() -> None:
    local_auth = _routed_local_session_auth()
    camel = WirePolicy(rename="camel")

    default_router = local_auth.build_route_handlers()

    assert local_auth.build_route_handlers() is default_router
    assert local_auth.build_route_handlers(wire=WirePolicy()) is default_router
    assert local_auth.build_route_handlers(wire=camel) is local_auth.build_route_handlers(wire=camel)
    assert local_auth.build_route_handlers(wire=camel) is not default_router


def test_plugin_builds_generated_routes_with_the_configured_wire_policy() -> None:
    local_auth = _routed_local_session_auth()
    plugin = SecurityPlugin(SecurityConfig(local_auth=local_auth, wire=WirePolicy(rename="camel")))
    app_config = AppConfig()

    plugin._configure_local_auth_routes(app_config)  # noqa: SLF001

    assert app_config.route_handlers == [local_auth.build_route_handlers(wire=WirePolicy(rename="camel"))[0]]


def test_plugin_mfa_login_binding_validates_configuration_and_is_idempotent() -> None:
    backend, protector = _feature_test_ports()
    peppers = (accounts_module.RecoveryCodePepper("v1", b"p" * 32),)
    mfa = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        recovery_peppers=peppers,
        require_at_login=True,
    )
    local_auth = _local_session_auth()
    plugin = SecurityPlugin(SecurityConfig(local_auth=local_auth, mfa=mfa))

    plugin._configure_mfa_login()  # noqa: SLF001
    bound = local_auth.mfa_login
    plugin._configure_mfa_login()  # noqa: SLF001
    assert local_auth.mfa_login is bound

    cached_auth = _routed_local_session_auth()
    cached_auth.build_route_handlers()
    with pytest.raises(ImproperlyConfiguredException, match="route handlers"):
        cached_auth.bind_mfa_login(mfa)

    other = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        recovery_peppers=peppers,
        require_at_login=True,
    )
    with pytest.raises(ImproperlyConfiguredException, match="already bound"):
        local_auth.bind_mfa_login(other)


def test_local_auth_mfa_binding_rejects_disabled_or_incomplete_capabilities() -> None:
    """A local profile may bind login MFA only from an enabled, fully configured MFA graph."""
    backend, protector = _feature_test_ports()
    local_auth = _local_session_auth()
    disabled = MFAConfig(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=cast("Any", protector),
        require_at_login=False,
        register_routes=False,
    )

    with pytest.raises(ImproperlyConfiguredException, match="require_at_login"):
        local_auth.bind_mfa_login(disabled)

    incomplete = SimpleNamespace(require_at_login=True, mfa_service=object())
    with pytest.raises(ImproperlyConfiguredException, match="MFAService"):
        local_auth.bind_mfa_login(cast("Any", incomplete))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"require_at_login": cast("Any", 1)}, "require_at_login must be boolean"),
        ({"route_prefix": "relative"}, "MFA route prefix"),
        ({"step_up_factors": {"custom": lambda *_args: None}}, "async callback"),
        ({"step_up_purposes": {"delete": ["totp"]}}, "frozenset"),
    ],
)
def test_mfa_login_config_requires_valid_deferred_settings(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        MFAConfig(register_routes=False, **kwargs)  # type: ignore[arg-type]


def test_plugin_mfa_login_derives_secrets_via_bind_runtime_and_requires_local_auth() -> None:
    backend, _ = _feature_test_ports()
    ring = SecretKeyRing.from_secret(b"s" * 32)
    mfa = MFAConfig(require_at_login=True, register_routes=False)
    bound = mfa.bind_runtime(credentials=backend.credentials, store=backend.store, secret=ring)
    assert bound.mfa_service is not None
    assert bound.step_up_service is not None
    assert len(bound.recovery_peppers) == 1

    with pytest.raises(ImproperlyConfiguredException, match="local authentication"):
        SecurityPlugin(SecurityConfig(mfa=bound))._configure_mfa_login()  # noqa: SLF001


def _local_session_accounts() -> Any:
    capability_names = (
        "compare_and_replace_password",
        "consume_and_reset",
        "consume_and_verify",
        "create",
        "create_family",
        "current_epoch",
        "find_for_login",
        "get",
        "get_by_id",
        "get_password_state",
        "issue",
        "issue_absent",
        "list_for_account",
        "list_methods",
        "prepare_rotation",
        "rebind",
        "register",
        "register_login_method",
        "replace_password_and_bump_epoch",
        "revoke",
        "revoke_family",
        "revoke_for_account",
        "revoke_login_method",
        "revoke_other_sessions",
        "revoke_session_for_account",
        "revoke_sessions_for_account",
        "revoke_token",
        "revoke_token_for_account",
        "rotate",
        "touch",
    )
    return SimpleNamespace(**{name: lambda *_args, **_kwargs: None for name in capability_names})


class _BareSessionMiddleware(SessionMiddleware[Any], ASGIMiddleware):
    """Bare ``ASGIMiddleware``-style session middleware matching Litestar 3's contract."""

    def __init__(self, *, backend: BaseSessionBackend[Any]) -> None:
        self.backend = backend
        self.scopes = tuple(backend.config.scopes or (ScopeType.HTTP, ScopeType.WEBSOCKET))
        self.exclude_opt_key = backend.config.exclude_opt_key

    async def handle(self, scope: Scope, receive: Receive, send: Send, next_app: ASGIApp) -> None:
        connection = ASGIConnection[Any, Any, Any, Any](scope, receive=receive, send=send)
        scope["session"] = await self.backend.load_from_connection(connection)
        await next_app(scope, receive, self.create_send_wrapper(connection))


_BareSessionMiddleware.__call__ = ASGIMiddleware.__call__  # type: ignore[method-assign]


def _native_session_backend(
    kind: Literal["client", "server"],
    *,
    key: str = "native-session",
    max_age: int = 600,
    scopes: set[ScopeType] | None = None,
    secure: bool = True,
    httponly: bool = True,
) -> tuple[BaseSessionBackend[Any], DefineMiddleware | SessionMiddleware[Any]]:
    configured_scopes = scopes if scopes is not None else {ScopeType.HTTP, ScopeType.WEBSOCKET}
    if kind == "client":
        config = CookieBackendConfig(
            secret=bytes(range(16)),
            key=key,
            max_age=max_age,
            scopes=configured_scopes,
            secure=secure,
            httponly=httponly,
        )
    else:
        config = ServerSideSessionConfig(
            key=key, max_age=max_age, scopes=configured_scopes, secure=secure, httponly=httponly
        )
    middleware = config.middleware
    backend = middleware.kwargs["backend"] if isinstance(middleware, DefineMiddleware) else middleware.backend
    return cast("BaseSessionBackend[Any]", backend), middleware


def _local_session_auth(*, binding: SessionBindingConfig | None = None) -> Any:
    backend = InMemorySecurityBackend()
    return LocalAuth.session(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        store=backend.store,
        secrets=_local_auth_secrets(),
        binding=binding or SessionBindingConfig(pepper=b"binding-pepper-for-plugin-tests!", max_age=600),
        register_routes=False,
    )


def _local_auth_secrets(*, refresh: bool = False) -> LocalAuthSecrets:
    return LocalAuthSecrets(
        purpose_tokens=PurposeTokenCodec(pepper=b"p" * 32),
        refresh_codec=RefreshTokenCodec(pepper=b"q" * 32) if refresh else None,
        refresh_receipts=(
            RefreshReceiptSealer(active_key=RefreshReceiptKey("test-key", b"r" * 32)) if refresh else None
        ),
    )


def test_plugin_constructs_default_config() -> None:
    plugin = SecurityPlugin()

    assert isinstance(plugin.config, SecurityConfig)


def test_plugin_preserves_supplied_config_by_identity() -> None:
    config = SecurityConfig()

    assert SecurityPlugin(config).config is config


def _local_jwks_app(
    jwks: LocalJWKSConfig,
    *,
    openapi_config: OpenAPIConfig | None = None,
    security_config: SecurityConfig[object] | None = None,
) -> Litestar:
    resolved = SecurityConfig(local_jwks=jwks) if security_config is None else replace(security_config, local_jwks=jwks)
    return Litestar(route_handlers=[], openapi_config=openapi_config, plugins=[SecurityPlugin(resolved)])


def test_plugin_publishes_canonical_public_local_jwks(jwt_key_material: Mapping[str, tuple[bytes, bytes]]) -> None:
    ed_private, _ed_public = jwt_key_material["EdDSA"]
    _es_private, es_public = jwt_key_material["ES256"]
    generated = SigningKey(key_id="z-active", algorithm="EdDSA", private_key=ed_private)
    supplied_jwk = {
        **dict(cast("Mapping[str, object]", generated.public_jwk)),
        "internal_path": "/run/secrets/signing.pem",
        "x5c": ["untrusted-certificate"],
        "x5u": "https://untrusted.example/certificate",
    }
    ring = LocalKeyRing(
        issuer="https://issuer.example",
        active_signing_key=SigningKey(
            key_id="z-active", algorithm="EdDSA", private_key=ed_private, public_jwk=cast("Any", supplied_jwk)
        ),
        verification_keys=(VerificationKey(key_id="a-retained", algorithm="ES256", key=es_public),),
    )
    jwks = LocalJWKSConfig(key_set=ring.verification_key_set)
    app = _local_jwks_app(
        jwks, openapi_config=OpenAPIConfig(title="Test", version="1.0"), security_config=_compiler_config()
    )

    with TestClient(app) as client:
        response = client.get("/auth/.well-known/jwks.json")
        modified = client.get("/auth/.well-known/jwks.json", headers={"If-None-Match": '"other"'})

    assert response.status_code == 200
    assert response.content == jwks.canonical_bytes
    assert response.json()["keys"] == sorted(response.json()["keys"], key=lambda key: key["kid"])
    assert response.headers["cache-control"] == "public, max-age=300"
    assert response.headers["content-type"] == "application/jwk-set+json"
    assert response.headers["etag"] == jwks.etag
    assert modified.status_code == 200
    assert _http_plan(app, "/auth/.well-known/jwks.json") == SecurityRuntimePlan(
        authenticate=False, csrf_required=False
    )
    assert _operation_security(app, "/auth/.well-known/jwks.json") == [{}]
    assert not {
        "d",
        "dp",
        "dq",
        "internal_path",
        "k",
        "oth",
        "p",
        "q",
        "qi",
        "x5c",
        "x5t",
        "x5t#S256",
        "x5u",
    }.intersection(key_name for key in response.json()["keys"] for key_name in key)
    assert ed_private not in response.content
    operation = app.openapi_schema.paths["/auth/.well-known/jwks.json"].get
    assert operation is not None
    assert operation.responses is not None
    success = operation.responses["200"]
    not_modified_schema = operation.responses["304"]
    assert success.content is not None
    assert tuple(success.content) == ("application/jwk-set+json",)
    assert success.headers is not None
    assert {"Cache-Control", "ETag"}.issubset(success.headers)
    assert not_modified_schema.content is None


@pytest.mark.parametrize(
    "validator",
    [lambda etag: etag, lambda etag: f"W/{etag}", lambda etag: f'"other", {etag}', lambda _etag: "*"],
    ids=["exact", "weak", "multi-etag", "wildcard"],
)
def test_plugin_local_jwks_honors_conditional_if_none_match(
    validator: Callable[[str], str], jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    ed_private, _ed_public = jwt_key_material["EdDSA"]
    ring = LocalKeyRing(
        issuer="https://issuer.example",
        active_signing_key=SigningKey(key_id="active", algorithm="EdDSA", private_key=ed_private),
    )
    jwks = LocalJWKSConfig(key_set=ring.verification_key_set)
    app = _local_jwks_app(jwks)

    with TestClient(app) as client:
        response = client.get("/auth/.well-known/jwks.json")
        not_modified = client.get(
            "/auth/.well-known/jwks.json", headers={"If-None-Match": validator(response.headers["etag"])}
        )

    assert not_modified.status_code == 304
    assert not not_modified.content
    assert not_modified.headers["cache-control"] == response.headers["cache-control"]
    assert not_modified.headers["etag"] == response.headers["etag"]


def test_local_jwks_rotation_replaces_cached_representation(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    ed_private, _ed_public = jwt_key_material["EdDSA"]
    es_private, _es_public = jwt_key_material["ES256"]
    old_ring = LocalKeyRing(
        issuer="https://issuer.example",
        active_signing_key=SigningKey(key_id="old", algorithm="EdDSA", private_key=ed_private),
    )
    new_ring = LocalKeyRing(
        issuer="https://issuer.example",
        active_signing_key=SigningKey(key_id="new", algorithm="ES256", private_key=es_private),
        verification_keys=(old_ring.active_signing_key.as_verification_key(),),
    )
    old = LocalJWKSConfig(key_set=old_ring.verification_key_set, route_prefix="/identity/", cache_max_age=0)
    rotated = LocalJWKSConfig(key_set=new_ring.verification_key_set, route_prefix="/identity", cache_max_age=60)

    def fetch(config: LocalJWKSConfig) -> Any:
        with TestClient(_local_jwks_app(config)) as client:
            return client.get("/identity/.well-known/jwks.json")

    old_response = fetch(old)
    rotated_response = fetch(rotated)

    assert old.path == rotated.path == "/identity/.well-known/jwks.json"
    assert old.etag != rotated.etag
    assert old.canonical_bytes != rotated.canonical_bytes
    assert old_response.content == old.canonical_bytes
    assert old_response.headers["cache-control"] == "public, max-age=0"
    assert rotated_response.content == rotated.canonical_bytes
    assert rotated_response.headers["cache-control"] == "public, max-age=60"
    assert [key["kid"] for key in rotated.document["keys"]] == ["new", "old"]


@pytest.mark.parametrize(
    ("case", "match"),
    [
        ("hmac-only", "asymmetric"),
        ("negative-max-age", "cache_max_age"),
        ("excessive-max-age", "cache_max_age"),
        ("boolean-max-age", "cache_max_age"),
        ("relative-prefix", "route_prefix"),
        ("root-prefix", "route_prefix"),
        ("parameter-prefix", "route_prefix"),
        ("dot-prefix", "route_prefix"),
    ],
)
def test_local_jwks_rejects_unsafe_publication_configuration(
    case: str, match: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    private_key, _public_key = jwt_key_material["EdDSA"]
    signing_key = SigningKey(key_id="active", algorithm="EdDSA", private_key=private_key)
    key_set = LocalKeyRing(issuer="https://issuer.example", active_signing_key=signing_key).verification_key_set
    if case == "hmac-only":
        secret, _ = jwt_key_material["HS256"]
        key_set = LocalKeyRing(
            issuer="https://issuer.example",
            active_signing_key=SigningKey(key_id="hmac", algorithm="HS256", private_key=secret),
        ).verification_key_set

    invalid_options: dict[str, Any] = {
        "negative-max-age": {"cache_max_age": -1},
        "excessive-max-age": {"cache_max_age": 86_401},
        "boolean-max-age": {"cache_max_age": bool(1)},
        "relative-prefix": {"route_prefix": "auth"},
        "root-prefix": {"route_prefix": "/"},
        "parameter-prefix": {"route_prefix": "/auth/{tenant}"},
        "dot-prefix": {"route_prefix": "/auth/../identity"},
    }.get(case, {})

    with pytest.raises(ImproperlyConfiguredException, match=match):
        LocalJWKSConfig(key_set=key_set, **invalid_options)


def test_config_freezes_authentication_collections() -> None:
    slots: list[Any] = []
    mechanisms: list[Any] = []

    config = SecurityConfig(slots=slots, mechanisms=mechanisms)

    assert config.slots == ()
    assert config.mechanisms == ()
    slots.append(object())
    mechanisms.append(object())
    assert config.slots == ()
    assert config.mechanisms == ()


def test_plugin_is_an_init_and_cli_plugin() -> None:
    plugin = SecurityPlugin()
    app = Litestar(plugins=[plugin])

    assert isinstance(plugin, InitPlugin)
    assert isinstance(plugin, CLIPlugin)
    assert any(registered is plugin for registered in app.plugins.cli)


def test_plugin_receives_routes_and_attaches_public_runtime_plan() -> None:
    @get("/", auth=public())
    async def handler() -> None:
        return None

    plugin = SecurityPlugin(_compiler_config())
    app = Litestar(
        route_handlers=[handler], openapi_config=OpenAPIConfig(title="Test", version="1.0"), plugins=[plugin]
    )
    route = next(route for route in app.routes if isinstance(route, HTTPRoute))
    route_handler = http_handler(route, "GET")

    assert isinstance(plugin, ReceiveRoutePlugin)
    assert route_handler.opt["litestar_security_plan"] == SecurityRuntimePlan(authenticate=False, csrf_required=False)
    assert app.openapi_schema.paths["/"].get.security == [{}]


def test_typed_controller_auth_resolves_through_native_route_registration() -> None:
    @get("/application")
    async def application_handler() -> None:
        return None

    class Accounts(Controller):
        path = "/accounts"
        opt: ClassVar = {"auth": required("b")}

        @get("/owned")
        async def owned(self) -> None:
            return None

        @get("/override", auth=required("a"))
        async def handler_override(self) -> None:
            return None

    class Health(Controller):
        path = "/health"
        opt: ClassVar = {"auth": public()}

        @get("/")
        async def health(self) -> None:
            return None

    app = Litestar(
        route_handlers=[application_handler, Accounts, Health],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        opt={"auth": required("a")},
        plugins=[SecurityPlugin(_compiler_config(session_names=frozenset({"b"})))],
    )

    application_plan = _http_plan(app, "/application")
    owned_plan = _http_plan(app, "/accounts/owned")
    override_plan = _http_plan(app, "/accounts/override")
    health_plan = _http_plan(app, "/health")

    assert application_plan.participant_names == frozenset({"a"})
    assert application_plan.authenticate is True
    assert application_plan.csrf_required is False
    assert owned_plan.participant_names == frozenset({"b"})
    assert owned_plan.authenticate is True
    assert owned_plan.csrf_required is True
    assert owned_plan.csrf_enforcement == "native"
    assert override_plan.participant_names == frozenset({"a"})
    assert override_plan.authenticate is True
    assert override_plan.csrf_required is False
    assert health_plan.participant_names is None
    assert health_plan.authenticate is False
    assert health_plan.csrf_required is False

    with TestClient(app) as client:
        assert client.get("/application", headers={"x-auth-a": "valid"}).status_code == 200
        assert client.get("/application").status_code == 401
        assert client.get("/accounts/owned", headers={"x-auth-b": "valid"}).status_code == 200
        assert client.get("/accounts/owned", headers={"x-auth-a": "valid"}).status_code == 401
        assert client.get("/accounts/owned").status_code == 401
        assert client.get("/accounts/override", headers={"x-auth-a": "valid"}).status_code == 200
        assert client.get("/accounts/override", headers={"x-auth-b": "valid"}).status_code == 401
        assert client.get("/accounts/override").status_code == 401
        assert client.get("/health").status_code == 200


def _nearest_owner_app() -> tuple[Litestar, CSRFConfig]:
    @get("/application")
    async def application_handler() -> None:
        return None

    @get("/owned")
    async def router_handler() -> None:
        return None

    class PolicyController(Controller):
        path = "/controller"
        opt: ClassVar = {"auth": required("b")}

        @get("/owned")
        async def owned(self) -> None:
            return None

        @get("/handler", auth=required("a"))
        async def handler_override(self) -> None:
            return None

    class AttributeController(Controller):
        path = "/attribute"
        auth = public()

        @get("/ignored")
        async def ignored(self) -> None:
            return None

    csrf_config = CSRFConfig(secret=token_hex())
    app = Litestar(
        route_handlers=[
            application_handler,
            Router(path="/router", route_handlers=[router_handler], opt={"auth": required("b")}),
            PolicyController,
            AttributeController,
        ],
        opt={"auth": required("a")},
        csrf_config=csrf_config,
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(session_names=frozenset({"b"})))],
    )
    return app, csrf_config


@pytest.mark.parametrize(
    ("path", "mechanism_name"),
    [
        ("/application", "a"),
        ("/router/owned", "b"),
        ("/controller/owned", "b"),
        ("/controller/handler", "a"),
        ("/attribute/ignored", "a"),
    ],
)
def test_route_policy_uses_native_nearest_owner_inheritance(path: str, mechanism_name: str) -> None:
    app, csrf_config = _nearest_owner_app()
    plan = _http_plan(app, path)
    route_value = next(
        route_value for route_value in app.routes if isinstance(route_value, HTTPRoute) and route_value.path == path
    )
    route_opt = http_handler(route_value, "GET").opt

    assert plan.participant_names == frozenset({mechanism_name})
    assert plan.csrf_required is (mechanism_name == "b")
    assert plan.csrf_enforcement == ("native" if mechanism_name == "b" else None)
    assert route_opt.get(csrf_config.exclude_from_csrf_key) is (None if mechanism_name == "b" else True)
    assert _operation_security(app, path) == [{mechanism_name: []}]
    with TestClient(app) as client:
        assert client.get(path, headers={f"x-auth-{mechanism_name}": "valid"}).status_code == 200
        assert client.get(path).status_code == 401


def test_native_csrf_coverage_marks_public_required_and_public_cookie_routes_distinctly() -> None:
    @post("/public", auth=public())
    async def public_handler() -> None:
        return None

    @post("/required", auth=required("session"))
    async def required_handler() -> None:
        return None

    @post("/public-cookie", auth=public(), csrf_required=True)
    async def public_cookie_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[public_handler, required_handler, public_cookie_handler],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
    )

    def marker(path: str) -> bool:
        route_value = next(
            route_value for route_value in app.routes if isinstance(route_value, HTTPRoute) and route_value.path == path
        )
        return cast("bool", http_handler(route_value, "POST").opt["litestar_security_csrf"])

    assert marker("/public") is True
    assert marker("/required") is False
    assert marker("/public-cookie") is False


def test_public_safe_route_issues_configured_csrf_cookie() -> None:
    @get("/app", auth=public(issue_csrf_cookie=True))
    async def shell() -> None:
        return None

    @post("/login", auth=public(), csrf_required=True)
    async def login() -> None:
        return None

    app = Litestar(
        route_handlers=[shell, login],
        csrf_config=CSRFConfig(secret=token_hex(), cookie_name="spa-csrf", header_name="x-spa-csrf"),
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig())],
    )
    with TestClient(app) as client:
        assert client.get("/app").status_code == 200
        token = client.cookies["spa-csrf"]
        assert client.post("/login").status_code == 403
        assert client.post("/login", headers={"x-spa-csrf": token}).status_code == 201


def test_public_csrf_cookie_option_requires_an_explicit_boolean() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="must be a boolean"):
        public(issue_csrf_cookie=cast("Any", "yes"))


def test_session_authenticator_cannot_declare_header_credentials() -> None:
    session = _compiler_config(names=("session",), session_names=frozenset({"session"})).mechanisms[0]
    with pytest.raises(ImproperlyConfiguredException, match="Session-capable mechanisms"):
        replace(session, header_credential=True)
    header = _compiler_config(names=("a",)).mechanisms[0]
    with pytest.raises(ImproperlyConfiguredException, match="must be a boolean"):
        replace(header, header_credential=cast("Any", "yes"))
    with pytest.raises(ImproperlyConfiguredException, match="Cookie-scheme mechanisms"):
        replace(
            header,
            scheme_name="PrimaryCookie",
            security_scheme=SecurityScheme(type="apiKey", name="primary-cookie", security_scheme_in="cookie"),
            header_credential=True,
        )
    with pytest.raises(ImproperlyConfiguredException, match="Cookie-scheme mechanisms"):
        replace(
            header,
            scheme_name="PrimaryHeader",
            security_scheme=SecurityScheme(type="apiKey", name="x-primary", security_scheme_in="header"),
            additional_security_schemes={
                "ExtraCookie": SecurityScheme(type="apiKey", name="extra-cookie", security_scheme_in="cookie")
            },
            header_credential=True,
        )


def test_public_csrf_cookie_and_header_exemption_validation_boundaries() -> None:
    @post("/unsafe-public", auth=public(issue_csrf_cookie=True))
    async def unsafe_public() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match="safe HTTP handler"):
        Litestar(
            route_handlers=[unsafe_public],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin(SecurityConfig())],
        )

    @get("/no-native-csrf", auth=public(issue_csrf_cookie=True))
    async def no_native_csrf() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match="native CSRF"):
        Litestar(route_handlers=[no_native_csrf], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig())])

    with pytest.raises(ImproperlyConfiguredException, match="must be a boolean"):
        SecurityConfig(csrf_exempt_header_credentials=cast("Any", "yes"))

    with pytest.raises(ImproperlyConfiguredException, match="requires native Litestar CSRF"):
        Litestar(
            route_handlers=[],
            openapi_config=None,
            plugins=[SecurityPlugin(SecurityConfig(csrf_exempt_header_credentials=True))],
        )

    shared_plugin = SecurityPlugin(SecurityConfig(csrf_exempt_header_credentials=True))
    Litestar(
        route_handlers=[],
        csrf_config=CSRFConfig(secret=token_hex(), cookie_name="csrf-a"),
        openapi_config=None,
        plugins=[shared_plugin],
    )
    with pytest.raises(ImproperlyConfiguredException, match="cannot share different native CSRF"):
        Litestar(
            route_handlers=[],
            csrf_config=CSRFConfig(secret=token_hex(), cookie_name="csrf-b"),
            openapi_config=None,
            plugins=[shared_plugin],
        )

    @get("/reserved", auth=public(), opt={"litestar_security_internal_csrf_exclude": True})
    async def reserved() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match="reserved"):
        Litestar(
            route_handlers=[reserved],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin(SecurityConfig())],
        )


@pytest.mark.parametrize(("path", "method"), [("/hybrid", "GET"), ("/session-only", "POST"), ("/both", "POST")])
def test_non_exempt_routes_omit_exclude_from_csrf_opt(path: str, method: str) -> None:
    @post("/hybrid", auth=any_of("a", "session"))
    async def hybrid() -> None:
        return None

    @get("/hybrid", auth=any_of("a", "session"))
    async def safe_hybrid() -> None:
        return None

    @post("/session-only", auth=required("session"))
    async def session_only() -> None:
        return None

    @post("/both", auth=all_of("a", "session"))
    async def both() -> None:
        return None

    _, middleware = _native_session_backend("server", secure=False)
    config = replace(
        _compiler_config(names=("a", "session"), session_names=frozenset({"session"})),
        csrf_exempt_header_credentials=True,
    )
    app = Litestar(
        route_handlers=[hybrid, safe_hybrid, session_only, both],
        csrf_config=CSRFConfig(secret=token_hex()),
        middleware=[middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(config)],
    )
    handler = next(
        h
        for route in app.routes
        if isinstance(route, HTTPRoute) and route.path == path
        for h in route.route_handlers
        if method in h.http_methods
    )
    assert _http_plan(app, path, method).csrf_header_exemption is False
    assert "exclude_from_csrf" not in handler.opt


@pytest.mark.parametrize(
    "cookie", [None, "native-session", "native-session-0", "csrftoken", "aux-cookie", "preferences"]
)
async def test_header_csrf_exemption_uses_verified_credentials_and_cookie_presence(cookie: str | None) -> None:
    @post("/hybrid", auth=any_of("a", "session"))
    async def hybrid() -> None:
        return None

    @get("/hybrid", auth=any_of("a", "session"))
    async def safe_hybrid() -> None:
        return None

    @post("/session-only", auth=required("session"))
    async def session_only() -> None:
        return None

    @post("/both", auth=all_of("a", "session"))
    async def both() -> None:
        return None

    @post("/optional-hybrid", auth=optional(any_of("a", "session")))
    async def optional_hybrid() -> None:
        return None

    @post("/explicit", auth=any_of("a", "session"), csrf_required=True)
    async def explicit() -> None:
        return None

    _, middleware = _native_session_backend("server", secure=False)
    base_config = _compiler_config(names=("a", "session"), session_names=frozenset({"session"}))
    session_mechanism = replace(
        base_config.mechanisms[1],
        additional_security_schemes={
            "AuxCookie": SecurityScheme(type="apiKey", name="aux-cookie", security_scheme_in="cookie")
        },
    )
    config = replace(
        base_config, mechanisms=(base_config.mechanisms[0], session_mechanism), csrf_exempt_header_credentials=True
    )
    app = Litestar(
        route_handlers=[hybrid, safe_hybrid, session_only, both, optional_hybrid, explicit],
        csrf_config=CSRFConfig(secret=token_hex()),
        middleware=[middleware] if cookie != "preferences" else [],
        openapi_config=None,
        plugins=[SecurityPlugin(config)],
    )
    assert _http_plan(app, "/hybrid", "POST").csrf_header_exemption is True
    assert _http_plan(app, "/hybrid", "GET").csrf_header_exemption is False
    assert _http_plan(app, "/session-only", "POST").csrf_header_exemption is False
    assert _http_plan(app, "/both", "POST").csrf_header_exemption is False
    assert _http_plan(app, "/explicit", "POST").csrf_header_exemption is False
    async with (
        app.lifespan(),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client,
    ):
        assert (await client.get("/hybrid", headers={"x-auth-a": "valid"})).status_code == 200
        assert "csrftoken" in client.cookies
        client.cookies.clear()
        duplicate_cookies = [("x-auth-a", "valid"), ("cookie", "one=1"), ("cookie", "two=2")]
        assert (await client.post("/hybrid", headers=duplicate_cookies)).status_code == 403
        client.cookies.clear()
        assert (await client.post("/hybrid", headers={"x-auth-session": "valid"})).status_code == 403
        mixed_headers = {"x-auth-a": "valid", "x-auth-session": "valid"}
        assert (await client.post("/hybrid", headers=mixed_headers)).status_code == 403
        assert (await client.post("/optional-hybrid")).status_code == 403
        assert (await client.post("/session-only", headers={"x-auth-session": "valid"})).status_code == 403
        assert (await client.post("/hybrid", headers={"x-auth-a": "invalid"})).status_code == 401
        assert (await client.post("/explicit", headers={"x-auth-a": "valid"})).status_code == 403
        client.cookies.clear()
        if cookie is not None:
            client.cookies.set(cookie, "present")
        result = await client.post("/hybrid", headers={"x-auth-a": "valid"})
        assert result.status_code == (201 if cookie in (None, "preferences") else 403)


async def test_hybrid_bearer_csrf_exemption_respects_access_token_revocation(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    fail_lookup = False
    lookups: list[str] = []

    class Revocations(MemoryStore):
        async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
            lookups.append(key)
            if fail_lookup:
                msg = "store down"
                raise RuntimeError(msg)
            return await super().get(key, renew_for=renew_for)

    revocations = Revocations()

    @post("/hybrid", auth=any_of("session", "bearer"))
    async def hybrid() -> None:
        return None

    backend = InMemorySecurityBackend()
    now = datetime.now(timezone.utc)
    password = "test-local-password"  # noqa: S105
    registered = await backend.accounts.create_account(
        RegistrationCommand("person@example.com"),
        verified=True,
        now=now,
        event=SecurityEvent("test-registration", now, "registration", "created"),
    )
    assert registered.account is not None
    await backend.credentials.create(
        build_password_credential(registered.account.account_id, await Argon2PasswordHasher().hash(password), now),
        event=SecurityEvent("test-password", now, "password", "created"),
    )
    binding = SessionBindingConfig(pepper=b"b" * 32, max_age=600)
    private_key, _public_key = jwt_key_material["EdDSA"]
    local = LocalAuth.hybrid(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        binding=binding,
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="test-api",  # noqa: S106
        access_token_revocation=revocations,
    )
    assert local.access_token_issuer is not None
    issued = await local.access_token_issuer.issue(registered.account)
    assert isinstance(issued, accounts_module.LocalAccessToken)
    jti = cast("str", jwt.decode(issued.access_token, options={"verify_signature": False})["jti"])
    headers = {"authorization": f"Bearer {issued.access_token}"}
    _, middleware = _native_session_backend("server")
    csrf_secret = token_hex()
    app = Litestar(
        route_handlers=[hybrid],
        csrf_config=CSRFConfig(secret=csrf_secret),
        middleware=[middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local, csrf_exempt_header_credentials=True))],
    )

    async with AsyncTestClient(app, base_url="https://testserver.local") as client:
        assert (await client.post("/hybrid", headers=headers)).status_code == 201
        client.cookies.clear()
        csrf_token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", csrf_token)
        login = await client.post(
            "/auth/login",
            headers={"x-csrftoken": csrf_token},
            json={"identifier": "person@example.com", "password": password},
        )
        assert login.status_code == 200
        assert binding.cookie_name in client.cookies
        del client.cookies["csrftoken"]
        assert (await client.post("/hybrid", headers=headers)).status_code == 403
        client.cookies.clear()
        assert await revoke_access_token(
            revocations, jti=jti, subject=registered.account.account_id, expires_at=now + timedelta(minutes=10), now=now
        )
        assert (await client.post("/hybrid", headers=headers)).status_code == 401
        client.cookies.clear()
        fail_lookup = True
        assert (await client.post("/hybrid", headers=headers)).status_code == 503
    assert len(lookups) == 4
    assert all(key.endswith(f":revoked_jti:{jti}") for key in lookups)


def test_http_methods_and_options_receive_distinct_compiled_plans() -> None:
    @get("/resource", auth=public())
    async def read_resource() -> None:
        return None

    @post("/resource", auth=required("b"), csrf_required=True)
    async def write_resource() -> None:
        return None

    app = Litestar(
        route_handlers=[read_resource, write_resource],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )

    assert not _http_plan(app, "/resource", "GET").authenticate
    assert _http_plan(app, "/resource", "POST").participant_names == frozenset({"b"})
    assert _http_plan(app, "/resource", "POST").csrf_required is True
    assert not _http_plan(app, "/resource", "OPTIONS").authenticate
    assert _http_plan(app, "/resource", "OPTIONS").csrf_required is False


def test_websocket_and_asgi_compile_native_auth_runtime_plans() -> None:
    @websocket("/socket", auth=required("b"))
    async def socket_handler(socket: WebSocket) -> None:
        del socket

    app = Litestar(route_handlers=[socket_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])
    socket_route = next(route_value for route_value in app.routes if isinstance(route_value, WebSocketRoute))

    assert socket_route.route_handler.opt["litestar_security_plan"].participant_names == frozenset({"b"})
    assert not hasattr(socket_route.route_handler, "security")

    @asgi("/mount", auth=public(), copy_scope=True)
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    asgi_app = Litestar(route_handlers=[mounted_app], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])
    asgi_route = next(route_value for route_value in asgi_app.routes if isinstance(route_value, ASGIRoute))

    assert not asgi_route.route_handler.opt["litestar_security_plan"].authenticate

    @websocket("/anonymous")
    async def anonymous_socket(socket: WebSocket) -> None:
        del socket

    anonymous_app = Litestar(route_handlers=[anonymous_socket], openapi_config=None, plugins=[SecurityPlugin()])
    anonymous_route = next(
        route_value for route_value in anonymous_app.routes if isinstance(route_value, WebSocketRoute)
    )

    assert not anonymous_route.route_handler.opt["litestar_security_plan"].authenticate


def test_exclude_policy_and_native_handler_alias_compile_without_authentication() -> None:
    """Compile exclusions without plugin authentication, CSRF demand, or native CSRF opt keys."""

    @get("/typed", auth=exclude())
    async def typed_handler() -> None:
        return None

    @get("/native", opt={"exclude_from_auth": True})
    async def native_handler() -> None:
        return None

    @websocket("/socket", auth=exclude())
    async def socket_handler(socket: WebSocket) -> None:
        del socket

    @websocket("/native-socket", opt={"exclude_from_auth": True})
    async def native_socket_handler(socket: WebSocket) -> None:
        del socket

    @asgi("/mount", auth=exclude(), copy_scope=True)
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    @asgi("/native-mount", opt={"exclude_from_auth": True}, copy_scope=True)
    async def native_mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    app = Litestar(
        route_handlers=[
            typed_handler,
            native_handler,
            socket_handler,
            native_socket_handler,
            mounted_app,
            native_mounted_app,
        ],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
    )

    typed_plan = _http_plan(app, "/typed")
    native_plan = _http_plan(app, "/native")
    socket_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, WebSocketRoute) and route_value.path == "/socket"
    )
    native_socket_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, WebSocketRoute) and route_value.path == "/native-socket"
    )
    asgi_route = next(
        route_value for route_value in app.routes if isinstance(route_value, ASGIRoute) and route_value.path == "/mount"
    )
    native_asgi_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, ASGIRoute) and route_value.path == "/native-mount"
    )

    assert (
        typed_plan
        == native_plan
        == SecurityRuntimePlan(authenticate=False, bypass_authentication=True, csrf_required=False)
    )
    assert _operation_security(app, "/typed") == _operation_security(app, "/native") == [{}]
    assert socket_route.route_handler.opt["litestar_security_plan"] == SecurityRuntimePlan(
        authenticate=False, bypass_authentication=True
    )
    assert native_socket_route.route_handler.opt["litestar_security_plan"] == SecurityRuntimePlan(
        authenticate=False, bypass_authentication=True
    )
    assert asgi_route.route_handler.opt["litestar_security_plan"] == SecurityRuntimePlan(
        authenticate=False, bypass_authentication=True
    )
    assert native_asgi_route.route_handler.opt["litestar_security_plan"] == SecurityRuntimePlan(
        authenticate=False, bypass_authentication=True
    )


@pytest.mark.parametrize(
    ("path", "auth", "opt"),
    [("/typed", exclude(), None), ("/native", None, {"exclude_from_auth": True})],
    ids=["typed-policy", "native-alias"],
)
def test_exclude_preserves_native_csrf_enforcement_for_unsafe_http(
    path: str, auth: AuthenticationPolicy | None, opt: dict[str, object] | None
) -> None:
    csrf_config = CSRFConfig(secret=token_hex())

    @get("/csrf", auth=exclude())
    async def csrf_seed() -> None:
        return None

    async def unsafe_handler() -> dict[str, bool]:
        return {"ok": True}

    unsafe_handler = post(path, auth=auth)(unsafe_handler) if auth is not None else post(path, opt=opt)(unsafe_handler)

    app = Litestar(
        route_handlers=[csrf_seed, unsafe_handler],
        csrf_config=csrf_config,
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
    )

    with TestClient(app) as client:
        missing = client.post(path, headers={"x-auth-session": "invalid"})
        assert client.get("/csrf").status_code == 200
        token = client.cookies[csrf_config.cookie_name]
        accepted = client.post(path, headers={"x-auth-session": "invalid", csrf_config.header_name: token})

    assert missing.status_code == 403
    assert accepted.status_code == 201
    assert accepted.json() == {"ok": True}


def test_exclude_honors_explicit_http_csrf_requirement_without_session_credentials() -> None:
    csrf_config = CSRFConfig(secret=token_hex())

    @get("/csrf", auth=exclude(), csrf_required=True)
    async def csrf_seed() -> None:
        return None

    @post("/unsafe", auth=exclude(), csrf_required=True)
    async def unsafe_handler() -> dict[str, bool]:
        return {"ok": True}

    app = Litestar(
        route_handlers=[csrf_seed, unsafe_handler],
        csrf_config=csrf_config,
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("bearer",)))],
    )

    with TestClient(app) as client:
        missing = client.post("/unsafe", headers={"x-auth-bearer": "invalid"})
        assert client.get("/csrf").status_code == 200
        token = client.cookies[csrf_config.cookie_name]
        accepted = client.post("/unsafe", headers={"x-auth-bearer": "invalid", csrf_config.header_name: token})

    assert missing.status_code == 403
    assert accepted.status_code == 201
    assert accepted.json() == {"ok": True}


@pytest.mark.parametrize("value", [False, None, 0])
def test_exclude_from_auth_falsy_value_authenticates_like_native_litestar(value: object) -> None:
    """A falsy opt means "authenticate this route", matching ``should_bypass_middleware``."""

    @get("/opted-in", opt={"exclude_from_auth": value})
    async def opted_in_handler() -> None:
        return None

    app = Litestar(route_handlers=[opted_in_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])

    assert _http_plan(app, "/opted-in").authenticate


@pytest.mark.parametrize("value", [1, "yes"])
def test_exclude_from_auth_truthy_value_excludes_like_native_litestar(value: object) -> None:
    """Litestar reads the key by truthiness, so a non-boolean truthy value excludes."""

    @get("/excluded", opt={"exclude_from_auth": value})
    async def excluded_handler() -> None:
        return None

    app = Litestar(route_handlers=[excluded_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])

    assert not _http_plan(app, "/excluded").authenticate


def test_exclude_from_auth_child_falsy_value_overrides_an_excluded_owner() -> None:
    """The resolved opt decides, so a handler opts back in under an excluded router."""

    @get("/opted-in", opt={"exclude_from_auth": False})
    async def opted_in_handler() -> None:
        return None

    @get("/inherited")
    async def inherited_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[
            Router(path="/", route_handlers=[opted_in_handler, inherited_handler], opt={"exclude_from_auth": True})
        ],
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )

    assert _http_plan(app, "/opted-in").authenticate
    assert not _http_plan(app, "/inherited").authenticate


def test_exclude_from_auth_owner_excludes_every_handler_it_owns() -> None:
    @get("/owned")
    async def owned_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[Router(path="/", route_handlers=[owned_handler], opt={"exclude_from_auth": True})],
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )
    assert not _http_plan(app, "/owned").authenticate


def test_generated_options_handler_under_an_excluded_owner_stays_unauthenticated() -> None:
    """The generated handler inherits the owner's opt but is classified by identity."""

    @get("/owned")
    async def owned_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[Router(path="/", route_handlers=[owned_handler], opt={"exclude_from_auth": True})],
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )

    assert not _http_plan(app, "/owned", "OPTIONS").authenticate


def test_exclude_rejects_competing_authentication_policy() -> None:
    @get("/conflict", auth=public(), opt={"exclude_from_auth": True})
    async def conflicting_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"both auth and exclude_from_auth.*GET /conflict"):
        Litestar(
            route_handlers=[conflicting_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())]
        )

    @websocket("/socket-conflict", auth=public(), opt={"exclude_from_auth": True})
    async def conflicting_socket(socket: WebSocket) -> None:
        del socket

    with pytest.raises(
        ImproperlyConfiguredException, match=r"both auth and exclude_from_auth.*websocket /socket-conflict"
    ):
        Litestar(route_handlers=[conflicting_socket], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])

    @asgi("/asgi-conflict", auth=public(), opt={"exclude_from_auth": True}, copy_scope=True)
    async def conflicting_asgi(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    with pytest.raises(ImproperlyConfiguredException, match=r"both auth and exclude_from_auth.*asgi /asgi-conflict"):
        Litestar(route_handlers=[conflicting_asgi], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])


def test_exclude_follows_nearest_owner_precedence() -> None:
    class Excluded(Controller):
        path = "/excluded"
        opt: ClassVar = {"auth": exclude()}

        @get("/owned")
        async def owned(self) -> None:
            return None

        @get("/override", auth=required("b"))
        async def overridden(self) -> None:
            return None

    app = Litestar(
        route_handlers=[Excluded],
        opt={"auth": required("a")},
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )

    owned_plan = _http_plan(app, "/excluded/owned")
    overridden_plan = _http_plan(app, "/excluded/override")

    assert owned_plan == SecurityRuntimePlan(authenticate=False, bypass_authentication=True, csrf_required=False)
    assert overridden_plan.participant_names == frozenset({"b"})
    assert overridden_plan.authenticate is True


def test_csrf_required_is_rejected_outside_http_routes() -> None:
    @websocket("/socket", auth=public(), csrf_required=True)
    async def socket_handler(socket: WebSocket) -> None:
        del socket

    with pytest.raises(ImproperlyConfiguredException, match=r"only on HTTP routes.*websocket /socket"):
        Litestar(route_handlers=[socket_handler], openapi_config=None, plugins=[SecurityPlugin()])

    @asgi("/mount", auth=public(), csrf_required=True, copy_scope=True)
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    with pytest.raises(ImproperlyConfiguredException, match=r"only on HTTP routes.*asgi /mount"):
        Litestar(route_handlers=[mounted_app], openapi_config=None, plugins=[SecurityPlugin()])

    @websocket("/socket-csrf", auth=public(issue_csrf_cookie=True))
    async def socket_csrf(socket: WebSocket) -> None:
        del socket

    with pytest.raises(ImproperlyConfiguredException, match=r"only on safe HTTP routes.*websocket /socket-csrf"):
        Litestar(
            route_handlers=[socket_csrf],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin()],
        )

    @asgi("/mount-csrf", auth=public(issue_csrf_cookie=True), copy_scope=True)
    async def mounted_csrf(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    with pytest.raises(ImproperlyConfiguredException, match=r"only on safe HTTP routes.*asgi /mount-csrf"):
        Litestar(
            route_handlers=[mounted_csrf],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin()],
        )


@pytest.mark.parametrize(
    "websocket_config",
    [
        WebSocketSecurityConfig(allowed_origins=frozenset({"https://app.example.com"})),
        WebSocketSecurityConfig(allowed_native_origins=frozenset({"tauri://localhost"})),
    ],
    ids=["https", "native"],
)
def test_session_capable_websocket_requires_trusted_origin_at_startup(
    websocket_config: WebSocketSecurityConfig,
) -> None:
    @websocket("/socket", auth=required("session"))
    async def socket_handler(socket: WebSocket) -> None:
        del socket

    config = _compiler_config(names=("session",), session_names=frozenset({"session"}))
    with pytest.raises(ImproperlyConfiguredException, match=r"trusted WebSocket Origin.*websocket /socket"):
        Litestar(route_handlers=[socket_handler], openapi_config=None, plugins=[SecurityPlugin(config)])

    configured = _compiler_config(names=("session",), session_names=frozenset({"session"}))
    configured.websocket = websocket_config
    app = Litestar(route_handlers=[socket_handler], openapi_config=None, plugins=[SecurityPlugin(configured)])
    socket_route = next(route_value for route_value in app.routes if isinstance(route_value, WebSocketRoute))

    assert socket_route.route_handler.opt["litestar_security_plan"].participant_names == frozenset({"session"})


def test_asgi_default_dynamic_registration_and_receive_route_are_idempotent() -> None:
    @asgi("/mount", copy_scope=True)
    async def mounted_app(scope: Scope, receive: Receive, send: Send) -> None:
        del scope, receive, send

    plugin = SecurityPlugin(_compiler_config())
    app = Litestar(route_handlers=[mounted_app], openapi_config=None, plugins=[plugin])
    mount_route = next(route_value for route_value in app.routes if isinstance(route_value, ASGIRoute))
    mount_plan = mount_route.route_handler.opt["litestar_security_plan"]

    @get("/dynamic", auth=required("b"))
    async def dynamic_handler() -> None:
        return None

    app.register(dynamic_handler)
    dynamic_plan = _http_plan(app, "/dynamic")
    dynamic_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/dynamic"
    )
    plugin.receive_route(dynamic_route)

    assert mount_plan.participant_names == frozenset({"a", "b"})
    assert dynamic_plan.participant_names == frozenset({"b"})
    assert _http_plan(app, "/dynamic") is dynamic_plan


def test_generated_and_explicit_options_are_distinguished() -> None:
    @post("/generated", auth=public(), csrf_required=True)
    async def generated() -> None:
        return None

    @route("/explicit", http_method=HttpMethod.OPTIONS, auth=required("b"))
    async def explicit() -> None:
        return None

    app = Litestar(
        route_handlers=[generated, explicit],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config())],
    )

    assert not _http_plan(app, "/generated", "OPTIONS").authenticate
    assert _http_plan(app, "/generated", "OPTIONS").csrf_required is False
    assert _http_plan(app, "/explicit", "OPTIONS").participant_names == frozenset({"b"})


@pytest.mark.parametrize(
    ("openapi_config", "expected_path", "expected_participants"),
    [
        (OpenAPIConfig(title="Test", version="1.0"), "/schema/openapi.json", None),
        (
            OpenAPIConfig(
                title="Test",
                version="1.0",
                openapi_router=Router(path="/docs", route_handlers=[], opt={"auth": required("b")}),
                render_plugins=[JsonRenderPlugin()],
            ),
            "/docs/openapi.json",
            frozenset({"b"}),
        ),
        (
            OpenAPIConfig(
                title="Test",
                version="1.0",
                openapi_router=Router(path="/reference", route_handlers=[], opt={"auth": required("a")}),
                render_plugins=[JsonRenderPlugin()],
            ),
            "/reference/openapi.json",
            frozenset({"a"}),
        ),
    ],
)
def test_openapi_routes_use_default_configured_and_custom_router_policy(
    openapi_config: OpenAPIConfig, expected_path: str, expected_participants: frozenset[str] | None
) -> None:
    @get("/application")
    async def application_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[application_handler],
        opt={"auth": required("a")},
        openapi_config=openapi_config,
        plugins=[SecurityPlugin(_compiler_config())],
    )
    plan = _http_plan(app, expected_path)

    assert plan.participant_names == expected_participants
    assert plan.authenticate is (expected_participants is not None)


@pytest.mark.parametrize(
    ("openapi_config", "application_path"),
    [
        pytest.param(
            OpenAPIConfig(title="Test", version="1.0", path="/api", render_plugins=[JsonRenderPlugin()]),
            "/api/orders",
            id="openapi_base_path_shadows_the_api",
        ),
        pytest.param(
            OpenAPIConfig(title="Test", version="1.0", path="/", render_plugins=[JsonRenderPlugin()]),
            "/orders",
            id="openapi_base_path_shadows_the_root",
        ),
        pytest.param(
            OpenAPIConfig(title="Test", version="1.0", render_plugins=[JsonRenderPlugin()]),
            "/schema-report",
            id="openapi_base_path_shares_only_a_string_boundary",
        ),
    ],
)
def test_application_route_under_the_openapi_base_path_keeps_its_own_auth(
    openapi_config: OpenAPIConfig, application_path: str
) -> None:
    @get(application_path, opt={"auth": required("a")})
    async def application_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[application_handler],
        openapi_config=openapi_config,
        plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
    )
    plan = _http_plan(app, application_path)

    assert plan.authenticate is True
    assert plan.participant_names == frozenset({"a"})


@pytest.mark.parametrize(
    "schema_path", ["/schema/openapi.json", "/schema/swagger", "/schema/oauth2-redirect.html", "/schema/{path:str}"]
)
def test_every_generated_schema_route_stays_public_whatever_module_defines_it(schema_path: str) -> None:
    app = Litestar(
        route_handlers=[],
        openapi_config=OpenAPIConfig(
            title="Test", version="1.0", render_plugins=[SwaggerRenderPlugin(), JsonRenderPlugin()]
        ),
        plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
    )

    assert _http_plan(app, schema_path).authenticate is False


def _policy_resource_app(policy: AuthenticationPolicy) -> Litestar:
    @get("/resource", auth=policy)
    async def handler() -> None:
        return None

    config = _compiler_config(names=("a", "b", "c", "oidc"), scheme_types={"oidc": "openIdConnect"})
    return Litestar(
        route_handlers=[handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0", render_plugins=[JsonRenderPlugin()]),
        plugins=[SecurityPlugin(config)],
    )


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        (public(), [{}]),
        (required("a"), [{"a": []}]),
        (any_of("a", "b"), [{"a": []}, {"b": []}]),
        (all_of("a", "b"), [{"a": [], "b": []}]),
        (optional(required("a")), [{}, {"a": []}]),
        (at_least(2, "a", "b", "c"), [{"a": [], "b": []}, {"a": [], "c": []}, {"b": [], "c": []}]),
        (required(mechanism("oidc", "reports:read")), [{"oidc": ["reports:read"]}]),
    ],
)
def test_native_openapi_projection_matches_runtime_policy(
    policy: AuthenticationPolicy, expected: list[dict[str, list[str]]]
) -> None:
    app = _policy_resource_app(policy)
    route_handler = next(
        http_handler(route_value, "GET")
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/resource"
    )

    assert list(resolve_security(route_handler)) == expected
    assert _operation_security(app, "/resource") == expected
    assert [
        tuple((requirement.name, requirement.scopes) for requirement in alternative)
        for alternative in _http_plan(app, "/resource").alternatives
    ] == [
        tuple((name, tuple(scopes)) for name, scopes in alternative.items()) for alternative in expected if alternative
    ]


@pytest.mark.parametrize(
    ("policy", "presented", "expected_status"),
    [
        (public(), frozenset(), 200),
        (public(), frozenset({"a"}), 200),
        (required("a"), frozenset({"a"}), 200),
        (required("a"), frozenset(), 401),
        (required("a"), frozenset({"b"}), 401),
        (any_of("a", "b"), frozenset({"a"}), 200),
        (any_of("a", "b"), frozenset({"b"}), 200),
        (any_of("a", "b"), frozenset(), 401),
        (all_of("a", "b"), frozenset({"a", "b"}), 200),
        (all_of("a", "b"), frozenset({"a"}), 401),
        (all_of("a", "b"), frozenset({"b"}), 401),
        (optional(required("a")), frozenset(), 200),
        (optional(required("a")), frozenset({"a"}), 200),
        (optional(required("a")), frozenset({"b"}), 401),
        (at_least(2, "a", "b", "c"), frozenset({"a", "b"}), 200),
        (at_least(2, "a", "b", "c"), frozenset({"a", "c"}), 200),
        (at_least(2, "a", "b", "c"), frozenset({"b", "c"}), 200),
        (at_least(2, "a", "b", "c"), frozenset({"a"}), 401),
        (required(mechanism("oidc", "reports:read")), frozenset({"oidc"}), 200),
        (required(mechanism("oidc", "reports:read")), frozenset(), 401),
    ],
)
def test_native_openapi_projected_policy_enforces_runtime_credentials(
    policy: AuthenticationPolicy, presented: frozenset[str], expected_status: int
) -> None:
    app = _policy_resource_app(policy)

    with TestClient(app) as client:
        response = client.get("/resource", headers={f"x-auth-{name}": "valid" for name in presented})

    assert response.status_code == expected_status


def test_openapi_scope_and_combination_limits_fail_with_route_context() -> None:
    @get("/scoped", auth=required(mechanism("a", "read")))
    async def scoped_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"a.*scopes.*GET /scoped"):
        Litestar(
            route_handlers=[scoped_handler],
            openapi_config=OpenAPIConfig(title="Test", version="1.0"),
            plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
        )

    names = tuple(f"m{index}" for index in range(9))

    @get("/threshold", auth=at_least(2, *names))
    async def threshold_handler() -> None:
        return None

    with pytest.raises(
        ImproperlyConfiguredException, match=r"at_least\(2\).*9 participants.*36.*cap 32.*GET /threshold"
    ):
        Litestar(
            route_handlers=[threshold_handler],
            openapi_config=OpenAPIConfig(title="Test", version="1.0"),
            plugins=[SecurityPlugin(_compiler_config(names=names))],
        )

    @get("/threshold", auth=at_least(2, *names))
    async def threshold_success() -> None:
        return None

    app = Litestar(
        route_handlers=[threshold_success],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(names=names, max_openapi_combinations=36))],
    )

    assert len(cast("list[object]", _operation_security(app, "/threshold"))) == 36


def test_account_dto_annotations_resolve_during_native_openapi_generation() -> None:
    @get("/sessions")
    async def session_handler() -> SessionSummary:
        raise NotImplementedError

    app = Litestar(route_handlers=[session_handler], openapi_config=OpenAPIConfig(title="Test", version="1.0"))

    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.schemas is not None
    assert "SessionSummary" in app.openapi_schema.components.schemas


def test_disabled_registration_adds_no_route_and_lifecycle_response_uses_native_202_schema(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    backend = InMemorySecurityBackend()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://issuer.example",
            active_signing_key=SigningKey(key_id="active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-client",  # noqa: S106
        registration=RegistrationPolicy.disabled(),
    )
    disabled = Litestar(
        route_handlers=[],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )

    assert cast("SecurityPlugin[object]", disabled.plugins.init[0]).config.local_auth is local_auth
    assert "/auth/register" not in disabled.openapi_schema.paths
    assert all(
        not isinstance(route_value, HTTPRoute) or route_value.path != "/auth/register"
        for route_value in disabled.routes
    )

    @post("/lifecycle", status_code=202)
    async def lifecycle_handler() -> LifecycleAccepted:
        return LifecycleAccepted()

    app = Litestar(
        route_handlers=[lifecycle_handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin()],
    )

    with TestClient(app) as client:
        response = client.post("/lifecycle")
    operation = app.openapi_schema.paths["/lifecycle"].post
    assert operation is not None
    assert response.status_code == 202
    assert response.json() == {"detail": "If eligible, the request will be processed."}
    assert "202" in operation.responses
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.schemas is not None
    assert "LifecycleAccepted" in app.openapi_schema.components.schemas

    with pytest.raises(ImproperlyConfiguredException, match="must be a LocalAuthConfig"):
        SecurityPlugin(SecurityConfig(local_auth=cast("Any", object()))).on_app_init(AppConfig())


@pytest.mark.parametrize("registration_mode", ["disabled", "public", "invite"])
@pytest.mark.parametrize("mode", ["session", "tokens", "hybrid"])
def test_generated_local_routes_are_mode_explicit_native_and_admin_free(  # noqa: C901, PLR0915
    mode: str, registration_mode: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    backend = InMemorySecurityBackend()
    registration = {
        "disabled": RegistrationPolicy.disabled(),
        "public": RegistrationPolicy.public(),
        "invite": RegistrationPolicy.invite_only(),
    }[registration_mode]
    private_key, _public_key = jwt_key_material["EdDSA"]
    config_kwargs: dict[str, object] = {
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "store": backend.store,
        "secrets": _local_auth_secrets(refresh=mode != "session"),
        "registration": registration,
        "route_prefix": "/identity",
    }
    session_middleware: DefineMiddleware | SessionMiddleware[Any] | None = None
    csrf_config: CSRFConfig | None = None
    if mode in {"session", "hybrid"}:
        config_kwargs.update(sessions=backend.sessions, binding=SessionBindingConfig(pepper=b"b" * 32, max_age=600))
        session_middleware = _native_session_backend("client")[1]
        csrf_config = CSRFConfig(secret=token_hex())
    if mode in {"tokens", "hybrid"}:
        config_kwargs.update(
            refresh_tokens=backend.refresh_tokens,
            key_ring=LocalKeyRing(
                issuer="https://local.example",
                active_signing_key=SigningKey(key_id="active", algorithm="EdDSA", private_key=private_key),
            ),
            token_audience="local-client",  # noqa: S106
        )
    if registration_mode == "invite":
        config_kwargs["invitations"] = backend.invitations
    local_auth = getattr(LocalAuth, mode)(**config_kwargs)
    app = Litestar(
        route_handlers=[],
        csrf_config=csrf_config,
        middleware=[session_middleware] if session_middleware is not None else None,
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )

    observed = {
        (method, route_value.path)
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path.startswith("/identity")
        for method in route_value.route_handler_map
        if method != "OPTIONS"
    }
    expected = {
        ("POST", "/identity/password/recovery"),
        ("POST", "/identity/password/reset"),
        ("POST", "/identity/verification"),
        ("POST", "/identity/verification/confirm"),
    }
    if mode in {"session", "hybrid"}:
        expected.update({
            ("POST", "/identity/login"),
            ("POST", "/identity/logout"),
            ("GET", "/identity/sessions"),
            ("DELETE", "/identity/sessions/{session_id:str}"),
            ("POST", "/identity/password/change"),
        })
    if mode in {"tokens", "hybrid"}:
        expected.update({
            ("POST", "/identity/token"),
            ("POST", "/identity/token/refresh"),
            ("POST", "/identity/token/revoke"),
            ("POST", "/identity/token/password/change" if mode == "hybrid" else "/identity/password/change"),
        })
    if registration_mode != "disabled":
        expected.add(("POST", "/identity/register"))

    assert observed == expected
    assert local_auth.build_route_handlers() is local_auth.build_route_handlers()
    assert not any(word in path for _method, path in observed for word in ("admin", "force", "disable", "other-user"))
    recovery_operation = app.openapi_schema.paths["/identity/password/recovery"].post
    assert recovery_operation is not None
    assert recovery_operation.responses["202"].headers is not None
    assert set(recovery_operation.responses["202"].headers) == {"cache-control", "Pragma"}
    schemas = app.openapi_schema.components.schemas if app.openapi_schema.components is not None else None
    assert schemas is not None
    if registration_mode == "public":
        assert "invitation_token" not in schemas["LocalRegistration"].properties
    elif registration_mode == "invite":
        invitation_schema = schemas["LocalInvitationRegistration"]
        assert invitation_schema.required is not None
        assert "invitation_token" in invitation_schema.required
    if mode in {"tokens", "hybrid"}:
        token_operation = app.openapi_schema.paths["/identity/token"].post
        revoke_operation = app.openapi_schema.paths["/identity/token/revoke"].post
        assert token_operation.security == [{}]
        assert set(token_operation.responses) == {"200", "400", "401", "403", "429", "503"}
        assert revoke_operation.security == [{"bearer": []}]
        assert set(revoke_operation.responses) == {"200", "400", "401", "503"}
    if mode in {"session", "hybrid"}:
        login_operation = app.openapi_schema.paths["/identity/login"].post
        logout_operation = app.openapi_schema.paths["/identity/logout"].post
        assert login_operation.security == [{}]
        assert set(login_operation.responses) == {"200", "400", "401", "403", "429", "503"}
        assert logout_operation.security == [{"LocalSession": []}]
        assert set(logout_operation.responses) == {"200", "401", "503"}

    plugin = cast("SecurityPlugin[object]", app.plugins.init[0])
    app_config = AppConfig()
    plugin._configure_local_auth_routes(app_config)  # noqa: SLF001
    plugin._configure_local_auth_routes(app_config)  # noqa: SLF001
    assert app_config.route_handlers == [local_auth.build_route_handlers()[0]]
    plugin._configure_local_auth_rate_limits(app_config)  # noqa: SLF001
    plugin._configure_local_auth_rate_limits(app_config)  # noqa: SLF001
    assert len(app_config.lifespan) == 1
    provider = cast("Any", local_auth.build_route_handlers()[0].dependencies["local_auth_service"])
    dependency = getattr(provider, "dependency", None) or getattr(provider, "fn", None)
    assert callable(dependency)
    assert dependency() is local_auth.local_auth_service


def test_custom_local_controllers_keep_services_without_generated_routes(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    backend = InMemorySecurityBackend()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-client",  # noqa: S106
        register_routes=False,
    )
    app = Litestar(
        route_handlers=[],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )

    assert local_auth.build_route_handlers() == ()
    assert local_auth.local_auth_service.password_login is local_auth.password_login
    assert not any(path.startswith("/auth") for path in app.openapi_schema.paths)


def test_openapi_component_contribution_preserves_callers_and_validates_duplicates() -> None:
    scheme = SecurityScheme(type="http", scheme="bearer")
    caller_components = Components(
        responses={"Existing": OpenAPIResponse(description="Existing response")},
        security_schemes={"foreign": SecurityScheme(type="mutualTLS"), "shared": scheme},
    )
    original_value = deepcopy(caller_components)
    openapi_config = OpenAPIConfig(
        title="Test", version="1.0", components=caller_components, render_plugins=[JsonRenderPlugin()]
    )
    app = Litestar(
        route_handlers=[],
        openapi_config=openapi_config,
        plugins=[SecurityPlugin(_compiler_config(scheme_names={"a": "shared", "b": "shared"}))],
    )

    assert openapi_config.components is caller_components
    assert caller_components == original_value
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.responses == {"Existing": OpenAPIResponse(description="Existing response")}
    assert app.openapi_schema.components.security_schemes == {
        "foreign": SecurityScheme(type="mutualTLS"),
        "shared": scheme,
    }

    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting.*shared"):
        Litestar(
            route_handlers=[],
            openapi_config=OpenAPIConfig(
                title="Test",
                version="1.0",
                components=Components(
                    security_schemes={
                        "shared": SecurityScheme(type="apiKey", name="X-Key", security_scheme_in="header")
                    }
                ),
            ),
            plugins=[SecurityPlugin(_compiler_config(names=("a",), scheme_names={"a": "shared"}))],
        )

    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting.*shared"):
        Litestar(
            route_handlers=[],
            openapi_config=OpenAPIConfig(title="Test", version="1.0"),
            plugins=[
                SecurityPlugin(
                    _compiler_config(scheme_names={"a": "shared", "b": "shared"}, scheme_types={"b": "openIdConnect"})
                )
            ],
        )


def test_composite_bearer_contributes_one_native_openapi_scheme() -> None:
    verifier = AsyncRecordingJWTVerifier(
        InvalidCredentials(),
        JWTValidationConfig(
            issuer="https://issuer.example", audiences=frozenset({"api"}), algorithms=frozenset({"RS256"})
        ),
    )

    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="oidc",
                selector=BearerSlotSelector(
                    issuers=frozenset({"https://issuer.example"}), audiences=frozenset({"api"})
                ),
                verifier=verifier,
            ),
        ),
    )
    slot, bearer_mechanism = composite.build(_CompilerResolver())  # type: ignore[arg-type]

    @get("/bearer", auth=required("bearer"))
    async def bearer_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[bearer_handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(SecurityConfig(slots=(slot,), mechanisms=(bearer_mechanism,)))],
    )

    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.security_schemes == {
        "bearer": SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")
    }
    assert _operation_security(app, "/bearer") == [{"bearer": []}]


def test_openapi_rejects_conflicting_shared_scheme_scopes_and_dynamic_native_security() -> None:
    @get("/scopes", auth=all_of(mechanism("a", "one"), mechanism("b", "two")))
    async def scoped_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"conflicting scopes.*GET /scopes"):
        Litestar(
            route_handlers=[scoped_handler],
            openapi_config=OpenAPIConfig(title="Test", version="1.0"),
            plugins=[
                SecurityPlugin(
                    _compiler_config(
                        scheme_names={"a": "shared", "b": "shared"},
                        scheme_types={"a": "openIdConnect", "b": "openIdConnect"},
                    )
                )
            ],
        )

    plugin = SecurityPlugin()
    app = Litestar(route_handlers=[], openapi_config=OpenAPIConfig(title="Test", version="1.0"), plugins=[plugin])

    @get("/dynamic-native", security=[{"native": []}])
    async def dynamic_native() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"Competing.*GET /dynamic-native"):
        app.register(dynamic_native)


@pytest.mark.parametrize("owner", ["application", "openapi", "router", "controller", "handler"])
def test_competing_native_security_declarations_fail(owner: str) -> None:
    native_security = [{"native": []}]

    @get("/", security=native_security if owner == "handler" else None)
    async def handler() -> None:
        return None

    route_handlers: list[Any]
    if owner == "router":
        route_handlers = [Router(path="/router", route_handlers=[handler], security=native_security)]
    elif owner == "controller":

        class NativeController(Controller):
            path = "/controller"
            security: ClassVar = native_security

            @get("/")
            async def owned(self) -> None:
                return None

        route_handlers = [NativeController]
    else:
        route_handlers = [handler]

    openapi_config = OpenAPIConfig(
        title="Test", version="1.0", security=native_security if owner == "openapi" else None
    )
    kwargs = {"security": native_security} if owner == "application" else {}

    with pytest.raises(ImproperlyConfiguredException, match="competing"):
        Litestar(route_handlers=route_handlers, openapi_config=openapi_config, plugins=[SecurityPlugin()], **kwargs)


class _MemoizeSecurity(ReceiveRoutePlugin):
    def receive_route(self, route_value: BaseRoute) -> None:
        if isinstance(route_value, HTTPRoute):
            for route_handler in route_value.route_handlers:
                resolve_security(route_handler)


def test_memoized_native_security_is_replaced_and_openapi_disabled_needs_no_scheme() -> None:
    @get("/memoized", auth=required("a"))
    async def memoized_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[memoized_handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[_MemoizeSecurity(), SecurityPlugin(_compiler_config(names=("a",)))],
    )

    assert _operation_security(app, "/memoized") == [{"a": []}]

    slot = _CompilerSlot("slot-a")
    mechanism_without_schema = AuthenticationMechanism(
        authenticator=_CompilerAuthenticator("a", "slot-a"),  # type: ignore[arg-type]
        resolver=_CompilerResolver(),
    )
    runtime_config = SecurityConfig(
        slots=(slot,),  # type: ignore[arg-type]
        mechanisms=(mechanism_without_schema,),
    )

    with pytest.raises(ImproperlyConfiguredException, match="a has no native OpenAPI security scheme"):
        Litestar(route_handlers=[], plugins=[SecurityPlugin(runtime_config)])

    @get("/memoized", auth=required("a"))
    async def runtime_handler() -> None:
        return None

    runtime_only = Litestar(
        route_handlers=[runtime_handler], openapi_config=None, plugins=[SecurityPlugin(runtime_config)]
    )

    assert _http_plan(runtime_only, "/memoized").participant_names == frozenset({"a"})


def test_session_capable_routes_require_and_derive_declared_csrf_enforcement() -> None:
    @post("/session", auth=required("session"))
    async def session_handler() -> None:
        return None

    config = _compiler_config(names=("session",), session_names=frozenset({"session"}))
    with pytest.raises(ImproperlyConfiguredException, match=r"requires native CSRF.*POST /session"):
        Litestar(route_handlers=[session_handler], plugins=[SecurityPlugin(config)])

    @get("/session", auth=required("session"))
    async def read_session() -> None:
        return None

    @post("/hybrid", auth=any_of("session", "bearer"))
    async def hybrid_handler() -> None:
        return None

    @post("/bearer", auth=required("bearer"), opt={"exclude_from_csrf": True})
    async def bearer_handler() -> None:
        return None

    csrf_config = CSRFConfig(secret=token_hex())
    security_plugin = SecurityPlugin(
        _compiler_config(names=("session", "bearer"), session_names=frozenset({"session"}))
    )
    app = Litestar(
        route_handlers=[read_session, session_handler, hybrid_handler, bearer_handler],
        csrf_config=csrf_config,
        plugins=[security_plugin],
    )
    session_plan = _http_plan(app, "/session", "POST")
    session_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/session"
    )

    assert session_plan.csrf_required is True
    assert session_plan.csrf_enforcement == "native"
    assert session_plan.participant_names == frozenset({"session"})
    assert csrf_config.exclude_from_csrf_key not in http_handler(session_route, "POST").opt
    assert _http_plan(app, "/hybrid", "POST").csrf_required is True
    assert _http_plan(app, "/hybrid", "POST").participant_names == frozenset({"session", "bearer"})
    assert _http_plan(app, "/bearer", "POST").csrf_required is False
    assert _http_plan(app, "/bearer", "POST").csrf_enforcement is None
    bearer_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/bearer"
    )
    bearer_post = dict(iter_http_handlers(bearer_route))["POST"]
    assert bearer_post.opt[csrf_config.exclude_from_csrf_key] is True
    assert _http_plan(app, "/session", "OPTIONS").csrf_required is False
    assert app.openapi_schema.paths["/session"].post.security == [{"session": []}]
    assert app.openapi_schema.paths["/hybrid"].post.security == [{"session": []}, {"bearer": []}]
    assert app.openapi_schema.paths["/bearer"].post.security == [{"bearer": []}]

    with TestClient(app) as client:
        auth_headers = {"x-auth-session": "valid"}
        assert client.options("/session").status_code == 204
        assert client.post("/session", headers=auth_headers).status_code == 403
        assert client.post("/bearer", headers={"x-auth-bearer": "valid"}).status_code == 201
        assert client.post("/hybrid", headers={"x-auth-bearer": "valid"}).status_code == 403
        assert client.get("/session", headers=auth_headers).status_code == 200
        token = client.cookies[csrf_config.cookie_name]
        assert client.post("/session", headers={**auth_headers, csrf_config.header_name: "wrong"}).status_code == 403
        assert client.post("/session", headers={**auth_headers, csrf_config.header_name: token}).status_code == 201
        assert (
            client.post("/hybrid", headers={"x-auth-bearer": "valid", csrf_config.header_name: token}).status_code
            == 201
        )

    bearer_post.opt["litestar_security_csrf"] = False
    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting compiled native CSRF.*POST /bearer"):
        security_plugin.receive_route(bearer_route)
    bearer_post.opt["litestar_security_csrf"] = True
    bearer_post.opt[csrf_config.exclude_from_csrf_key] = False
    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting compiled native CSRF.*POST /bearer"):
        security_plugin.receive_route(bearer_route)
    http_handler(session_route, "POST").opt[csrf_config.exclude_from_csrf_key] = True
    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting compiled native CSRF.*POST /session"):
        security_plugin.receive_route(session_route)


def test_csrf_config_is_application_owned_and_route_override_is_strict() -> None:
    configured = CSRFConfig(secret=token_hex())
    app_config = AppConfig(csrf_config=configured)

    result = SecurityPlugin().on_app_init(app_config)

    assert result.csrf_config is configured
    external = ExternalCSRF(name="edge", validate=lambda _path, _method, _policy: True)
    with pytest.raises(ImproperlyConfiguredException, match="native and external CSRF"):
        SecurityPlugin(SecurityConfig(external_csrf=external)).on_app_init(AppConfig(csrf_config=configured))

    @post("/owned", auth=public())
    async def owned_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"only on individual HTTP route handlers"):
        Litestar(
            route_handlers=[owned_handler],
            opt={"csrf_required": True},
            csrf_config=configured,
            plugins=[SecurityPlugin()],
        )

    @post("/session", auth=required("session"), opt={configured.exclude_from_csrf_key: True})
    async def excluded_session() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"Session-capable routes cannot exclude native CSRF"):
        Litestar(
            route_handlers=[excluded_session],
            csrf_config=configured,
            plugins=[SecurityPlugin(_compiler_config(names=("session",), session_names=frozenset({"session"})))],
        )


@pytest.mark.parametrize("value", [False, None, 1, "yes"], ids=["false", "none", "int", "str"])
def test_csrf_required_rejects_non_true_values(value: object) -> None:
    @post(f"/invalid-{value!s}", auth=public(), csrf_required=value)
    async def invalid_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"csrf_required must be exactly True"):
        Litestar(
            route_handlers=[invalid_handler], csrf_config=CSRFConfig(secret=token_hex()), plugins=[SecurityPlugin()]
        )


@pytest.mark.parametrize(
    "safe_methods",
    [{"GET", "HEAD", "OPTIONS"}, {"GET", "HEAD", "OPTIONS", "QUERY"}],
    ids=["baseline-safe-methods", "with-query-safe-method"],
)
def test_native_csrf_accepts_default_safe_methods_with_and_without_query(safe_methods: set[str]) -> None:
    csrf = CSRFConfig(secret=token_hex(), safe_methods=cast("Any", set(safe_methods)))

    result = SecurityPlugin().on_app_init(AppConfig(csrf_config=csrf))

    assert result.csrf_config is csrf


@pytest.mark.parametrize(
    ("csrf_config", "match"),
    [
        (CSRFConfig(secret=token_hex(), exclude="/unsafe"), "route policy"),
        (CSRFConfig(secret=token_hex(), safe_methods={"GET", "POST"}), "unsafe HTTP methods"),
        (CSRFConfig(secret=token_hex(), safe_methods={"GET", "HEAD"}), "GET, HEAD, and OPTIONS"),
        (CSRFConfig(secret=token_hex(), safe_methods=cast("Any", {"GET", "HEAD", "QUERY"})), "GET, HEAD, and OPTIONS"),
        (
            CSRFConfig(secret=token_hex(), safe_methods=cast("Any", {"GET", "HEAD", "OPTIONS", "QUERY", "POST"})),
            "unsafe HTTP methods",
        ),
        (CSRFConfig(secret=token_hex(), exclude_from_csrf_key=" "), "opt key"),
        (CSRFConfig(secret=token_hex(), exclude_from_csrf_key="auth"), "reserved"),
        (CSRFConfig(secret=token_hex(), exclude_from_csrf_key="csrf_required"), "reserved"),
        (CSRFConfig(secret=token_hex(), exclude_from_csrf_key="litestar_security_plan"), "reserved"),
        (CSRFConfig(secret=token_hex(), exclude_from_csrf_key="litestar_security_csrf"), "reserved"),
    ],
    ids=[
        "path-exclusion",
        "unsafe-safe-method",
        "missing-safe-method",
        "query-without-options",
        "query-with-unsafe-method",
        "blank-opt-key",
        "policy-opt-key",
        "csrf-required-opt-key",
        "plan-opt-key",
        "csrf-opt-key",
    ],
)
def test_native_csrf_rejects_competing_bypass_configuration(csrf_config: CSRFConfig, match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        SecurityPlugin().on_app_init(AppConfig(csrf_config=csrf_config))


def test_native_csrf_rejects_invalid_runtime_configuration_shapes() -> None:
    invalid_safe_methods = CSRFConfig(secret=token_hex())
    invalid_safe_methods.safe_methods = cast("Any", None)
    with pytest.raises(ImproperlyConfiguredException, match="safe methods"):
        SecurityPlugin().on_app_init(AppConfig(csrf_config=invalid_safe_methods))

    app_config = AppConfig()
    app_config.csrf_config = cast("Any", object())
    with pytest.raises(ImproperlyConfiguredException, match="Litestar CSRFConfig"):
        SecurityPlugin().on_app_init(app_config)


@pytest.mark.parametrize(
    ("kwargs", "match"), [({"external_csrf": object()}, "ExternalCSRF assertion")], ids=["invalid-external"]
)
def test_security_config_rejects_invalid_csrf_ownership(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        SecurityConfig(**cast("Any", kwargs))


def test_external_csrf_validates_required_routes_and_installs_no_native_middleware() -> None:
    calls: list[tuple[str, str, AuthenticationPolicy]] = []

    def validate(path: str, method: str, policy: AuthenticationPolicy) -> bool:
        calls.append((path, method, policy))
        return True

    external = ExternalCSRF(name="edge", validate=validate)

    @post("/session", auth=required("session"))
    async def session_handler() -> None:
        return None

    @post("/login", auth=public(), csrf_required=True)
    async def login_handler() -> None:
        return None

    @post("/public", auth=public())
    async def public_handler() -> None:
        return None

    external_plugin = SecurityPlugin(
        _compiler_config(names=("session",), session_names=frozenset({"session"}), external_csrf=external)
    )
    app = Litestar(route_handlers=[session_handler, login_handler, public_handler], plugins=[external_plugin])

    assert app.csrf_config is None
    assert {(path, method) for path, method, _ in calls} == {("/session", "POST"), ("/login", "POST")}
    assert _http_plan(app, "/session", "POST").csrf_enforcement == "edge"
    assert _http_plan(app, "/login", "POST").csrf_enforcement == "edge"
    assert _http_plan(app, "/public", "POST").csrf_enforcement is None
    public_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/public"
    )
    assert "exclude_from_csrf" not in http_handler(public_route, "POST").opt
    session_route = next(
        route_value
        for route_value in app.routes
        if isinstance(route_value, HTTPRoute) and route_value.path == "/session"
    )
    external_plugin.receive_route(session_route)
    assert {(path, method) for path, method, _ in calls} == {("/session", "POST"), ("/login", "POST")}

    rejecting = ExternalCSRF(name="rejecting-edge", validate=lambda _path, _method, _policy: False)

    @post("/rejected", auth=public(), csrf_required=True)
    async def rejected_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"rejecting-edge.*POST.*POST /rejected"):
        Litestar(route_handlers=[rejected_handler], plugins=[SecurityPlugin(_compiler_config(external_csrf=rejecting))])

    truthy = ExternalCSRF(name="truthy-edge", validate=cast("Any", lambda _path, _method, _policy: 1))
    with pytest.raises(ImproperlyConfiguredException, match=r"truthy-edge.*POST.*POST /rejected"):
        Litestar(route_handlers=[rejected_handler], plugins=[SecurityPlugin(_compiler_config(external_csrf=truthy))])

    async def rejected_async() -> bool:
        return False

    returning_coroutine = ExternalCSRF(
        name="async-edge", validate=cast("Any", lambda _path, _method, _policy: rejected_async())
    )
    with pytest.raises(ImproperlyConfiguredException, match=r"async-edge.*POST.*POST /rejected"):
        Litestar(
            route_handlers=[rejected_handler],
            plugins=[SecurityPlugin(_compiler_config(external_csrf=returning_coroutine))],
        )


@pytest.mark.parametrize("manual_exclusion", [False, None, 0, "true"])
def test_native_csrf_rejects_manual_exclusion_and_uses_litestar_cookie_header_flow(manual_exclusion: Any) -> None:
    csrf_config = CSRFConfig(secret=token_hex())

    @post("/manual", auth=public(), opt={csrf_config.exclude_from_csrf_key: manual_exclusion})
    async def manual_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"exclusions must be exactly True.*POST /manual"):
        Litestar(route_handlers=[manual_handler], csrf_config=csrf_config, plugins=[SecurityPlugin()])

    @get("/login", auth=public(), csrf_required=True)
    async def login_form() -> str:
        return "form"

    @post("/login", auth=public(), csrf_required=True)
    async def login_submit() -> str:
        return "ok"

    with TestClient(
        Litestar(route_handlers=[login_form, login_submit], csrf_config=csrf_config, plugins=[SecurityPlugin()])
    ) as client:
        assert client.app.openapi_schema.paths["/login"].post.security == [{}]
        form_response = client.get("/login")
        token = client.cookies[csrf_config.cookie_name]
        missing_response = client.post("/login")
        mismatch_response = client.post("/login", headers={csrf_config.header_name: "wrong"})
        success_response = client.post("/login", headers={csrf_config.header_name: token})

    assert form_response.status_code == 200
    assert missing_response.status_code == 403
    assert mismatch_response.status_code == 403
    assert success_response.status_code == 201
    assert success_response.text == "ok"


def test_route_compiler_errors_include_method_and_path() -> None:
    @get("/missing", auth=required("missing"))
    async def handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"GET /missing"):
        Litestar(route_handlers=[handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])


def test_route_compiler_rejects_invalid_metadata_and_conflicting_private_plan() -> None:
    @get("/invalid", opt={"auth": object()})
    async def invalid_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"Invalid.*GET /invalid"):
        Litestar(route_handlers=[invalid_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())])

    @get("/invalid-auth", auth=object())
    async def invalid_auth_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"Invalid.*GET /invalid-auth"):
        Litestar(
            route_handlers=[invalid_auth_handler], openapi_config=None, plugins=[SecurityPlugin(_compiler_config())]
        )

    @get("/conflict", auth=public())
    async def conflict_handler() -> None:
        return None

    plugin = SecurityPlugin(_compiler_config())
    app = Litestar(route_handlers=[conflict_handler], openapi_config=None, plugins=[plugin])
    conflict_route = next(route_value for route_value in app.routes if isinstance(route_value, HTTPRoute))
    http_handler(conflict_route, "GET").opt["litestar_security_plan"] = SecurityRuntimePlan(
        authenticate=True, required=True
    )

    with pytest.raises(ImproperlyConfiguredException, match=r"Conflicting.*GET /conflict"):
        plugin.receive_route(conflict_route)


def test_openapi_controller_and_invalid_custom_router_metadata_use_native_ownership() -> None:
    if HAS_OWNERSHIP_LAYERS:
        from litestar.openapi.controller import OpenAPIController  # noqa: PLC0415

        class TestOpenAPIController(OpenAPIController):
            path = "/legacy-docs"

        with pytest.warns(DeprecationWarning, match="openapi_controller"):
            openapi_config = OpenAPIConfig(
                title="Test", version="1.0", openapi_controller=TestOpenAPIController, render_plugins=[]
            )
        app = Litestar(route_handlers=[], openapi_config=openapi_config, plugins=[SecurityPlugin(_compiler_config())])

        assert not _http_plan(app, "/legacy-docs/openapi.json").authenticate

    invalid_router = Router(path="/reference", route_handlers=[], opt={"auth": object()})
    invalid_config = OpenAPIConfig(
        title="Test", version="1.0", openapi_router=invalid_router, render_plugins=[JsonRenderPlugin()]
    )

    with pytest.raises(ImproperlyConfiguredException, match=r"Invalid.* /reference"):
        Litestar(route_handlers=[], openapi_config=invalid_config, plugins=[SecurityPlugin(_compiler_config())])


def test_receive_route_before_application_initialization_fails() -> None:
    @get("/")
    async def handler() -> None:
        return None

    route_value = HTTPRoute(path="/", route_handlers=[handler])

    with pytest.raises(ImproperlyConfiguredException, match="before application initialization"):
        SecurityPlugin().receive_route(route_value)


def test_plugin_traverses_constructed_controller_ownership_without_collisions() -> None:
    class TestController(Controller):
        path = "/"

        @get("/")
        async def route(self) -> None:
            return None

    router = Router(path="/api", route_handlers=[TestController])

    app_config = SecurityPlugin().on_app_init(AppConfig(route_handlers=[router]))

    expected_deps: set[object] = {"current_user", "principal", "security_context", "websocket_connect_tokens"}
    if HAS_TYPE_DEPENDENCY:
        expected_deps |= {Principal, SecurityContext, WebSocketConnectTokenIssuer}
    assert set(app_config.dependencies) == expected_deps


def test_plugin_traverses_direct_controller_and_leaves_unknown_handlers_to_litestar() -> None:
    class TestController(Controller):
        path = "/"

        @get("/")
        async def route(self) -> None:
            return None

    app_config = SecurityPlugin().on_app_init(AppConfig(route_handlers=[TestController, cast("Any", object())]))

    expected_deps: set[object] = {"current_user", "principal", "security_context", "websocket_connect_tokens"}
    if HAS_TYPE_DEPENDENCY:
        expected_deps |= {Principal, SecurityContext, WebSocketConnectTokenIssuer}
    assert set(app_config.dependencies) == expected_deps


def test_plugin_registers_runtime_contract_idempotently(jwt_key_material: Mapping[str, tuple[bytes, bytes]]) -> None:
    es_private, _es_public = jwt_key_material["ES256"]
    ring = LocalKeyRing(
        issuer="https://issuer.example",
        active_signing_key=SigningKey(key_id="k1", algorithm="ES256", private_key=es_private),
    )
    plugin = SecurityPlugin(
        SecurityConfig(
            local_jwks=LocalJWKSConfig(key_set=ring.verification_key_set),
            protected_resource=ProtectedResourceConfig(resource="https://api.example.com"),
        )
    )
    app_config = AppConfig()

    assert plugin.on_app_init(app_config) is app_config
    providers = dict(app_config.dependencies)
    middleware = list(app_config.middleware)
    namespace = dict(app_config.signature_namespace)
    initial_handlers = list(app_config.route_handlers)

    assert set(providers) >= {"current_user", "principal", "security_context", "websocket_connect_tokens"}
    assert len(middleware) == 1
    assert isinstance(middleware[0], SecurityMiddlewareWrapper)
    expected_namespace: dict[str, object] = {
        "CurrentUser": CurrentUser,
        "Principal": Principal,
        "SecurityContext": SecurityContext,
        "WebSocketConnectTokenIssuer": WebSocketConnectTokenIssuer,
    }
    if HAS_TYPE_DEPENDENCY:
        expected_namespace["TypeDependency"] = type_dependency_type()
    assert namespace == expected_namespace
    assert len(initial_handlers) == 2

    assert plugin.on_app_init(app_config) is app_config
    assert app_config.dependencies == providers
    assert app_config.middleware == middleware
    assert app_config.signature_namespace == namespace
    assert len(app_config.route_handlers) == 2
    tokens = [
        cast("Mapping[str, object]", getattr(entry, "opt", {})).get(OWNED_ROUTE_OPT_KEY)
        for entry in app_config.route_handlers
    ]
    assert len(set(tokens)) == 2


@pytest.mark.skipif(not HAS_TYPE_DEPENDENCY, reason="Litestar 3 TypeDependency only")
@pytest.mark.parametrize("dep_key", [Principal, SecurityContext, WebSocketConnectTokenIssuer])
@pytest.mark.parametrize("owner", ["application", "router", "controller", "handler"])
def test_plugin_rejects_competing_type_providers(dep_key: type[Any], owner: str) -> None:
    competing = build_provider(lambda: None, key="competing", sync_to_thread=False)
    app_config = AppConfig()
    if owner == "application":
        cast("dict[Any, Any]", app_config.dependencies)[dep_key] = competing
    elif owner == "router":
        app_config.route_handlers = [
            Router(path="/r", route_handlers=[], dependencies=cast("Any", {dep_key: competing}))
        ]
    elif owner == "controller":

        class CompetingController(Controller):
            path = "/c"
            dependencies = cast("Any", {dep_key: competing})

            @get("/")
            async def index(self) -> None:
                return None

        app_config.route_handlers = [CompetingController]
    else:

        @get("/h", dependencies=cast("Any", {dep_key: competing}))
        async def competing_handler() -> None:
            return None

        app_config.route_handlers = [competing_handler]

    with pytest.raises(ImproperlyConfiguredException, match=owner):
        SecurityPlugin().on_app_init(app_config)


@pytest.mark.skipif(not HAS_TYPE_DEPENDENCY, reason="Litestar 3 TypeDependency only")
def test_plugin_preserves_user_type_dependency_namespace_override() -> None:
    sentinel = object()
    app_config = AppConfig(signature_namespace={"TypeDependency": sentinel})

    SecurityPlugin().on_app_init(app_config)

    assert app_config.signature_namespace["TypeDependency"] is sentinel


def test_sibling_plugin_late_http_route_receives_csrf_and_openapi_security() -> None:
    class LateRoutePlugin(InitPlugin):
        def on_app_init(self, app_config: AppConfig) -> AppConfig:
            @post("/sibling-late", sync_to_thread=False)
            def sibling_late() -> dict[str, str]:
                return {"status": "ok"}

            app_config.route_handlers.append(sibling_late)
            return app_config

    app = Litestar(
        route_handlers=[],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=OpenAPIConfig(title="Sibling", version="1.0"),
        plugins=[SecurityPlugin(_compiler_config(names=("a",))), LateRoutePlugin()],
    )

    with TestClient(app) as client:
        response = client.post("/sibling-late", headers={"x-auth-a": "valid"})
        assert response.status_code == HTTP_201_CREATED
        assert response.json() == {"status": "ok"}
        schema = client.get("/schema/openapi.json").json()
        assert schema["paths"]["/sibling-late"]["post"]["security"] == [{"a": []}]


def test_plugin_caches_generated_routers_by_wire_policy_and_dependency_scope() -> None:
    local_auth = _routed_local_session_auth()
    plugin = SecurityPlugin(SecurityConfig(local_auth=local_auth))
    app_scope_config = AppConfig()
    handler_scope_config = AppConfig()
    setattr(handler_scope_config, "dependency_scopes", ("handler",))  # noqa: B010

    plugin._configure_local_auth_routes(app_scope_config)  # noqa: SLF001
    plugin._configure_local_auth_routes(handler_scope_config)  # noqa: SLF001

    key_app = (plugin.config.wire_policy(), "app")
    key_handler = (plugin.config.wire_policy(), "handler")
    assert set(plugin._local_auth_route_handlers) == {key_app, key_handler}  # noqa: SLF001
    assert plugin._local_auth_route_handlers[key_app] is not plugin._local_auth_route_handlers[key_handler]  # noqa: SLF001
    assert app_scope_config.route_handlers == list(plugin._local_auth_route_handlers[key_app])  # noqa: SLF001
    assert handler_scope_config.route_handlers == list(plugin._local_auth_route_handlers[key_handler])  # noqa: SLF001


def test_closing_lifespan_refcounts_nested_startup_failure_and_reenterable_doubles() -> None:
    events: list[str] = []
    fail_warmup = False

    class ReenterableProvider:
        async def select_key(
            self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
        ) -> InvalidCredentials:
            del issuer, jwks_uri, kid, algorithm, now
            return InvalidCredentials()

        async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
            del now
            events.append("warmup")
            return VerificationUnavailable() if fail_warmup else None

        async def aclose(self) -> None:
            events.append("close")

    plugin = SecurityPlugin(
        SecurityConfig(jwks_providers=(cast("Any", ReenterableProvider()),), jwks_warmup_failure="fail_startup")
    )
    app = Litestar([], plugins=[plugin])
    nested_app = Litestar([], plugins=[plugin])

    with TestClient(app):
        assert events == ["warmup"]
        with TestClient(nested_app):
            assert events == ["warmup"]
        assert events == ["warmup"]
    assert events == ["warmup", "close"]

    events.clear()
    fail_warmup = True
    with (
        pytest.RaisesGroup(ImproperlyConfiguredException, flatten_subgroups=True, allow_unwrapped=True),
        TestClient(app),
    ):
        pass
    assert events == ["warmup", "close"]

    events.clear()
    fail_warmup = False
    with TestClient(app):
        assert events == ["warmup"]
    assert events == ["warmup", "close"]


def test_plugin_injects_websocket_connect_token_issuer_from_scope() -> None:
    store = MemoryStore()

    def clock() -> datetime:
        return datetime(2026, 8, 4, tzinfo=timezone.utc)

    @get("/connect-token-issuer", sync_to_thread=False)
    def handler(websocket_connect_tokens: NamedDependency[WebSocketConnectTokenIssuer]) -> dict[str, bool]:
        return {
            "app": websocket_connect_tokens.app is app,
            "clock": websocket_connect_tokens.clock is clock,
            "store": websocket_connect_tokens.store is store,
            "ttl": websocket_connect_tokens.ttl == timedelta(seconds=45),
        }

    app = Litestar(
        route_handlers=[handler],
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    websocket=WebSocketSecurityConfig(
                        connect_token_store=store, connect_token_ttl=timedelta(seconds=45), clock=clock
                    )
                )
            )
        ],
    )

    with TestClient(app) as client:
        response = client.get("/connect-token-issuer")

    assert response.status_code == HTTP_200_OK
    assert response.json() == {"app": True, "clock": True, "store": True, "ttl": True}


def test_plugin_defers_missing_websocket_connect_token_store_until_dependency_injection() -> None:
    @get("/public", sync_to_thread=False)
    def public() -> str:
        return "available"

    @get("/connect-token-issuer", sync_to_thread=False)
    def requires_issuer(websocket_connect_tokens: NamedDependency[WebSocketConnectTokenIssuer]) -> None:
        del websocket_connect_tokens

    app = Litestar(route_handlers=[public, requires_issuer], plugins=[SecurityPlugin()])

    with TestClient(app, raise_server_exceptions=False) as client:
        public_response = client.get("/public")
        injection_response = client.get("/connect-token-issuer")

    assert public_response.status_code == HTTP_200_OK
    assert injection_response.status_code == 500
    provider = cast("Any", app.dependencies["websocket_connect_tokens"])
    dependency = getattr(provider, "dependency", None) or getattr(provider, "fn", None)
    assert callable(dependency)
    with pytest.raises(ImproperlyConfiguredException, match="connect_token_store"):
        dependency(SimpleNamespace(app=app) if HAS_PROVIDER else {"litestar_app": app})


@pytest.mark.parametrize("reserved_name", ["principal", "security_context", "current_user", "websocket_connect_tokens"])
@pytest.mark.parametrize("owner", ["application", "router", "controller", "handler"])
def test_plugin_rejects_reserved_dependency_collisions(reserved_name: str, owner: str) -> None:
    provider = build_provider(object, key=reserved_name, sync_to_thread=False, use_cache=False)

    @get("/")
    async def handler() -> None:
        return None

    if owner == "application":
        app_config = AppConfig(dependencies={reserved_name: provider}, route_handlers=[handler])
    elif owner == "router":
        app_config = AppConfig(
            route_handlers=[Router(path="/", route_handlers=[handler], dependencies={reserved_name: provider})]
        )
    elif owner == "controller":

        class TestController(Controller):
            path = "/"
            dependencies: ClassVar = {reserved_name: provider}

            @get("/")
            async def route(self) -> None:
                return None

        app_config = AppConfig(route_handlers=[TestController])
    else:

        @get("/", dependencies={reserved_name: provider})
        async def owned_handler() -> None:
            return None

        app_config = AppConfig(route_handlers=[owned_handler])

    with pytest.raises(ImproperlyConfiguredException, match=rf"{reserved_name}.*{owner}"):
        SecurityPlugin().on_app_init(app_config)

    if owner == "application":
        assert app_config.dependencies[reserved_name] is provider


def test_exact_plugin_owned_provider_is_accepted_at_lower_layer() -> None:
    plugin = SecurityPlugin()
    first_config = plugin.on_app_init(AppConfig())

    @get("/", dependencies={"principal": first_config.dependencies["principal"]})
    async def handler() -> None:
        return None

    app_config = AppConfig(
        dependencies=dict(first_config.dependencies),
        middleware=list(first_config.middleware),
        route_handlers=[handler],
        signature_namespace=dict(first_config.signature_namespace),
    )

    assert plugin.on_app_init(app_config) is app_config


def test_controller_handler_collision_is_reported_as_handler_owned() -> None:
    provider = build_provider(object, key="principal", sync_to_thread=False, use_cache=False)

    class TestController(Controller):
        path = "/"

        @get("/", dependencies={"principal": provider})
        async def route(self) -> None:
            return None

    with pytest.raises(ImproperlyConfiguredException, match=r"principal.*handler"):
        SecurityPlugin().on_app_init(AppConfig(route_handlers=[TestController]))


def test_local_session_requires_application_session_and_csrf_middleware() -> None:
    csrf = CSRFConfig(secret=token_hex())
    _, native_middleware = _native_session_backend("client")
    local_auth = _local_session_auth()

    with pytest.raises(ImproperlyConfiguredException, match="native Litestar session middleware"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(AppConfig(csrf_config=csrf))

    with pytest.raises(ImproperlyConfiguredException, match="exactly one native or external CSRF"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(AppConfig(middleware=[native_middleware]))

    result = SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(
        AppConfig(csrf_config=csrf, middleware=[native_middleware])
    )

    assert result.csrf_config is csrf
    assert native_middleware in result.middleware


def test_local_session_rejects_native_and_external_csrf_combination() -> None:
    _, native_middleware = _native_session_backend("client")
    native = CSRFConfig(secret=token_hex())
    external = ExternalCSRF(name="edge", validate=lambda _path, _method, _policy: True)

    with pytest.raises(ImproperlyConfiguredException, match="combine native and external CSRF"):
        SecurityPlugin(SecurityConfig(local_auth=_local_session_auth(), external_csrf=external)).on_app_init(
            AppConfig(csrf_config=native, middleware=[native_middleware])
        )


def test_local_auth_external_csrf_becomes_route_enforcement_and_rejects_conflicts() -> None:
    calls: list[tuple[str, str, AuthenticationPolicy]] = []

    def validate(path: str, method: str, policy: AuthenticationPolicy) -> bool:
        calls.append((path, method, policy))
        return True

    external = ExternalCSRF(name="local-edge", validate=validate)
    _, native_middleware = _native_session_backend("client")

    @post("/session", auth=required("session"))
    async def session_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[session_handler],
        middleware=[native_middleware],
        plugins=[SecurityPlugin(SecurityConfig(local_auth=_local_session_auth(), external_csrf=external))],
    )

    assert app.csrf_config is None
    assert _http_plan(app, "/session", "POST").csrf_enforcement == "local-edge"
    assert [(path, method) for path, method, _ in calls] == [("/session", "POST")]


@pytest.mark.parametrize(
    ("native_cookie", "csrf_cookie", "binding_cookie"),
    [("shared", "csrf", "shared"), ("native", "shared", "shared"), ("shared", "shared", "binding")],
    ids=["binding-native", "binding-csrf", "native-csrf"],
)
def test_local_session_cookie_names_must_be_pairwise_distinct(
    native_cookie: str, csrf_cookie: str, binding_cookie: str
) -> None:
    csrf = CSRFConfig(secret=token_hex(), cookie_name=csrf_cookie)
    _, native_middleware = _native_session_backend("client", key=native_cookie)
    binding = SessionBindingConfig(pepper=b"binding-pepper-for-plugin-tests!", cookie_name=binding_cookie, max_age=600)

    with pytest.raises(ImproperlyConfiguredException, match="cookie names must be distinct"):
        SecurityPlugin(SecurityConfig(local_auth=_local_session_auth(binding=binding))).on_app_init(
            AppConfig(csrf_config=csrf, middleware=[native_middleware])
        )


@pytest.mark.parametrize(
    (
        "scopes",
        "native_max_age",
        "binding_max_age",
        "native_secure",
        "native_httponly",
        "binding_secure",
        "allow_insecure",
        "match",
    ),
    [
        ({ScopeType.HTTP, ScopeType.WEBSOCKET}, 600, 600, True, True, True, False, None),
        ({ScopeType.HTTP, ScopeType.WEBSOCKET}, 600, 600, False, True, False, True, None),
        ({ScopeType.HTTP}, 600, 600, True, True, True, False, "HTTP and WebSocket"),
        ({ScopeType.WEBSOCKET}, 600, 600, True, True, True, False, "HTTP and WebSocket"),
        ({ScopeType.HTTP, ScopeType.WEBSOCKET}, 600, 1_200, True, True, True, False, "lifetime"),
        ({ScopeType.HTTP, ScopeType.WEBSOCKET}, 600, 600, False, True, True, False, "Secure"),
        ({ScopeType.HTTP, ScopeType.WEBSOCKET}, 600, 600, True, False, True, False, "HttpOnly"),
    ],
    ids=[
        "production",
        "development",
        "http-only",
        "websocket-only",
        "binding-outlives-native",
        "insecure-native",
        "readable-native",
    ],
)
def test_local_session_backend_constraints(
    scopes: set[ScopeType],
    native_max_age: int,
    binding_max_age: int,
    *,
    native_secure: bool,
    native_httponly: bool,
    binding_secure: bool,
    allow_insecure: bool,
    match: str | None,
) -> None:
    csrf = CSRFConfig(secret=token_hex())
    _, native_middleware = _native_session_backend(
        "client", max_age=native_max_age, scopes=scopes, secure=native_secure, httponly=native_httponly
    )
    binding = SessionBindingConfig(
        pepper=b"binding-pepper-for-plugin-tests!",
        cookie_name="__Host-binding" if binding_secure else "binding",
        secure=binding_secure,
        max_age=binding_max_age,
        allow_insecure=allow_insecure,
        touch_interval=timedelta(minutes=5),
    )
    plugin = SecurityPlugin(SecurityConfig(local_auth=_local_session_auth(binding=binding)))
    app_config = AppConfig(csrf_config=csrf, middleware=[native_middleware])

    if match is None:
        result = plugin.on_app_init(app_config)
        assert result.csrf_config is csrf
    else:
        with pytest.raises(ImproperlyConfiguredException, match=match):
            plugin.on_app_init(app_config)


def test_local_session_requires_a_backend_and_secure_samesite_none() -> None:
    csrf = CSRFConfig(secret=token_hex())
    binding = SessionBindingConfig(
        pepper=b"binding-pepper-for-plugin-tests!",
        cookie_name="binding",
        secure=False,
        allow_insecure=True,
        max_age=600,
    )
    local_auth = _local_session_auth(binding=binding)

    with pytest.raises(ImproperlyConfiguredException, match="requires one native"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(AppConfig())

    config = CookieBackendConfig(
        secret=bytes(range(16)),
        key="native-session",
        max_age=600,
        scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
        secure=False,
        httponly=True,
        samesite="none",
    )
    with pytest.raises(ImproperlyConfiguredException, match="SameSite=None"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(
            AppConfig(csrf_config=csrf, middleware=[config.middleware])
        )


@pytest.mark.parametrize("backend_kind", ["client", "server"])
def test_local_session_native_backends_have_registry_and_openapi_parity(
    backend_kind: Literal["client", "server"],
) -> None:
    csrf = CSRFConfig(secret=token_hex())
    binding = SessionBindingConfig(pepper=b"binding-pepper-for-plugin-tests!", max_age=600)
    local_auth = _local_session_auth(binding=binding)
    _, native_middleware = _native_session_backend(backend_kind)
    config = SecurityConfig(local_auth=local_auth)

    assert config.websocket.current_security_epoch == local_auth.accounts.current_epoch

    @get("/session", auth=required("session"))
    async def session_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[session_handler],
        csrf_config=csrf,
        middleware=[native_middleware],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(config)],
    )
    security_middleware = next(item for item in app.middleware if isinstance(item, SecurityMiddlewareWrapper))
    runtime = security_middleware.config
    registry = runtime.registry
    session_mechanism = registry.get_mechanism("session")
    native_middleware_count = sum(
        isinstance(item, SessionMiddleware)
        or (
            isinstance(item, DefineMiddleware)
            and isinstance(item.middleware, type)
            and issubclass(item.middleware, SessionMiddleware)
        )
        for item in app.middleware
    )

    assert app.csrf_config is csrf
    assert registry.slot_names == ("session",)
    assert registry.mechanism_names == ("session",)
    assert registry.default_mechanism_names == ("session",)
    assert registry.get_slot("session") is local_auth.session_auth
    assert session_mechanism.authenticator is local_auth.session_auth
    assert session_mechanism.resolver is local_auth.session_auth
    assert session_mechanism.session_capable
    assert session_mechanism.scheme_name == "LocalSession"
    assert _http_plan(app, "/session").csrf_enforcement == "native"
    assert _operation_security(app, "/session") == [{"LocalSession": []}]
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.security_schemes == {
        "LocalSession": SecurityScheme(
            type="apiKey",
            name=binding.cookie_name,
            security_scheme_in="cookie",
            description="Litestar native session plus independent binding cookie.",
        )
    }
    assert native_middleware_count == 1
    assert app.middleware.index(native_middleware) < app.middleware.index(security_middleware)


def test_local_token_profile_registers_one_composite_bearer_and_native_openapi(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    backend = InMemorySecurityBackend()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
    )

    @get("/token")
    async def token_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[token_handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )
    security_middleware = next(item for item in app.middleware if isinstance(item, SecurityMiddlewareWrapper))
    registry = security_middleware.config.registry
    bearer = registry.get_mechanism("bearer")

    assert registry.slot_names == ("authorization.bearer",)
    assert registry.mechanism_names == ("bearer",)
    assert bearer.scheme_name == "bearer"
    assert _operation_security(app, "/token") == [{"bearer": []}]
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.security_schemes == {
        "bearer": SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")
    }


def test_local_token_profile_composes_with_security_config_bearer(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    backend = InMemorySecurityBackend()
    local_private_key, _local_public_key = jwt_key_material["EdDSA"]
    _external_private_key, external_public_key = jwt_key_material["RS256"]
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=local_private_key),
        ),
        token_audience="local-api",  # noqa: S106
    )
    external_slot = BearerTokenSlot(
        name="oidc",
        selector=BearerSlotSelector(issuers=frozenset({"https://oidc.example"}), audiences=frozenset({"oidc-api"})),
        verifier=PyJWTVerifier(
            config=JWTValidationConfig(
                issuer="https://oidc.example", audiences=frozenset({"oidc-api"}), algorithms=frozenset({"RS256"})
            ),
            key=external_public_key,
        ),
    )

    @get("/token")
    async def token_handler() -> None:
        return None

    app = Litestar(
        route_handlers=[token_handler],
        openapi_config=OpenAPIConfig(title="Test", version="1.0"),
        plugins=[
            SecurityPlugin(
                SecurityConfig(bearer=((external_slot, cast("Any", _CompilerResolver())),), local_auth=local_auth)
            )
        ],
    )
    middleware = next(item for item in app.middleware if isinstance(item, SecurityMiddlewareWrapper))
    registry = middleware.config.registry
    bearer = registry.get_mechanism("bearer")

    assert registry.slot_names == ("authorization.bearer",)
    assert registry.mechanism_names == ("bearer",)
    assert tuple(slot.name for slot in bearer.authenticator.config.slots) == ("oidc", "local")  # type: ignore[attr-defined]
    assert _operation_security(app, "/token") == [{"bearer": []}]
    assert app.openapi_schema.components is not None
    assert app.openapi_schema.components.security_schemes == {
        "bearer": SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")
    }


@pytest.mark.parametrize("owner_kind", ["slot_only", "standalone", "named_composite"])
@pytest.mark.parametrize("source_kind", ["local_auth", "bearer"])
def test_competing_manual_bearer_owner_fails_startup(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    owner_kind: Literal["slot_only", "standalone", "named_composite"],
    source_kind: Literal["local_auth", "bearer"],
) -> None:
    backend = InMemorySecurityBackend()
    private_key, _public_key = jwt_key_material["EdDSA"]
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secrets=_local_auth_secrets(refresh=True),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="local-active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-api",  # noqa: S106
    )
    assert local_auth.bearer_slot is not None
    assert local_auth.bearer_resolver is not None

    if owner_kind == "named_composite":
        physical_slot, composite = CompositeBearerConfig(
            mechanism_name="access", slots=(local_auth.bearer_slot,)
        ).build(local_auth.bearer_resolver, scheme_name="access")
        slots: tuple[Any, ...] = (physical_slot,)
        mechanisms: tuple[Any, ...] = (composite,)
    else:
        slots = (_CompilerSlot("authorization.bearer"),)
        mechanisms = (
            (
                AuthenticationMechanism(
                    authenticator=_CompilerAuthenticator("bearer", "authorization.bearer"), resolver=_CompilerResolver()
                ),
            )
            if owner_kind == "standalone"
            else ()
        )

    config = (
        SecurityConfig(slots=slots, mechanisms=mechanisms, local_auth=local_auth)
        if source_kind == "local_auth"
        else SecurityConfig(slots=slots, mechanisms=mechanisms, bearer=local_auth.bearer_slot)
    )
    with pytest.raises(ImproperlyConfiguredException, match=r"authorization\.bearer"):
        Litestar(route_handlers=[], plugins=[SecurityPlugin(config)])


@pytest.mark.parametrize(
    "sessions",
    [
        [DefineMiddleware(SessionMiddleware, backend=object()), DefineMiddleware(SessionMiddleware, backend=object())],
        [
            _BareSessionMiddleware(backend=_native_session_backend("client")[0]),
            _BareSessionMiddleware(backend=_native_session_backend("client")[0]),
        ],
        [
            DefineMiddleware(SessionMiddleware, backend=object()),
            _BareSessionMiddleware(backend=_native_session_backend("client")[0]),
        ],
    ],
    ids=["define-and-define", "bare-and-bare", "define-and-bare"],
)
def test_duplicate_native_sessions_fail_startup(sessions: list[object]) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="multiple native Litestar session"):
        SecurityPlugin().on_app_init(AppConfig(middleware=cast("Any", sessions)))


def test_bare_asgi_session_middleware_integrates_with_local_session_and_ordering() -> None:
    csrf = CSRFConfig(secret=token_hex())
    binding = SessionBindingConfig(
        pepper=b"binding-pepper-for-plugin-tests!",
        cookie_name="bare-binding",
        secure=False,
        allow_insecure=True,
        max_age=600,
    )
    local_auth = _local_session_auth(binding=binding)
    backend, _ = _native_session_backend("client", key="bare-session", secure=False)
    bare_middleware = _BareSessionMiddleware(backend=backend)

    @get("/session", auth=public())
    async def session_handler(request: Request) -> dict[str, str]:
        return {"session_type": type(request.auth.session).__name__}

    app = Litestar(
        route_handlers=[session_handler],
        csrf_config=csrf,
        middleware=[bare_middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )
    security_middleware = next(item for item in app.middleware if isinstance(item, SecurityMiddlewareWrapper))

    assert app.middleware.index(bare_middleware) < app.middleware.index(security_middleware)
    with TestClient(app) as client:
        response = client.get("/session")
    assert response.status_code == HTTP_200_OK
    assert response.json() == {"session_type": "LitestarSessionHandle"}

    http_only_backend, _ = _native_session_backend("client", key="bare-session", scopes={ScopeType.HTTP}, secure=False)
    with pytest.raises(ImproperlyConfiguredException, match="HTTP and WebSocket"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(
            AppConfig(csrf_config=csrf, middleware=[_BareSessionMiddleware(backend=http_only_backend)])
        )

    with pytest.raises(ImproperlyConfiguredException, match="requires one native"):
        SecurityPlugin(SecurityConfig(local_auth=local_auth)).on_app_init(
            AppConfig(csrf_config=csrf, middleware=[cast("Any", SessionMiddleware)])
        )


@pytest.mark.parametrize("cookie", [None, "bare-session", "bare-session-0", "preferences"])
async def test_header_csrf_exemption_detects_bare_asgi_session_middleware_cookie(cookie: str | None) -> None:
    @post("/hybrid", auth=any_of("a", "session"))
    async def hybrid() -> None:
        return None

    backend, _ = _native_session_backend("client", key="bare-session", secure=False)
    bare_middleware = _BareSessionMiddleware(backend=backend)
    config = replace(
        _compiler_config(names=("a", "session"), session_names=frozenset({"session"})),
        csrf_exempt_header_credentials=True,
    )
    app = Litestar(
        route_handlers=[hybrid],
        csrf_config=CSRFConfig(secret=token_hex()),
        middleware=[bare_middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(config)],
    )

    async with (
        app.lifespan(),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client,
    ):
        if cookie is not None:
            client.cookies.set(cookie, "present")
        response = await client.post("/hybrid", headers={"x-auth-a": "valid"})

    assert response.status_code == (HTTP_201_CREATED if cookie in (None, "preferences") else 403)


def test_foreign_security_wrapper_fails_startup() -> None:
    middleware = DefineMiddleware(SecurityMiddlewareWrapper, config=object())

    with pytest.raises(ImproperlyConfiguredException, match="not owned by this plugin"):
        SecurityPlugin().on_app_init(AppConfig(middleware=[middleware]))

    bare_middleware = SecurityMiddlewareWrapper(config=cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="not owned by this plugin"):
        SecurityPlugin().on_app_init(AppConfig(middleware=[bare_middleware]))


def test_reinit_places_security_middleware_immediately_after_session_when_reordered() -> None:
    _, session_middleware = _native_session_backend("client")
    plugin = SecurityPlugin()
    app_config = plugin.on_app_init(AppConfig())
    own_security = app_config.middleware[0]
    app_config.middleware = [own_security, session_middleware]

    plugin.on_app_init(app_config)

    assert app_config.middleware == [session_middleware, own_security]


def test_csrf_exclude_path_pattern_is_rejected() -> None:
    csrf = CSRFConfig(secret=token_hex())
    object.__setattr__(csrf, "exclude_path_pattern", "/bypass")

    with pytest.raises(ImproperlyConfiguredException, match="Native CSRF path exclusions are forbidden"):
        SecurityPlugin().on_app_init(AppConfig(csrf_config=csrf))


def test_reserved_dependency_validation_handles_provider_sequences_and_lower_layer_csp_nonce() -> None:
    class _SequenceProvider:
        key = "principal"

    @get("/")
    async def sequence_handler() -> None:
        return None

    sequence_handler.dependencies = cast("Any", (_SequenceProvider(),))
    with pytest.raises(ImproperlyConfiguredException, match=r"principal.*handler"):
        SecurityPlugin().on_app_init(AppConfig(route_handlers=[sequence_handler]))

    nonce_plugin = SecurityPlugin[object](
        SecurityConfig[object](
            headers=SecurityHeadersConfig(
                csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",))
            )
        )
    )

    @get("/csp", dependencies={"csp_nonce": build_provider(lambda: "override", key="csp_nonce", sync_to_thread=False)})
    async def csp_handler() -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match=r"csp_nonce.*handler"):
        nonce_plugin.on_app_init(AppConfig(route_handlers=[csp_handler]))


def test_required_default_without_participants_fails_startup() -> None:
    with pytest.raises(
        ImproperlyConfiguredException, match=r"required default authentication plan.*participating mechanism"
    ):
        SecurityPlugin(SecurityConfig(require_default=True)).on_app_init(AppConfig())


@pytest.mark.parametrize(
    ("warmup_failure", "fails", "raises"),
    [("fail_startup", False, False), ("fail_startup", True, True), ("lazy", True, False)],
)
def test_plugin_owns_jwks_warmup_and_shutdown_lifespan(
    warmup_failure: Literal["fail_startup", "lazy"], *, fails: bool, raises: bool
) -> None:
    events: list[str] = []

    class Provider:
        async def select_key(
            self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
        ) -> InvalidCredentials:
            del issuer, jwks_uri, kid, algorithm, now
            return InvalidCredentials()

        async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
            assert now.tzinfo is not None
            events.append("warmup")
            return VerificationUnavailable() if fails else None

        async def aclose(self) -> None:
            events.append("close")

    app = Litestar(
        [],
        plugins=[
            SecurityPlugin(
                SecurityConfig(jwks_providers=(cast("Any", Provider()),), jwks_warmup_failure=warmup_failure)
            )
        ],
    )

    if raises:
        with (
            pytest.RaisesGroup(ImproperlyConfiguredException, flatten_subgroups=True, allow_unwrapped=True),
            TestClient(app),
        ):
            pass
    else:
        with TestClient(app):
            assert events == ["warmup"]
    assert events == ["warmup", "close"]


def test_plugin_validates_and_registers_one_jwks_lifespan() -> None:
    class Provider:
        async def select_key(
            self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
        ) -> InvalidCredentials:
            del issuer, jwks_uri, kid, algorithm, now
            return InvalidCredentials()

        async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
            del now
            return None

        async def aclose(self) -> None:
            return None

    plugin = SecurityPlugin(SecurityConfig(jwks_providers=(cast("Any", Provider()),)))
    app_config = AppConfig()

    plugin._configure_jwks_lifespan(app_config)  # noqa: SLF001
    plugin._configure_jwks_lifespan(app_config)  # noqa: SLF001

    assert len(app_config.lifespan) == 1
    with pytest.raises(ImproperlyConfiguredException, match="must implement JWKSProvider"):
        SecurityPlugin(SecurityConfig(jwks_providers=(cast("Any", object()),))).on_app_init(AppConfig())


@pytest.mark.parametrize(
    ("warmup_fails", "expected_error"),
    [(False, "JWKS provider shutdown failed"), (True, "JWKS warmup failed during application startup")],
)
def test_plugin_awaits_all_jwks_closes_and_preserves_primary_failure(
    caplog: pytest.LogCaptureFixture, *, warmup_fails: bool, expected_error: str
) -> None:
    events: list[str] = []

    class Provider:
        def __init__(self, name: str, *, close_fails: bool = False) -> None:
            self.name = name
            self.close_fails = close_fails

        async def select_key(
            self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
        ) -> InvalidCredentials:
            del issuer, jwks_uri, kid, algorithm, now
            return InvalidCredentials()

        async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
            del now
            return VerificationUnavailable() if warmup_fails and self.name == "first" else None

        async def aclose(self) -> None:
            await anyio.lowlevel.checkpoint()
            events.append(f"close-{self.name}")
            if self.close_fails:
                msg = "private close detail"
                raise OSError(msg)

    app = Litestar(
        [],
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    jwks_providers=(cast("Any", Provider("first", close_fails=True)), cast("Any", Provider("second")))
                )
            )
        ],
    )

    plugin_logger = logging.getLogger("litestar_security.plugin")
    plugin_logger.addHandler(caplog.handler)
    try:
        with (
            caplog.at_level("WARNING", logger="litestar_security.plugin"),
            pytest.RaisesGroup(
                pytest.RaisesExc(ImproperlyConfiguredException, match=expected_error),
                flatten_subgroups=True,
                allow_unwrapped=True,
            ) as exc_info,
            TestClient(app),
        ):
            pass
    finally:
        plugin_logger.removeHandler(caplog.handler)

    assert events == ["close-first", "close-second"]
    if warmup_fails:
        assert any(
            "JWKS provider shutdown failed while handling ImproperlyConfiguredException" in record.getMessage()
            for record in caplog.records
        )
    else:
        leaf = unwrap_exception(exc_info.value)
        assert isinstance(leaf.__cause__, OSError)


def test_importing_plugin_does_not_import_private_cli() -> None:
    existing_module = sys.modules.pop("litestar_security._cli", None)
    try:
        SecurityPlugin()

        assert "litestar_security._cli" not in sys.modules
    finally:
        if existing_module is not None:
            sys.modules["litestar_security._cli"] = existing_module


def _root_group() -> click.Group:
    return click.Group(name="litestar")


def test_cli_entry_point_and_lazy_plugin_registration() -> None:
    entry_point = next(
        candidate for candidate in entry_points(group="litestar.commands") if candidate.name == "security"
    )
    cli = _root_group()

    SecurityPlugin().on_cli_init(cli)

    assert entry_point.load() is security_group
    assert cli.commands["security"] is security_group


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["security", "--help"], "Litestar Security operations."),
        (["security", "--version"], f"litestar-security, version {__version__}"),
    ],
)
def test_cli_output(arguments: list[str], expected: str) -> None:
    cli = _root_group()
    register(cli)

    result = CliRunner().invoke(cli, arguments)

    assert result.exit_code == 0
    assert expected in result.output


def test_cli_registration_is_idempotent() -> None:
    cli = _root_group()

    register(cli)
    register(cli)
    SecurityPlugin().on_cli_init(cli)

    assert list(cli.commands) == ["security"]


def test_generated_handlers_carry_the_wire_dto_and_document_what_they_send() -> None:
    """Verify generated handlers pin JSON media type, wire DTO responses, and native RouteError."""
    local_auth = _routed_local_session_auth()

    (router,) = local_auth.build_route_handlers(wire=WirePolicy())
    app = Litestar(
        route_handlers=[router],
        dependencies={"principal": build_provider(lambda: Principal(id="anon"), key="principal", sync_to_thread=False)},
        openapi_config=None,
    )

    login = app.route_handler_method_map["/auth/login"]["POST"]
    assert resolved_data_dto(login) is not None
    assert resolved_return_dto(login) is not None
    assert login.media_type is MediaType.JSON
    assert login.responses[200].data_container is wire_struct(LocalAccount, WirePolicy())
    assert login.responses[403].data_container is wire_struct(LocalMFAChallenge, WirePolicy())
    assert login.responses[400].data_container is RouteError

    sessions = app.route_handler_method_map["/auth/sessions"]["GET"]
    assert resolved_return_dto(sessions) is not None
    assert resolved_data_dto(sessions) is None


def test_plugin_bearer_lifespan_closes_opaque_verifier_and_wraps_shutdown_errors() -> None:
    class _ClosingOpaque:
        def __init__(self, *, fail: bool = False) -> None:
            self.closed = 0
            self.fail = fail

        async def verify(self, token: str, *, now: datetime) -> InvalidCredentials:
            del token, now
            return InvalidCredentials()

        async def aclose(self) -> None:
            self.closed += 1
            if self.fail:
                msg = "opaque shutdown failure"
                raise RuntimeError(msg)

    class _Resolver:
        async def resolve(self, claims: OpaqueTokenClaims) -> Principal[object]:
            return Principal(id=claims.subject or "anon")

    @get("/ping", auth=public())
    async def ping() -> dict[str, str]:
        return {"status": "ok"}

    ok_verifier = _ClosingOpaque()
    ok_slot, ok_mechanism = CompositeBearerConfig(
        mechanism_name="bearer", slots=(OpaqueTokenSlot(name="ok", verifier=ok_verifier),)
    ).build(opaque_resolver=_Resolver())
    app = Litestar(
        route_handlers=[ping],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(slots=(ok_slot,), mechanisms=(ok_mechanism,)))],
    )
    with TestClient(app) as client:
        assert client.get("/ping").status_code == HTTP_200_OK
    assert ok_verifier.closed == 1

    failing_verifier = _ClosingOpaque(fail=True)
    fail_slot, fail_mechanism = CompositeBearerConfig(
        mechanism_name="bearer", slots=(OpaqueTokenSlot(name="fail", verifier=failing_verifier),)
    ).build(opaque_resolver=_Resolver())
    failing_app = Litestar(
        route_handlers=[ping],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(slots=(fail_slot,), mechanisms=(fail_mechanism,)))],
    )
    with (
        pytest.RaisesGroup(
            pytest.RaisesExc(ImproperlyConfiguredException, match="Bearer verifier shutdown failed"),
            flatten_subgroups=True,
            allow_unwrapped=True,
        ),
        TestClient(failing_app),
    ):
        pass
    assert failing_verifier.closed == 1


def test_local_auth_tokens_extends_opaque_only_composite_bearer(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, _ = jwt_key_material["EdDSA"]
    backend = InMemorySecurityBackend()
    key_ring = LocalKeyRing(
        issuer="https://local.example",
        active_signing_key=SigningKey(key_id="k1", algorithm="EdDSA", private_key=signing_key),
    )
    local_audience = "local-api"
    local_auth = LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        key_ring=key_ring,
        token_audience=local_audience,
        secrets=LocalAuthSecrets(
            purpose_tokens=PurposeTokenCodec(b"p" * 32),
            refresh_codec=RefreshTokenCodec(b"r" * 32),
            refresh_receipts=RefreshReceiptSealer(active_key=RefreshReceiptKey("rk1", b"s" * 32)),
        ),
        register_routes=False,
    )

    class _OpaqueVerifier:
        async def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims] | InvalidCredentials:
            presented = token
            if presented.endswith(".valid"):
                return Authenticated(
                    claims=OpaqueTokenClaims(
                        issuer="https://idp.example",
                        subject="ext-1",
                        audiences=frozenset({"api"}),
                        client_id="c1",
                        scopes=frozenset({"openid"}),
                        expires_at=now + timedelta(minutes=10),
                    ),
                    evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=now),
                )
            return InvalidCredentials()

    class _OpaqueResolver:
        async def resolve(self, claims: OpaqueTokenClaims) -> Principal[object]:
            return Principal(id=f"opaque:{claims.subject}")

    opaque_slot = OpaqueTokenSlot(name="opaque", verifier=_OpaqueVerifier(), prefixes=("opaque.",))

    @get("/me", auth=required("bearer"))
    async def me(request: Request) -> dict[str, str]:
        return {"id": request.user.id, "slot": request.auth.evidence[0].slot}

    app = Litestar(
        route_handlers=[me],
        openapi_config=OpenAPIConfig(title="API", version="1.0.0"),
        plugins=[SecurityPlugin(SecurityConfig(bearer=((opaque_slot, _OpaqueResolver()),), local_auth=local_auth))],
    )
    with TestClient(app) as client:
        opaque_resp = client.get("/me", headers={"Authorization": "Bearer opaque.valid"})
        schema = client.get("/schema/openapi.json").json()

    assert opaque_resp.status_code == HTTP_200_OK
    assert opaque_resp.json() == {"id": "opaque:ext-1", "slot": "opaque"}
    assert "bearerFormat" not in schema["components"]["securitySchemes"]["bearer"]


@pytest.mark.skipif(not HAS_CONFIGURABLE_PLUGIN, reason="Litestar 3 ConfigurablePlugin / PluginConfig only")
def test_configurable_plugin_route_configs_resolve_across_layers() -> None:
    """Verify native Litestar 3 plugin_configs layer merging and CSRF enforcement."""
    get_v3 = cast("Any", get)
    post_v3 = cast("Any", post)
    router_v3 = cast("Any", Router)

    @get_v3("/open", plugin_configs=[RouteSecurity.public()])
    async def open_route() -> dict[str, str]:
        return {"status": "open"}

    @get("/inherit")
    async def inherited() -> dict[str, str]:
        return {"status": "excluded"}

    @get_v3("/reauth", plugin_configs=[RouteSecurity.required("a")])
    async def reauth() -> dict[str, str]:
        return {"status": "reauth"}

    @get_v3("/opt-in", plugin_configs=[RouteSecurity(exclude_from_auth=False)])
    async def opt_in() -> dict[str, str]:
        return {"status": "opt-in"}

    @post_v3("/csrf-forced", plugin_configs=[RouteSecurity(csrf_required=True)])
    async def csrf_forced() -> dict[str, str]:
        return {"status": "csrf"}

    class _ConfiguredController(Controller):
        path = "/ctrl"
        plugin_configs = (RouteSecurity.public(),)

        @get("/public")
        async def ctrl_public(self) -> dict[str, str]:
            return {"status": "ctrl"}

        @get_v3("/locked", plugin_configs=[RouteSecurity.required("a")])
        async def ctrl_locked(self) -> dict[str, str]:
            return {"status": "locked"}

    excluded_router = router_v3(
        path="/excluded", route_handlers=[inherited, reauth, opt_in], plugin_configs=[RouteSecurity.exempt()]
    )
    app = Litestar(
        route_handlers=[open_route, excluded_router, csrf_forced, _ConfiguredController],
        csrf_config=CSRFConfig(secret=token_hex()),
        openapi_config=None,
        plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
    )

    with TestClient(app) as client:
        assert client.get("/open").status_code == HTTP_200_OK
        assert client.get("/excluded/inherit").status_code == HTTP_200_OK
        assert client.get("/excluded/reauth").status_code == 401
        assert client.get("/excluded/reauth", headers={"x-auth-a": "valid"}).status_code == HTTP_200_OK
        assert client.get("/excluded/opt-in").status_code == 401
        assert client.get("/excluded/opt-in", headers={"x-auth-a": "valid"}).status_code == HTTP_200_OK
        assert client.get("/ctrl/public").status_code == HTTP_200_OK
        assert client.get("/ctrl/locked").status_code == 401
        assert client.get("/ctrl/locked", headers={"x-auth-a": "valid"}).status_code == HTTP_200_OK
        assert client.post("/csrf-forced", headers={"x-auth-a": "valid"}).status_code == 403


@pytest.mark.skipif(not HAS_CONFIGURABLE_PLUGIN, reason="Litestar 3 ConfigurablePlugin / PluginConfig only")
def test_configurable_plugin_route_headers_and_replace_require() -> None:
    """Verify native Litestar 3 RouteSecurity header overrides and require replacement."""
    get_v3 = cast("Any", get)
    router_v3 = cast("Any", Router)
    admin = requires_role("admin")
    reader = requires_scope("read")
    override_headers = SecurityHeadersConfig(static={"X-Route-Override": "yes"})

    @get_v3("/open", plugin_configs=[RouteSecurity.public()])
    async def open_route() -> dict[str, str]:
        return {"status": "open"}

    @get_v3("/replace-req", plugin_configs=[RouteSecurity(require=(reader,), replace_require=True)])
    async def replace_req() -> dict[str, str]:
        return {"status": "replaced"}

    @get_v3("/no-headers", plugin_configs=[RouteSecurity.public(headers=False)])
    async def no_headers() -> dict[str, str]:
        return {"status": "no-headers"}

    @get_v3("/custom-headers", plugin_configs=[RouteSecurity.public(headers=override_headers)])
    async def custom_headers() -> dict[str, str]:
        return {"status": "custom-headers"}

    guarded_router = router_v3(
        path="/guarded",
        route_handlers=[open_route, replace_req],
        plugin_configs=[RouteSecurity.required("a", require=(admin,))],
    )
    plugin = SecurityPlugin(
        replace(_compiler_config(names=("a",)), headers=SecurityHeadersConfig(static={"X-App-Security": "enabled"}))
    )
    app = Litestar(route_handlers=[guarded_router, no_headers, custom_headers], openapi_config=None, plugins=[plugin])
    open_plan = plugin.plan_for(app.route_handler_method_map["/guarded/open"]["GET"])
    replaced_plan = plugin.plan_for(app.route_handler_method_map["/guarded/replace-req"]["GET"])
    assert open_plan is not None
    assert open_plan.require == ()
    assert replaced_plan is not None
    assert replaced_plan.require == (reader,)

    with TestClient(app) as client:
        assert client.get("/guarded/open").status_code == HTTP_200_OK
        assert client.get("/guarded/replace-req", headers={"x-auth-a": "valid"}).status_code == 403
        assert "x-app-security" not in client.get("/no-headers").headers
        overridden = client.get("/custom-headers")
        assert "x-app-security" not in overridden.headers
        assert overridden.headers["x-route-override"] == "yes"


@pytest.mark.skipif(not HAS_CONFIGURABLE_PLUGIN, reason="Litestar 3 ConfigurablePlugin / PluginConfig only")
def test_configurable_plugin_route_configs_reject_invalid_wiring() -> None:
    """Verify native Litestar 3 plugin_configs enforce missing-plugin, CSRF scope, and opt conflict errors."""
    get_v3 = cast("Any", get)
    websocket_v3 = cast("Any", websocket)
    router_v3 = cast("Any", Router)
    config = _compiler_config(names=("a",))

    @get_v3("/open", plugin_configs=[RouteSecurity.public()])
    async def open_route() -> dict[str, str]:
        return {"status": "open"}

    with pytest.raises(ImproperlyConfiguredException, match="no plugin of the class SecurityPlugin"):
        Litestar(route_handlers=[open_route], openapi_config=None)

    @post("/bad-outer-csrf")
    async def bad_outer_csrf() -> None:
        return None

    bad_router = router_v3(
        path="/bad", route_handlers=[bad_outer_csrf], plugin_configs=[RouteSecurity(csrf_required=True)]
    )
    with pytest.raises(ImproperlyConfiguredException, match="individual HTTP route handlers"):
        Litestar(
            route_handlers=[bad_router],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin(config)],
        )

    @get_v3("/conflict", auth=public(), plugin_configs=[RouteSecurity.required("a")])
    async def conflict_route() -> None:
        return None

    with pytest.raises(
        ImproperlyConfiguredException, match="mixes opt and RouteSecurity policy keys on the same layer"
    ):
        Litestar(route_handlers=[conflict_route], openapi_config=None, plugins=[SecurityPlugin(config)])

    @websocket_v3("/ws-csrf", plugin_configs=[RouteSecurity(csrf_required=True)])
    async def ws_csrf(socket: WebSocket) -> None:
        await socket.accept()

    with pytest.raises(ImproperlyConfiguredException, match="supported only on HTTP routes"):
        Litestar(route_handlers=[ws_csrf], openapi_config=None, plugins=[SecurityPlugin(config)])


def test_route_security_compiles_plans_and_headers_across_litestar_versions() -> None:
    """Verify RouteSecurity plan compilation, header overrides, and nonce CSP without Litestar 3 skips."""
    admin = requires_role("admin")
    reader = requires_scope("read")
    nonce_headers = SecurityHeadersConfig(
        static={"X-Route-Header": "applied"},
        csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",)),
    )

    class _GuardedController(Controller):
        path = "/r"
        plugin_configs = (RouteSecurity.required("a", require=(admin,)),)

        @get("/open")
        async def open_route(self) -> dict[str, str]:
            return {"status": "open"}

        @get("/exempt")
        async def exempt_route(self) -> dict[str, str]:
            return {"status": "exempt"}

        @get("/merged")
        async def merged_route(self) -> dict[str, str]:
            return {"status": "merged"}

        @get("/replaced")
        async def replaced_route(self) -> dict[str, str]:
            return {"status": "replaced"}

        @get("/nonce")
        async def nonce_route(self, csp_nonce: csp_nonce) -> dict[str, str]:
            return {"nonce": csp_nonce}

    cast("Any", _GuardedController.open_route).plugin_configs = [RouteSecurity.public()]
    cast("Any", _GuardedController.exempt_route).plugin_configs = [RouteSecurity.exempt()]
    cast("Any", _GuardedController.merged_route).plugin_configs = [RouteSecurity(require=(reader,))]
    cast("Any", _GuardedController.replaced_route).plugin_configs = [
        RouteSecurity(require=(reader,), replace_require=True)
    ]
    cast("Any", _GuardedController.nonce_route).plugin_configs = [RouteSecurity.public(headers=nonce_headers)]

    plugin = SecurityPlugin(_compiler_config(names=("a",)))
    app = Litestar(route_handlers=[_GuardedController], openapi_config=None, plugins=[plugin])

    open_plan = plugin.plan_for(app.route_handler_method_map["/r/open"]["GET"])
    exempt_plan = plugin.plan_for(app.route_handler_method_map["/r/exempt"]["GET"])
    merged_plan = plugin.plan_for(app.route_handler_method_map["/r/merged"]["GET"])
    replaced_plan = plugin.plan_for(app.route_handler_method_map["/r/replaced"]["GET"])
    assert open_plan is not None
    assert open_plan.require == ()
    assert exempt_plan is not None
    assert exempt_plan.require == ()
    assert exempt_plan.bypass_authentication is True
    assert merged_plan is not None
    assert merged_plan.require == (admin, reader)
    assert replaced_plan is not None
    assert replaced_plan.require == (reader,)

    with TestClient(app) as client:
        assert client.get("/r/open").status_code == HTTP_200_OK
        assert client.get("/r/exempt").status_code == HTTP_200_OK
        assert client.get("/r/merged").status_code == 401
        assert client.get("/r/merged", headers={"x-auth-a": "valid"}).status_code == 403
        nonce_response = client.get("/r/nonce")

    assert nonce_response.status_code == HTTP_200_OK
    assert nonce_response.headers["x-route-header"] == "applied"
    assert f"'nonce-{nonce_response.json()['nonce']}'" in nonce_response.headers["content-security-policy"]


def test_route_security_header_disable_and_override_with_app_headers() -> None:
    """Verify RouteSecurity(headers=False) strips app headers and custom headers override them."""
    app_headers = SecurityHeadersConfig(static={"X-App-Security": "on"})
    route_headers = SecurityHeadersConfig(static={"X-Route-Only": "yes"})

    @get("/disabled")
    async def disabled_route() -> dict[str, str]:
        return {"status": "disabled"}

    @get("/override")
    async def override_route() -> dict[str, str]:
        return {"status": "override"}

    cast("Any", disabled_route).plugin_configs = [RouteSecurity.public(headers=False)]
    cast("Any", override_route).plugin_configs = [RouteSecurity.public(headers=route_headers)]
    plugin = SecurityPlugin(replace(_compiler_config(names=("a",)), headers=app_headers))
    app = Litestar(route_handlers=[disabled_route, override_route], openapi_config=None, plugins=[plugin])

    with TestClient(app) as client:
        disabled = client.get("/disabled")
        overridden = client.get("/override")

    assert "x-app-security" not in disabled.headers
    assert "x-app-security" not in overridden.headers
    assert overridden.headers["x-route-only"] == "yes"


def test_route_security_rate_limits_default_store_and_late_route_guard() -> None:
    """Verify compiled rate_limits auto-bind the default store and guard late unbacked routes."""
    limit = RateLimitRule(limit=1, window=timedelta(seconds=60))

    @get("/limited")
    async def limited_route() -> dict[str, str]:
        return {"status": "limited"}

    cast("Any", limited_route).plugin_configs = [RouteSecurity.public(rate_limits=(limit,))]
    default_store_app = Litestar(
        route_handlers=[limited_route], openapi_config=None, plugins=[SecurityPlugin(_compiler_config(names=("a",)))]
    )
    with TestClient(default_store_app) as client:
        assert client.get("/limited").status_code == HTTP_200_OK
        throttled = client.get("/limited")
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1

    class _RateLimitedController(Controller):
        path = "/api"
        plugin_configs = (RouteSecurity.public(rate_limits=(limit,)),)

        @get("/disabled-limit")
        async def disabled_limit_route(self) -> dict[str, str]:
            return {"status": "ok"}

    cast("Any", _RateLimitedController.disabled_limit_route).plugin_configs = [RouteSecurity(rate_limits=False)]
    plugin = SecurityPlugin(_compiler_config(names=("a",)))
    app = Litestar(route_handlers=[_RateLimitedController], openapi_config=None, plugins=[plugin])
    plan = plugin.plan_for(app.route_handler_method_map["/api/disabled-limit"]["GET"])
    assert plan is not None
    assert plan.rate_limits is False

    @get("/unbacked")
    async def unbacked_route() -> dict[str, str]:
        return {"status": "ok"}

    unbacked_plugin = SecurityPlugin(_compiler_config(names=("a",)))
    Litestar(route_handlers=[unbacked_route], openapi_config=None, plugins=[unbacked_plugin])

    @get("/late-limited")
    async def late_limited_route() -> dict[str, str]:
        return {"status": "late"}

    cast("Any", late_limited_route).plugin_configs = [RouteSecurity.public(rate_limits=(limit,))]
    with pytest.raises(ImproperlyConfiguredException, match=r"SecurityConfig\.store"):
        unbacked_plugin.receive_route(HTTPRoute(path="/late-limited", route_handlers=[late_limited_route]))


class _FailingRateLimitStore(BaseSecurityStore):
    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del key, value, expires_in
        msg = "store down"
        raise RuntimeError(msg)

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del key, renew_for
        msg = "store down"
        raise RuntimeError(msg)

    async def delete(self, key: str) -> None:
        del key
        msg = "store down"
        raise RuntimeError(msg)

    async def delete_all(self) -> None:
        msg = "store down"
        raise RuntimeError(msg)

    async def exists(self, key: str) -> bool:
        del key
        msg = "store down"
        raise RuntimeError(msg)

    async def expires_in(self, key: str) -> int | None:
        del key
        msg = "store down"
        raise RuntimeError(msg)

    async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
        del key, window_seconds, cost
        msg = "store down"
        raise RuntimeError(msg)


def test_route_security_rate_limits_enforced_at_runtime() -> None:
    """Verify compiled rate limits return 429 with Retry-After, isolate subjects, and fail closed as 503."""
    ip_rule = RateLimitRule(limit=2, window=timedelta(seconds=60), key_by="ip")
    subject_rule = RateLimitRule(limit=1, window=timedelta(seconds=60), key_by="subject")

    @get("/limited-ip")
    async def limited_ip() -> dict[str, str]:
        return {"ok": "ip"}

    @get("/limited-subject")
    async def limited_subject() -> dict[str, str]:
        return {"ok": "subject"}

    cast("Any", limited_ip).plugin_configs = [RouteSecurity.public(rate_limits=(ip_rule,))]
    cast("Any", limited_subject).plugin_configs = [RouteSecurity.required("a", rate_limits=(subject_rule,))]

    store = MemoryStore()
    slot = _CompilerSlot("slot-a")
    mechanism_a = AuthenticationMechanism(
        authenticator=cast("Any", _CompilerAuthenticator("a", "slot-a")), resolver=cast("Any", _CompilerResolver())
    )
    app = Litestar(
        route_handlers=[limited_ip, limited_subject],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(slots=(slot,), mechanisms=(mechanism_a,), store=store))],
    )
    with TestClient(app) as client:
        assert client.get("/limited-ip").status_code == HTTP_200_OK
        assert client.get("/limited-ip").status_code == HTTP_200_OK
        throttled = client.get("/limited-ip")
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1

        assert client.get("/limited-subject", headers={"x-auth-a": "valid"}).status_code == HTTP_200_OK
        subject_throttled = client.get("/limited-subject", headers={"x-auth-a": "valid"})
        assert subject_throttled.status_code == 429
        assert int(subject_throttled.headers["retry-after"]) >= 1

    class _SubjectSlot:
        name = "slot-sub"

        def extract(self, connection: Any) -> object:
            value = connection.headers.get("x-sub")
            return NoCredentials() if value is None else PresentedCredential(value)

    class _SubjectResolver:
        async def resolve(self, claims: str) -> Principal[object]:
            return Principal(id=claims)

    class _SubjectAuthenticator:
        name = "sub-auth"
        slot = "slot-sub"
        participates_by_default = True

        async def authenticate(self, credential: str, _connection: object) -> Authenticated[str]:
            return Authenticated(
                claims=credential,
                evidence=AuthenticationEvidence(
                    mechanism="sub-auth", slot="slot-sub", authenticated_at=datetime.now(timezone.utc)
                ),
            )

    @get("/isolated")
    async def isolated() -> dict[str, str]:
        return {"ok": "isolated"}

    cast("Any", isolated).plugin_configs = [RouteSecurity.required("sub-auth", rate_limits=(subject_rule,))]
    isolated_store = MemoryStore()
    isolated_app = Litestar(
        route_handlers=[isolated],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(_SubjectSlot(),),
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=cast("Any", _SubjectAuthenticator()), resolver=cast("Any", _SubjectResolver())
                        ),
                    ),
                    store=isolated_store,
                )
            )
        ],
    )
    with TestClient(isolated_app) as client:
        assert client.get("/isolated", headers={"x-sub": "alice"}).status_code == HTTP_200_OK
        assert client.get("/isolated", headers={"x-sub": "alice"}).status_code == 429
        assert client.get("/isolated", headers={"x-sub": "bob"}).status_code == HTTP_200_OK

    failing_app = Litestar(
        route_handlers=[limited_ip],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(store=_FailingRateLimitStore()))],
    )
    with TestClient(failing_app) as client:
        assert client.get("/limited-ip").status_code == HTTP_503_SERVICE_UNAVAILABLE


@pytest.mark.parametrize(
    ("opt", "cfg"),
    [
        ({"exclude_from_auth": False}, RouteSecurity.required("a")),
        ({"csrf_required": True}, RouteSecurity.required("a")),
    ],
    ids=["exclude-false", "csrf-required"],
)
def test_route_security_rejects_same_layer_opt_mixing_and_csrf_scope(
    opt: dict[str, object], cfg: RouteSecurity
) -> None:
    """Verify same-layer opt mixing and outer/non-HTTP csrf_required fail startup."""

    @post("/mix", opt=opt)
    async def mixed() -> None:
        return None

    cast("Any", mixed).plugin_configs = [cfg]
    with pytest.raises(
        ImproperlyConfiguredException, match="mixes opt and RouteSecurity policy keys on the same layer"
    ):
        Litestar(
            route_handlers=[mixed],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
        )

    class _OuterCSRFController(Controller):
        path = "/bad"
        plugin_configs = (RouteSecurity(csrf_required=True),)

        @post("/outer-csrf")
        async def outer_csrf(self) -> None:
            return None

    with pytest.raises(ImproperlyConfiguredException, match="individual HTTP route handlers"):
        Litestar(
            route_handlers=[_OuterCSRFController],
            csrf_config=CSRFConfig(secret=token_hex()),
            openapi_config=None,
            plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
        )

    class _WebSocketCSRFController(Controller):
        path = "/ws"
        plugin_configs = (RouteSecurity(csrf_required=True),)

        @websocket("/ws-csrf")
        async def ws_csrf(self, socket: WebSocket) -> None:
            await socket.accept()

    with pytest.raises(ImproperlyConfiguredException, match="supported only on HTTP routes"):
        Litestar(
            route_handlers=[_WebSocketCSRFController],
            openapi_config=None,
            plugins=[SecurityPlugin(_compiler_config(names=("a",)))],
        )


class _UnifiedServiceJWKS:
    def __init__(self, public_key: bytes) -> None:
        self._public_key = public_key

    async def select_key(self, *_args: object, **_kwargs: object) -> VerificationKey:
        return VerificationKey(key_id="svc-1", algorithm="RS256", key=self._public_key)

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


class _UnifiedOpaqueVerifier:
    def __init__(self, accepted: str) -> None:
        self._accepted = accepted

    async def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims] | InvalidCredentials:
        if token == self._accepted:
            return Authenticated(
                claims=OpaqueTokenClaims(
                    issuer="https://opaque.example",
                    subject="opaque-user",
                    audiences=frozenset({"api"}),
                    client_id="cli",
                    scopes=frozenset({"read"}),
                    expires_at=now + timedelta(minutes=5),
                ),
                evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=now),
            )
        return InvalidCredentials()


class _UnifiedOpaqueResolver:
    async def resolve(self, claims: OpaqueTokenClaims) -> Principal[object]:
        return Principal(id=f"opaque:{claims.subject}")


class _UnifiedOAuthStubProvider:
    name = "stub"

    def build_authorization_url(self, start: object) -> str:
        del start
        return "https://idp.example/authorize"

    async def exchange_code(self, *, code: object, transaction: object, now: datetime | None = None) -> object:
        raise NotImplementedError

    async def resolve_identity(self, tokens: object, *, transaction: object, now: datetime | None = None) -> object:
        raise NotImplementedError

    async def refresh(
        self, refresh_token: object, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> object:
        raise NotImplementedError

    async def revoke(self, token: object, *, token_type_hint: str | None) -> None:
        del token, token_type_hint


def _assert_unified_cycle(
    client: TestClient[Litestar],
    *,
    account_id: str,
    csrf_secret: str,
    password: str,
    service_token: str,
    opaque_token: str,
) -> None:
    csrf_token = generate_csrf_token(csrf_secret)
    client.cookies.set("csrftoken", csrf_token)
    session_login = client.post(
        "/auth/login",
        headers={"x-csrftoken": csrf_token},
        json={"identifier": "person@example.com", "password": password},
    )
    assert session_login.status_code == HTTP_200_OK
    session_me = client.get("/whoami")
    assert session_me.status_code == HTTP_200_OK
    assert session_me.json()["id"] == account_id

    client.cookies.clear()
    token_login = client.post("/auth/token", json={"identifier": "person@example.com", "password": password})
    assert token_login.status_code == HTTP_200_OK
    local_token = token_login.json()["access_token"]
    assert client.get("/whoami", headers={"Authorization": f"Bearer {local_token}"}).json() == {
        "id": account_id,
        "slot": "local",
    }
    assert client.get("/whoami", headers={"Authorization": f"Bearer {service_token}"}).json() == {
        "id": "svc-client",
        "slot": "service-jwt",
    }
    assert client.get("/whoami", headers={"Authorization": f"Bearer {opaque_token}"}).json() == {
        "id": "opaque:opaque-user",
        "slot": "opaque",
    }
    ws_mint = client.get("/mint-ws", headers={"Authorization": f"Bearer {local_token}"})
    assert ws_mint.status_code == HTTP_200_OK
    connect_token = ws_mint.json()["token"]
    with client.websocket_connect(
        f"/ws?connect_token={connect_token}", headers={"origin": "https://testserver.local"}
    ) as socket:
        assert socket.receive_json() == {"id": account_id}


async def test_plugin_unified_full_stack_wiring_across_sequential_lifespans(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    backend = InMemorySecurityBackend()
    local_private, _ = jwt_key_material["EdDSA"]
    service_private, service_public = jwt_key_material["RS256"]
    now = datetime.now(timezone.utc)
    password = "test-local-password"  # noqa: S105
    opaque_token = "opaque.test-token-placeholder"  # noqa: S105
    created = await backend.accounts.create_account(
        RegistrationCommand("person@example.com"),
        verified=True,
        now=now,
        event=SecurityEvent("evt-account", now, "registration", "created"),
    )
    assert created.account is not None
    await backend.credentials.create(
        build_password_credential(created.account.account_id, await Argon2PasswordHasher().hash(password), now),
        event=SecurityEvent("evt-password", now, "password", "created"),
    )

    @get("/whoami", auth=any_of("bearer", "session"))
    async def whoami(request: Request) -> dict[str, str]:
        return {"id": request.user.id, "slot": request.auth.evidence[0].slot}

    @get("/mint-ws", auth=required("bearer"))
    async def mint_ws(
        websocket_connect_tokens: NamedDependency[WebSocketConnectTokenIssuer],
        security_context: NamedDependency[SecurityContext],
        principal: NamedDependency[Principal[object]],
    ) -> dict[str, str]:
        issued = await websocket_connect_tokens.issue(
            "ws_route",
            principal=principal,
            context=security_context,
            origin="https://testserver.local",
            security_epoch=1,
        )
        return {"token": issued.value}

    @websocket("/ws", name="ws_route", auth=required("bearer"))
    async def ws_route(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_json({"id": socket.user.id})
        await socket.close()

    csrf_secret = token_hex()
    _, session_middleware = _native_session_backend("server", max_age=86_400 * 30)
    config = SecurityConfig(
        secret=SecretKeyRing.from_secret(b"k" * 32),
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        refresh_tokens=backend.refresh_tokens,
        local_auth=LocalAuth.hybrid(
            key_ring=LocalKeyRing(
                issuer="https://local.example",
                active_signing_key=SigningKey(key_id="local-1", algorithm="EdDSA", private_key=local_private),
            ),
            token_audience="local-api",  # noqa: S106
        ),
        mfa=MFAConfig(),
        passkeys=PasskeyConfig(rp_id="testserver.local", origins=("https://testserver.local",)),
        websocket=WebSocketSecurityConfig(allowed_origins=frozenset({"https://testserver.local"})),
        oauth=OAuthConfig(
            providers=(
                OAuthProviderRegistration(
                    provider=cast("Any", _UnifiedOAuthStubProvider()),
                    redirect_uri="https://testserver.local/auth/oauth/stub/callback",
                    default_scopes=frozenset({"openid"}),
                ),
            )
        ),
        bearer=(
            ServiceTokenConfig(
                issuer="https://svc.example",
                audiences=frozenset({"svc-api"}),
                allowed_algorithms=frozenset({"RS256"}),
                jwks=cast("Any", _UnifiedServiceJWKS(service_public)),
                jwks_uri="https://svc.example/.well-known/jwks.json",
            ),
            (
                OpaqueTokenSlot(name="opaque", verifier=_UnifiedOpaqueVerifier(opaque_token), prefixes=("opaque.",)),
                _UnifiedOpaqueResolver(),
            ),
        ),
    )
    app = Litestar(
        route_handlers=[whoami, mint_ws, ws_route],
        csrf_config=CSRFConfig(secret=csrf_secret),
        middleware=[session_middleware],
        openapi_config=OpenAPIConfig(title="Unified", version="1.0"),
        plugins=[SecurityPlugin(config)],
    )
    assert "/auth/mfa/totp/enroll" in app.openapi_schema.paths
    assert "/auth/passkeys/authentication/options" in app.openapi_schema.paths
    assert "/auth/oauth/{provider}/login" in app.openapi_schema.paths

    service_jwt = jwt.encode(
        {
            "iss": "https://svc.example",
            "sub": "svc-client",
            "aud": "svc-api",
            "iat": int(now.timestamp()),
            "nbf": int((now - timedelta(seconds=1)).timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "client_id": "svc-app",
            "jti": "svc-jti-1",
            "scope": "read",
        },
        service_private,
        algorithm="RS256",
        headers={"kid": "svc-1", "typ": "at+jwt"},
    )
    service_token = service_jwt.decode() if isinstance(service_jwt, bytes) else service_jwt

    for _cycle in range(2):
        with TestClient(app, base_url="https://testserver.local") as client:
            _assert_unified_cycle(
                client,
                account_id=created.account.account_id,
                csrf_secret=csrf_secret,
                password=password,
                service_token=service_token,
                opaque_token=opaque_token,
            )
