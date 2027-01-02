"""Request-level authentication composition and trust-domain isolation."""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from litestar import Litestar, Request, get
from litestar.openapi.config import OpenAPIConfig
from litestar.status_codes import HTTP_200_OK, HTTP_401_UNAUTHORIZED, HTTP_503_SERVICE_UNAVAILABLE
from litestar.stores.memory import MemoryStore
from litestar.testing import TestClient

from litestar_security import SecurityConfig, SecurityPlugin
from litestar_security._crypto import SecretKeyRing
from litestar_security.accounts import LocalAuth
from litestar_security.authentication import (
    Authenticated,
    InvalidCredentials,
    NoCredentials,
    VerificationUnavailable,
    any_of,
    required,
)
from litestar_security.context import Principal
from litestar_security.providers._http import HTTPOutcome
from litestar_security.providers.api_key import APIKeyClaims, APIKeyConfig
from litestar_security.providers.jwks import CachedJWKSProvider, HttpxJWKSFetcher, JWKSSource
from litestar_security.providers.jwt import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    JWTClaims,
    JWTValidationConfig,
    LocalKeyRing,
    OpaqueTokenClaims,
    OpaqueTokenSlot,
    OpaqueTokenValidationConfig,
    PyJWTVerifier,
    SigningKey,
    VerificationKey,
    compose_bearer_sources,
)
from litestar_security.providers.oauth import (
    CachedOpaqueTokenVerifier,
    GoogleTokenInfoVerifier,
    OAuthClientAuth,
    OAuthConfig,
    OAuthEndpointConfig,
    OAuthIntrospectionVerifier,
    OAuthOperation,
    OAuthProviderClient,
    OAuthProviderRegistration,
    OAuthTransaction,
    OpaqueTokenCachePolicy,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from litestar_security.providers.oauth._provider import OAuth2Provider
from litestar_security.providers.oidc import ServiceTokenConfig
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.collaborators import AsyncRecordingJWTVerifier, build_api_key_store

_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_PROFILES = {"external": ("https://external.example", "external-api"), "local": ("https://local.example", "local-api")}


class _Resolver:
    def __init__(self, participant: str) -> None:
        self.participant = participant
        self.calls: list[str] = []

    async def resolve(self, claims: JWTClaims) -> Principal[object]:
        self.calls.append(claims.subject)
        return Principal(id=f"{self.participant}:{claims.subject}")


@dataclass
class _RecordingVerifier:
    verifier: PyJWTVerifier

    def __post_init__(self) -> None:
        self.config = self.verifier.config
        self.calls: list[str] = []

    async def verify(self, token: str, *, now: datetime) -> Authenticated[JWTClaims] | InvalidCredentials:
        self.calls.append(token)
        return await self.verifier.verify(token, now=now)


@dataclass
class _UnavailableVerifier:
    config: JWTValidationConfig

    def __post_init__(self) -> None:
        self.calls: list[str] = []

    async def verify(self, token: str, *, now: datetime) -> VerificationUnavailable:
        del now
        self.calls.append(token)
        return VerificationUnavailable(code="provider_unavailable", retry_after=2)


class _StaticJWKS:
    def __init__(self, key: VerificationKey) -> None:
        self.key = key

    async def select_key(
        self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
    ) -> VerificationKey:
        del issuer, jwks_uri, kid, algorithm, now
        return self.key

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


def _claims(issuer: str, audience: str, *, subject: str = "user-1") -> dict[str, object]:
    return {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "exp": int((_NOW + timedelta(minutes=5)).timestamp()),
        "iat": int(_NOW.timestamp()),
        "nbf": int((_NOW - timedelta(seconds=1)).timestamp()),
        "client_id": "client-1",
        "jti": "token-1",
        "scope": "read",
    }


def _token(key: bytes, issuer: str, audience: str) -> str:
    encoded = jwt.encode(_claims(issuer, audience), key, algorithm="RS256", headers={"kid": "shared", "typ": "at+jwt"})
    return encoded.decode() if isinstance(encoded, bytes) else encoded


def _app(external_verifier: object, local_verifier: object) -> tuple[Litestar, _Resolver, _Resolver]:
    external_issuer, external_audience = _PROFILES["external"]
    local_issuer, local_audience = _PROFILES["local"]
    external_resolver = _Resolver("external")
    local_resolver = _Resolver("local")
    physical_slot, mechanism = compose_bearer_sources(
        (
            BearerTokenSlot(
                name="external",
                selector=BearerSlotSelector(
                    issuers=frozenset({external_issuer}), audiences=frozenset({external_audience})
                ),
                verifier=external_verifier,  # type: ignore[arg-type]
                resolver=external_resolver,
            ),
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({local_issuer}), audiences=frozenset({local_audience})),
                verifier=local_verifier,  # type: ignore[arg-type]
                resolver=local_resolver,
            ),
        ),
        mechanism_name="bearer",
        clock=lambda: _NOW,
    )

    @get("/", auth=required("bearer"))
    async def handler(request: Request) -> dict[str, object]:
        return {
            "id": request.user.id,
            "mechanism": request.auth.evidence[0].mechanism,
            "slot": request.auth.evidence[0].slot,
        }

    app = Litestar(
        route_handlers=[handler],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(slots=(physical_slot,), mechanisms=(mechanism,)))],
    )
    return app, external_resolver, local_resolver


@pytest.mark.parametrize("participant", ["external", "local"])
def test_request_dispatch_selects_one_trust_slot_and_identity_resolver(
    participant: str, jwt_key_material: Mapping[str, tuple[bytes, bytes]]
) -> None:
    external_signing, external_verification = jwt_key_material["RS256"]
    local_signing, local_verification = jwt_key_material["RS256_ALT"]
    keys = {"external": external_signing, "local": local_signing}
    verifiers = {
        name: _RecordingVerifier(
            PyJWTVerifier(
                config=JWTValidationConfig(
                    issuer=issuer, audiences=frozenset({audience}), algorithms=frozenset({"RS256"})
                ),
                key=external_verification if name == "external" else local_verification,
                require_key_id=True,
            )
        )
        for name, (issuer, audience) in _PROFILES.items()
    }
    app, external_resolver, local_resolver = _app(verifiers["external"], verifiers["local"])
    issuer, audience = _PROFILES[participant]
    token = _token(keys[participant], issuer, audience)

    with TestClient(app) as client:
        response = client.get("/", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == HTTP_200_OK
    assert response.json() == {"id": f"{participant}:user-1", "mechanism": "bearer", "slot": participant}
    assert [len(verifiers["external"].calls), len(verifiers["local"].calls)] == (
        [1, 0] if participant == "external" else [0, 1]
    )
    assert (external_resolver.calls, local_resolver.calls) == (
        (["user-1"], []) if participant == "external" else ([], ["user-1"])
    )


def test_identical_key_ids_remain_isolated_across_request_trust_domains(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    external_signing, external_verification = jwt_key_material["RS256"]
    _, local_verification = jwt_key_material["RS256_ALT"]
    external_issuer, _ = _PROFILES["external"]
    local_issuer, local_audience = _PROFILES["local"]
    external = _RecordingVerifier(
        PyJWTVerifier(
            config=JWTValidationConfig(
                issuer=external_issuer, audiences=frozenset({_PROFILES["external"][1]}), algorithms=frozenset({"RS256"})
            ),
            key=external_verification,
            require_key_id=True,
        )
    )
    local = _RecordingVerifier(
        PyJWTVerifier(
            config=JWTValidationConfig(
                issuer=local_issuer, audiences=frozenset({local_audience}), algorithms=frozenset({"RS256"})
            ),
            key=local_verification,
            require_key_id=True,
        )
    )
    app, _, _ = _app(external, local)
    cross_domain_token = _token(external_signing, local_issuer, local_audience)

    with TestClient(app) as client:
        response = client.get("/", headers={"Authorization": f"Bearer {cross_domain_token}"})

    assert response.status_code == HTTP_401_UNAUTHORIZED
    assert [len(external.calls), len(local.calls)] == [0, 1]


def test_unknown_and_ambiguous_request_routes_perform_zero_verification(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, verification_key = jwt_key_material["RS256"]
    config = JWTValidationConfig(
        issuer="https://issuer.example", audiences=frozenset({"one", "two"}), algorithms=frozenset({"RS256"})
    )
    verifiers = [
        _RecordingVerifier(PyJWTVerifier(config=config, key=verification_key, require_key_id=True)) for _ in range(2)
    ]
    resolver = _Resolver("unused")
    physical_slot, mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="one",
                selector=BearerSlotSelector(issuers=frozenset({config.issuer}), audiences=frozenset({"one", "two"})),
                verifier=verifiers[0],
            ),
            BearerTokenSlot(
                name="two",
                selector=BearerSlotSelector(issuers=frozenset({config.issuer}), audiences=frozenset({"one"})),
                verifier=verifiers[1],
            ),
        ),
    ).build(resolver, clock=lambda: _NOW)

    @get("/", auth=required("bearer"))
    async def handler() -> None:
        return None

    app = Litestar(
        route_handlers=[handler],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(slots=(physical_slot,), mechanisms=(mechanism,)))],
    )
    tokens = (_token(signing_key, "https://unknown.example", "one"), _token(signing_key, config.issuer, "one"))

    with TestClient(app) as client:
        responses = [client.get("/", headers={"Authorization": f"Bearer {token}"}) for token in tokens]

    assert [response.status_code for response in responses] == [HTTP_401_UNAUTHORIZED, HTTP_401_UNAUTHORIZED]
    assert [len(verifier.calls) for verifier in verifiers] == [0, 0]
    assert resolver.calls == []


@pytest.mark.parametrize(
    ("outcome", "expected_status"),
    [
        (InvalidCredentials(code="provider_invalid"), HTTP_401_UNAUTHORIZED),
        (NoCredentials(), HTTP_401_UNAUTHORIZED),
        ("unavailable", HTTP_503_SERVICE_UNAVAILABLE),
    ],
    ids=["invalid", "selected-no-credentials", "unavailable"],
)
def test_selected_terminal_outcomes_survive_framework_mapping(
    outcome: InvalidCredentials | NoCredentials | str,
    expected_status: int,
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, _ = jwt_key_material["RS256"]
    external_issuer, external_audience = _PROFILES["external"]
    config = JWTValidationConfig(
        issuer=external_issuer, audiences=frozenset({external_audience}), algorithms=frozenset({"RS256"})
    )
    external: object = (
        _UnavailableVerifier(config) if outcome == "unavailable" else AsyncRecordingJWTVerifier(outcome, config)
    )
    local = _RecordingVerifier(
        PyJWTVerifier(
            config=JWTValidationConfig(
                issuer=_PROFILES["local"][0],
                audiences=frozenset({_PROFILES["local"][1]}),
                algorithms=frozenset({"RS256"}),
            ),
            key=jwt_key_material["RS256_ALT"][1],
            require_key_id=True,
        )
    )
    app, _, _ = _app(external, local)
    token = _token(signing_key, external_issuer, external_audience)

    with TestClient(app) as client:
        response = client.get("/", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == expected_status
    assert len(external.calls) == 1  # type: ignore[attr-defined]
    assert local.calls == []


class _APIKeyResolver:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def resolve(self, claims: APIKeyClaims) -> Principal[object]:
        self.calls.append(claims.subject_id)
        return Principal(id=f"api-key:{claims.subject_id}")


async def test_api_key_authorization_bearer_coexists_with_composite_bearer_and_projects_openapi(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, verification_key = jwt_key_material["RS256"]
    issuer, audience = _PROFILES["external"]
    jwt_verifier = _RecordingVerifier(
        PyJWTVerifier(
            config=JWTValidationConfig(issuer=issuer, audiences=frozenset({audience}), algorithms=frozenset({"RS256"})),
            key=verification_key,
            require_key_id=True,
        )
    )
    jwt_resolver = _Resolver("bearer")
    bearer_slot, bearer_mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="external",
                selector=BearerSlotSelector(issuers=frozenset({issuer}), audiences=frozenset({audience})),
                verifier=jwt_verifier,
            ),
        ),
    ).build(jwt_resolver, clock=lambda: _NOW)

    api_key_store = build_api_key_store()
    api_key_resolver = _APIKeyResolver()
    api_key_slot, api_key_mechanism, api_key_service = APIKeyConfig(
        store=api_key_store, pepper=b"p" * 32, accept_authorization_bearer=True
    ).build(api_key_resolver, clock=lambda: _NOW)
    issued = await api_key_service.issue(subject_id="machine-1")

    @get("/items", auth=any_of("api-key", "bearer"))
    async def items(request: Request) -> dict[str, object]:
        return {
            "id": request.user.id,
            "mechanism": request.auth.evidence[0].mechanism,
            "slot": request.auth.evidence[0].slot,
        }

    app = Litestar(
        route_handlers=[items],
        openapi_config=OpenAPIConfig(title="API", version="1.0.0"),
        plugins=[
            SecurityPlugin(
                SecurityConfig(slots=(api_key_slot, bearer_slot), mechanisms=(api_key_mechanism, bearer_mechanism))
            )
        ],
    )
    jwt_token = _token(signing_key, issuer, audience)

    with TestClient(app) as client:
        api_key_bearer_response = client.get("/items", headers={"Authorization": f"Bearer {issued.value}"})
        api_key_header_response = client.get("/items", headers={"X-API-Key": issued.value})
        jwt_response = client.get("/items", headers={"Authorization": f"Bearer {jwt_token}"})
        invalid_api_key_response = client.get("/items", headers={"Authorization": f"Bearer lsk_{'A' * 16}_{'B' * 43}"})
        schema = client.get("/schema/openapi.json").json()

    assert api_key_bearer_response.status_code == HTTP_200_OK
    assert api_key_bearer_response.json() == {"id": "api-key:machine-1", "mechanism": "api-key", "slot": "api-key"}
    assert api_key_header_response.status_code == HTTP_200_OK
    assert api_key_header_response.json() == {"id": "api-key:machine-1", "mechanism": "api-key", "slot": "api-key"}
    assert jwt_response.status_code == HTTP_200_OK
    assert jwt_response.json() == {"id": "bearer:user-1", "mechanism": "bearer", "slot": "external"}
    assert invalid_api_key_response.status_code == HTTP_401_UNAUTHORIZED
    assert len(jwt_verifier.calls) == 1
    assert schema["paths"]["/items"]["get"]["security"] == [{"APIKey": []}, {"APIKeyBearer": []}, {"bearer": []}]
    assert "APIKey" in schema["components"]["securitySchemes"]
    assert "APIKeyBearer" in schema["components"]["securitySchemes"]


async def test_api_key_authorization_bearer_coexists_with_service_token_config(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, verification_key = jwt_key_material["RS256"]
    issuer, audience = _PROFILES["external"]
    jwks = _StaticJWKS(VerificationKey(key_id="shared", algorithm="RS256", key=verification_key))
    api_key_store = build_api_key_store()
    api_key_resolver = _APIKeyResolver()
    api_key_config = APIKeyConfig(
        store=api_key_store, identity_resolver=api_key_resolver, pepper=b"p" * 32, accept_authorization_bearer=True
    )
    service_token_config = ServiceTokenConfig(
        issuer=issuer,
        audiences=frozenset({audience}),
        allowed_algorithms=frozenset({"RS256"}),
        jwks=jwks,
        jwks_uri=f"{issuer}/.well-known/jwks.json",
    )

    @get("/workload", auth=any_of("api-key", "bearer"))
    async def workload(request: Request) -> dict[str, object]:
        return {"id": request.user.id, "mechanism": request.auth.evidence[0].mechanism}

    plugin = SecurityPlugin(SecurityConfig(api_key=api_key_config, bearer=service_token_config))
    app = Litestar(route_handlers=[workload], openapi_config=None, plugins=[plugin])
    _, _, api_key_service = api_key_config.build()
    issued = await api_key_service.issue(subject_id="cli-1")
    now = datetime.now(timezone.utc)
    jwt_claims = {
        "iss": issuer,
        "sub": "user-1",
        "aud": audience,
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=1)).timestamp()),
        "client_id": "client-1",
        "jti": "token-1",
        "scope": "read",
    }
    encoded = jwt.encode(jwt_claims, signing_key, algorithm="RS256", headers={"kid": "shared", "typ": "at+jwt"})
    jwt_token = encoded.decode() if isinstance(encoded, bytes) else encoded

    with TestClient(app) as client:
        api_key_response = client.get("/workload", headers={"Authorization": f"Bearer {issued.value}"})
        jwt_response = client.get("/workload", headers={"Authorization": f"Bearer {jwt_token}"})

    assert api_key_response.status_code == HTTP_200_OK
    assert api_key_response.json() == {"id": "api-key:cli-1", "mechanism": "api-key"}
    assert jwt_response.status_code == HTTP_200_OK
    assert jwt_response.json() == {"id": "user-1", "mechanism": "bearer"}


class _OpaqueResolver:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def resolve(self, claims: OpaqueTokenClaims) -> Principal[object]:
        subject = claims.subject or "unknown"
        self.calls.append(subject)
        return Principal(id=f"opaque:{subject}", display_name=claims.email or subject)


async def test_mixed_jwt_google_opaque_and_api_key_bearers_compose_and_close_on_shutdown(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, verification_key = jwt_key_material["RS256"]
    issuer, audience = _PROFILES["external"]
    jwt_verifier = _RecordingVerifier(
        PyJWTVerifier(
            config=JWTValidationConfig(issuer=issuer, audiences=frozenset({audience}), algorithms=frozenset({"RS256"})),
            key=verification_key,
            require_key_id=True,
        )
    )
    google_calls = 0

    async def _resolve_public(_host: str, _port: int) -> Sequence[str]:
        return ("93.184.216.34",)

    def google_handler(request: httpx.Request) -> httpx.Response:
        nonlocal google_calls
        google_calls += 1
        if request.headers.get("authorization") == "Bearer gtok.valid-user":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={
                    "aud": "1234.apps.googleusercontent.com",
                    "azp": "1234.apps.googleusercontent.com",
                    "sub": "google-sub-1",
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email",
                    "exp": str(int((_NOW + timedelta(minutes=30)).timestamp())),
                    "email": "ada@example.com",
                    "email_verified": "true",
                },
                request=request,
            )
        return httpx.Response(
            400, headers={"content-type": "application/json"}, json={"error": "invalid_token"}, request=request
        )

    google_inner = GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=httpx.MockTransport(google_handler),
        resolver=_resolve_public,
    )
    google_cached = CachedOpaqueTokenVerifier(google_inner, policy=OpaqueTokenCachePolicy(ttl=timedelta(seconds=60)))
    jwt_resolver = _Resolver("jwt")
    opaque_resolver = _OpaqueResolver()
    bearer_slot, bearer_mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="external-jwt",
                selector=BearerSlotSelector(issuers=frozenset({issuer}), audiences=frozenset({audience})),
                verifier=jwt_verifier,
            ),
            OpaqueTokenSlot(name="google-opaque", verifier=google_cached, prefixes=("gtok.",)),
        ),
    ).build(jwt_resolver, opaque_resolver=opaque_resolver, clock=lambda: _NOW)

    api_key_store = build_api_key_store()
    api_key_slot, api_key_mechanism, api_key_service = APIKeyConfig(
        store=api_key_store, pepper=b"p" * 32, accept_authorization_bearer=True
    ).build(_APIKeyResolver(), clock=lambda: _NOW)
    issued = await api_key_service.issue(subject_id="machine-9")

    @get("/items", auth=any_of("api-key", "bearer"))
    async def items(request: Request) -> dict[str, object]:
        return {
            "id": request.user.id,
            "mechanism": request.auth.evidence[0].mechanism,
            "slot": request.auth.evidence[0].slot,
        }

    app = Litestar(
        route_handlers=[items],
        openapi_config=OpenAPIConfig(title="API", version="1.0.0"),
        plugins=[
            SecurityPlugin(
                SecurityConfig(slots=(api_key_slot, bearer_slot), mechanisms=(api_key_mechanism, bearer_mechanism))
            )
        ],
    )
    jwt_token = _token(signing_key, issuer, audience)
    unknown_jwt = _token(signing_key, "https://untrusted.example", audience)

    with TestClient(app) as client:
        jwt_resp = client.get("/items", headers={"Authorization": f"Bearer {jwt_token}"})
        opaque_resp_1 = client.get("/items", headers={"Authorization": "Bearer gtok.valid-user"})
        opaque_resp_2 = client.get("/items", headers={"Authorization": "Bearer gtok.valid-user"})
        api_key_resp = client.get("/items", headers={"Authorization": f"Bearer {issued.value}"})
        unknown_jwt_resp = client.get("/items", headers={"Authorization": f"Bearer {unknown_jwt}"})
        bad_opaque_resp = client.get("/items", headers={"Authorization": "Bearer gtok.revoked"})
        schema = client.get("/schema/openapi.json").json()

    assert jwt_resp.status_code == HTTP_200_OK
    assert jwt_resp.json() == {"id": "jwt:user-1", "mechanism": "bearer", "slot": "external-jwt"}
    assert opaque_resp_1.status_code == HTTP_200_OK
    assert opaque_resp_1.json() == {"id": "opaque:google-sub-1", "mechanism": "bearer", "slot": "google-opaque"}
    assert opaque_resp_2.status_code == HTTP_200_OK
    assert api_key_resp.status_code == HTTP_200_OK
    assert api_key_resp.json() == {"id": "api-key:machine-9", "mechanism": "api-key", "slot": "api-key"}
    assert unknown_jwt_resp.status_code == HTTP_401_UNAUTHORIZED
    assert bad_opaque_resp.status_code == HTTP_401_UNAUTHORIZED
    assert google_calls == 2
    assert google_cached.closed is True
    assert google_inner.closed is True
    bearer_scheme = schema["components"]["securitySchemes"]["bearer"]
    assert bearer_scheme["scheme"] == "bearer"
    assert "bearerFormat" not in bearer_scheme


class _RecordingProviderTransport:
    def __init__(self, responses: Mapping[str, tuple[int, dict[str, object]]]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, str]] = []
        self.close_calls = 0

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        data: Mapping[str, str] | None = None,
        json_body: object | None = None,
        sni_hostname: str | None = None,
        maximum_bytes: int,
    ) -> HTTPOutcome:
        del headers, data, json_body, sni_hostname, maximum_bytes
        self.calls.append((method, url))
        status_code, payload = self._responses[url]
        return HTTPOutcome(
            status_code=status_code, body=json.dumps(payload).encode(), headers={"content-type": "application/json"}
        )

    async def aclose(self) -> None:
        self.close_calls += 1


def _oauth_tx(provider: str, digest_byte: bytes, verifier_char: str, expires_at: datetime) -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=digest_byte * 32,
        binding_digest=digest_byte * 32,
        operation=OAuthOperation.LOGIN,
        provider=provider,
        expected_issuer=None,
        redirect_uri=f"https://testserver.local/auth/oauth/{provider}/callback",
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        pkce_verifier=SecretStr(verifier_char * 43),
        expires_at=expires_at,
    )


class _StubOAuth2Provider(OAuth2Provider):
    async def fetch_identity(self, http: OAuthProviderClient, tokens: ProviderTokenSet) -> ProviderIdentity:
        del http, tokens
        return ProviderIdentity(provider=self.name, issuer=None, subject="sub-1", email=None, email_verified=False)


def _oauth_endpoint(name: str, host: str, token_url: str) -> OAuthEndpointConfig:
    return OAuthEndpointConfig(
        name=name,
        client_id=f"client-{name}",
        client_secret=SecretStr(f"secret-{name}"),
        client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
        authorization_endpoint=f"https://{host}/oauth/{name}/authorize",
        token_endpoint=token_url,
        revocation_endpoint=None,
        allowed_scopes=frozenset({"openid"}),
        required_scopes=frozenset({"openid"}),
    )


def _service_jwt_token(signing_private: bytes, now: datetime) -> str:
    encoded = jwt.encode(
        {
            "iss": "https://svc.example",
            "sub": "svc-client",
            "aud": "svc-api",
            "iat": int(now.timestamp()),
            "nbf": int((now - timedelta(seconds=1)).timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "client_id": "svc-app",
            "jti": "svc-jti-http-client",
            "scope": "read",
        },
        signing_private,
        algorithm="RS256",
        headers={"kid": "svc-k1", "typ": "at+jwt"},
    )
    return encoded.decode() if isinstance(encoded, bytes) else encoded


async def test_security_config_http_client_propagates_without_overriding_explicit_transport(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    """Verify SecurityConfig.http_client propagates to OAuth, JWKS, and opaque verifiers once."""
    signing_private, signing_public = jwt_key_material["RS256"]
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(load_pem_public_key(signing_public)))
    jwk["kid"] = "svc-k1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    now = datetime.now(timezone.utc)
    backend = InMemorySecurityBackend()

    jwks_url = "https://93.184.216.34/jwks.json"
    token_url_default = "https://93.184.216.34/oauth/default/token"  # noqa: S105
    token_url_explicit = "https://93.184.216.35/oauth/explicit/token"  # noqa: S105
    tokeninfo_url = "https://93.184.216.34/oauth2/tokeninfo"
    introspect_url = "https://93.184.216.34/oauth2/introspect"

    recording_transport = _RecordingProviderTransport({
        jwks_url: (200, {"keys": [jwk]}),
        token_url_default: (
            200,
            {"access_token": "test-token-placeholder", "token_type": "Bearer", "expires_in": 3600, "scope": "openid"},
        ),
        tokeninfo_url: (
            200,
            {
                "aud": "client-1",
                "sub": "google-sub-9",
                "exp": str(int((now + timedelta(minutes=5)).timestamp())),
                "scope": "openid",
            },
        ),
        introspect_url: (
            200,
            {
                "active": True,
                "iss": "https://idp.example",
                "aud": "api",
                "sub": "intro-sub",
                "exp": int((now + timedelta(minutes=5)).timestamp()),
                "scope": "read",
            },
        ),
    })
    dedicated_transport = _RecordingProviderTransport({
        token_url_explicit: (
            200,
            {"access_token": "test-token-placeholder", "token_type": "Bearer", "expires_in": 3600, "scope": "openid"},
        )
    })

    oauth_default = _StubOAuth2Provider(_oauth_endpoint("default-oauth", "93.184.216.34", token_url_default))
    oauth_explicit = _StubOAuth2Provider(
        _oauth_endpoint("explicit-oauth", "93.184.216.35", token_url_explicit), transport=dedicated_transport
    )

    jwks_fetcher = HttpxJWKSFetcher(allow_private_hosts=True)
    jwks_provider = CachedJWKSProvider(
        entries=(JWKSSource(issuer="https://svc.example", jwks_uri=jwks_url, algorithms=frozenset({"RS256"})),),
        fetcher=jwks_fetcher,
        fetcher_owned=True,
    )
    google_verifier = GoogleTokenInfoVerifier(
        audiences="client-1", tokeninfo_endpoint=tokeninfo_url, allow_private_hosts=True
    )
    introspection_verifier = OAuthIntrospectionVerifier(
        OpaqueTokenValidationConfig(issuer="https://idp.example", audiences=frozenset({"api"})),
        introspection_endpoint=introspect_url,
        client_id="rs",
        client_secret=SecretStr("rs-secret"),
        allow_private_hosts=True,
    )

    @get("/items", auth=required("bearer"))
    async def items(request: Request) -> dict[str, str]:
        return {"id": request.user.id}

    config = SecurityConfig(
        http_client=recording_transport,
        secret=SecretKeyRing.from_secret(b"s" * 32),
        store=MemoryStore(),
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        refresh_tokens=backend.refresh_tokens,
        local_auth=LocalAuth.tokens(
            key_ring=LocalKeyRing(
                issuer="https://local.example",
                active_signing_key=SigningKey(key_id="local-1", algorithm="RS256", private_key=signing_private),
            ),
            token_audience="local-api",  # noqa: S106
        ),
        oauth=OAuthConfig(
            providers=(
                OAuthProviderRegistration(
                    provider=cast("Any", oauth_default),
                    redirect_uri="https://testserver.local/auth/oauth/default-oauth/callback",
                    default_scopes=frozenset({"openid"}),
                ),
                OAuthProviderRegistration(
                    provider=cast("Any", oauth_explicit),
                    redirect_uri="https://testserver.local/auth/oauth/explicit-oauth/callback",
                    default_scopes=frozenset({"openid"}),
                ),
            )
        ),
        bearer=(
            ServiceTokenConfig(
                issuer="https://svc.example",
                audiences=frozenset({"svc-api"}),
                allowed_algorithms=frozenset({"RS256"}),
                jwks=jwks_provider,
                jwks_uri=jwks_url,
            ),
            OpaqueTokenSlot(name="google-opaque", verifier=google_verifier, prefixes=("gtok.",)),
            OpaqueTokenSlot(name="intro-opaque", verifier=introspection_verifier, prefixes=("itok.",)),
        ),
    )
    app = Litestar(route_handlers=[items], openapi_config=None, plugins=[SecurityPlugin(config)])

    service_token = _service_jwt_token(signing_private, now)
    with TestClient(app) as client:
        svc_resp = client.get("/items", headers={"Authorization": f"Bearer {service_token}"})
        gtok_resp = client.get("/items", headers={"Authorization": "Bearer gtok.test-token-placeholder"})
        itok_resp = client.get("/items", headers={"Authorization": "Bearer itok.test-token-placeholder"})
        assert svc_resp.status_code == HTTP_200_OK
        assert gtok_resp.status_code == HTTP_200_OK
        assert itok_resp.status_code == HTTP_200_OK

    default_tx = _oauth_tx("default-oauth", b"a", "v", now + timedelta(minutes=5))
    explicit_tx = _oauth_tx("explicit-oauth", b"c", "w", now + timedelta(minutes=5))
    assert recording_transport.close_calls == 1
    assert dedicated_transport.close_calls == 1
    assert oauth_default.oauth.closed is True
    assert oauth_explicit.oauth.closed is True

    await oauth_default.oauth.aopen()
    await oauth_explicit.oauth.aopen()
    await oauth_default.exchange_code(code=SecretStr("code-1"), transaction=default_tx, now=now)
    await oauth_explicit.exchange_code(code=SecretStr("code-2"), transaction=explicit_tx, now=now)

    recorded_urls = [url for _method, url in recording_transport.calls]
    assert jwks_url in recorded_urls
    assert tokeninfo_url in recorded_urls
    assert introspect_url in recorded_urls
    assert token_url_default in recorded_urls
    assert token_url_explicit not in recorded_urls
    assert dedicated_transport.calls == [("POST", token_url_explicit)]
    assert recording_transport.close_calls == 1
