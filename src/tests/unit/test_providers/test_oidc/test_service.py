"""Unit tests for external service JWT and Keycloak/RPT claim profiles."""

import base64
import json
from collections.abc import Callable
from dataclasses import fields
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import cast

import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.context import Principal, ResourcePermission
from litestar_security.providers.iap import _iap as iap_module
from litestar_security.providers.jwks import _verification as jwks_verification
from litestar_security.providers.jwt import JWTClaims, VerificationKey, compose_bearer_sources
from litestar_security.providers.oidc import KeycloakClaims, ServiceTokenConfig, map_keycloak_claims
from litestar_security.providers.oidc import _service as service_module
from litestar_security.workers import WorkerLimits

_NOW = datetime(2026, 7, 28, 20, tzinfo=timezone.utc)
_ISSUER = "https://id.example.com"
_AUDIENCE = "service-api"
_JWKS_URI = "https://id.example.com/jwks"


class _JWKS:
    def __init__(self, key: VerificationKey) -> None:
        self.outcome: object = key
        self.expected_algorithm = key.algorithm
        self.calls = 0

    async def select_key(self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime) -> object:
        assert (issuer, jwks_uri, kid, algorithm, now) == (
            _ISSUER,
            _JWKS_URI,
            "service-key",
            self.expected_algorithm,
            _NOW,
        )
        self.calls += 1
        return self.outcome

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


@pytest.fixture(scope="module")
def service_key_material() -> tuple[bytes, VerificationKey]:
    private = ec.generate_private_key(ec.SECP256R1())
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, VerificationKey(key_id="service-key", algorithm="ES256", key=public_pem)


def _service_claims(**overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": _ISSUER,
        "sub": "service-1",
        "aud": _AUDIENCE,
        "iat": int(_NOW.timestamp()),
        "exp": int((_NOW + timedelta(minutes=5)).timestamp()),
        "client_id": "report-worker",
        "jti": "service-token-1",
        "scope": "reports:read reports:write",
        "acr": "urn:service",
        "amr": ["private_key_jwt"],
    }
    claims.update(overrides)
    return claims


def _service_token(private: bytes, **overrides: object) -> str:
    return jwt.encode(
        _service_claims(**overrides), private, algorithm="ES256", headers={"kid": "service-key", "typ": "at+jwt"}
    )


def _service_runtime(key: VerificationKey) -> tuple[object, object, _JWKS]:
    jwks = _JWKS(key)
    slot, mechanism = ServiceTokenConfig(
        issuer=_ISSUER,
        audiences=frozenset({_AUDIENCE}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
    ).build(clock=lambda: _NOW)
    return slot, mechanism, jwks


async def test_service_jwt_builds_userless_principal_and_scope_restrictions(
    service_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = service_key_material
    slot, mechanism, jwks = _service_runtime(key)

    outcome = await mechanism.authenticator.authenticate(
        _service_token(private, aud=[_AUDIENCE, "secondary"]), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, Authenticated)
    assert outcome.restrictions.scopes == frozenset({"reports:read", "reports:write"})
    assert outcome.evidence.traits == frozenset({"service"})
    assert outcome.evidence.acr == "urn:service"
    assert outcome.evidence.amr == ("private_key_jwt",)
    principal = await mechanism.resolver.resolve(outcome.claims)
    assert principal == Principal(id="service-1", display_name="report-worker", user=None)
    assert principal.user is None
    assert slot.name == "authorization.bearer"
    assert mechanism.scheme_name == "service-jwt"
    assert mechanism.security_scheme is not None
    assert mechanism.security_scheme.bearer_format == "JWT"
    assert jwks.calls == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://wrong.example.com"},
        {"aud": "wrong"},
        {"exp": int((_NOW - timedelta(minutes=1)).timestamp())},
        {"iat": int((_NOW + timedelta(minutes=1)).timestamp())},
        {"sub": None},
        {"acr": []},
        {"amr": "wrong"},
    ],
)
async def test_service_jwt_rejects_invalid_trust_and_evidence_claims(
    service_key_material: tuple[bytes, VerificationKey], overrides: dict[str, object]
) -> None:
    private, key = service_key_material
    _, mechanism, _ = _service_runtime(key)

    outcome = await mechanism.authenticator.authenticate(
        _service_token(private, **overrides), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize("provider_outcome", [InvalidCredentials(), VerificationUnavailable()])
async def test_service_jwt_preserves_unknown_key_and_outage(
    service_key_material: tuple[bytes, VerificationKey], provider_outcome: object
) -> None:
    private, key = service_key_material
    _, mechanism, jwks = _service_runtime(key)
    jwks.outcome = provider_outcome

    outcome = await mechanism.authenticator.authenticate(
        _service_token(private), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert outcome == provider_outcome


async def test_service_jwt_accepts_rotated_jwks_key(service_key_material: tuple[bytes, VerificationKey]) -> None:
    _, first_key = service_key_material
    _, mechanism, jwks = _service_runtime(first_key)
    rotated_private = ec.generate_private_key(ec.SECP256R1())
    rotated_public = rotated_private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    jwks.outcome = VerificationKey(key_id="service-key", algorithm="ES256", key=rotated_public)

    outcome = await mechanism.authenticator.authenticate(
        jwt.encode(
            _service_claims(), rotated_private, algorithm="ES256", headers={"kid": "service-key", "typ": "at+jwt"}
        ),
        type("Connection", (), {"scope": {"headers": []}})(),
    )

    assert isinstance(outcome, Authenticated)


async def test_service_jwt_multi_algorithm_config_uses_only_the_verified_header_algorithm() -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    jwks = _JWKS(VerificationKey(key_id="service-key", algorithm="RS256", key=public_pem))
    _, mechanism = ServiceTokenConfig(
        issuer=_ISSUER,
        audiences=frozenset({_AUDIENCE}),
        allowed_algorithms=frozenset({"ES256", "RS256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
    ).build(clock=lambda: _NOW)
    token = jwt.encode(_service_claims(), private, algorithm="RS256", headers={"kid": "service-key", "typ": "at+jwt"})

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, Authenticated)


@pytest.mark.parametrize(
    ("case", "expected_type", "expected_parses"),
    [
        ("valid", Authenticated, 1),
        ("expired", InvalidCredentials, 1),
        ("wrong-alg", InvalidCredentials, 1),
        ("unknown-kid", InvalidCredentials, 1),
        ("unavailable", VerificationUnavailable, 1),
        ("worker-error", VerificationUnavailable, 1),
    ],
)
async def test_service_jwt_verifies_in_one_parse_with_shared_worker_limiter(
    service_key_material: tuple[bytes, VerificationKey],
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    expected_type: type[object],
    expected_parses: int,
) -> None:
    private, key = service_key_material
    jwks = _JWKS(key)
    config = ServiceTokenConfig(
        issuer=_ISSUER,
        audiences=frozenset({_AUDIENCE}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
        worker_limits=WorkerLimits(crypto_tokens=1),
    )
    _, mechanism = config.build(clock=lambda: _NOW)
    parse_calls = 0
    limiters: list[object] = []
    real_parse = jwks_verification.parse_unverified_jwt_route
    real_run = jwks_verification.run_worker_operation

    def counting_parse(token: str, *, maximum_token_bytes: int = 16_384) -> object:
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(token, maximum_token_bytes=maximum_token_bytes)

    async def recording_run(operation: Callable[[], object], **kwargs: object) -> object:
        limiters.append(kwargs["limiter"])
        if case == "worker-error":
            raise RuntimeError
        return await real_run(operation, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(jwks_verification, "parse_unverified_jwt_route", counting_parse)
    monkeypatch.setattr(jwks_verification, "run_worker_operation", recording_run)
    token = _service_token(private)
    if case == "expired":
        token = _service_token(private, exp=int((_NOW - timedelta(minutes=1)).timestamp()))
    elif case == "wrong-alg":
        token = jwt.encode(
            _service_claims(), b"h" * 32, algorithm="HS256", headers={"kid": "service-key", "typ": "at+jwt"}
        )
    elif case == "unknown-kid":
        jwks.outcome = InvalidCredentials()
    elif case == "unavailable":
        jwks.outcome = VerificationUnavailable()

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, expected_type)
    assert parse_calls == expected_parses
    if case in {"valid", "worker-error"}:
        assert limiters == [config.worker_limits.crypto_limiter]
    else:
        assert limiters == []


def test_jwks_verifiers_drop_dynamic_verifier_cache(service_key_material: tuple[bytes, VerificationKey]) -> None:
    for cls in (
        jwks_verification.JWKSJWTVerifier,
        service_module._ServiceJWTVerifier,  # noqa: SLF001
        iap_module._GoogleIAPAuthenticator,  # noqa: SLF001
    ):
        assert "_verifiers" not in {item.name for item in fields(cls)}
    for module in (jwks_verification, service_module, iap_module):
        assert "DynamicVerifierCache" not in vars(module)
        assert "PyJWTVerifier" not in vars(module)
    assert "verify_jwks_jws" not in jwks_verification.__all__
    assert "verify_jwks_jwt" not in jwks_verification.__all__
    assert isinstance(service_key_material[1], VerificationKey)


def _jws_fixture_token(private: bytes, case: str) -> str:
    if case == "malformed":
        return "not-a-jwt"
    if case == "none-alg":
        return "eyJhbGciOiJub25lIiwia2lkIjoic2VydmljZS1rZXkifQ.eyJzdWIiOiJzMSJ9.c2ln"
    payload = {"sub": "s1", "events": "{}"}
    if case in {"valid-missing-typ", "missing-typ-rejected"}:
        header_b64 = base64.urlsafe_b64encode(
            json.dumps({"alg": "ES256", "kid": "service-key"}, separators=(",", ":")).encode()
        ).rstrip(b"=")
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=")
        signing_input = header_b64 + b"." + payload_b64
        loaded = cast("ec.EllipticCurvePrivateKey", serialization.load_pem_private_key(private, password=None))
        r_val, s_val = decode_dss_signature(loaded.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        sig_b64 = base64.urlsafe_b64encode(r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")).rstrip(b"=")
        return (signing_input + b"." + sig_b64).decode("ascii")
    headers: dict[str, object] = {"kid": "service-key", "typ": "JWT"}
    if case == "wrong-typ":
        headers["typ"] = "other"
    elif case == "forbidden-header":
        headers["jwk"] = {"kty": "EC"}
    elif case == "missing-kid":
        headers.pop("kid")
    signing_key: bytes = private
    algorithm = "ES256"
    if case == "wrong-alg":
        signing_key = b"h" * 32
        algorithm = "HS256"
    elif case == "bad-signature":
        signing_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    return jwt.encode(payload, signing_key, algorithm=algorithm, headers=headers)


@pytest.mark.parametrize(
    ("case", "allow_missing_token_type", "expected_outcome"),
    [
        ("valid-typed", False, "payload"),
        ("valid-missing-typ", True, "payload"),
        ("missing-typ-rejected", False, InvalidCredentials),
        ("wrong-typ", True, InvalidCredentials),
        ("wrong-alg", True, InvalidCredentials),
        ("none-alg", True, InvalidCredentials),
        ("malformed", True, InvalidCredentials),
        ("forbidden-header", True, InvalidCredentials),
        ("missing-kid", True, InvalidCredentials),
        ("naive-now", True, InvalidCredentials),
        ("bad-provider", True, VerificationUnavailable),
        ("bad-signature", True, InvalidCredentials),
        ("worker-error", True, VerificationUnavailable),
    ],
)
async def test_verify_jwks_jws_validates_headers_keys_and_signatures(
    service_key_material: tuple[bytes, VerificationKey],
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    allow_missing_token_type: bool,  # noqa: FBT001
    expected_outcome: object,
) -> None:
    private, key = service_key_material
    jwks = _JWKS(key)
    now = datetime(2026, 7, 28, 20) if case == "naive-now" else _NOW  # noqa: DTZ001
    if case == "bad-provider":
        jwks.outcome = object()
    token = _jws_fixture_token(private, case)
    if case == "worker-error":

        async def boom(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError

        monkeypatch.setattr(jwks_verification, "run_worker_operation", boom)

    result = await jwks_verification.verify_jwks_jws(
        token,
        issuer=_ISSUER,
        jwks=jwks,
        jwks_uri=_JWKS_URI,
        algorithms=frozenset({"ES256"}),
        token_types=frozenset({"jwt"}),
        allow_missing_token_type=allow_missing_token_type,
        worker_limits=WorkerLimits(crypto_tokens=1),
        now=now,
    )

    if expected_outcome == "payload":
        assert isinstance(result, tuple)
        assert result[0] == "ES256"
        assert result[1] == {"sub": "s1", "events": "{}"}
    else:
        assert isinstance(result, cast("type[object]", expected_outcome))


@pytest.mark.parametrize("state", ["malformed", "wrong-algorithm", "missing-kid", "bad-provider", "bad-signature"])
async def test_service_jwt_rejects_malformed_routing_and_provider_boundaries(
    service_key_material: tuple[bytes, VerificationKey], state: str
) -> None:
    private, key = service_key_material
    _, mechanism, jwks = _service_runtime(key)
    token = _service_token(private)
    if state == "malformed":
        token = "not-a-jwt"  # noqa: S105
    elif state == "wrong-algorithm":
        token = jwt.encode(
            _service_claims(), b"h" * 32, algorithm="HS256", headers={"kid": "service-key", "typ": "at+jwt"}
        )
    elif state == "missing-kid":
        token = jwt.encode(_service_claims(), private, algorithm="ES256", headers={"typ": "at+jwt"})
    elif state == "bad-provider":
        jwks.outcome = object()
    else:
        other = ec.generate_private_key(ec.SECP256R1())
        token = jwt.encode(_service_claims(), other, algorithm="ES256", headers={"kid": "service-key", "typ": "at+jwt"})

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, VerificationUnavailable if state == "bad-provider" else InvalidCredentials)


async def test_service_jwt_supports_custom_actor_and_sequence_scopes(
    service_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = service_key_material
    jwks = _JWKS(key)
    _, mechanism = ServiceTokenConfig(
        issuer=_ISSUER,
        audiences=frozenset({_AUDIENCE}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
        scopes_claim="permissions",
        actor_id_claim="actor",
    ).build(clock=lambda: _NOW)
    token = jwt.encode(
        _service_claims(actor="actor-1", permissions=["read", "write"], acr=None, amr=None),
        private,
        algorithm="ES256",
        headers={"kid": "service-key", "typ": "at+jwt"},
    )

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, Authenticated)
    assert outcome.restrictions.scopes == frozenset({"read", "write"})
    assert outcome.evidence.acr is None
    assert outcome.evidence.amr == ()
    assert await mechanism.resolver.resolve(outcome.claims) == Principal(
        id="actor-1", display_name="report-worker", user=None
    )


@pytest.mark.parametrize(
    ("claim", "value"), [("permissions", None), ("permissions", [""]), ("actor", 1), ("amr", [""])]
)
async def test_service_jwt_rejects_invalid_custom_claim_shapes(
    service_key_material: tuple[bytes, VerificationKey], claim: str, value: object
) -> None:
    private, key = service_key_material
    jwks = _JWKS(key)
    _, mechanism = ServiceTokenConfig(
        issuer=_ISSUER,
        audiences=frozenset({_AUDIENCE}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
        scopes_claim="permissions",
        actor_id_claim="actor",
    ).build(clock=lambda: _NOW)
    claims = _service_claims(actor="actor-1", permissions=["read"])
    claims[claim] = value
    token = jwt.encode(claims, private, algorithm="ES256", headers={"kid": "service-key", "typ": "at+jwt"})

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())
    if claim == "actor" and isinstance(outcome, Authenticated):
        outcome = await mechanism.resolver.resolve(outcome.claims)

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize(
    "overrides",
    [
        {"jwks_uri": "http://insecure.example.com"},
        {"scopes_claim": "bad-name"},
        {"actor_id_claim": ""},
        {"jwks": object()},
        {"worker_limits": object()},
        {"name": ""},
        {"name": " bad-name"},
        {"name": 123},
    ],
)
def test_service_token_config_rejects_invalid_boundaries(
    service_key_material: tuple[bytes, VerificationKey], overrides: dict[str, object]
) -> None:
    values: dict[str, object] = {
        "issuer": _ISSUER,
        "audiences": frozenset({_AUDIENCE}),
        "allowed_algorithms": frozenset({"ES256"}),
        "jwks": _JWKS(service_key_material[1]),
        "jwks_uri": _JWKS_URI,
    }
    values.update(overrides)

    with pytest.raises(ImproperlyConfiguredException):
        ServiceTokenConfig(**values)  # type: ignore[arg-type]


async def test_service_token_config_supports_custom_names_and_side_by_side_composition(
    service_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = service_key_material
    jwks = _JWKS(key)
    billing = ServiceTokenConfig(
        name="billing-svc",
        issuer=_ISSUER,
        audiences=frozenset({"billing-api"}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
    )
    reporting = ServiceTokenConfig(
        name="reporting-svc",
        issuer=_ISSUER,
        audiences=frozenset({"reporting-api"}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=jwks,
        jwks_uri=_JWKS_URI,
    )

    billing_slot, billing_resolver = billing.build_slot_and_resolver()
    reporting_slot, _ = reporting.build_slot_and_resolver()
    assert billing_slot.name == "billing-svc"
    assert reporting_slot.name == "reporting-svc"
    assert callable(billing_resolver.resolve)

    _, built_mechanism = billing.build(clock=lambda: _NOW)
    assert built_mechanism.scheme_name == "billing-svc"

    _, composite = compose_bearer_sources((billing, reporting), clock=lambda: _NOW)
    billing_token = _service_token(private, aud="billing-api", sub="billing-worker")
    reporting_token = _service_token(private, aud="reporting-api", sub="reporting-worker")

    billing_outcome = await composite.authenticator.authenticate(
        billing_token, type("Connection", (), {"scope": {"headers": []}})()
    )
    reporting_outcome = await composite.authenticator.authenticate(
        reporting_token, type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(billing_outcome, Authenticated)
    assert billing_outcome.claims.bearer_slot == "billing-svc"
    assert await composite.resolver.resolve(billing_outcome.claims) == Principal(
        id="billing-worker", display_name="report-worker", user=None
    )
    assert isinstance(reporting_outcome, Authenticated)
    assert reporting_outcome.claims.bearer_slot == "reporting-svc"
    assert await composite.resolver.resolve(reporting_outcome.claims) == Principal(
        id="reporting-worker", display_name="report-worker", user=None
    )


def _verified(raw: dict[str, object]) -> JWTClaims:
    return JWTClaims(
        issuer="https://id.example.com",
        subject="service-1",
        audiences=frozenset({"api"}),
        expires_at=_NOW + timedelta(minutes=5),
        issued_at=_NOW,
        not_before=None,
        token_id="token-1",  # noqa: S106
        client_id="client-1",
        scopes=frozenset(),
        raw=raw,  # type: ignore[arg-type]
    )


def test_keycloak_maps_roles_scopes_and_issued_rpt_without_io() -> None:
    claims = map_keycloak_claims(
        _verified({
            "realm_access": {"roles": ["admin", "reader"]},
            "resource_access": {"billing": {"roles": ["reader"]}, "reports": {"roles": ["reader", "writer"]}},
            "scope": "openid reports:read",
            "authorization": {
                "permissions": [
                    {"rsid": "resource-1", "rsname": "ignored", "scopes": ["read", "write"]},
                    {"rsname": "named-resource", "scopes": ["view"]},
                ]
            },
        })
    )

    assert claims == KeycloakClaims(
        realm_roles=frozenset({"admin", "reader"}),
        client_roles=MappingProxyType({"billing": frozenset({"reader"}), "reports": frozenset({"reader", "writer"})}),
        scopes=frozenset({"openid", "reports:read"}),
        permissions=frozenset({
            ResourcePermission(resource="resource-1", scopes=frozenset({"read", "write"})),
            ResourcePermission(resource="named-resource", scopes=frozenset({"view"})),
        }),
    )


def test_keycloak_maps_scp_and_ordinary_access_token_defaults() -> None:
    with_scp = map_keycloak_claims(_verified({"scp": ["profile", "email"]}))
    ordinary = map_keycloak_claims(_verified({}))

    assert isinstance(with_scp, KeycloakClaims)
    assert with_scp.scopes == frozenset({"profile", "email"})
    assert ordinary == KeycloakClaims()


@pytest.mark.parametrize(
    "raw",
    [
        {"realm_access": []},
        {"realm_access": {"roles": "admin"}},
        {"resource_access": []},
        {"resource_access": {"client": []}},
        {"resource_access": {"client": {"roles": "reader"}}},
        {"scope": ["wrong"]},
        {"scp": "wrong"},
        {"authorization": []},
        {"authorization": {"permissions": "wrong"}},
        {"authorization": {"permissions": ["wrong"]}},
        {"authorization": {"permissions": [{}]}},
        {"authorization": {"permissions": [{"rsid": "id", "scopes": "read"}]}},
        {"authorization": {"permissions": [{"rsid": "id", "scopes": [""]}]}},
    ],
)
def test_keycloak_rejects_malformed_nested_claims(raw: dict[str, object]) -> None:
    assert isinstance(map_keycloak_claims(_verified(raw)), InvalidCredentials)
