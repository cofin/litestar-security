"""Unit tests for authoritative Google IAP assertion authentication."""

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.authentication import (
    Authenticated,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
)
from litestar_security.context import Principal
from litestar_security.providers.iap import (
    GoogleIAPClaims,
    GoogleIAPConfig,
    GoogleIAPExternalIdentity,
    GoogleIAPRequestAudience,
    GoogleIAPWorkforceIdentity,
)
from litestar_security.providers.jwks import _verification as jwks_verification
from litestar_security.providers.jwt import VerificationKey
from litestar_security.workers import WorkerLimits

_NOW = datetime(2026, 7, 28, 20, tzinfo=timezone.utc)
_ISSUER = "https://cloud.google.com/iap"
_AUDIENCE = "/projects/123/global/backendServices/456"
_JWKS_URI = "https://www.gstatic.com/iap/verify/public_key-jwk"


class _JWKS:
    def __init__(self, key: VerificationKey) -> None:
        self.key = key
        self.outcome: object = key
        self.calls: list[tuple[str, str, str, str, datetime]] = []

    async def select_key(self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime) -> object:
        self.calls.append((issuer, jwks_uri, kid, algorithm, now))
        return self.outcome

    async def warmup(self, *, now: datetime) -> None:
        del now

    async def aclose(self) -> None:
        return None


class _Resolver:
    def __init__(self) -> None:
        self.claims: list[GoogleIAPClaims] = []

    async def resolve(self, claims: GoogleIAPClaims) -> Principal[str]:
        self.claims.append(claims)
        return Principal(id=claims.subject, display_name=claims.email, user=claims.subject)


@pytest.fixture(scope="module")
def iap_key_material() -> tuple[bytes, VerificationKey]:
    private = ec.generate_private_key(ec.SECP256R1())
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, VerificationKey(key_id="iap-key", algorithm="ES256", key=public_pem)


def _claims(**overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": _ISSUER,
        "sub": "accounts.google.com:subject-1",
        "aud": _AUDIENCE,
        "iat": int(_NOW.timestamp()),
        "exp": int((_NOW + timedelta(minutes=10)).timestamp()),
        "email": "person@example.com",
        "azp": "iap-client",
    }
    claims.update(overrides)
    return claims


def _token(private_key: bytes, *, claims: Mapping[str, object] | None = None, algorithm: str = "ES256") -> str:
    return jwt.encode(
        dict(_claims() if claims is None else claims),
        private_key,
        algorithm=algorithm,
        headers={"kid": "iap-key", "typ": "JWT"},
    )


def _runtime(key: VerificationKey) -> tuple[object, object, _JWKS, _Resolver]:
    jwks = _JWKS(key)
    resolver = _Resolver()
    slot, mechanism = GoogleIAPConfig(audience=_AUDIENCE, identity_resolver=resolver, jwks=jwks).build(
        clock=lambda: _NOW
    )
    return slot, mechanism, jwks, resolver


def test_iap_slot_ignores_unsigned_identity_headers_and_rejects_duplicates(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    slot, _, _, _ = _runtime(iap_key_material[1])

    absent = slot.extract(
        type("Connection", (), {"scope": {"headers": [(b"x-goog-authenticated-user-email", b"person@example.com")]}})()
    )
    duplicate = slot.extract(
        type(
            "Connection",
            (),
            {"scope": {"headers": [(b"x-goog-iap-jwt-assertion", b"one"), (b"X-Goog-IAP-JWT-Assertion", b"two")]}},
        )()
    )

    assert isinstance(absent, NoCredentials)
    assert isinstance(duplicate, InvalidCredentials)


@pytest.mark.parametrize(
    ("value", "outcome"), [(b"signed", PresentedCredential), (b"\xff", InvalidCredentials), (b"", InvalidCredentials)]
)
def test_iap_slot_parses_only_one_ascii_assertion(
    iap_key_material: tuple[bytes, VerificationKey], value: bytes, outcome: type[object]
) -> None:
    slot, _, _, _ = _runtime(iap_key_material[1])

    extraction = slot.extract(type("Connection", (), {"scope": {"headers": [(b"x-goog-iap-jwt-assertion", value)]}})())

    assert isinstance(extraction, outcome)


@pytest.mark.parametrize(
    "claims",
    [
        _claims(exp=int((_NOW - timedelta(minutes=1)).timestamp())),
        _claims(iat=int((_NOW + timedelta(minutes=1)).timestamp())),
        _claims(iss="https://example.com"),
        _claims(aud="wrong"),
        {key: value for key, value in _claims().items() if key != "sub"},
        _claims(email=["wrong"]),
        _claims(azp=1),
        _claims(exp=int((_NOW + timedelta(minutes=11, seconds=1)).timestamp())),
        _claims(gcip={"sub": "external", "email_verified": "yes"}),
    ],
)
async def test_iap_rejects_invalid_claims(
    iap_key_material: tuple[bytes, VerificationKey], claims: Mapping[str, object]
) -> None:
    private, key = iap_key_material
    _, mechanism, _, _ = _runtime(key)

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=claims), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize("state", ["malformed", "wrong-algorithm", "missing-kid", "naive-clock", "bad-provider"])
async def test_iap_rejects_malformed_routes_and_invalid_runtime_boundaries(
    iap_key_material: tuple[bytes, VerificationKey], state: str
) -> None:
    private, key = iap_key_material
    slot, mechanism, jwks, resolver = _runtime(key)
    token = _token(private)
    if state == "malformed":
        token = "not-a-jwt"  # noqa: S105
    elif state == "wrong-algorithm":
        token = jwt.encode(_claims(), b"h" * 32, algorithm="HS256", headers={"kid": "iap-key", "typ": "JWT"})
    elif state == "missing-kid":
        token = jwt.encode(_claims(), private, algorithm="ES256", headers={"typ": "JWT"})
    elif state == "naive-clock":
        _, mechanism = GoogleIAPConfig(audience=_AUDIENCE, identity_resolver=resolver, jwks=jwks).build(
            clock=lambda: datetime(2026, 7, 28)  # noqa: DTZ001
        )
    else:
        jwks.outcome = object()

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, VerificationUnavailable if state == "bad-provider" else InvalidCredentials)
    assert slot.name == "google-iap"


async def test_iap_valid_assertion_uses_pinned_jwks_and_preserves_identity_evidence(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material
    _, mechanism, jwks, resolver = _runtime(key)
    token = _token(private)

    outcome = await mechanism.authenticator.authenticate(token, type("Connection", (), {"scope": {"headers": []}})())

    assert isinstance(outcome, Authenticated)
    assert outcome.claims == GoogleIAPClaims(
        subject="accounts.google.com:subject-1", email="person@example.com", authorized_party="iap-client"
    )
    assert outcome.evidence.mechanism == "google-iap"
    assert outcome.evidence.methods == frozenset({"iap"})
    assert mechanism.scheme_name == "GoogleIAP"
    assert mechanism.security_scheme is not None
    assert mechanism.security_scheme.name == "X-Goog-IAP-JWT-Assertion"
    assert jwks.calls == [(_ISSUER, _JWKS_URI, "iap-key", "ES256", _NOW)]
    assert await mechanism.resolver.resolve(outcome.claims) == Principal(
        id=outcome.claims.subject, display_name=outcome.claims.email, user=outcome.claims.subject
    )
    assert resolver.claims == [outcome.claims]
    assert token not in repr(outcome)


async def test_iap_projects_typed_google_and_external_identity_claims(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material
    _, mechanism, _, _ = _runtime(key)
    claims = _claims(
        hd="example.com",
        google={"access_levels": ["accessPolicies/1/accessLevels/staff"], "device_id": "device-1"},
        gcip={
            "sub": "external-subject",
            "email": "external@example.com",
            "email_verified": True,
            "sign_in_provider": "google.com",
            "tenant": "tenant-1",
            "sign_in_attributes": {"department": "security"},
        },
    )

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=claims), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.hosted_domain == "example.com"
    assert outcome.claims.access_levels == ("accessPolicies/1/accessLevels/staff",)
    assert outcome.claims.device_id == "device-1"
    assert outcome.claims.external_identity == GoogleIAPExternalIdentity(
        subject="external-subject",
        email="external@example.com",
        email_verified=True,
        sign_in_provider="google.com",
        tenant="tenant-1",
        sign_in_attributes={"department": "security"},
    )
    assert outcome.claims.subject == "accounts.google.com:subject-1"


@pytest.mark.parametrize(
    ("dynamic_audience", "case", "expected_type"),
    [
        (False, "valid", Authenticated),
        (True, "valid", Authenticated),
        (False, "bad-signature", InvalidCredentials),
        (True, "worker-error", VerificationUnavailable),
    ],
)
async def test_iap_verifies_in_one_parse_with_shared_worker_limiter_and_fails_closed(
    iap_key_material: tuple[bytes, VerificationKey],
    monkeypatch: pytest.MonkeyPatch,
    dynamic_audience: bool,  # noqa: FBT001
    case: str,
    expected_type: type[object],
) -> None:
    private, key = iap_key_material
    jwks = _JWKS(key)
    audience: str | GoogleIAPRequestAudience = GoogleIAPRequestAudience(_ORIGIN) if dynamic_audience else _AUDIENCE
    token_audience = _REQUEST_URL if dynamic_audience else _AUDIENCE
    config = GoogleIAPConfig(
        audience=audience, identity_resolver=_Resolver(), jwks=jwks, worker_limits=WorkerLimits(crypto_tokens=1)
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
    signing_key = (
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        if case == "bad-signature"
        else private
    )
    token = _token(signing_key, claims=_claims(aud=token_audience))

    outcome = await mechanism.authenticator.authenticate(token, _connection())

    assert isinstance(outcome, expected_type)
    assert parse_calls == 1
    assert limiters == [config.worker_limits.crypto_limiter]


async def test_iap_replaces_same_kid_verifier_when_selected_key_rotates(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    old_private, old_key = iap_key_material
    new_private_key = ec.generate_private_key(ec.SECP256R1())
    new_private = new_private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    new_public = new_private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    new_key = VerificationKey(key_id="iap-key", algorithm="ES256", key=new_public)
    _, mechanism, jwks, _ = _runtime(old_key)

    first = await mechanism.authenticator.authenticate(
        _token(old_private), type("Connection", (), {"scope": {"headers": []}})()
    )
    jwks.outcome = new_key
    second = await mechanism.authenticator.authenticate(
        _token(new_private), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(first, Authenticated)
    assert isinstance(second, Authenticated)


async def test_iap_optional_evidence_claims_default_to_none(iap_key_material: tuple[bytes, VerificationKey]) -> None:
    private, key = iap_key_material
    _, mechanism, _, _ = _runtime(key)
    claims = _claims()
    claims.pop("email")
    claims.pop("azp")

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=claims), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.email is None
    assert outcome.claims.authorized_party is None


@pytest.mark.parametrize("jwks_outcome", [InvalidCredentials(), VerificationUnavailable()])
async def test_iap_preserves_jwks_structured_outcomes(
    iap_key_material: tuple[bytes, VerificationKey], jwks_outcome: object
) -> None:
    private, key = iap_key_material
    _, mechanism, jwks, _ = _runtime(key)
    jwks.outcome = jwks_outcome

    outcome = await mechanism.authenticator.authenticate(
        _token(private), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert outcome == jwks_outcome


@pytest.mark.parametrize(
    "arguments",
    [
        {"audience": ""},
        {"audience": frozenset()},
        {"audience": frozenset({""})},
        {"issuer": "http://not-google"},
        {"header_name": "bad header"},
        {"header_name": 1},
        {"clock_skew": timedelta(microseconds=-1)},
        {"worker_limits": object()},
    ],
)
def test_iap_config_rejects_unsafe_trust_profiles(
    iap_key_material: tuple[bytes, VerificationKey], arguments: dict[str, object]
) -> None:
    values: dict[str, object] = {
        "audience": _AUDIENCE,
        "identity_resolver": _Resolver(),
        "jwks": _JWKS(iap_key_material[1]),
    }
    values.update(arguments)

    with pytest.raises(ImproperlyConfiguredException):
        GoogleIAPConfig(**values)  # type: ignore[arg-type]


def test_iap_build_rejects_non_callable_clock_and_accepts_audience_set(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    config = GoogleIAPConfig(
        audience=frozenset({_AUDIENCE}), identity_resolver=_Resolver(), jwks=_JWKS(iap_key_material[1])
    )

    with pytest.raises(ImproperlyConfiguredException, match="clock"):
        config.build(clock=None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    (
        "claims",
        "expected_subject",
        "expected_spiffe_id",
        "expected_service_account",
        "expected_agent_identity",
        "expected_machine_principal",
    ),
    [
        (
            GoogleIAPClaims(
                subject="accounts.google.com:123456", email="person@example.com", hosted_domain="example.com"
            ),
            "123456",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject="accounts.google.com:10987654321", email="caller@my-project.iam.gserviceaccount.com"
            ),
            "10987654321",
            None,
            True,
            False,
            True,
        ),
        (
            GoogleIAPClaims(subject="10987654321", email="12345-compute@developer.gserviceaccount.com"),
            "10987654321",
            None,
            True,
            False,
            True,
        ),
        (
            GoogleIAPClaims(subject="10987654321", email="direct@gserviceaccount.com"),
            "10987654321",
            None,
            True,
            False,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "accounts.google.com:principal://agents.global.org-123456.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
                )
            ),
            (
                "principal://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principal://agents.global.proj-789.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
                )
            ),
            (
                "principal://agents.global.proj-789.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents.global.proj-789.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principalSet://agents.global.org-123456.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1"
                )
            ),
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1"
            ),
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "accounts.google.com:principalSet://agents.global.org-123456.system.id.goog/"
                    "attribute.platformContainer/aiplatform/projects/789"
                )
            ),
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "attribute.platformContainer/aiplatform/projects/789"
            ),
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "attribute.platformContainer/aiplatform/projects/789"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "accounts.google.com:principal://agents-nonprod.global.org-123456.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
                )
            ),
            (
                "principal://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principal://agents-nonprod.global.proj-789.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
                )
            ),
            (
                "principal://agents-nonprod.global.proj-789.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents-nonprod.global.proj-789.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "accounts.google.com:principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                    "attribute.platformContainer/staging-aiplatform/projects/789"
                )
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                    "attribute.platformContainer/staging-aiplatform/projects/789"
                )
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(subject="accounts.google.com:spiffe://trust.domain/ns/default/sa/agent"),
            "spiffe://trust.domain/ns/default/sa/agent",
            "spiffe://trust.domain/ns/default/sa/agent",
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "spiffe://agents-nonprod.global.org-123456.system.id.goog/"
                    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
                )
            ),
            (
                "spiffe://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "spiffe://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            False,
            True,
            True,
        ),
        (
            GoogleIAPClaims(
                subject="accounts.google.com:spiffe://trust.domain/ns/default/sa/agent",
                email="spoof@my-project.iam.gserviceaccount.com",
                external_identity=GoogleIAPExternalIdentity(subject="external-1"),
            ),
            "spiffe://trust.domain/ns/default/sa/agent",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "accounts.google.com:principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                    "attribute.platformContainer/staging-aiplatform/projects/789"
                ),
                external_identity=GoogleIAPExternalIdentity(subject="external-1"),
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject="accounts.google.com:123456",
                email="user@my-project.iam.gserviceaccount.com",
                hosted_domain="example.com",
            ),
            "123456",
            None,
            False,
            False,
            False,
        ),
        (GoogleIAPClaims(subject="spiffe://"), "spiffe://", None, False, False, False),
        (
            GoogleIAPClaims(subject="spiffe://trust-domain-only"),
            "spiffe://trust-domain-only",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe:///missing-authority"),
            "spiffe:///missing-authority",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain//double-slash"),
            "spiffe://trust.domain//double-slash",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain/ns/default/sa/agent/"),
            "spiffe://trust.domain/ns/default/sa/agent/",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain/ns/../admin"),
            "spiffe://trust.domain/ns/../admin",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain/./agent"),
            "spiffe://trust.domain/./agent",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain/ns/default/sa/agent?env=prod"),
            "spiffe://trust.domain/ns/default/sa/agent?env=prod",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://trust.domain/ns/default/sa/agent#section"),
            "spiffe://trust.domain/ns/default/sa/agent#section",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="spiffe://.trust.domain/ns/default/sa/agent"),
            "spiffe://.trust.domain/ns/default/sa/agent",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principal://agents.global./resources/agent-1"),
            "principal://agents.global./resources/agent-1",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principal://agents.global.org/path with space"),
            "principal://agents.global.org/path with space",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principal://agents-nonprod.global./resources/agent-1"),
            "principal://agents-nonprod.global./resources/agent-1",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principalSet://agents-nonprod.global./attribute.platformContainer/staging-aiplatform/projects/789"
                )
            ),
            "principalSet://agents-nonprod.global./attribute.platformContainer/staging-aiplatform/projects/789",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principalSet://agents-nonprod.global.org-123456.system.id.goog"),
            "principalSet://agents-nonprod.global.org-123456.system.id.goog",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principalSet://agents-nonprod.global.org-123456.system.id.goog/"),
            "principalSet://agents-nonprod.global.org-123456.system.id.goog/",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject=(
                    "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                    "attribute.platformContainer/../admin"
                )
            ),
            "principalSet://agents-nonprod.global.org-123456.system.id.goog/attribute.platformContainer/../admin",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject="principal://agents-nonprod.global.org-123456.system.id.goog/resources/agent?env=staging"
            ),
            "principal://agents-nonprod.global.org-123456.system.id.goog/resources/agent?env=staging",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(
                subject="principal://agents-nonprod.global.org-123456.system.id.goog/resources/agent#section"
            ),
            "principal://agents-nonprod.global.org-123456.system.id.goog/resources/agent#section",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principal://agents-nonprod.global-evil.org/resources/agent-1"),
            "principal://agents-nonprod.global-evil.org/resources/agent-1",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="principalSet://agents-other.global.org-123456.system.id.goog/resources/agent-1"),
            "principalSet://agents-other.global.org-123456.system.id.goog/resources/agent-1",
            None,
            False,
            False,
            False,
        ),
        (
            GoogleIAPClaims(subject="https://example.com/workload"),
            "https://example.com/workload",
            None,
            False,
            False,
            False,
        ),
        (GoogleIAPClaims(subject="123", email="@gserviceaccount.com"), "123", None, False, False, False),
        (GoogleIAPClaims(subject="123", email="a@b@gserviceaccount.com"), "123", None, False, False, False),
        (GoogleIAPClaims(subject="123", email="caller@evil-gserviceaccount.com"), "123", None, False, False, False),
        (
            GoogleIAPClaims(subject="123", email="bad space@my-project.iam.gserviceaccount.com"),
            "123",
            None,
            False,
            False,
            False,
        ),
    ],
)
def test_iap_claims_classify_human_service_account_and_spiffe_agent_identities(  # noqa: PLR0917
    claims: GoogleIAPClaims,
    expected_subject: str,
    expected_spiffe_id: str | None,
    expected_service_account: bool,  # noqa: FBT001
    expected_agent_identity: bool,  # noqa: FBT001
    expected_machine_principal: bool,  # noqa: FBT001
) -> None:
    assert claims.normalized_subject == expected_subject
    assert claims.spiffe_id == expected_spiffe_id
    assert claims.is_service_account is expected_service_account
    assert claims.is_agent_identity is expected_agent_identity
    assert claims.is_machine_principal is expected_machine_principal


@pytest.mark.parametrize(
    ("subject", "expected_spiffe_id"),
    [
        (
            (
                "accounts.google.com:principal://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
        ),
        (
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "attribute.platformContainer/aiplatform/projects/789"
            ),
            (
                "principalSet://agents.global.org-123456.system.id.goog/"
                "attribute.platformContainer/aiplatform/projects/789"
            ),
        ),
        (
            (
                "accounts.google.com:principal://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
            (
                "principal://agents-nonprod.global.org-123456.system.id.goog/"
                "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
            ),
        ),
        (
            (
                "accounts.google.com:principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
            (
                "principalSet://agents-nonprod.global.org-123456.system.id.goog/"
                "attribute.platformContainer/staging-aiplatform/projects/789"
            ),
        ),
    ],
)
async def test_iap_authenticates_prod_and_nonprod_agent_assertions_without_email(
    iap_key_material: tuple[bytes, VerificationKey], subject: str, expected_spiffe_id: str
) -> None:
    private, key = iap_key_material
    _, mechanism, _, _ = _runtime(key)
    claims = _claims(sub=subject)
    claims.pop("email")

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=claims), type("Connection", (), {"scope": {"headers": []}})()
    )

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.email is None
    assert outcome.claims.normalized_subject == expected_spiffe_id
    assert outcome.claims.spiffe_id == expected_spiffe_id
    assert outcome.claims.is_service_account is False
    assert outcome.claims.is_agent_identity is True
    assert outcome.claims.is_machine_principal is True


_ALTERNATE_ISSUER = "https://issuer.example.com/assertions"
_ORIGIN = "https://api.example.com"
_REQUEST_URL = "https://api.example.com/mcp"
_AGENT_PRINCIPAL = (
    "principal://agents.global.org-123456.system.id.goog/"
    "resources/aiplatform/projects/789/locations/us-central1/reasoningEngines/42"
)
_WORKFORCE_PRINCIPAL = "principal://iam.googleapis.com/locations/global/workforcePools/pool-1/subject/person-1"
_RESERVED_AUDIENCE = "urn:litestar-security:iap:request-derived-audience"


def _connection(path: str = "/mcp", *, raw_path: bytes | None = None, host: bytes = b"api.example.com") -> Any:
    scope: dict[str, object] = {"type": "http", "path": path, "headers": [(b"host", host)]}
    if raw_path != b"":
        scope["raw_path"] = path.encode("utf-8") if raw_path is None else raw_path
    return type("Connection", (), {"scope": scope})()


def _mechanism(key: VerificationKey, **arguments: object) -> tuple[Any, Any, _JWKS]:
    jwks = _JWKS(key)
    values: dict[str, object] = {"audience": _AUDIENCE, "identity_resolver": _Resolver(), "jwks": jwks}
    values.update(arguments)
    slot, mechanism = GoogleIAPConfig(**values).build(clock=lambda: _NOW)  # type: ignore[arg-type]
    return slot, mechanism, jwks


def _without_subject(**overrides: object) -> dict[str, object]:
    return {key: value for key, value in _claims(**overrides).items() if key != "sub"}


async def test_iap_projects_identity_source_workforce_and_allowlisted_claims(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, additional_claim_names=frozenset({"source_attributes", "absent_claim"}))
    claims = _claims(
        sub="sts.google.com:person-1",
        identity_source="WORKFORCE_IDENTITY",
        workforce_identity={
            "iam_principal": _WORKFORCE_PRINCIPAL,
            "workforce_pool_name": "locations/global/workforcePools/pool-1",
        },
        iam_principal=_WORKFORCE_PRINCIPAL,
        source_attributes={"region": "us", "labels": ["a", "b"]},
        unlisted_claim="dropped",
    )

    outcome = await mechanism.authenticator.authenticate(_token(private, claims=claims), _connection())

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.identity_source == "WORKFORCE_IDENTITY"
    assert outcome.claims.workforce_identity == GoogleIAPWorkforceIdentity(
        iam_principal=_WORKFORCE_PRINCIPAL, workforce_pool_name="locations/global/workforcePools/pool-1"
    )
    assert outcome.claims.iam_principal == _WORKFORCE_PRINCIPAL
    assert outcome.claims.additional_claims == {"source_attributes": {"region": "us", "labels": ("a", "b")}}
    assert outcome.claims.is_agent_identity is False
    with pytest.raises(TypeError):
        cast("Any", outcome.claims.additional_claims)["injected"] = True


async def test_iap_federated_claims_default_to_empty(iap_key_material: tuple[bytes, VerificationKey]) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key)

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=_claims(workforce_identity={"iam_principal": _WORKFORCE_PRINCIPAL})), _connection()
    )

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.identity_source is None
    assert outcome.claims.iam_principal is None
    assert outcome.claims.workforce_identity == GoogleIAPWorkforceIdentity(iam_principal=_WORKFORCE_PRINCIPAL)
    assert outcome.claims.additional_claims == {}


@pytest.mark.parametrize(
    "overrides",
    [
        {"identity_source": 1},
        {"identity_source": ""},
        {"identity_source": "x" * 1_025},
        {"identity_source": "WORKFORCE IDENTITY"},
        {"iam_principal": ["principal://agents.global.org/a"]},
        {"iam_principal": ""},
        {"iam_principal": "p" * 1_025},
        {"iam_principal": "principal://agents.global.org/a\nb"},
        {"workforce_identity": "principal"},
        {"workforce_identity": {}},
        {"workforce_identity": {"iam_principal": ""}},
        {"workforce_identity": {"iam_principal": 7}},
        {"workforce_identity": {"iam_principal": _WORKFORCE_PRINCIPAL, "workforce_pool_name": 3}},
        {"workforce_identity": {"iam_principal": _WORKFORCE_PRINCIPAL, "workforce_pool_name": ""}},
    ],
)
async def test_iap_rejects_malformed_federated_claims(
    iap_key_material: tuple[bytes, VerificationKey], overrides: dict[str, object]
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key)

    outcome = await mechanism.authenticator.authenticate(_token(private, claims=_claims(**overrides)), _connection())

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize(
    ("claims", "expected_subject", "expected_spiffe_id"),
    [
        (GoogleIAPClaims(iam_principal=_AGENT_PRINCIPAL), None, _AGENT_PRINCIPAL),
        (
            GoogleIAPClaims(subject="accounts.google.com:123456", iam_principal=_AGENT_PRINCIPAL),
            "123456",
            _AGENT_PRINCIPAL,
        ),
        (
            GoogleIAPClaims(
                subject="accounts.google.com:spiffe://trust.domain/ns/default/sa/agent",
                iam_principal="principal://agents.global.org-1.system.id.goog/resources/../admin",
            ),
            "spiffe://trust.domain/ns/default/sa/agent",
            "spiffe://trust.domain/ns/default/sa/agent",
        ),
        (
            GoogleIAPClaims(subject="sts.google.com:person-1", iam_principal=_WORKFORCE_PRINCIPAL),
            "sts.google.com:person-1",
            None,
        ),
        (
            GoogleIAPClaims(
                iam_principal=_AGENT_PRINCIPAL, external_identity=GoogleIAPExternalIdentity(subject="external-1")
            ),
            None,
            None,
        ),
        (GoogleIAPClaims(iam_principal="principal://agents.global.org-1.system.id.goog/a?b=c"), None, None),
        (GoogleIAPClaims(identity_source="WORKLOAD_IDENTITY"), None, None),
    ],
)
def test_iap_claims_classify_agent_identity_from_iam_principal(
    claims: GoogleIAPClaims, expected_subject: str | None, expected_spiffe_id: str | None
) -> None:
    assert claims.normalized_subject == expected_subject
    assert claims.spiffe_id == expected_spiffe_id
    assert claims.is_agent_identity is (expected_spiffe_id is not None)
    assert claims.is_machine_principal is (expected_spiffe_id is not None)
    assert claims.is_service_account is False


@pytest.mark.parametrize(("subject_required", "accepted"), [(True, False), (False, True)])
async def test_iap_accepts_an_assertion_without_subject_only_when_configured(
    iap_key_material: tuple[bytes, VerificationKey],
    subject_required: bool,  # noqa: FBT001
    accepted: bool,  # noqa: FBT001
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, subject_required=subject_required)
    token = _token(private, claims=_without_subject(iam_principal=_AGENT_PRINCIPAL, email=None))

    outcome = await mechanism.authenticator.authenticate(token, _connection())

    assert isinstance(outcome, Authenticated) is accepted
    if isinstance(outcome, Authenticated):
        assert outcome.claims.subject is None
        assert outcome.claims.normalized_subject is None
        assert outcome.claims.spiffe_id == _AGENT_PRINCIPAL
        assert outcome.claims.is_machine_principal is True


async def test_iap_optional_subject_still_projects_a_presented_subject(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, subject_required=False)

    outcome = await mechanism.authenticator.authenticate(_token(private), _connection())

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.subject == "accounts.google.com:subject-1"


async def test_iap_alternate_issuer_is_pinned_for_key_selection_and_claims(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material
    _, mechanism, jwks = _mechanism(key, issuer=_ALTERNATE_ISSUER)

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=_claims(iss=_ALTERNATE_ISSUER)), _connection()
    )

    assert isinstance(outcome, Authenticated)
    assert jwks.calls == [(_ALTERNATE_ISSUER, _JWKS_URI, "iap-key", "ES256", _NOW)]


@pytest.mark.parametrize(
    ("configured_issuer", "token_issuer"), [(_ISSUER, _ALTERNATE_ISSUER), (_ALTERNATE_ISSUER, _ISSUER)]
)
async def test_iap_rejects_an_assertion_issued_for_another_mechanism_with_the_same_key(
    iap_key_material: tuple[bytes, VerificationKey], configured_issuer: str, token_issuer: str
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, issuer=configured_issuer)

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=_claims(iss=token_issuer)), _connection()
    )

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize(
    "arguments",
    [
        {"issuer": "https://user@issuer.example.com"},
        {"issuer": "https://issuer.example.com?tenant=1"},
        {"issuer": "https://issuer.example.com#fragment"},
        {"issuer": "https://"},
        {"issuer": "https://issuer.example.com:port"},
        {"issuer": "https://issuer.example.com:"},
        {"issuer": "https://issuer.example.com:0"},
        {"issuer": "https://issuer.example.com:0443"},
        {"issuer": "https://ISSUER.example.com"},
        {"issuer": "https://[2001:0db8::1]"},
        {"issuer": "https://[not:an:ipv6]"},
        {"issuer": "https://issuer example.com"},
        {"issuer": " https://issuer.example.com"},
        {"issuer": 1},
        {"audience": 1},
        {"audience": frozenset({1})},
        {"audience": _RESERVED_AUDIENCE},
        {"name": ""},
        {"name": " padded"},
        {"name": 1},
        {"subject_required": "no"},
        {"additional_claim_names": "source_attributes"},
        {"additional_claim_names": frozenset({"sub"})},
        {"additional_claim_names": frozenset({"iam_principal"})},
        {"additional_claim_names": frozenset({""})},
        {"additional_claim_names": frozenset({1})},
    ],
)
def test_iap_config_rejects_invalid_issuer_audience_name_and_claim_options(
    iap_key_material: tuple[bytes, VerificationKey], arguments: dict[str, object]
) -> None:
    values: dict[str, object] = {
        "audience": _AUDIENCE,
        "identity_resolver": _Resolver(),
        "jwks": _JWKS(iap_key_material[1]),
    }
    values.update(arguments)

    with pytest.raises(ImproperlyConfiguredException):
        GoogleIAPConfig(**values)  # type: ignore[arg-type]


def test_iap_config_normalizes_additional_claim_names_and_keeps_a_callable_audience(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    audience = GoogleIAPRequestAudience(_ORIGIN)
    config = GoogleIAPConfig(
        audience=audience,
        identity_resolver=_Resolver(),
        jwks=_JWKS(iap_key_material[1]),
        additional_claim_names=cast("Any", ["source_attributes"]),
    )

    assert config.audience is audience
    assert config.additional_claim_names == frozenset({"source_attributes"})


@pytest.mark.parametrize(
    ("name", "expected_scheme"), [("google-iap", "GoogleIAP"), ("partner-assertion", "partner-assertion")]
)
async def test_iap_name_identifies_the_slot_mechanism_evidence_and_openapi_scheme(
    iap_key_material: tuple[bytes, VerificationKey], name: str, expected_scheme: str
) -> None:
    private, key = iap_key_material
    slot, mechanism, _ = _mechanism(key, name=name, header_name="X-Example-Assertion")

    outcome = await mechanism.authenticator.authenticate(_token(private), _connection())

    assert isinstance(outcome, Authenticated)
    assert slot.name == name
    assert mechanism.authenticator.name == name
    assert mechanism.authenticator.slot == name
    assert outcome.evidence.mechanism == name
    assert outcome.evidence.slot == name
    assert mechanism.scheme_name == expected_scheme
    assert mechanism.security_scheme.name == "X-Example-Assertion"
    assert isinstance(
        slot.extract(type("Connection", (), {"scope": {"headers": [(b"x-example-assertion", b"signed")]}})()),
        PresentedCredential,
    )


@pytest.mark.parametrize(
    ("origins", "path", "raw_path", "audience"),
    [
        (_ORIGIN, "/mcp", None, _REQUEST_URL),
        (_ORIGIN, "/mcp", b"/mcp?session=1", _REQUEST_URL),
        (_ORIGIN, "/mcp", b"", _REQUEST_URL),
        (_ORIGIN, "/files/a b", b"/files/a%20b", "https://api.example.com/files/a%20b"),
        (frozenset({_ORIGIN, "https://api.example.net:8443"}), "/mcp", None, "https://api.example.net:8443/mcp"),
        ("https://[2001:db8::1]:8443", "/mcp", None, "https://[2001:db8::1]:8443/mcp"),
    ],
)
async def test_iap_request_audience_accepts_the_exact_called_url(
    iap_key_material: tuple[bytes, VerificationKey],
    origins: str | frozenset[str],
    path: str,
    raw_path: bytes | None,
    audience: str,
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, audience=GoogleIAPRequestAudience(origins))

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=_claims(aud=audience)), _connection(path, raw_path=raw_path)
    )

    assert isinstance(outcome, Authenticated)


@pytest.mark.parametrize(
    ("audience", "path", "raw_path", "host"),
    [
        ("https://api.example.com/other", "/mcp", None, b"api.example.com"),
        ("https://api.example.com/mcp?session=1", "/mcp", b"/mcp?session=1", b"api.example.com"),
        ("https://api.example.com/mcp/", "/mcp", None, b"api.example.com"),
        ("https://other.example.com/mcp", "/mcp", None, b"other.example.com"),
        ("http://api.example.com/mcp", "/mcp", None, b"api.example.com"),
        (_AUDIENCE, "/mcp", None, b"api.example.com"),
        (_RESERVED_AUDIENCE, "/mcp", None, b"api.example.com"),
        ("https://api.example.com/na\u00efve", "/na\u00efve", "/na\u00efve".encode(), b"api.example.com"),
        ("https://api.example.commcp", "mcp", b"", b"api.example.com"),
    ],
)
async def test_iap_request_audience_rejects_any_other_url(
    iap_key_material: tuple[bytes, VerificationKey], audience: str, path: str, raw_path: bytes | None, host: bytes
) -> None:
    private, key = iap_key_material
    _, mechanism, _ = _mechanism(key, audience=GoogleIAPRequestAudience(_ORIGIN))

    outcome = await mechanism.authenticator.authenticate(
        _token(private, claims=_claims(aud=audience)), _connection(path, raw_path=raw_path, host=host)
    )

    assert isinstance(outcome, InvalidCredentials)


@pytest.mark.parametrize(
    "origins",
    [
        "http://api.example.com",
        "https://api.example.com/",
        "https://api.example.com/mcp",
        "https://user@api.example.com",
        "https://api.example.com?x=1",
        "https://api.example.com#x",
        "https://",
        "https://api.example.com:port",
        "https://api.example.com:",
        "https://api.example.com:0",
        "https://api.example.com:08443",
        "https://HOST.example",
        "https://API.example.com:8443",
        "https://[2001:DB8::1]:8443",
        "https://[2001:0db8::1]:8443",
        "https://[not:an:ipv6]:8443",
        "https://api example.com",
        frozenset(),
        frozenset({1}),
        1,
    ],
)
def test_iap_request_audience_rejects_anything_but_bare_https_origins(origins: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="origins"):
        GoogleIAPRequestAudience(origins)  # type: ignore[arg-type]


def test_iap_request_audience_normalizes_one_origin_to_a_set() -> None:
    assert GoogleIAPRequestAudience(_ORIGIN).origins == frozenset({_ORIGIN})


@pytest.mark.parametrize(
    ("resolved", "outcome_type"),
    [
        (_AUDIENCE, Authenticated),
        (frozenset({_AUDIENCE, "another-audience"}), Authenticated),
        ("another-audience", InvalidCredentials),
        ("", InvalidCredentials),
        (frozenset(), InvalidCredentials),
        (frozenset({1}), InvalidCredentials),
        (frozenset({" padded"}), InvalidCredentials),
        (_RESERVED_AUDIENCE, InvalidCredentials),
        (None, InvalidCredentials),
    ],
)
async def test_iap_callable_audience_is_resolved_and_validated_per_request(
    iap_key_material: tuple[bytes, VerificationKey], resolved: object, outcome_type: type[object]
) -> None:
    private, key = iap_key_material
    seen: list[object] = []

    def audience(connection: object) -> object:
        seen.append(connection)
        return resolved

    _, mechanism, _ = _mechanism(key, audience=audience)
    connection = _connection()

    outcome = await mechanism.authenticator.authenticate(_token(private), connection)

    assert isinstance(outcome, outcome_type)
    assert seen == [connection]


async def test_iap_callable_audience_failure_is_reported_as_unavailable(
    iap_key_material: tuple[bytes, VerificationKey],
) -> None:
    private, key = iap_key_material

    def audience(_connection: object) -> str:
        raise RuntimeError

    _, mechanism, jwks = _mechanism(key, audience=audience)

    outcome = await mechanism.authenticator.authenticate(_token(private), _connection())

    assert isinstance(outcome, VerificationUnavailable)
    assert jwks.calls == []
