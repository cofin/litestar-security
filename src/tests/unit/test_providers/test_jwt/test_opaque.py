"""Unit contracts for opaque OAuth 2.0 bearer claims, validation, and verifier normalization."""

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast

import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers import _internal as providers_internal
from litestar_security.providers._internal import JSONValue
from litestar_security.providers.jwt import (
    OpaqueTokenClaims,
    OpaqueTokenValidationConfig,
    OpaqueTokenVerifier,
    SyncOpaqueTokenVerifier,
    is_valid_opaque_token,
    normalize_opaque_claims,
    normalize_opaque_verifier,
)
from litestar_security.workers import WorkerLimits

_NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
_ISSUER = "https://accounts.google.com"
_AUDIENCE = "123456.apps.googleusercontent.com"


def _payload(**overrides: object) -> dict[str, JSONValue]:
    base: dict[str, JSONValue] = {
        "iss": _ISSUER,
        "sub": "user-123",
        "aud": _AUDIENCE,
        "azp": _AUDIENCE,
        "exp": int((_NOW + timedelta(minutes=30)).timestamp()),
        "iat": int((_NOW - timedelta(minutes=1)).timestamp()),
        "nbf": int((_NOW - timedelta(minutes=1)).timestamp()),
        "jti": "tok-1",
        "scope": "openid https://www.googleapis.com/auth/userinfo.email",
        "email": "ada@example.com",
        "email_verified": True,
        "nested": {"roles": ["reader"]},
    }
    base.update(cast("dict[str, JSONValue]", overrides))
    return base


def _config(**overrides: object) -> OpaqueTokenValidationConfig:
    params: dict[str, object] = {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE})}
    params.update(overrides)
    return OpaqueTokenValidationConfig(**cast("dict[str, Any]", params))


def test_opaque_token_claims_freezes_collections_and_validates_email_verified() -> None:
    claims = OpaqueTokenClaims(
        issuer=_ISSUER,
        subject="user-1",
        audiences=frozenset({_AUDIENCE}),
        client_id=_AUDIENCE,
        scopes=frozenset({"openid"}),
        expires_at=_NOW + timedelta(minutes=5),
        email="ada@example.com",
        email_verified=True,
        raw={"nested": {"a": [1, 2]}},
        userinfo={"sub": "user-1", "extra": ["x"]},
    )

    assert claims.userinfo == {"sub": "user-1", "extra": ("x",)}
    assert claims.raw == {"nested": {"a": (1, 2)}}
    assert "nested" not in repr(claims)
    assert "user-1" in repr(claims)
    with pytest.raises(TypeError):
        cast("dict[str, object]", claims.raw)["mutated"] = True
    with pytest.raises(TypeError):
        cast("dict[str, object]", claims.userinfo)["mutated"] = True

    with pytest.raises(ValueError, match="email verification"):
        OpaqueTokenClaims(
            issuer=_ISSUER,
            subject="user-1",
            audiences=frozenset({_AUDIENCE}),
            client_id=None,
            scopes=frozenset(),
            expires_at=None,
            email=None,
            email_verified=True,
        )
    with pytest.raises(ValueError, match="email verification"):
        OpaqueTokenClaims(
            issuer=_ISSUER,
            subject="user-1",
            audiences=frozenset({_AUDIENCE}),
            client_id=None,
            scopes=frozenset(),
            expires_at=None,
            email="ada@example.com",
            email_verified=cast("bool", "true"),
        )


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"issuer": "   ", "audiences": frozenset({_AUDIENCE})}, "JWT identifiers"),
        ({"issuer": _ISSUER}, "at least one audience or client_id"),
        (
            {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "required_scopes": frozenset({"bad scope"})},
            "scope",
        ),
        (
            {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "required_scopes": frozenset({cast("str", 123)})},
            "scope",
        ),
        ({"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "subject_required": cast("bool", 1)}, "subject"),
        (
            {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "allow_missing_expiry": cast("bool", "yes")},
            "expiry",
        ),
        ({"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "clock_skew": timedelta(seconds=-1)}, "clock skew"),
        ({"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "clock_skew": cast("Any", 30)}, "clock skew"),
        (
            {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "maximum_lifetime": timedelta(0)},
            "maximum lifetime",
        ),
        (
            {"issuer": _ISSUER, "audiences": frozenset({_AUDIENCE}), "maximum_lifetime": cast("Any", 60)},
            "maximum lifetime",
        ),
    ],
)
def test_opaque_validation_config_rejects_invalid_profiles(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        OpaqueTokenValidationConfig(**cast("dict[str, Any]", kwargs))


def test_opaque_validation_config_accepts_client_id_only_and_scopes() -> None:
    config = OpaqueTokenValidationConfig(
        issuer=_ISSUER,
        client_ids=frozenset({"client-1"}),
        required_scopes=frozenset({"openid", "email"}),
        maximum_lifetime=timedelta(hours=1),
    )

    assert config.audiences == frozenset()
    assert config.client_ids == frozenset({"client-1"})
    assert config.required_scopes == frozenset({"openid", "email"})


@pytest.mark.parametrize(
    ("token", "maximum_bytes", "expected"),
    [
        ("opaque.a0Example-123_abc", 16_384, True),
        ("opaque.c.b0Example_value", 16_384, True),
        ("00D50000000IehZ!AQcAQH0dM", 16_384, True),
        ("v2:opaque:token=123", 16_384, True),
        ("", 16_384, False),
        ("has space", 16_384, False),
        ("has\nnewline", 16_384, False),
        ("has\x7fdel", 16_384, False),
        ("non-ascii-\u00e9", 16_384, False),
        ("abcdef", 5, False),
        ("abcdef", 0, False),
        (cast("str", 123), 16_384, False),
    ],
)
def test_is_valid_opaque_token_checks_syntax_and_bounds(token: str, maximum_bytes: int, *, expected: bool) -> None:
    assert is_valid_opaque_token(token, maximum_token_bytes=maximum_bytes) is expected


def test_normalize_opaque_claims_accepts_full_payload_and_userinfo() -> None:
    claims = normalize_opaque_claims(
        _payload(email=None, email_verified=None),
        _config(
            client_ids=frozenset({_AUDIENCE}),
            required_scopes=frozenset({"openid"}),
            maximum_lifetime=timedelta(hours=1),
        ),
        now=_NOW,
        userinfo={"sub": "user-123", "email": "ada@example.com", "email_verified": True, "name": "Ada"},
    )

    assert isinstance(claims, OpaqueTokenClaims)
    assert claims.issuer == _ISSUER
    assert claims.subject == "user-123"
    assert claims.audiences == frozenset({_AUDIENCE})
    assert claims.client_id == _AUDIENCE
    assert claims.token_id == "tok-1"  # noqa: S105
    assert claims.email == "ada@example.com"
    assert claims.email_verified is True
    assert claims.scopes == frozenset({"openid", "https://www.googleapis.com/auth/userinfo.email"})
    assert claims.userinfo == {"sub": "user-123", "email": "ada@example.com", "email_verified": True, "name": "Ada"}


def test_normalize_opaque_claims_supports_minimal_client_id_scp_and_missing_expiry() -> None:
    claims = normalize_opaque_claims(
        {"client_id": "service-a", "scp": ["read", "write"]},
        OpaqueTokenValidationConfig(
            issuer=_ISSUER, client_ids=frozenset({"service-a"}), subject_required=False, allow_missing_expiry=True
        ),
        now=_NOW,
    )

    assert isinstance(claims, OpaqueTokenClaims)
    assert claims.subject is None
    assert claims.audiences == frozenset()
    assert claims.client_id == "service-a"
    assert claims.expires_at is None
    assert claims.scopes == frozenset({"read", "write"})

    empty_scope_claims = normalize_opaque_claims(
        {"client_id": "service-a", "scope": "", "exp": int((_NOW + timedelta(minutes=5)).timestamp())},
        OpaqueTokenValidationConfig(issuer=_ISSUER, client_ids=frozenset({"service-a"}), subject_required=False),
        now=_NOW,
    )
    assert isinstance(empty_scope_claims, OpaqueTokenClaims)
    assert empty_scope_claims.scopes == frozenset()

    absent_scope_claims = normalize_opaque_claims(
        {"client_id": "service-a", "exp": int((_NOW + timedelta(minutes=5)).timestamp())},
        OpaqueTokenValidationConfig(issuer=_ISSUER, client_ids=frozenset({"service-a"}), subject_required=False),
        now=_NOW,
    )
    assert isinstance(absent_scope_claims, OpaqueTokenClaims)
    assert absent_scope_claims.scopes == frozenset()


def test_normalize_opaque_claims_userinfo_supplying_deferred_subject_and_matching_email() -> None:
    deferred = normalize_opaque_claims(
        _payload(sub=None, email="ada@example.com", email_verified=True), _config(), now=_NOW, defer_subject_check=True
    )
    assert isinstance(deferred, OpaqueTokenClaims)
    assert deferred.subject is None

    merged = normalize_opaque_claims(
        _payload(sub=None, email="ada@example.com", email_verified=True),
        _config(),
        now=_NOW,
        userinfo={"sub": "user-from-userinfo", "email": "ada@example.com", "email_verified": True},
    )
    assert isinstance(merged, OpaqueTokenClaims)
    assert merged.subject == "user-from-userinfo"
    assert merged.email == "ada@example.com"
    assert merged.email_verified is True

    primary_only_verified = normalize_opaque_claims(
        _payload(email="ada@example.com", email_verified=True), _config(), now=_NOW, userinfo={"sub": "user-123"}
    )
    assert isinstance(primary_only_verified, OpaqueTokenClaims)
    assert primary_only_verified.email == "ada@example.com"
    assert primary_only_verified.email_verified is True


@pytest.mark.parametrize(
    ("overrides", "config_overrides", "userinfo", "now"),
    [
        ({}, {}, None, _NOW.replace(tzinfo=None)),
        ({"iss": "https://other.example"}, {}, None, _NOW),
        ({"iss": 123}, {}, None, _NOW),
        ({"sub": 123}, {}, None, _NOW),
        ({"sub": None}, {}, None, _NOW),
        ({"aud": None}, {}, None, _NOW),
        ({"aud": "other-aud"}, {}, None, _NOW),
        ({"aud": []}, {}, None, _NOW),
        ({"client_id": 123}, {}, None, _NOW),
        ({"azp": 123}, {}, None, _NOW),
        ({"client_id": "client-a", "azp": "client-b"}, {}, None, _NOW),
        ({"client_id": "other-client", "azp": None}, {"client_ids": frozenset({"expected"})}, None, _NOW),
        ({"exp": None}, {}, None, _NOW),
        ({"exp": True}, {}, None, _NOW),
        ({"exp": 10**20}, {}, None, _NOW),
        ({"exp": int((_NOW - timedelta(seconds=31)).timestamp())}, {}, None, _NOW),
        ({"iat": "bad"}, {}, None, _NOW),
        ({"iat": int((_NOW + timedelta(seconds=31)).timestamp())}, {}, None, _NOW),
        ({"nbf": "bad"}, {}, None, _NOW),
        ({"nbf": int((_NOW + timedelta(seconds=31)).timestamp())}, {}, None, _NOW),
        (
            {
                "nbf": int((_NOW + timedelta(seconds=10)).timestamp()),
                "exp": int((_NOW + timedelta(seconds=10)).timestamp()),
            },
            {},
            None,
            _NOW,
        ),
        (
            {
                "iat": int((_NOW + timedelta(seconds=10)).timestamp()),
                "exp": int((_NOW + timedelta(seconds=10)).timestamp()),
            },
            {},
            None,
            _NOW,
        ),
        ({"exp": int((_NOW + timedelta(hours=2)).timestamp())}, {"maximum_lifetime": timedelta(hours=1)}, None, _NOW),
        ({"jti": 999}, {}, None, _NOW),
        ({"scope": "openid", "scp": ["openid"]}, {}, None, _NOW),
        ({"scope": 'bad"scope'}, {}, None, _NOW),
        ({"scope": None, "scp": [123]}, {}, None, _NOW),
        ({"scope": "openid"}, {"required_scopes": frozenset({"email"})}, None, _NOW),
        ({"email": "bad email@example.com"}, {}, None, _NOW),
        ({"email": 123}, {}, None, _NOW),
        ({"email_verified": "true"}, {}, None, _NOW),
        ({"email": None, "email_verified": True}, {}, None, _NOW),
        ({}, {}, {"sub": "wrong-sub"}, _NOW),
        ({}, {}, {"name": "no-sub"}, _NOW),
        ({}, {}, {"sub": "user-123", "email": "bad email"}, _NOW),
        ({}, {}, {"sub": "user-123", "email": "other@example.com"}, _NOW),
        ({}, {}, {"sub": "user-123", "email": "ada@example.com", "email_verified": False}, _NOW),
    ],
)
def test_normalize_opaque_claims_rejects_invalid_inputs(
    overrides: dict[str, object],
    config_overrides: dict[str, object],
    userinfo: Mapping[str, JSONValue] | None,
    now: datetime,
) -> None:
    outcome = normalize_opaque_claims(_payload(**overrides), _config(**config_overrides), now=now, userinfo=userinfo)

    assert isinstance(outcome, InvalidCredentials)


async def test_normalize_opaque_verifier_handles_async_sync_errors_and_close() -> None:
    expected_claims = OpaqueTokenClaims(
        issuer=_ISSUER,
        subject="user-1",
        audiences=frozenset({_AUDIENCE}),
        client_id=_AUDIENCE,
        scopes=frozenset({"openid"}),
        expires_at=_NOW + timedelta(minutes=10),
    )
    expected_outcome = Authenticated(
        claims=expected_claims,
        evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=_NOW),
    )

    class AsyncVerifier:
        async def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims]:
            del token, now
            return expected_outcome

    class SyncVerifier:
        def __init__(self, *, fail: bool = False) -> None:
            self.fail = fail
            self.closed = False

        def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims]:
            del token, now
            if self.fail:
                msg = "boom"
                raise RuntimeError(msg)
            return expected_outcome

        def close(self) -> None:
            self.closed = True

    class SyncNoClose:
        def verify(self, token: str, *, now: datetime) -> InvalidCredentials:
            del token, now
            return InvalidCredentials()

    async_verifier = AsyncVerifier()
    assert isinstance(async_verifier, OpaqueTokenVerifier)
    assert normalize_opaque_verifier(async_verifier) is async_verifier

    sync_verifier = SyncVerifier()
    assert isinstance(sync_verifier, SyncOpaqueTokenVerifier)
    wrapped = normalize_opaque_verifier(sync_verifier, worker_limits=WorkerLimits(network_tokens=2))
    assert await wrapped.verify("opaque.token", now=_NOW) == expected_outcome
    await cast("Any", wrapped).aclose()
    assert sync_verifier.closed is True

    wrapped_no_close = normalize_opaque_verifier(SyncNoClose())
    assert await wrapped_no_close.verify("opaque.token", now=_NOW) == InvalidCredentials()
    await cast("Any", wrapped_no_close).aclose()

    failing = normalize_opaque_verifier(SyncVerifier(fail=True))
    assert isinstance(await failing.verify("opaque.token", now=_NOW), VerificationUnavailable)

    with pytest.raises(ImproperlyConfiguredException, match="define verify"):
        normalize_opaque_verifier(cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="WorkerLimits"):
        normalize_opaque_verifier(async_verifier, worker_limits=cast("Any", object()))


async def test_normalize_opaque_verifier_uses_network_limiter_and_records_metric() -> None:
    expected_outcome = InvalidCredentials()
    workers = WorkerLimits(network_tokens=2, crypto_tokens=1)
    observations: list[tuple[str, float]] = []
    borrowed: dict[str, tuple[int, int]] = {}

    class RecordingMetrics:
        def increment(self, name: str, *, attributes: Mapping[str, str] | None = None) -> None:
            del name, attributes

        def observe(self, name: str, value: float, *, attributes: Mapping[str, str] | None = None) -> None:
            del attributes
            observations.append((name, value))

    class SyncVerifier:
        def verify(self, token: str, *, now: datetime) -> InvalidCredentials:
            del token, now
            borrowed["verify"] = (workers.network_limiter.borrowed_tokens, workers.crypto_limiter.borrowed_tokens)
            return expected_outcome

        def close(self) -> None:
            borrowed["close"] = (workers.network_limiter.borrowed_tokens, workers.crypto_limiter.borrowed_tokens)

    wrapped = normalize_opaque_verifier(SyncVerifier(), worker_limits=workers, metrics=RecordingMetrics())
    assert await wrapped.verify("opaque.token", now=_NOW) == expected_outcome
    await cast("Any", wrapped).aclose()

    assert borrowed == {"verify": (1, 0), "close": (1, 0)}
    observed_names = [name for name, _ in observations]
    assert "security.opaque.verify_duration" in observed_names
    assert "security.jwt.verify_duration" not in observed_names


def test_obsolete_workers_module_and_dynamic_verifier_cache_removed() -> None:
    assert not hasattr(providers_internal, "DynamicVerifierCache")
    assert not (Path(providers_internal.__file__).parent / "jwt" / "_workers.py").exists()
