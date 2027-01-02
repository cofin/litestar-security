"""Unit contracts for RFC 7662 introspection, Google tokeninfo, and bounded opaque caching."""

import asyncio
import base64
import hashlib
import json
from collections.abc import Callable, Coroutine, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from importlib import import_module
from typing import Any, TypeAlias, cast
from urllib.parse import parse_qs

import httpx
import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._typing import HTTPX2_INSTALLED
from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers import HTTPOutcome, HTTPPolicy, HTTPTransport
from litestar_security.providers.jwt import OpaqueTokenClaims, OpaqueTokenValidationConfig
from litestar_security.providers.oauth import (
    GOOGLE_ISSUER,
    GOOGLE_TOKENINFO_ENDPOINT,
    GOOGLE_USERINFO_ENDPOINT,
    CachedOpaqueTokenVerifier,
    GoogleTokenInfoVerifier,
    OAuthClientAuth,
    OAuthIntrospectionVerifier,
    OpaqueTokenCachePolicy,
    SecretStr,
)

Handler: TypeAlias = (
    Callable[[httpx.Request], httpx.Response] | Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]
)

_NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
_ISSUER = "https://idp.example"
_INTROSPECT_URL = "https://idp.example/oauth2/introspect"
_USERINFO_URL = "https://idp.example/oauth2/userinfo"
_PUBLIC_IP = "93.184.216.34"


async def _public_resolver(_host: str, _port: int) -> Sequence[str]:
    return (_PUBLIC_IP,)


async def _private_resolver(_host: str, _port: int) -> Sequence[str]:
    return ("10.0.0.10",)


async def _loopback_resolver(_host: str, _port: int) -> Sequence[str]:
    return ("127.0.0.1",)


def _json_response(
    request: httpx.Request, payload: object, *, status_code: int = 200, headers: Mapping[str, str] | None = None
) -> httpx.Response:
    response_headers = {"content-type": "application/json"}
    if headers:
        response_headers.update(headers)
    return httpx.Response(
        status_code, headers=response_headers, content=json.dumps(payload).encode("utf-8"), request=request
    )


def _introspection_config(**overrides: object) -> OpaqueTokenValidationConfig:
    params: dict[str, object] = {"issuer": _ISSUER, "audiences": frozenset({"orders-api"})}
    params.update(overrides)
    return OpaqueTokenValidationConfig(**cast("dict[str, Any]", params))


def _active_introspection(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "active": True,
        "iss": _ISSUER,
        "sub": "user-42",
        "aud": "orders-api",
        "client_id": "web-client",
        "exp": int((_NOW + timedelta(minutes=20)).timestamp()),
        "iat": int((_NOW - timedelta(minutes=1)).timestamp()),
        "scope": "openid email",
        "email": "ada@example.com",
        "email_verified": True,
    }
    payload.update(overrides)
    return payload


def _google_tokeninfo_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "aud": "1234.apps.googleusercontent.com",
        "azp": "1234.apps.googleusercontent.com",
        "sub": "110248495921238986420",
        "scope": "openid https://www.googleapis.com/auth/userinfo.email",
        "exp": str(int((_NOW + timedelta(minutes=30)).timestamp())),
        "expires_in": "1800",
        "email": "ada@example.com",
        "email_verified": "true",
    }
    payload.update(overrides)
    return payload


class _RecordingMetrics:
    def __init__(self) -> None:
        self.increments: list[str] = []
        self.observations: list[tuple[str, float]] = []

    def increment(self, name: str) -> None:
        self.increments.append(name)

    def observe(self, name: str, value: float) -> None:
        self.observations.append((name, value))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"config": cast("Any", object()), "introspection_endpoint": _INTROSPECT_URL}, "OpaqueTokenValidationConfig"),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": "http://idp.example/introspect",
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
            },
            "exact HTTPS URL",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "userinfo_endpoint": "http://idp.example/userinfo",
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
            },
            "exact HTTPS URL",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
                "token_type_hint": cast("Any", "id_token"),
            },
            "token_type_hint",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "client_auth": OAuthClientAuth.NONE,
            },
            "CLIENT_SECRET_BASIC",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "   ",
                "client_secret": SecretStr("secret"),
            },
            "client_id",
        ),
        (
            {"config": _introspection_config(), "introspection_endpoint": _INTROSPECT_URL, "client_id": "rs"},
            "client_secret",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "bearer_token": SecretStr("tok"),
            },
            "cannot be combined",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "bearer_token": cast("Any", "plain-string"),
            },
            "bearer_token must be",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
                "http_policy": cast("Any", object()),
            },
            "HTTPPolicy",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
                "allow_private_hosts": cast("Any", 1),
            },
            "allow_private_hosts",
        ),
        (
            {
                "config": _introspection_config(),
                "introspection_endpoint": _INTROSPECT_URL,
                "client_id": "rs",
                "client_secret": SecretStr("secret"),
                "allow_loopback_http": cast("Any", "yes"),
            },
            "allow_loopback_http",
        ),
    ],
)
def test_introspection_verifier_rejects_invalid_configuration(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        OAuthIntrospectionVerifier(**cast("dict[str, Any]", kwargs))


async def test_introspection_basic_auth_encodes_rfc6749_pins_dns_and_returns_claims() -> None:
    seen: list[httpx.Request] = []
    metrics = _RecordingMetrics()

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _json_response(request, _active_introspection())

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        client_id="rs+id/1",
        client_secret=SecretStr("sec%ret=val:2"),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
        metrics=metrics,
    ) as verifier:
        assert verifier.config.issuer == _ISSUER
        outcome = await verifier.verify("opaque.token-1", now=_NOW)

    assert verifier.closed is True
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.subject == "user-42"
    assert outcome.claims.client_id == "web-client"
    assert outcome.claims.email == "ada@example.com"
    assert outcome.claims.email_verified is True
    assert outcome.evidence.methods == frozenset({"opaque-token"})
    assert outcome.evidence.traits == frozenset({"federated"})
    assert any(name == "security.opaque.verify_duration" for name, _ in metrics.observations)

    request = seen[0]
    assert str(request.url) == f"https://{_PUBLIC_IP}/oauth2/introspect"
    assert request.headers["host"] == "idp.example"
    assert request.extensions["sni_hostname"] == "idp.example"
    expected_basic = base64.b64encode(b"rs%2Bid%2F1:sec%25ret%3Dval%3A2").decode("ascii")
    assert request.headers["authorization"] == f"Basic {expected_basic}"
    assert parse_qs(request.content.decode("utf-8")) == {
        "token": ["opaque.token-1"],
        "token_type_hint": ["access_token"],
    }
    assert await verifier.verify("opaque.token-1", now=_NOW) == VerificationUnavailable()


@pytest.mark.parametrize("mode", ["post", "bearer", "factory"])
async def test_introspection_supports_post_bearer_and_secret_factory(mode: str) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _json_response(request, _active_introspection())

    kwargs: dict[str, object] = {
        "introspection_endpoint": _INTROSPECT_URL,
        "token_type_hint": None,
        "transport": httpx.MockTransport(handler),
        "resolver": _public_resolver,
    }
    if mode == "post":
        kwargs.update(
            client_id="rs-post", client_secret=SecretStr("s-post"), client_auth=OAuthClientAuth.CLIENT_SECRET_POST
        )
    elif mode == "bearer":
        kwargs["bearer_token"] = SecretStr("rs-bearer-token")
    else:
        kwargs["bearer_token"] = lambda: SecretStr("minted-rs-bearer")

    async with OAuthIntrospectionVerifier(_introspection_config(), **cast("dict[str, Any]", kwargs)) as verifier:
        outcome = await verifier.verify("opaque.token-2", now=_NOW)

    assert isinstance(outcome, Authenticated)
    request = seen[0]
    form = parse_qs(request.content.decode("utf-8"))
    assert "token_type_hint" not in form
    if mode == "post":
        assert form == {"token": ["opaque.token-2"], "client_id": ["rs-post"], "client_secret": ["s-post"]}
    elif mode == "bearer":
        assert request.headers["authorization"] == "Bearer rs-bearer-token"
    else:
        assert request.headers["authorization"] == "Bearer minted-rs-bearer"


@pytest.mark.parametrize(
    ("status_code", "payload", "headers", "expected"),
    [
        (200, {"active": False}, None, InvalidCredentials()),
        (200, {"active": "true"}, None, VerificationUnavailable()),
        (200, {}, None, VerificationUnavailable()),
        (200, _active_introspection(aud="wrong-api"), None, InvalidCredentials()),
        (401, {"error": "invalid_client"}, None, VerificationUnavailable()),
        (403, {"error": "access_denied"}, None, VerificationUnavailable()),
        (302, {}, {"location": "https://other.example"}, VerificationUnavailable()),
        (429, {}, {"retry-after": "30"}, VerificationUnavailable(retry_after=30)),
        (503, {}, {"retry-after": "15"}, VerificationUnavailable(retry_after=15)),
    ],
)
async def test_introspection_maps_endpoint_statuses_and_active_flag(
    status_code: int,
    payload: object,
    headers: Mapping[str, str] | None,
    expected: InvalidCredentials | VerificationUnavailable,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _json_response(request, payload, status_code=status_code, headers=headers)

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    ) as verifier:
        outcome = await verifier.verify("opaque.token-3", now=_NOW)

    assert outcome == expected


async def test_introspection_sanitizes_secret_factory_ssrf_and_malformed_body() -> None:
    def failing_secret() -> SecretStr:
        msg = "vault unreachable"
        raise RuntimeError(msg)

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        bearer_token=lambda: cast("Any", "not-secret"),
        transport=httpx.MockTransport(lambda req: _json_response(req, _active_introspection())),
        resolver=_public_resolver,
    ) as bad_factory:
        assert await bad_factory.verify("opaque.tok", now=_NOW) == VerificationUnavailable()

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        client_id="rs",
        client_secret=failing_secret,
        transport=httpx.MockTransport(lambda req: _json_response(req, _active_introspection())),
        resolver=_public_resolver,
    ) as raising_secret:
        assert await raising_secret.verify("opaque.tok", now=_NOW) == VerificationUnavailable()
        await raising_secret.aclose()
        await raising_secret.aclose()

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(lambda req: _json_response(req, _active_introspection())),
        resolver=_private_resolver,
    ) as ssrf_blocked:
        assert await ssrf_blocked.verify("opaque.tok", now=_NOW) == VerificationUnavailable()
        assert await ssrf_blocked.verify("bad token", now=_NOW) == InvalidCredentials()
        assert await ssrf_blocked.verify("opaque.tok", now=_NOW.replace(tzinfo=None)) == InvalidCredentials()

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        allow_private_hosts=True,
        http_policy=HTTPPolicy(maximum_response_bytes=16),
        transport=httpx.MockTransport(lambda req: _json_response(req, _active_introspection())),
        resolver=_private_resolver,
    ) as oversized:
        assert await oversized.verify("opaque.tok", now=_NOW) == VerificationUnavailable()

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint="http://localhost:8080/introspect",
        client_id="rs",
        client_secret=SecretStr("secret"),
        allow_loopback_http=True,
        transport=httpx.MockTransport(lambda req: _json_response(req, _active_introspection())),
        resolver=_loopback_resolver,
    ) as loopback:
        outcome = await loopback.verify("opaque.tok", now=_NOW)
        assert isinstance(outcome, Authenticated)


async def test_introspection_userinfo_enrichment_runs_only_after_primary_validation() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/oauth2/introspect":
            return _json_response(request, _active_introspection(sub=None, email=None, email_verified=None))
        assert request.headers["authorization"] == "Bearer opaque.with-userinfo"
        return _json_response(
            request, {"sub": "user-42", "email": "ada@example.com", "email_verified": True, "name": "Ada"}
        )

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        userinfo_endpoint=_USERINFO_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    ) as verifier:
        outcome = await verifier.verify("opaque.with-userinfo", now=_NOW)

    assert calls == ["/oauth2/introspect", "/oauth2/userinfo"]
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.subject == "user-42"
    assert outcome.claims.email == "ada@example.com"
    assert outcome.claims.email_verified is True
    assert outcome.claims.userinfo == {
        "sub": "user-42",
        "email": "ada@example.com",
        "email_verified": True,
        "name": "Ada",
    }

    mismatch_calls: list[str] = []

    def mismatch_handler(request: httpx.Request) -> httpx.Response:
        mismatch_calls.append(request.url.path)
        if request.url.path == "/oauth2/introspect":
            return _json_response(request, _active_introspection(aud="wrong-api"))
        return _json_response(request, {"sub": "user-42"})

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        userinfo_endpoint=_USERINFO_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(mismatch_handler),
        resolver=_public_resolver,
    ) as skipped_userinfo:
        assert await skipped_userinfo.verify("opaque.bad-aud", now=_NOW) == InvalidCredentials()
    assert mismatch_calls == ["/oauth2/introspect"]


@pytest.mark.parametrize(
    ("userinfo_status", "userinfo_payload", "userinfo_headers", "expected"),
    [
        (200, {"sub": "different-user"}, None, InvalidCredentials()),
        (401, {"error": "invalid_token"}, None, InvalidCredentials()),
        (429, {"error": "rate_limited"}, {"retry-after": "12"}, VerificationUnavailable(retry_after=12)),
    ],
)
async def test_introspection_userinfo_handles_mismatch_rejection_and_rate_limit(
    userinfo_status: int,
    userinfo_payload: dict[str, object],
    userinfo_headers: Mapping[str, str] | None,
    expected: InvalidCredentials | VerificationUnavailable,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth2/introspect":
            return _json_response(request, _active_introspection(sub="user-42"))
        return _json_response(request, userinfo_payload, status_code=userinfo_status, headers=userinfo_headers)

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        userinfo_endpoint=_USERINFO_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    ) as verifier:
        assert await verifier.verify("opaque.userinfo-case", now=_NOW) == expected


async def test_introspection_userinfo_sanitizes_transport_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth2/introspect":
            return _json_response(request, _active_introspection(sub="user-42"))
        msg = "userinfo network failure"
        raise httpx.ConnectError(msg, request=request)

    async with OAuthIntrospectionVerifier(
        _introspection_config(),
        introspection_endpoint=_INTROSPECT_URL,
        userinfo_endpoint=_USERINFO_URL,
        client_id="rs",
        client_secret=SecretStr("secret"),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    ) as verifier:
        assert await verifier.verify("opaque.userinfo-net", now=_NOW) == VerificationUnavailable()


async def test_google_tokeninfo_posts_authorization_header_and_normalizes_string_claims() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/v1/userinfo":
            return _json_response(request, {"sub": "110248495921238986420", "name": "Ada"})
        return _json_response(request, _google_tokeninfo_payload())

    async with GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        client_ids="1234.apps.googleusercontent.com",
        required_scopes=frozenset({"openid"}),
        userinfo_endpoint=GOOGLE_USERINFO_ENDPOINT,
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    ) as verifier:
        assert verifier.config.issuer == GOOGLE_ISSUER
        outcome = await verifier.verify("google.opaque.token", now=_NOW)

    assert verifier.closed is True
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.issuer == GOOGLE_ISSUER
    assert outcome.claims.subject == "110248495921238986420"
    assert outcome.claims.client_id == "1234.apps.googleusercontent.com"
    assert outcome.claims.email == "ada@example.com"
    assert outcome.claims.email_verified is True
    assert outcome.claims.userinfo == {"sub": "110248495921238986420", "name": "Ada"}
    assert outcome.evidence.authenticated_at == _NOW

    tokeninfo_request = seen[0]
    assert tokeninfo_request.method == "POST"
    assert tokeninfo_request.url.path == "/tokeninfo"
    assert not tokeninfo_request.url.query
    assert tokeninfo_request.headers["host"] == "oauth2.googleapis.com"
    assert tokeninfo_request.headers["authorization"] == "Bearer google.opaque.token"
    assert "google.opaque.token" not in str(tokeninfo_request.url)
    assert GOOGLE_TOKENINFO_ENDPOINT == "https://oauth2.googleapis.com/tokeninfo"
    assert await verifier.verify("google.opaque.token", now=_NOW) == VerificationUnavailable()


@pytest.mark.parametrize(
    ("status_code", "payload", "headers", "expected"),
    [
        (400, {"error": "invalid_token"}, None, InvalidCredentials()),
        (401, {"error": "invalid_token"}, None, InvalidCredentials()),
        (429, {}, {"retry-after": "20"}, VerificationUnavailable(retry_after=20)),
        (503, {}, None, VerificationUnavailable()),
        (200, _google_tokeninfo_payload(exp="not-a-number"), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=True), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=12.5), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=-1), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=999_999_999_999), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=None, expires_in="0"), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=None, expires_in=999_999_999_999), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(exp=None, expires_in=None), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(email_verified="yes"), None, InvalidCredentials()),
        (200, _google_tokeninfo_payload(aud="other.apps.googleusercontent.com"), None, InvalidCredentials()),
    ],
)
async def test_google_tokeninfo_maps_error_and_malformed_responses(
    status_code: int,
    payload: object,
    headers: Mapping[str, str] | None,
    expected: InvalidCredentials | VerificationUnavailable,
) -> None:
    async with GoogleTokenInfoVerifier(
        audiences=frozenset({"1234.apps.googleusercontent.com"}),
        transport=httpx.MockTransport(
            lambda req: _json_response(req, payload, status_code=status_code, headers=headers)
        ),
        resolver=_public_resolver,
    ) as verifier:
        outcome = await verifier.verify("google.opaque.token", now=_NOW)

    assert outcome == expected


async def test_google_tokeninfo_accepts_expires_in_fallback_int_exp_and_boolean_email_verified() -> None:
    async with GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=httpx.MockTransport(
            lambda req: _json_response(
                req, _google_tokeninfo_payload(exp=None, expires_in="600", email_verified="false")
            )
        ),
        resolver=_public_resolver,
    ) as verifier:
        outcome = await verifier.verify("google.opaque.token", now=_NOW)

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.expires_at == _NOW + timedelta(seconds=600)
    assert outcome.claims.email_verified is False

    int_exp = int((_NOW + timedelta(minutes=15)).timestamp())
    async with GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=httpx.MockTransport(
            lambda req: _json_response(req, _google_tokeninfo_payload(exp=int_exp, email_verified=True))
        ),
        resolver=_public_resolver,
    ) as int_verifier:
        int_outcome = await int_verifier.verify("google.opaque.int", now=_NOW)
        assert isinstance(int_outcome, Authenticated)
        assert int_outcome.claims.email_verified is True
        assert await int_verifier.verify("bad token", now=_NOW) == InvalidCredentials()
        assert await int_verifier.verify("google.opaque.int", now=_NOW.replace(tzinfo=None)) == InvalidCredentials()

    async with GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=httpx.MockTransport(
            lambda req: _json_response(req, _google_tokeninfo_payload(email=None, email_verified=None))
        ),
        resolver=_private_resolver,
    ) as ssrf_verifier:
        assert await ssrf_verifier.verify("google.opaque.ssrf", now=_NOW) == VerificationUnavailable()

    async with GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=httpx.MockTransport(
            lambda req: _json_response(req, _google_tokeninfo_payload(email=None, email_verified=None))
        ),
        resolver=_public_resolver,
    ) as no_email_verifier:
        no_email_outcome = await no_email_verifier.verify("google.opaque.noemail", now=_NOW)
        assert isinstance(no_email_outcome, Authenticated)
        assert no_email_outcome.claims.email is None
        assert no_email_outcome.claims.email_verified is False


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"audiences": ""}, "JWT identifiers"),
        ({"audiences": frozenset()}, "must not be empty"),
        ({"audiences": cast("Any", ["a"])}, "string or set"),
        ({"audiences": frozenset({cast("str", 1)})}, "normalized strings"),
        ({"audiences": "aud-1", "tokeninfo_endpoint": "http://oauth2.googleapis.com/tokeninfo"}, "exact HTTPS URL"),
    ],
)
def test_google_tokeninfo_rejects_invalid_configuration(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        GoogleTokenInfoVerifier(**cast("dict[str, Any]", kwargs))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"ttl": timedelta(0)}, "at most 5 minutes"),
        ({"ttl": timedelta(minutes=6)}, "at most 5 minutes"),
        ({"ttl": cast("Any", 60)}, "at most 5 minutes"),
        ({"maximum_entries": 0}, "maximum_entries"),
        ({"maximum_entries": True}, "maximum_entries"),
        ({"maximum_entries": 200_000}, "maximum_entries"),
    ],
)
def test_opaque_token_cache_policy_validates_bounds(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        OpaqueTokenCachePolicy(**cast("dict[str, Any]", kwargs))


async def test_cached_opaque_verifier_keys_by_sha256_bounds_expiry_evicts_lru_and_coalesces() -> None:
    gate = asyncio.Event()
    calls: list[str] = []
    metrics = _RecordingMetrics()
    close_calls = 0

    class _SlowVerifier:
        async def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims] | InvalidCredentials:
            presented = token
            calls.append(presented)
            if presented.endswith(".invalid"):
                return InvalidCredentials()
            if presented.endswith(".coalesce"):
                await gate.wait()
            expiry = now + timedelta(seconds=20) if presented.endswith(".short") else now + timedelta(minutes=10)
            return Authenticated(
                claims=OpaqueTokenClaims(
                    issuer=_ISSUER,
                    subject=f"sub:{token}",
                    audiences=frozenset({"api"}),
                    client_id="c1",
                    scopes=frozenset({"openid"}),
                    expires_at=expiry,
                ),
                evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=now),
            )

        async def aclose(self) -> None:
            nonlocal close_calls
            close_calls += 1

    async with CachedOpaqueTokenVerifier(
        _SlowVerifier(), policy=OpaqueTokenCachePolicy(ttl=timedelta(seconds=60), maximum_entries=2), metrics=metrics
    ) as cached:
        assert cached.policy.maximum_entries == 2

        first = await cached.verify("opaque.one", now=_NOW)
        second = await cached.verify("opaque.one", now=_NOW + timedelta(seconds=30))
        assert first == second
        assert calls == ["opaque.one"]
        assert "security.opaque.cache_miss" in metrics.increments
        assert "security.opaque.cache_hit" in metrics.increments

        expected_digest = hashlib.sha256(b"opaque.one").digest()
        stored_keys = tuple(cast("Any", cached)._entries.keys())  # noqa: SLF001
        assert stored_keys == (expected_digest,)
        assert "opaque.one" not in repr(cached)

        short_outcome = await cached.verify("opaque.short", now=_NOW)
        assert isinstance(short_outcome, Authenticated)
        assert await cached.verify("opaque.short", now=_NOW + timedelta(seconds=19)) == short_outcome
        assert len(calls) == 2
        await cached.verify("opaque.short", now=_NOW + timedelta(seconds=20))
        assert len(calls) == 3

        assert await cached.verify("opaque.invalid", now=_NOW) == InvalidCredentials()
        assert await cached.verify("opaque.invalid", now=_NOW) == InvalidCredentials()
        assert calls.count("opaque.invalid") == 2

        await cached.verify("opaque.one", now=_NOW)
        await cached.verify("opaque.two", now=_NOW)
        await cached.verify("opaque.three", now=_NOW)
        assert len(cast("Any", cached)._entries) == 2  # noqa: SLF001

        cached.invalidate("opaque.three")
        cached.clear()
        assert len(cast("Any", cached)._entries) == 0  # noqa: SLF001

        task_a = asyncio.create_task(cached.verify("opaque.coalesce", now=_NOW))
        task_b = asyncio.create_task(cached.verify("opaque.coalesce", now=_NOW))
        await asyncio.sleep(0)
        task_a.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_a
        gate.set()
        outcome_b = await task_b
        assert isinstance(outcome_b, Authenticated)
        assert calls.count("opaque.coalesce") == 1

    assert cached.closed is True
    assert close_calls == 1
    assert await cached.verify("opaque.one", now=_NOW) == VerificationUnavailable()


def test_cached_opaque_verifier_validates_inputs() -> None:
    class _AsyncVerifier:
        async def verify(self, token: str, *, now: datetime) -> InvalidCredentials:
            del token, now
            return InvalidCredentials()

    with pytest.raises(ImproperlyConfiguredException, match="async OpaqueTokenVerifier"):
        CachedOpaqueTokenVerifier(cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="OpaqueTokenCachePolicy"):
        CachedOpaqueTokenVerifier(_AsyncVerifier(), policy=cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="verifier_owned"):
        CachedOpaqueTokenVerifier(_AsyncVerifier(), verifier_owned=cast("Any", 1))


async def test_cached_opaque_verifier_handles_cancellation_close_in_flight_errors_and_expiry_edges() -> None:
    gate = asyncio.Event()
    close_calls = 0

    class _EdgeVerifier:
        async def verify(self, token: str, *, now: datetime) -> Authenticated[OpaqueTokenClaims] | InvalidCredentials:
            presented = token
            if presented == "opaque.boom":
                msg = "upstream exploded"
                raise RuntimeError(msg)
            if presented == "opaque.already-expired":
                return Authenticated(
                    claims=OpaqueTokenClaims(
                        issuer=_ISSUER,
                        subject="sub:expired",
                        audiences=frozenset({"api"}),
                        client_id="c1",
                        scopes=frozenset(),
                        expires_at=now - timedelta(seconds=1),
                    ),
                    evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=now),
                )
            if presented in {"opaque.wait-cancel", "opaque.wait-close", "opaque.wait-expire"}:
                await gate.wait()
            expiry = (
                now + timedelta(seconds=5)
                if presented in {"opaque.prune-me", "opaque.wait-expire"}
                else now + timedelta(minutes=5)
            )
            return Authenticated(
                claims=OpaqueTokenClaims(
                    issuer=_ISSUER,
                    subject=f"sub:{presented}",
                    audiences=frozenset({"api"}),
                    client_id="c1",
                    scopes=frozenset(),
                    expires_at=expiry,
                ),
                evidence=AuthenticationEvidence(mechanism="bearer", slot="opaque", authenticated_at=now),
            )

        async def aclose(self) -> None:
            nonlocal close_calls
            close_calls += 1

    cached = CachedOpaqueTokenVerifier(
        _EdgeVerifier(),
        policy=OpaqueTokenCachePolicy(ttl=timedelta(seconds=60), maximum_entries=4),
        verifier_owned=False,
    )
    assert await cached.verify("bad token", now=_NOW) == InvalidCredentials()
    assert await cached.verify("opaque.ok", now=_NOW.replace(tzinfo=None)) == InvalidCredentials()
    assert await cached.verify("opaque.boom", now=_NOW) == VerificationUnavailable()
    assert await cached.verify("opaque.already-expired", now=_NOW) == InvalidCredentials()
    assert len(cast("Any", cached)._entries) == 0  # noqa: SLF001

    cached.invalidate("non-ascii-\u00e9")
    cached.invalidate("opaque.absent")

    assert isinstance(await cached.verify("opaque.prune-me", now=_NOW), Authenticated)
    assert isinstance(await cached.verify("opaque.fresh", now=_NOW + timedelta(seconds=10)), Authenticated)
    assert len(cast("Any", cached)._entries) == 1  # noqa: SLF001

    sole_task = asyncio.create_task(cached.verify("opaque.wait-cancel", now=_NOW))
    await asyncio.sleep(0)
    sole_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await sole_task
    await asyncio.sleep(0)

    first_waiter = asyncio.create_task(cached.verify("opaque.wait-expire", now=_NOW))
    late_waiter = asyncio.create_task(cached.verify("opaque.wait-expire", now=_NOW + timedelta(seconds=10)))
    await asyncio.sleep(0)
    gate.set()
    assert isinstance(await first_waiter, Authenticated)
    assert await late_waiter == InvalidCredentials()

    gate.clear()
    in_flight_task = asyncio.create_task(cached.verify("opaque.wait-close", now=_NOW))
    await asyncio.sleep(0)
    await cached.aclose()
    await cached.aclose()
    assert await in_flight_task == VerificationUnavailable()
    assert close_calls == 0

    class _NoCloseVerifier:
        async def verify(self, token: str, *, now: datetime) -> InvalidCredentials:
            del token, now
            return InvalidCredentials()

    no_close_cache = CachedOpaqueTokenVerifier(_NoCloseVerifier())
    await no_close_cache.aclose()
    assert no_close_cache.closed is True


class _TwoMethodOpaqueTransport:
    """Minimal 2-method ``HTTPTransport`` for opaque verifier contract tests."""

    def __init__(self, payload: Mapping[str, object], *, headers: Mapping[str, str] | None = None) -> None:
        self._payload = payload
        self._headers = {"content-type": "application/json", **(headers or {})}
        self.calls: list[tuple[str, str, dict[str, str], dict[str, str] | None, str | None]] = []
        self.close_count = 0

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
        del json_body, maximum_bytes
        self.calls.append((method, url, dict(headers), None if data is None else dict(data), sni_hostname))
        return HTTPOutcome(status_code=200, body=json.dumps(self._payload).encode("utf-8"), headers=self._headers)

    async def aclose(self) -> None:
        self.close_count += 1


def _build_opaque_verifier(
    verifier_kind: str, *, transport: object | None = None, http_backend: Any = None
) -> OAuthIntrospectionVerifier | GoogleTokenInfoVerifier:
    if verifier_kind == "introspection":
        return OAuthIntrospectionVerifier(
            _introspection_config(),
            introspection_endpoint=_INTROSPECT_URL,
            client_id="rs",
            client_secret=SecretStr("test-secret-placeholder"),
            transport=cast("Any", transport),
            resolver=_public_resolver,
            http_backend=http_backend,
        )
    return GoogleTokenInfoVerifier(
        audiences="1234.apps.googleusercontent.com",
        transport=cast("Any", transport),
        resolver=_public_resolver,
        http_backend=http_backend,
    )


@pytest.mark.parametrize("verifier_kind", ["introspection", "google"])
async def test_opaque_verifiers_support_two_method_transport_and_reopen_cycle(verifier_kind: str) -> None:
    payload = _active_introspection() if verifier_kind == "introspection" else _google_tokeninfo_payload()
    transport = _TwoMethodOpaqueTransport(payload)
    assert isinstance(transport, HTTPTransport)

    verifier = _build_opaque_verifier(verifier_kind, transport=transport)
    assert isinstance(await verifier.verify("test-token-placeholder", now=_NOW), Authenticated)
    await verifier.aclose()
    assert verifier.closed is True
    assert transport.close_count == 1
    assert await verifier.verify("test-token-placeholder", now=_NOW) == VerificationUnavailable()

    await verifier.aopen()
    assert verifier.closed is False
    assert isinstance(await verifier.verify("test-token-placeholder", now=_NOW), Authenticated)
    await verifier.aclose()
    assert transport.close_count == 2

    method, url, headers, data, sni_hostname = transport.calls[0]
    expected_host = "idp.example" if verifier_kind == "introspection" else "oauth2.googleapis.com"
    assert method == "POST"
    assert url.startswith(f"https://{_PUBLIC_IP}/")
    assert headers["Host"] == expected_host
    assert headers["Accept-Encoding"] == "identity"
    assert sni_hostname == expected_host
    if verifier_kind == "introspection":
        assert data == {"token": "test-token-placeholder", "token_type_hint": "access_token"}
    else:
        assert data is None


@pytest.mark.parametrize("verifier_kind", ["introspection", "google"])
async def test_opaque_verifiers_support_httpx_reopen_cycle_and_gzip_fail_closed(verifier_kind: str) -> None:
    payload = _active_introspection() if verifier_kind == "introspection" else _google_tokeninfo_payload()
    verifier = _build_opaque_verifier(
        verifier_kind, transport=httpx.MockTransport(lambda req: _json_response(req, payload))
    )
    assert isinstance(await verifier.verify("test-token-placeholder", now=_NOW), Authenticated)
    await verifier.aclose()
    assert await verifier.verify("test-token-placeholder", now=_NOW) == VerificationUnavailable()
    await verifier.aopen()
    assert isinstance(await verifier.verify("test-token-placeholder", now=_NOW), Authenticated)
    await verifier.aclose()

    gzipped = _build_opaque_verifier(
        verifier_kind,
        transport=httpx.MockTransport(lambda req: _json_response(req, payload, headers={"content-encoding": "gzip"})),
    )
    async with gzipped:
        assert await gzipped.verify("test-token-placeholder", now=_NOW) == VerificationUnavailable()


@pytest.mark.parametrize("verifier_kind", ["introspection", "google"])
async def test_opaque_verifiers_support_opt_in_httpx2_backend(verifier_kind: str) -> None:
    if not HTTPX2_INSTALLED:
        pytest.skip("httpx2 optional extra is not installed")
    httpx2 = import_module("httpx2")
    payload = _active_introspection() if verifier_kind == "introspection" else _google_tokeninfo_payload()

    def handler(request: Any) -> Any:
        return httpx2.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
            request=request,
        )

    async with _build_opaque_verifier(
        verifier_kind, transport=httpx2.MockTransport(handler), http_backend="httpx2"
    ) as verifier:
        assert isinstance(await verifier.verify("test-token-placeholder", now=_NOW), Authenticated)


@pytest.mark.parametrize("verifier_kind", ["introspection", "google"])
@pytest.mark.parametrize(
    ("transport_kind", "http_backend", "match"),
    [
        ("custom", "httpx", "HTTPTransport cannot be combined"),
        ("httpx", "httpx2", r"httpx\.AsyncBaseTransport cannot be combined"),
        ("none", "urllib", "Provider HTTP backend"),
    ],
)
def test_opaque_verifiers_reject_mismatched_transport_and_backend(
    verifier_kind: str, transport_kind: str, http_backend: Any, match: str
) -> None:
    transport: object | None = None
    if transport_kind == "custom":
        transport = _TwoMethodOpaqueTransport({})
    elif transport_kind == "httpx":
        transport = httpx.MockTransport(lambda req: _json_response(req, {}))
    with pytest.raises(ImproperlyConfiguredException, match=match):
        _build_opaque_verifier(verifier_kind, transport=transport, http_backend=http_backend)


@pytest.mark.parametrize("verifier_kind", ["introspection", "google"])
def test_opaque_verifiers_reject_httpx2_transport_with_httpx_backend(verifier_kind: str) -> None:
    if not HTTPX2_INSTALLED:
        pytest.skip("httpx2 optional extra is not installed")
    httpx2 = import_module("httpx2")

    def handler(request: Any) -> Any:
        return httpx2.Response(200, request=request)

    transport = httpx2.MockTransport(handler)
    with pytest.raises(ImproperlyConfiguredException, match=r"httpx2\.AsyncBaseTransport cannot be combined"):
        _build_opaque_verifier(verifier_kind, transport=transport, http_backend="httpx")
