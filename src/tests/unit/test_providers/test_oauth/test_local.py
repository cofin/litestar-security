"""GitHub OAuth provider unit tests."""

import json
from collections.abc import Callable, Coroutine
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any, TypeAlias, cast
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from anyio import Event
from litestar.serialization import encode_json

from litestar_security.providers.oauth import (
    GitHubOAuthProvider,
    OAuthOperation,
    OAuthProviderError,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from tests.fixtures.collaborators import RecordingDNSResolver

Handler: TypeAlias = (
    Callable[[httpx2.Request], httpx2.Response] | Callable[[httpx2.Request], Coroutine[Any, Any, httpx2.Response]]
)


NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)


def transaction(*, scopes: frozenset[str] = frozenset({"read:user", "user:email"})) -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=b"s" * 32,
        binding_digest=b"b" * 32,
        operation=OAuthOperation.LOGIN,
        provider="github",
        expected_issuer="https://github.com",
        redirect_uri="https://app.example.com/auth/oauth/github/callback",
        return_to="/",
        requested_scopes=scopes,
        pkce_verifier=SecretStr("v" * 43),
        nonce=None,
        expires_at=NOW + timedelta(minutes=10),
    )


def start() -> OAuthTransactionStart:
    return OAuthTransactionStart(
        state=SecretStr("state"),
        browser_binding=SecretStr("binding"),
        pkce_challenge="challenge",
        nonce=None,
        transaction=transaction(),
    )


def tokens(*, scopes: frozenset[str] = frozenset({"read:user", "user:email"})) -> ProviderTokenSet:
    return ProviderTokenSet(
        access_token=SecretStr("access-token"),
        token_type="Bearer",  # noqa: S106 - standardized OAuth token type, not a credential
        scopes=scopes,
        expires_at=NOW + timedelta(hours=1),
    )


def provider(handler: Handler, *, resolver: RecordingDNSResolver | None = None) -> GitHubOAuthProvider:
    default_resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": ("93.184.216.34",)})
    return GitHubOAuthProvider(
        client_id="client-id",
        client_secret=SecretStr("client-secret"),
        transport=httpx2.MockTransport(handler),
        resolver=default_resolver if resolver is None else resolver,
    )


def test_github_authorization_uses_code_pkce_and_fixed_endpoints() -> None:
    github = provider(lambda request: httpx2.Response(500, request=request))

    url = github.build_authorization_url(start())
    query = parse_qs(urlsplit(url).query)

    assert url.startswith("https://github.com/login/oauth/authorize?")
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] == ["challenge"]
    assert query["scope"] == ["read:user user:email"]


async def test_github_refetches_profile_and_verified_email_each_login() -> None:
    calls: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request.url.path)
        if request.url.path == "/user":
            return httpx2.Response(200, json={"id": 123456, "login": "octocat", "name": "The Octocat"})
        if request.url.path == "/user/emails":
            return httpx2.Response(
                200,
                json=[
                    {"email": "unverified@example.com", "verified": False, "primary": False},
                    {"email": "octocat@example.com", "verified": True, "primary": True},
                ],
            )
        raise AssertionError(request.url)

    github = provider(handler)

    first = await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)
    second = await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert first == second
    assert first.provider == "github"
    assert first.issuer == "https://github.com"
    assert first.subject == "123456"
    assert first.subject != first.email
    assert first.display_name == "The Octocat"
    assert first.email == "octocat@example.com"
    assert first.email_verified is True
    assert calls == ["/user", "/user/emails", "/user", "/user/emails"]


async def test_github_fetches_profile_and_verified_email_concurrently() -> None:
    both_started = Event()
    started: list[str] = []

    async def handler(request: httpx2.Request) -> httpx2.Response:
        started.append(request.url.path)
        if len(started) == 2:
            both_started.set()
        await both_started.wait()
        if request.url.path == "/user":
            return httpx2.Response(200, json={"id": 7, "login": "user"})
        return httpx2.Response(200, json=[{"email": "user@example.com", "verified": True, "primary": True}])

    identity = await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert set(started) == {"/user", "/user/emails"}
    assert identity.email == "user@example.com"


async def test_github_never_uses_unverified_email() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/user":
            return httpx2.Response(200, json={"id": 7, "login": "user", "email": "public@example.com"})
        return httpx2.Response(200, json=[{"email": "unverified@example.com", "verified": False, "primary": True}])

    identity = await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert identity.subject == "7"
    assert identity.email is None
    assert identity.email_verified is False


async def test_github_rejects_missing_required_scope() -> None:
    github = provider(lambda request: httpx2.Response(500, request=request))

    with pytest.raises(OAuthProviderError):
        await github.resolve_identity(tokens(scopes=frozenset({"read:user"})), transaction=transaction(), now=NOW)


@pytest.mark.parametrize("status_code", [401, 403, 429, 500])
async def test_github_collapses_api_and_rate_limit_errors(status_code: int) -> None:
    github = provider(
        lambda request: httpx2.Response(
            status_code, headers={"retry-after": "60"}, json={"message": "secret"}, request=request
        )
    )

    with pytest.raises(OAuthProviderError, match="OAuth provider request failed") as captured:
        await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert captured.value.retry_after == (60 if status_code in {403, 429} else None)
    assert "secret" not in repr(captured.value)


async def test_github_revocation_uses_application_endpoint_and_basic_auth() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(204, request=request)

    github = provider(handler)

    await github.revoke(SecretStr("access-token"), token_type_hint="access_token")  # noqa: S106 - OAuth token kind

    request = seen[0]
    assert request.method == "DELETE"
    assert request.url == "https://93.184.216.34/applications/client-id/token"
    assert request.headers["host"] == "api.github.com"
    assert request.extensions["sni_hostname"] == "api.github.com"
    assert request.headers["authorization"].startswith("Basic ")
    assert request.read() == b'{"access_token":"access-token"}'


async def test_github_closed_client_precedes_invalid_revoke_hint() -> None:
    github = provider(lambda request: httpx2.Response(204, request=request))
    await github.aclose()

    with pytest.raises(OAuthProviderError, match="OAuth provider client is closed"):
        await github.revoke(SecretStr("access-token"), token_type_hint="invalid")  # noqa: S106 - invalid token hint


@pytest.mark.parametrize("answers", [(), ("not-an-ip-address",), ("10.0.0.1",), ("93.184.216.34", "127.0.0.1")])
async def test_github_api_rejects_empty_or_non_public_dns_answers(answers: tuple[str, ...]) -> None:
    called = False

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal called
        called = True
        return httpx2.Response(200, json={}, request=request)

    resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": answers})
    github = provider(handler, resolver=resolver)
    try:
        with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
            await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)
        with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
            await github.revoke(
                SecretStr("access-token"),
                token_type_hint="access_token",  # noqa: S106 - OAuth token kind
            )
    finally:
        await github.aclose()

    assert called is False


async def test_github_delegates_code_exchange_refresh_and_close() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "access_token": "new-access",
                "refresh_token": "new-refresh",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "read:user,user:email",
            },
            request=request,
        )

    github = provider(handler)

    exchanged = await github.exchange_code(code=SecretStr("code"), transaction=transaction(), now=NOW)
    refreshed = await github.refresh(SecretStr("refresh"), now=NOW)
    await github.aclose()

    assert exchanged.access_token.get_secret_value() == "new-access"
    assert refreshed.refresh_token is not None
    assert github.oauth.closed


@pytest.mark.parametrize(
    ("extra", "expires_at"),
    [({}, None), ({"expires_in": 28800}, NOW + timedelta(hours=8))],
    ids=["oauth-app", "expiring-user-token"],
)
async def test_github_accepts_documented_token_response(extra: dict[str, object], expires_at: datetime | None) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        payload = {"access_token": "gho_access", "token_type": "bearer", "scope": "read:user,user:email", **extra}
        return httpx2.Response(200, json=payload, request=request)

    exchanged = await provider(handler).exchange_code(code=SecretStr("code"), transaction=transaction(), now=NOW)

    assert exchanged.scopes == frozenset({"read:user", "user:email"})
    assert exchanged.expires_at == expires_at


async def test_github_rejects_invalid_or_failed_revocation() -> None:
    github = provider(lambda request: httpx2.Response(500, request=request))

    with pytest.raises(OAuthProviderError):
        await github.revoke(SecretStr("access"), token_type_hint="refresh_token")  # noqa: S106 - OAuth token kind
    with pytest.raises(OAuthProviderError):
        await github.revoke(SecretStr("access"), token_type_hint=None)


async def test_github_sanitizes_revocation_transport_failure() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        detail = "secret"
        raise httpx2.ConnectError(detail, request=request)

    with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
        await provider(handler).revoke(SecretStr("access"), token_type_hint=None)


@pytest.mark.parametrize(
    "profile",
    [
        {},
        {"id": True, "login": "user"},
        {"id": 0, "login": "user"},
        {"id": 1, "login": ""},
        {"id": 1, "login": "user", "name": 1},
    ],
)
async def test_github_rejects_malformed_profile(profile: dict[str, object]) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/user":
            return httpx2.Response(200, json=profile)
        return httpx2.Response(200, json=[])

    with pytest.raises(OAuthProviderError):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize(
    "emails",
    [
        {},
        [{"email": 1, "verified": True, "primary": True}],
        [{"email": "a@example.com", "verified": "true", "primary": True}],
        [{"email": "a@example.com", "verified": True, "primary": "true"}],
    ],
)
async def test_github_rejects_malformed_email_response(emails: object) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/user":
            return httpx2.Response(200, json={"id": 1, "login": "user"})
        return httpx2.Response(200, json=emails)

    with pytest.raises(OAuthProviderError):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize(("content_type", "body"), [("text/plain", b"{}"), ("application/json", b"{")])
async def test_github_rejects_invalid_api_documents(content_type: str, body: bytes) -> None:
    github = provider(
        lambda request: httpx2.Response(200, headers={"content-type": content_type}, content=body, request=request)
    )

    with pytest.raises(OAuthProviderError):
        await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize(
    ("profile", "emails"), [([], []), ({"id": 1, "login": "user"}, {}), ({"id": 1, "login": "user"}, [1])]
)
async def test_github_rejects_wrong_api_shapes(profile: object, emails: object) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=profile if request.url.path == "/user" else emails, request=request)

    with pytest.raises(OAuthProviderError):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


async def test_github_sanitizes_profile_transport_failure() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        detail = "secret"
        raise httpx2.ConnectError(detail, request=request)

    with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize("retry_after", [None, "invalid", "0", "86401"])
async def test_github_ignores_invalid_retry_after(retry_after: str | None) -> None:
    headers = {} if retry_after is None else {"retry-after": retry_after}
    github = provider(lambda request: httpx2.Response(429, headers=headers, request=request))

    with pytest.raises(OAuthProviderError) as captured:
        await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert captured.value.retry_after is None


def test_provider_identity_deep_freezes_raw_github_values() -> None:
    identity = ProviderIdentity(
        provider="github",
        issuer="https://github.com",
        subject="1",
        display_name="user",
        email=None,
        email_verified=False,
        raw_claims={"login": "user", "plan": {"name": "free", "collaborators": 0}, "items": [1, 2]},
    )
    nested = identity.raw_claims["plan"]

    assert identity.raw_claims["items"] == (1, 2)
    with pytest.raises(TypeError):
        cast("Any", identity.raw_claims)["login"] = "changed"
    with pytest.raises(TypeError):
        cast("Any", nested).clear()

    expected = {"login": "user", "plan": {"name": "free", "collaborators": 0}, "items": [1, 2]}
    assert json.loads(encode_json(identity.raw_claims)) == expected
    assert json.loads(encode_json(dict(identity.raw_claims))) == expected
    assert json.loads(json.dumps(identity.raw_claims)) == expected
    assert deepcopy(identity) == identity

    with pytest.raises(ValueError, match="Provider identity is invalid"):
        ProviderIdentity(
            provider="github",
            issuer="https://github.com",
            subject="1",
            display_name="user",
            email=None,
            email_verified=False,
            raw_claims={"nested": {1: "invalid"}},
        )
