"""GitHub OAuth provider unit tests."""

import base64
import json
from collections.abc import Callable, Coroutine, Mapping
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any, TypeAlias, cast
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from anyio import Event
from litestar.exceptions import ImproperlyConfiguredException, ServiceUnavailableException
from litestar.serialization import encode_json
from litestar.stores.memory import MemoryStore

from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security._typing import HTTPX2_INSTALLED, MissingDependencyError
from litestar_security.accounts import LocalAccount, TokenPair
from litestar_security.providers._http import HTTPOutcome
from litestar_security.providers.oauth import (
    OAUTH_BINDING_COOKIE_NAME,
    GitHubOAuthProvider,
    OAuthLocalAuthTransport,
    OAuthOperation,
    OAuthProviderError,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from litestar_security.providers.oauth._transactions import frontchannel_marker_key
from tests.fixtures.collaborators import RecordingDNSResolver

Handler: TypeAlias = (
    Callable[[httpx.Request], httpx.Response] | Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]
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
        token_type="Bearer",  # noqa: S106
        scopes=scopes,
        expires_at=NOW + timedelta(hours=1),
    )


def provider(handler: Handler, *, resolver: RecordingDNSResolver | None = None) -> GitHubOAuthProvider:
    default_resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": ("93.184.216.34",)})
    return GitHubOAuthProvider(
        client_id="client-id",
        client_secret=SecretStr("client-secret"),
        transport=httpx.MockTransport(handler),
        resolver=default_resolver if resolver is None else resolver,
    )


def test_github_authorization_uses_code_pkce_and_fixed_endpoints() -> None:
    github = provider(lambda request: httpx.Response(500, request=request))

    url = github.build_authorization_url(start())
    query = parse_qs(urlsplit(url).query)

    assert url.startswith("https://github.com/login/oauth/authorize?")
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] == ["challenge"]
    assert query["scope"] == ["read:user user:email"]


async def test_github_refetches_profile_and_verified_email_each_login() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 123456, "login": "octocat", "name": "The Octocat"})
        if request.url.path == "/user/emails":
            return httpx.Response(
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

    async def handler(request: httpx.Request) -> httpx.Response:
        started.append(request.url.path)
        if len(started) == 2:
            both_started.set()
        await both_started.wait()
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 7, "login": "user"})
        return httpx.Response(200, json=[{"email": "user@example.com", "verified": True, "primary": True}])

    identity = await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert set(started) == {"/user", "/user/emails"}
    assert identity.email == "user@example.com"


async def test_github_never_uses_unverified_email() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 7, "login": "user", "email": "public@example.com"})
        return httpx.Response(200, json=[{"email": "unverified@example.com", "verified": False, "primary": True}])

    identity = await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert identity.subject == "7"
    assert identity.email is None
    assert identity.email_verified is False


async def test_github_rejects_missing_required_scope() -> None:
    github = provider(lambda request: httpx.Response(500, request=request))

    with pytest.raises(OAuthProviderError):
        await github.resolve_identity(tokens(scopes=frozenset({"read:user"})), transaction=transaction(), now=NOW)


@pytest.mark.parametrize("status_code", [401, 403, 429, 500])
async def test_github_collapses_api_and_rate_limit_errors(status_code: int) -> None:
    github = provider(
        lambda request: httpx.Response(
            status_code, headers={"retry-after": "60"}, json={"message": "secret"}, request=request
        )
    )

    with pytest.raises(OAuthProviderError, match="OAuth provider request failed") as captured:
        await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)

    assert captured.value.retry_after == (60 if status_code in {403, 429} else None)
    assert "secret" not in repr(captured.value)


async def test_github_revocation_uses_application_endpoint_and_basic_auth() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204, request=request)

    github = provider(handler)

    await github.revoke(SecretStr("access-token"), token_type_hint="access_token")  # noqa: S106

    request = seen[0]
    assert request.method == "DELETE"
    assert request.url == "https://93.184.216.34/applications/client-id/token"
    assert request.headers["host"] == "api.github.com"
    assert request.extensions["sni_hostname"] == "api.github.com"
    assert request.headers["authorization"].startswith("Basic ")
    assert request.read() == b'{"access_token":"access-token"}'


async def test_github_closed_client_precedes_invalid_revoke_hint() -> None:
    github = provider(lambda request: httpx.Response(204, request=request))
    await github.aclose()

    with pytest.raises(OAuthProviderError, match="OAuth provider client is closed"):
        await github.revoke(SecretStr("access-token"), token_type_hint="invalid")  # noqa: S106


@pytest.mark.parametrize("answers", [(), ("not-an-ip-address",), ("10.0.0.1",), ("93.184.216.34", "127.0.0.1")])
async def test_github_api_rejects_empty_or_non_public_dns_answers(answers: tuple[str, ...]) -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={}, request=request)

    resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": answers})
    github = provider(handler, resolver=resolver)
    try:
        with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
            await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)
        with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
            await github.revoke(
                SecretStr("access-token"),
                token_type_hint="access_token",  # noqa: S106
            )
    finally:
        await github.aclose()

    assert called is False


async def test_github_delegates_code_exchange_refresh_and_close() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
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
    def handler(request: httpx.Request) -> httpx.Response:
        payload = {"access_token": "gho_access", "token_type": "bearer", "scope": "read:user,user:email", **extra}
        return httpx.Response(200, json=payload, request=request)

    exchanged = await provider(handler).exchange_code(code=SecretStr("code"), transaction=transaction(), now=NOW)

    assert exchanged.scopes == frozenset({"read:user", "user:email"})
    assert exchanged.expires_at == expires_at


async def test_github_rejects_invalid_or_failed_revocation() -> None:
    github = provider(lambda request: httpx.Response(500, request=request))

    with pytest.raises(OAuthProviderError):
        await github.revoke(SecretStr("access"), token_type_hint="refresh_token")  # noqa: S106
    with pytest.raises(OAuthProviderError):
        await github.revoke(SecretStr("access"), token_type_hint=None)


async def test_github_sanitizes_revocation_transport_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        detail = "secret"
        raise httpx.ConnectError(detail, request=request)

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
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user":
            return httpx.Response(200, json=profile)
        return httpx.Response(200, json=[])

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
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 1, "login": "user"})
        return httpx.Response(200, json=emails)

    with pytest.raises(OAuthProviderError):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize(("content_type", "body"), [("text/plain", b"{}"), ("application/json", b"{")])
async def test_github_rejects_invalid_api_documents(content_type: str, body: bytes) -> None:
    github = provider(
        lambda request: httpx.Response(200, headers={"content-type": content_type}, content=body, request=request)
    )

    with pytest.raises(OAuthProviderError):
        await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize(
    ("profile", "emails"), [([], []), ({"id": 1, "login": "user"}, {}), ({"id": 1, "login": "user"}, [1])]
)
async def test_github_rejects_wrong_api_shapes(profile: object, emails: object) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=profile if request.url.path == "/user" else emails, request=request)

    with pytest.raises(OAuthProviderError):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


async def test_github_sanitizes_profile_transport_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        detail = "secret"
        raise httpx.ConnectError(detail, request=request)

    with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
        await provider(handler).resolve_identity(tokens(), transaction=transaction(), now=NOW)


@pytest.mark.parametrize("retry_after", [None, "invalid", "0", "86401"])
async def test_github_ignores_invalid_retry_after(retry_after: str | None) -> None:
    headers = {} if retry_after is None else {"retry-after": retry_after}
    github = provider(lambda request: httpx.Response(429, headers=headers, request=request))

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


class _RecordingGitHubTransport:
    def __init__(self) -> None:
        self.closed = False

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
        del method, headers, data, json_body, sni_hostname, maximum_bytes
        if url.endswith("/user/emails"):
            return HTTPOutcome(
                status_code=200,
                headers={"content-type": "application/json"},
                body=b'[{"email":"octocat@example.com","verified":true,"primary":true}]',
            )
        return HTTPOutcome(
            status_code=200, headers={"content-type": "application/json"}, body=b'{"id":42,"login":"octocat"}'
        )

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    ("client_id", "client_secret"),
    [("client-id", "test-token-placeholder"), ("id+with/slash:colon", "sec%ret=val&more \u00a3\u20ac")],
    ids=["plain-credentials", "rfc7617-raw-reserved-and-unicode"],
)
async def test_github_revoke_uses_raw_rfc7617_basic_auth(client_id: str, client_secret: str) -> None:
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers["authorization"])
        return httpx.Response(204, request=request)

    resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": ("93.184.216.34",)})
    github = GitHubOAuthProvider(
        client_id=client_id,
        client_secret=SecretStr(client_secret),
        transport=httpx.MockTransport(handler),
        resolver=resolver,
    )
    await github.revoke(SecretStr("access-token"), token_type_hint="access_token")  # noqa: S106
    await github.aclose()

    expected_raw = f"{client_id}:{client_secret}".encode()
    assert seen_headers == [f"Basic {base64.b64encode(expected_raw).decode('ascii')}"]


async def test_github_accepts_custom_transport_and_httpx2_backend() -> None:
    resolver = RecordingDNSResolver({"github.com": ("93.184.216.34",), "api.github.com": ("93.184.216.34",)})
    custom_transport = _RecordingGitHubTransport()
    github = GitHubOAuthProvider(
        client_id="client-id", client_secret=SecretStr("client-secret"), transport=custom_transport, resolver=resolver
    )
    identity = await github.resolve_identity(tokens(), transaction=transaction(), now=NOW)
    await github.aclose()
    assert identity.subject == "42"
    assert identity.email == "octocat@example.com"
    assert custom_transport.closed is True

    if HTTPX2_INSTALLED:
        httpx2_github = GitHubOAuthProvider(
            client_id="client-id", client_secret=SecretStr("client-secret"), resolver=resolver, http_backend="httpx2"
        )
        assert httpx2_github.oauth.closed is False
        await httpx2_github.aclose()
        assert httpx2_github.oauth.closed is True
    else:
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx2\]"):
            GitHubOAuthProvider(
                client_id="client-id",
                client_secret=SecretStr("client-secret"),
                resolver=resolver,
                http_backend="httpx2",
            )


class _FakeSessionAuth:
    async def logout(self, request: object) -> object:
        del request
        return True


class _RecordingVerifiedLocalAuth:
    def __init__(
        self, result: object, *, session_auth: object | None = None, refresh_tokens: object | None = None
    ) -> None:
        self.result = result
        self.session_auth = session_auth
        self.refresh_tokens = refresh_tokens
        self.calls: list[dict[str, object]] = []

    async def verified_login(
        self,
        request: object,
        account_id: str,
        *,
        transport: str | None,
        evidence: object,
        external_provider: str | None = None,
        external_issuer: str | None = None,
        external_subject: str | None = None,
        external_sid: str | None = None,
    ) -> object:
        del request, evidence
        self.calls.append({
            "account_id": account_id,
            "transport": transport,
            "external_provider": external_provider,
            "external_issuer": external_issuer,
            "external_subject": external_subject,
            "external_sid": external_sid,
        })
        return self.result


def _stub_request(cookies: dict[str, str]) -> Any:
    return type("StubRequest", (), {"cookies": cookies, "scope": {}})()


async def _noop_token_logout(account_id: str) -> None:
    del account_id


@pytest.mark.parametrize(
    ("raw_claims", "cookies", "expect_external", "expect_marker"),
    [
        ({"sub": "sub-1", "sid": "sid-123"}, {OAUTH_BINDING_COOKIE_NAME: "binding-1"}, True, True),
        ({"sub": "sub-1", "sid": "sid-123"}, {}, True, False),
        ({"sub": "sub-1", "sid": "   "}, {OAUTH_BINDING_COOKIE_NAME: "binding-1"}, False, False),
        ({"sub": "sub-1", "sid": 42}, {OAUTH_BINDING_COOKIE_NAME: "binding-1"}, False, False),
        ({"sub": "sub-1"}, {OAUTH_BINDING_COOKIE_NAME: "binding-1"}, False, False),
    ],
    ids=["sid-and-cookie", "sid-without-cookie", "blank-sid", "non-string-sid", "no-sid"],
)
async def test_oauth_local_transport_forwards_oidc_metadata_and_records_frontchannel_marker(
    raw_claims: dict[str, object], cookies: dict[str, str], *, expect_external: bool, expect_marker: bool
) -> None:
    raw_store = MemoryStore()
    store_view = resolve_security_store(raw_store, clock=lambda: NOW)
    local_auth = _RecordingVerifiedLocalAuth(
        LocalAccount(account_id="acct-1", display_name="Ada"), session_auth=_FakeSessionAuth()
    )
    transport = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", local_auth), transport="session", store=raw_store, session_ttl=timedelta(hours=2)
    )
    identity = ProviderIdentity(
        provider="oidc",
        issuer="https://issuer.example",
        subject="sub-1",
        display_name="Ada",
        email=None,
        email_verified=False,
        raw_claims=raw_claims,
    )

    await transport.establish(
        account_id="acct-1", identity=identity, request=_stub_request(cookies), authenticated_at=NOW
    )

    recorded = local_auth.calls[0]
    if expect_external:
        assert recorded["external_provider"] == "oidc"
        assert recorded["external_issuer"] == "https://issuer.example"
        assert recorded["external_subject"] == "sub-1"
        assert recorded["external_sid"] == "sid-123"
    else:
        assert recorded["external_provider"] is None
        assert recorded["external_sid"] is None
    key = frontchannel_marker_key("oidc", "https://issuer.example", "sid-123", "binding-1")
    marker = await store_view.get("oidc_logout", key)
    assert marker == (b"1" if expect_marker else None)


async def test_oauth_local_transport_skips_oidc_metadata_for_tokens_and_handles_store_errors() -> None:
    raw_store = MemoryStore()
    store_view = resolve_security_store(raw_store, clock=lambda: NOW)
    token_pair = TokenPair(
        access_token="e30.e30.YQ",  # noqa: S106
        refresh_token="rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",  # noqa: S106
        expires_in=600,
    )
    token_local = _RecordingVerifiedLocalAuth(token_pair, refresh_tokens=object())
    token_transport = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", token_local),
        transport="tokens",
        token_logout=_noop_token_logout,
        store=raw_store,
    )
    identity = ProviderIdentity(
        provider="oidc",
        issuer="https://issuer.example",
        subject="sub-1",
        display_name="Ada",
        email=None,
        email_verified=False,
        raw_claims={"sub": "sub-1", "sid": "sid-123"},
    )

    await token_transport.establish(
        account_id="acct-1",
        identity=identity,
        request=_stub_request({OAUTH_BINDING_COOKIE_NAME: "binding-1"}),
        authenticated_at=NOW,
    )

    assert token_local.calls[0]["external_sid"] is None
    assert (
        await store_view.get(
            "oidc_logout", frontchannel_marker_key("oidc", "https://issuer.example", "sid-123", "binding-1")
        )
        is None
    )

    class _FailingStore(BaseSecurityStore):
        async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
            del key, renew_for
            return None

        async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
            del key, value, expires_in
            raise RuntimeError

        async def delete(self, key: str) -> None:
            del key

        async def delete_all(self) -> None:
            return None

        async def exists(self, key: str) -> bool:
            del key
            return False

        async def expires_in(self, key: str) -> int | None:
            del key
            return None

    session_local = _RecordingVerifiedLocalAuth(
        LocalAccount(account_id="acct-1", display_name="Ada"), session_auth=_FakeSessionAuth()
    )
    broken_transport = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", session_local), transport="session", store=_FailingStore()
    )
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await broken_transport.establish(
            account_id="acct-1",
            identity=identity,
            request=_stub_request({OAUTH_BINDING_COOKIE_NAME: "binding-1"}),
            authenticated_at=NOW,
        )


@pytest.mark.parametrize(
    ("store", "session_ttl"),
    [(object(), timedelta(hours=1)), (None, timedelta(0)), (None, timedelta(seconds=-5))],
    ids=["invalid-store", "zero-ttl", "negative-ttl"],
)
def test_oauth_local_transport_rejects_invalid_store_or_session_ttl(store: object, session_ttl: timedelta) -> None:
    local_auth = _RecordingVerifiedLocalAuth(
        LocalAccount(account_id="acct-1", display_name="Ada"), session_auth=_FakeSessionAuth()
    )
    with pytest.raises(ImproperlyConfiguredException, match=r"transport|store"):
        OAuthLocalAuthTransport(
            local_auth_service=cast("Any", local_auth),
            transport="session",
            store=cast("Any", store),
            session_ttl=session_ttl,
        )
