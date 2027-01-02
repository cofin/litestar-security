"""Generic OAuth provider and hardened HTTP boundary contracts."""

import asyncio
import base64
import gzip
import json
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, TypeAlias, cast
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._typing import HTTPX2_INSTALLED, MissingDependencyError
from litestar_security.providers._http import HTTPOutcome, HTTPPolicy
from litestar_security.providers.oauth import (
    GitHubOAuthProvider,
    InvalidProviderGrantError,
    OAuthClientAuth,
    OAuthEndpointConfig,
    OAuthHTTPPolicy,
    OAuthOperation,
    OAuthProvider,
    OAuthProviderClient,
    OAuthProviderError,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderGrant,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from litestar_security.providers.oauth._provider import OAuth2Provider

Handler: TypeAlias = (
    Callable[[httpx.Request], httpx.Response] | Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]
)


_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)
_AUTHORIZATION_ENDPOINT = "https://issuer.example/oauth/authorize"
_TOKEN_ENDPOINT = "https://issuer.example/oauth/token"  # noqa: S105
_REVOCATION_ENDPOINT = "https://issuer.example/oauth/revoke"
_CLIENT_SECRET = SecretStr("client-secret")
_PUBLIC_IP = "93.184.216.34"


async def _public_resolver(_host: str, _port: int) -> Sequence[str]:
    return (_PUBLIC_IP,)


def _transaction(*, scopes: frozenset[str] = frozenset({"openid", "profile"})) -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=b"s" * 32,
        binding_digest=b"b" * 32,
        operation=OAuthOperation.LOGIN,
        provider="example",
        expected_issuer="https://issuer.example",
        redirect_uri="https://app.example/auth/example/callback",
        return_to="/",
        requested_scopes=scopes,
        pkce_verifier=SecretStr("v" * 43),
        nonce=SecretStr("n" * 43),
        account_id=None,
        session_binding=None,
        expires_at=_NOW + timedelta(minutes=10),
    )


def _start() -> OAuthTransactionStart:
    return OAuthTransactionStart(
        state=SecretStr("s" * 43),
        browser_binding=SecretStr("b" * 43),
        pkce_challenge="challenge",
        nonce=SecretStr("n" * 43),
        transaction=_transaction(),
    )


def _config(
    *,
    client_auth: OAuthClientAuth = OAuthClientAuth.CLIENT_SECRET_BASIC,
    client_secret: SecretStr | None = _CLIENT_SECRET,
) -> OAuthEndpointConfig:
    return OAuthEndpointConfig(
        name="example",
        client_id="client-id",
        client_secret=client_secret,
        client_auth=client_auth,
        authorization_endpoint=_AUTHORIZATION_ENDPOINT,
        token_endpoint=_TOKEN_ENDPOINT,
        revocation_endpoint=_REVOCATION_ENDPOINT,
        allowed_scopes=frozenset({"openid", "profile", "email"}),
        required_scopes=frozenset({"openid"}),
        extra_authorization_parameters={"prompt": "consent"},
    )


def _json_response(request: httpx.Request, payload: dict[str, object], *, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code, headers={"content-type": "application/json"}, content=json.dumps(payload).encode(), request=request
    )


def _client(
    handler: Handler, *, config: OAuthEndpointConfig | None = None, policy: OAuthHTTPPolicy | None = None
) -> OAuthProviderClient:
    return OAuthProviderClient(
        config or _config(),
        policy=policy or OAuthHTTPPolicy(),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )


def test_provider_protocol_uses_redacted_typed_contracts() -> None:
    class Provider:
        name = "example"

        async def build_authorization_url(self, start: OAuthTransactionStart) -> str:
            del start
            return _AUTHORIZATION_ENDPOINT

        async def exchange_code(self, *, code: SecretStr, transaction: OAuthTransaction) -> ProviderTokenSet:
            del code, transaction
            return _tokens()

        async def resolve_identity(self, tokens: ProviderTokenSet) -> ProviderIdentity:
            del tokens
            return _identity()

        async def refresh(
            self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None
        ) -> ProviderTokenSet:
            del refresh_token, current_scopes
            return _tokens()

        async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
            del token, token_type_hint

    assert isinstance(Provider(), OAuthProvider)
    assert "client-secret" not in repr(_config())
    assert "access-token" not in repr(_tokens())


def test_authorization_url_is_code_pkce_and_transaction_bound() -> None:
    client = _client(lambda request: httpx.Response(500, request=request))

    url = client.build_authorization_url(_start())
    split = urlsplit(url)
    query = parse_qs(split.query)

    assert f"{split.scheme}://{split.netloc}{split.path}" == _AUTHORIZATION_ENDPOINT
    assert query == {
        "client_id": ["client-id"],
        "code_challenge": ["challenge"],
        "code_challenge_method": ["S256"],
        "nonce": ["n" * 43],
        "prompt": ["consent"],
        "redirect_uri": ["https://app.example/auth/example/callback"],
        "response_type": ["code"],
        "scope": ["openid profile"],
        "state": ["s" * 43],
    }


def test_authorization_url_without_oidc_nonce_omits_nonce() -> None:
    client = _client(lambda request: httpx.Response(500, request=request))
    start = replace(_start(), nonce=None, transaction=replace(_transaction(), nonce=None))

    query = parse_qs(urlsplit(client.build_authorization_url(start)).query)

    assert "nonce" not in query


@pytest.mark.parametrize(
    "transaction",
    [
        replace(_transaction(), provider="other"),
        replace(_transaction(), requested_scopes=frozenset({"admin"})),
        replace(_transaction(), requested_scopes=frozenset({"profile"})),
    ],
)
def test_authorization_url_rejects_provider_or_scope_mismatch(transaction: OAuthTransaction) -> None:
    client = _client(lambda request: httpx.Response(500, request=request))
    start = replace(_start(), transaction=transaction)

    with pytest.raises(OAuthProviderError, match="failed"):
        client.build_authorization_url(start)


async def test_exchange_uses_basic_auth_exact_redirect_and_pkce() -> None:
    seen: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _json_response(
            request,
            {
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "id_token": "id-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "openid profile",
            },
        )

    async with _client(handler) as client:
        tokens = await client.exchange_code(code=SecretStr("authorization-code"), transaction=_transaction(), now=_NOW)

    request = seen[0]
    form = parse_qs(request.content.decode())
    assert str(request.url) == f"https://{_PUBLIC_IP}/oauth/token"
    assert request.headers["host"] == "issuer.example"
    assert request.extensions["sni_hostname"] == "issuer.example"
    assert request.headers["authorization"].startswith("Basic ")
    assert form == {
        "code": ["authorization-code"],
        "code_verifier": ["v" * 43],
        "grant_type": ["authorization_code"],
        "redirect_uri": ["https://app.example/auth/example/callback"],
    }
    assert tokens.access_token.get_secret_value() == "access-token"
    assert tokens.refresh_token is not None
    assert tokens.refresh_token.get_secret_value() == "refresh-token"
    assert tokens.id_token is not None
    assert tokens.scopes == frozenset({"openid", "profile"})
    assert tokens.expires_at == _NOW + timedelta(hours=1)
    assert client.closed is True


async def test_exchange_accepts_form_response_and_omitted_unchanged_scope() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/x-www-form-urlencoded"},
            content=b"access_token=access-token&token_type=bearer&expires_in=60",
            request=request,
        )

    async with _client(handler) as client:
        tokens = await client.exchange_code(code=SecretStr("authorization-code"), transaction=_transaction(), now=_NOW)

    assert tokens.scopes == frozenset({"openid", "profile"})


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("application/json", b'{"access_token":"access-token","token_type":"Bearer","scope":"openid"}'),
        ("application/x-www-form-urlencoded", b"access_token=access-token&token_type=bearer&scope=openid"),
    ],
)
async def test_exchange_without_expires_in_yields_non_expiring_tokens(content_type: str, body: bytes) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": content_type}, content=body, request=request)

    async with _client(handler) as client:
        tokens = await client.exchange_code(code=SecretStr("authorization-code"), transaction=_transaction(), now=_NOW)

    assert tokens.expires_at is None
    assert ProviderGrant(scopes=tokens.scopes, expires_at=tokens.expires_at).expires_at is None


async def test_post_client_auth_and_refresh_rotation() -> None:
    seen: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(parse_qs(request.content.decode()))
        return _json_response(
            request,
            {
                "access_token": "new-access",
                "refresh_token": "new-refresh",
                "token_type": "Bearer",
                "expires_in": 120,
                "scope": "openid email",
            },
        )

    async with _client(handler, config=_config(client_auth=OAuthClientAuth.CLIENT_SECRET_POST)) as client:
        tokens = await client.refresh(SecretStr("old-refresh"), now=_NOW)

    assert seen == [
        {
            "client_id": ["client-id"],
            "client_secret": ["client-secret"],
            "grant_type": ["refresh_token"],
            "refresh_token": ["old-refresh"],
        }
    ]
    assert tokens.access_token.get_secret_value() == "new-access"
    assert tokens.refresh_token is not None
    assert tokens.refresh_token.get_secret_value() == "new-refresh"


async def test_refresh_preserves_omitted_scope_and_refresh_token() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _json_response(request, {"access_token": "new-access", "token_type": "Bearer", "expires_in": 120})

    async with _client(handler) as client:
        refreshed = await client.refresh(
            SecretStr("old-refresh"), current_scopes=frozenset({"openid", "profile"}), now=_NOW
        )

    assert refreshed.scopes == frozenset({"openid", "profile"})
    assert refreshed.refresh_token is not None
    assert refreshed.refresh_token.get_secret_value() == "old-refresh"


@pytest.mark.parametrize("content_type", ["application/json", "application/x-www-form-urlencoded"])
async def test_refresh_classifies_invalid_grant(content_type: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = b'{"error":"invalid_grant"}' if content_type == "application/json" else b"error=invalid_grant"
        return httpx.Response(400, headers={"content-type": content_type}, content=body, request=request)

    async with _client(handler) as client:
        with pytest.raises(InvalidProviderGrantError):
            await client.refresh(SecretStr("refresh"), current_scopes=frozenset({"openid"}), now=_NOW)


async def test_public_client_sends_client_id_without_secret() -> None:
    seen: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(parse_qs(request.content.decode()))
        return _json_response(
            request, {"access_token": "access", "token_type": "Bearer", "expires_in": 60, "scope": "openid"}
        )

    async with _client(handler, config=_config(client_auth=OAuthClientAuth.NONE, client_secret=None)) as client:
        await client.refresh(SecretStr("refresh"), now=_NOW)

    assert seen[0]["client_id"] == ["client-id"]
    assert "client_secret" not in seen[0]


async def test_revoke_uses_fixed_endpoint_and_hint() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, request=request)

    async with _client(handler) as client:
        await client.revoke(
            SecretStr("refresh-token"),
            token_type_hint="refresh_token",  # noqa: S106
        )

    form = parse_qs(seen[0].content.decode())
    assert str(seen[0].url) == f"https://{_PUBLIC_IP}/oauth/revoke"
    assert seen[0].headers["host"] == "issuer.example"
    assert seen[0].extensions["sni_hostname"] == "issuer.example"
    assert form["token"] == ["refresh-token"]
    assert form["token_type_hint"] == ["refresh_token"]


async def test_revoke_without_hint_and_provider_failures_are_sanitized() -> None:
    requests: list[httpx.Request] = []

    def success(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    async with _client(success) as client:
        await client.revoke(SecretStr("access-token"), token_type_hint=None)
    assert "token_type_hint" not in parse_qs(requests[0].content.decode())

    def rejected(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, content=b"provider detail", request=request)

    async with _client(rejected) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.revoke(SecretStr("token"), token_type_hint=None)

    def unavailable(request: httpx.Request) -> httpx.Response:
        del request
        message = "transport detail"
        raise RuntimeError(message)

    async with _client(unavailable) as client:
        with pytest.raises(OAuthProviderError, match="failed") as exc_info:
            await client.revoke(SecretStr("token"), token_type_hint=None)
    assert "transport detail" not in repr(exc_info.value)


@pytest.mark.parametrize(
    ("config", "token", "hint"),
    [
        (replace(_config(), revocation_endpoint=None), SecretStr("token"), None),
        (_config(), cast("Any", "token"), None),
        (_config(), SecretStr("token"), "invalid"),
    ],
)
async def test_revoke_rejects_unsupported_or_malformed_input(
    config: OAuthEndpointConfig, token: Any, hint: str | None
) -> None:
    async with _client(lambda request: httpx.Response(200, request=request), config=config) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.revoke(token, token_type_hint=hint)


@pytest.mark.parametrize(
    "case",
    [
        "redirect",
        "status",
        "content-type",
        "json",
        "json-list",
        "duplicate",
        "form-duplicate",
        "token-type",
        "expiry",
        "expiry-type",
        "expiry-null",
        "scope",
        "scope-comma",
        "scope-type",
        "scope-duplicate",
        "missing-access",
        "bad-refresh",
    ],
)
async def test_exchange_maps_malformed_or_rejected_responses_to_one_secret_free_error(  # noqa: C901
    case: str,
) -> None:
    def response(  # noqa: PLR0911
        request: httpx.Request,
    ) -> httpx.Response:
        if case == "redirect":
            return httpx.Response(302, headers={"location": "https://evil.example"}, request=request)
        if case == "status":
            return httpx.Response(500, content=b"provider secret detail", request=request)
        if case == "content-type":
            return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<secret>", request=request)
        if case == "json":
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b"{", request=request)
        if case == "json-list":
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b"[]", request=request)
        if case == "duplicate":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"access_token":"one","access_token":"two"}',
                request=request,
            )
        if case == "form-duplicate":
            return httpx.Response(
                200,
                headers={"content-type": "application/x-www-form-urlencoded"},
                content=b"access_token=one&access_token=two&token_type=Bearer&expires_in=60",
                request=request,
            )
        payload: dict[str, object] = {
            "access_token": "access",
            "token_type": "mac" if case == "token-type" else "Bearer",
            "expires_in": (
                "invalid" if case == "expiry-type" else 0 if case == "expiry" else None if case == "expiry-null" else 60
            ),
            "scope": (
                1
                if case == "scope-type"
                else "openid,profile"
                if case == "scope-comma"
                else "openid openid"
                if case == "scope-duplicate"
                else "profile"
                if case == "scope"
                else "openid"
            ),
        }
        if case == "missing-access":
            payload.pop("access_token")
        if case == "bad-refresh":
            payload["refresh_token"] = 1
        return _json_response(request, payload)

    async with _client(response) as client:
        with pytest.raises(OAuthProviderError, match="failed") as exc_info:
            await client.exchange_code(code=SecretStr("authorization-code"), transaction=_transaction(), now=_NOW)

    assert "provider secret detail" not in repr(exc_info.value)
    assert "access-token" not in repr(exc_info.value)


async def test_response_body_is_bounded_while_streaming() -> None:
    body = json.dumps({"access_token": "x" * 500, "token_type": "Bearer", "expires_in": 60, "scope": "openid"}).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": str(len(body))},
            content=body,
            request=request,
        )

    policy = OAuthHTTPPolicy(maximum_response_bytes=128)
    async with _client(handler, policy=policy) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)


async def test_response_rejects_compressed_content_before_reading() -> None:
    body = gzip.compress(json.dumps({"access_token": "token"}).encode())

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": "application/json", "content-encoding": "gzip"}, content=body, request=request
        )

    async with _client(handler) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)


@pytest.mark.parametrize("answers", [(), ("not-an-ip-address",), ("10.0.0.1",), ("93.184.216.34", "127.0.0.1")])
async def test_secret_bearing_request_rejects_empty_or_non_public_dns_answers(answers: tuple[str, ...]) -> None:
    called = False

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return answers

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return _json_response(request, {})

    async with OAuthProviderClient(_config(), transport=httpx.MockTransport(handler), resolver=resolver) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.refresh(SecretStr("refresh"), now=_NOW)

    assert called is False


async def test_literal_public_ip_endpoint_does_not_require_dns_resolution() -> None:
    resolver_called = False

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        nonlocal resolver_called
        resolver_called = True
        return ()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == _PUBLIC_IP
        assert request.headers["host"] == _PUBLIC_IP
        return _json_response(
            request, {"access_token": "access-token", "token_type": "Bearer", "expires_in": 60, "scope": "openid"}
        )

    config = replace(_config(), token_endpoint=f"https://{_PUBLIC_IP}/oauth/token")
    async with OAuthProviderClient(config, transport=httpx.MockTransport(handler), resolver=resolver) as client:
        tokens = await client.refresh(SecretStr("refresh-token"), now=_NOW)

    assert tokens.access_token == SecretStr("access-token")
    assert resolver_called is False


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://issuer.example/oauth/token",
        "/oauth/token",
        "https://user@issuer.example/oauth/token",
        "https://[::1/invalid",
    ],
)
async def test_stream_pinned_rejects_non_https_missing_host_and_userinfo(endpoint: str) -> None:
    resolver_called = False
    transport_called = False

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        nonlocal resolver_called
        resolver_called = True
        return (_PUBLIC_IP,)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_called
        transport_called = True
        return httpx.Response(200, request=request)

    async with OAuthProviderClient(_config(), transport=httpx.MockTransport(handler), resolver=resolver) as client:
        with pytest.raises(OAuthProviderError, match="OAuth provider request failed"):
            await client.exchange_pinned("GET", endpoint)

    assert resolver_called is False
    assert transport_called is False


async def test_stream_pinned_overrides_host_header_case_insensitively_and_pins_sni() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _json_response(request, {"ok": True})

    endpoint = "https://issuer.example:8443/oauth/token"
    headers = {"host": "attacker.example", "Accept": "application/json", "accept-encoding": "gzip"}
    async with _client(handler) as client:
        outcome = await client.exchange_pinned("POST", endpoint, headers=headers)

    assert outcome.status_code == 200
    assert json.loads(outcome.body) == {"ok": True}
    request = seen[0]
    assert request.url == f"https://{_PUBLIC_IP}:8443/oauth/token"
    assert request.headers.get_list("host") == ["issuer.example:8443"]
    assert request.headers["accept"] == "application/json"
    assert request.headers["accept-encoding"] == "identity"
    assert request.extensions["sni_hostname"] == "issuer.example"


@pytest.mark.parametrize("case", ["invalid-length", "stream"])
async def test_response_stream_rejects_invalid_length_and_incremental_overflow(case: str) -> None:
    body = json.dumps({"access_token": "x" * 500, "token_type": "Bearer", "expires_in": 60, "scope": "openid"}).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": "application/json"}
        if case == "invalid-length":
            headers["content-length"] = "invalid"
            return httpx.Response(200, headers=headers, content=body, request=request)
        return httpx.Response(200, headers=headers, stream=httpx.ByteStream(body), request=request)

    async with _client(handler, policy=OAuthHTTPPolicy(maximum_response_bytes=128)) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)


async def test_network_failure_is_generic_and_cancellation_propagates() -> None:
    def network_failure(request: httpx.Request) -> httpx.Response:
        message = "network detail"
        raise httpx.ConnectTimeout(message, request=request)

    async with _client(network_failure) as client:
        with pytest.raises(OAuthProviderError, match="failed") as exc_info:
            await client.refresh(SecretStr("refresh"), now=_NOW)
    assert "network detail" not in repr(exc_info.value)

    async def cancelled(request: httpx.Request) -> httpx.Response:
        del request
        raise asyncio.CancelledError

    async with _client(cancelled) as client:
        with pytest.raises(asyncio.CancelledError):
            await client.refresh(SecretStr("refresh"), now=_NOW)


async def test_close_is_idempotent_and_closed_client_rejects_use() -> None:
    client = _client(lambda request: httpx.Response(200, request=request))

    await client.aclose()
    await client.aclose()

    assert client.closed is True
    with pytest.raises(OAuthProviderError, match="closed"):
        client.build_authorization_url(_start())


@pytest.mark.parametrize(("config", "policy"), [(cast("Any", object()), None), (_config(), cast("Any", object()))])
def test_provider_client_requires_normalized_configuration(config: Any, policy: Any) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        OAuthProviderClient(config, policy=policy)


@pytest.mark.parametrize(
    ("code", "transaction"),
    [(cast("Any", "code"), _transaction()), (SecretStr("code"), replace(_transaction(), provider="other"))],
)
async def test_exchange_rejects_malformed_code_or_provider(code: Any, transaction: OAuthTransaction) -> None:
    async with _client(lambda request: httpx.Response(200, request=request)) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.exchange_code(code=code, transaction=transaction, now=_NOW)


async def test_refresh_rejects_malformed_token_and_naive_time() -> None:
    async with _client(lambda request: httpx.Response(200, request=request)) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.refresh(cast("Any", "refresh"), now=_NOW)
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.refresh(SecretStr("refresh"), now=_NOW.replace(tzinfo=None))


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": ""},
        {"client_id": ""},
        {"authorization_endpoint": "http://issuer.example/authorize"},
        {"token_endpoint": "https://issuer.example/token#fragment"},
        {"revocation_endpoint": "https://user@issuer.example/revoke"},
        {"allowed_scopes": frozenset[str]()},
        {"required_scopes": frozenset({"admin"})},
        {"client_auth": OAuthClientAuth.CLIENT_SECRET_BASIC, "client_secret": None},
        {"client_auth": OAuthClientAuth.NONE, "client_secret": SecretStr("unexpected")},
        {"extra_authorization_parameters": {"state": "override"}},
        {"client_auth": cast("Any", "client_secret_basic")},
        {"extra_authorization_parameters": cast("Any", [])},
        {"extra_authorization_parameters": {"": "value"}},
        {"extra_authorization_parameters": {"prompt": ""}},
        {"allowed_scopes": cast("Any", {"openid"})},
        {"allowed_scopes": frozenset({'bad"scope'})},
        {"required_scopes": cast("Any", {"openid"})},
        {"required_scopes": frozenset({""})},
        {"token_endpoint": "https://issuer.example:invalid/token"},
        {"token_endpoint": "https://issuer.example/token?query=true"},
        {"token_endpoint": " https://issuer.example/token"},
        {"token_endpoint": "https://*.example/token"},
        {"token_endpoint": "https://issuer.example\\token"},
        {"response_scope_separator": ""},
        {"response_scope_separator": ";"},
        {"response_scope_separator": ", "},
    ],
)
def test_endpoint_configuration_fails_closed(overrides: dict[str, Any]) -> None:
    arguments: dict[str, Any] = {
        "name": "example",
        "client_id": "client-id",
        "client_secret": SecretStr("secret"),
        "client_auth": OAuthClientAuth.CLIENT_SECRET_BASIC,
        "authorization_endpoint": _AUTHORIZATION_ENDPOINT,
        "token_endpoint": _TOKEN_ENDPOINT,
        "revocation_endpoint": _REVOCATION_ENDPOINT,
        "allowed_scopes": frozenset({"openid"}),
        "required_scopes": frozenset({"openid"}),
    }
    arguments.update(overrides)

    with pytest.raises(ImproperlyConfiguredException):
        OAuthEndpointConfig(**arguments)


@pytest.mark.parametrize(
    "overrides",
    [
        {"connect_timeout": 0},
        {"read_timeout": float("inf")},
        {"write_timeout": -1},
        {"pool_timeout": 0},
        {"maximum_connections": 0},
        {"maximum_response_bytes": 0},
    ],
)
def test_http_policy_requires_bounded_positive_resources(overrides: dict[str, Any]) -> None:
    arguments: dict[str, Any] = {}
    arguments.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        OAuthHTTPPolicy(**arguments)


@pytest.mark.parametrize(
    "overrides",
    [
        {"access_token": cast("Any", "access")},
        {"token_type": "MAC"},
        {"scopes": cast("Any", {"openid"})},
        {"scopes": frozenset({""})},
        {"expires_at": _NOW.replace(tzinfo=None)},
        {"refresh_token": cast("Any", "refresh")},
        {"id_token": cast("Any", "id")},
    ],
)
def test_provider_token_set_rejects_malformed_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="token set"):
        replace(_tokens(), **overrides)


@pytest.mark.parametrize(
    "overrides",
    [{"scopes": cast("Any", {"openid"})}, {"scopes": frozenset({""})}, {"expires_at": _NOW.replace(tzinfo=None)}],
)
def test_provider_grant_rejects_malformed_values(overrides: dict[str, Any]) -> None:
    grant = ProviderGrant(scopes=frozenset({"openid"}), expires_at=_NOW + timedelta(hours=1))
    with pytest.raises(ValueError, match="grant"):
        replace(grant, **overrides)


@pytest.mark.parametrize(
    "overrides",
    [
        {"provider": ""},
        {"issuer": ""},
        {"subject": ""},
        {"display_name": ""},
        {"email": ""},
        {"email_verified": cast("Any", 1)},
        {"raw_claims": cast("Any", [])},
        {"raw_claims": {"": "value"}},
    ],
)
def test_provider_identity_rejects_malformed_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="identity"):
        replace(_identity(), **overrides)


def test_provider_identity_allows_optional_profile_values_and_freezes_claims() -> None:
    claims = {"sub": "subject-1"}
    identity = replace(_identity(), display_name=None, email=None, raw_claims=claims)
    claims["sub"] = "changed"

    assert identity.raw_claims["sub"] == "subject-1"


def _tokens() -> ProviderTokenSet:
    return ProviderTokenSet(
        access_token=SecretStr("access-token"),
        token_type="Bearer",  # noqa: S106
        scopes=frozenset({"openid"}),
        expires_at=_NOW + timedelta(hours=1),
        refresh_token=SecretStr("refresh-token"),
        id_token=SecretStr("id-token"),
    )


def _identity() -> ProviderIdentity:
    return ProviderIdentity(
        provider="example",
        issuer="https://issuer.example",
        subject="subject-1",
        display_name="Example",
        email="user@example.com",
        email_verified=True,
        raw_claims={"sub": "subject-1"},
    )


def test_token_identity_and_grant_types_validate_and_redact() -> None:
    tokens = _tokens()
    identity = _identity()
    grant = ProviderGrant(scopes=tokens.scopes, expires_at=tokens.expires_at)

    assert "access-token" not in repr(tokens)
    assert identity.subject == "subject-1"
    assert grant.scopes == frozenset({"openid"})


def test_endpoint_config_supports_form_post_and_optional_pkce_disabling() -> None:
    config = OAuthEndpointConfig(
        name="example",
        client_id="client-id",
        client_secret=lambda: SecretStr("minted-secret"),
        client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
        authorization_endpoint=_AUTHORIZATION_ENDPOINT,
        token_endpoint=_TOKEN_ENDPOINT,
        revocation_endpoint=None,
        allowed_scopes=frozenset({"openid", "profile", "email"}),
        required_scopes=frozenset(),
        response_mode="form_post",
        use_pkce=False,
    )
    client = _client(lambda request: httpx.Response(500, request=request), config=config)

    url = client.build_authorization_url(_start())
    split = urlsplit(url)
    query = parse_qs(split.query)

    assert "scope=openid%20profile" in split.query
    assert query["response_mode"] == ["form_post"]
    assert "code_challenge" not in query
    assert "code_challenge_method" not in query
    assert "minted-secret" not in repr(config)


@pytest.mark.parametrize(
    "overrides",
    [
        {"response_mode": "fragment"},
        {"use_pkce": cast("Any", "yes")},
        {"use_pkce": False, "client_auth": OAuthClientAuth.NONE, "client_secret": None},
        {"extra_authorization_parameters": {"response_mode": "form_post"}},
    ],
    ids=["invalid-response-mode", "non-bool-pkce", "public-client-without-pkce", "reserved-response-mode"],
)
def test_endpoint_config_rejects_unsafe_response_mode_or_pkce_settings(overrides: dict[str, Any]) -> None:
    params: dict[str, Any] = {
        "name": "example",
        "client_id": "client-id",
        "client_secret": _CLIENT_SECRET,
        "client_auth": OAuthClientAuth.CLIENT_SECRET_POST,
        "authorization_endpoint": _AUTHORIZATION_ENDPOINT,
        "token_endpoint": _TOKEN_ENDPOINT,
        "revocation_endpoint": None,
        "allowed_scopes": frozenset({"openid"}),
        "required_scopes": frozenset(),
    }
    params.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        OAuthEndpointConfig(**params)


def test_endpoint_config_rejects_async_client_secret_factory() -> None:
    async def async_secret() -> SecretStr:
        return SecretStr("secret")

    with pytest.raises(ImproperlyConfiguredException):
        OAuthEndpointConfig(
            name="example",
            client_id="client-id",
            client_secret=cast("Any", async_secret),
            client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
            authorization_endpoint=_AUTHORIZATION_ENDPOINT,
            token_endpoint=_TOKEN_ENDPOINT,
            revocation_endpoint=None,
            allowed_scopes=frozenset({"openid"}),
            required_scopes=frozenset(),
        )


async def test_callable_client_secret_is_invoked_per_request_and_sanitized_on_failure() -> None:
    counter = 0
    seen_secrets: list[str] = []

    def secret_factory() -> SecretStr:
        nonlocal counter
        counter += 1
        return SecretStr(f"dynamic-secret-{counter}")

    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode())
        seen_secrets.append(form["client_secret"][0])
        return _json_response(
            request, {"access_token": "access-token", "token_type": "Bearer", "expires_in": 60, "scope": "openid"}
        )

    config = OAuthEndpointConfig(
        name="example",
        client_id="client-id",
        client_secret=secret_factory,
        client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
        authorization_endpoint=_AUTHORIZATION_ENDPOINT,
        token_endpoint=_TOKEN_ENDPOINT,
        revocation_endpoint=_REVOCATION_ENDPOINT,
        allowed_scopes=frozenset({"openid", "profile"}),
        required_scopes=frozenset(),
        use_pkce=False,
    )
    async with _client(handler, config=config) as client:
        await client.exchange_code(code=SecretStr("code-1"), transaction=_transaction(), now=_NOW)
        await client.exchange_authorization_code(
            code=SecretStr("native-code"),
            client_id="com.example.ios",
            client_secret=SecretStr("bundle-secret"),
            scopes=frozenset(),
            now=_NOW,
        )
        await client.revoke(
            SecretStr("access-token"),
            token_type_hint="access_token",  # noqa: S106
        )

    assert seen_secrets == ["dynamic-secret-1", "bundle-secret", "dynamic-secret-2"]
    with pytest.raises(OAuthProviderError):
        await client.exchange_authorization_code(code=SecretStr("closed-code"), now=_NOW)


@pytest.mark.parametrize("mode", ["raises", "wrong-type"])
async def test_callable_client_secret_sanitizes_factory_failures(mode: str) -> None:
    def failing_factory() -> SecretStr:
        if mode == "raises":
            message = "key material failure"
            raise RuntimeError(message)
        return cast("Any", "plain-string")

    config = OAuthEndpointConfig(
        name="example",
        client_id="client-id",
        client_secret=failing_factory,
        client_auth=OAuthClientAuth.CLIENT_SECRET_POST,
        authorization_endpoint=_AUTHORIZATION_ENDPOINT,
        token_endpoint=_TOKEN_ENDPOINT,
        revocation_endpoint=_REVOCATION_ENDPOINT,
        allowed_scopes=frozenset({"openid", "profile"}),
        required_scopes=frozenset(),
        use_pkce=False,
    )
    async with _client(lambda req: httpx.Response(200, request=req), config=config) as failing_client:
        with pytest.raises(OAuthProviderError) as exc_info:
            await failing_client.exchange_code(code=SecretStr("code-1"), transaction=_transaction(), now=_NOW)
    assert "key material" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("client_id", "client_secret", "expected_pair"),
    [
        ("client-id", "client-secret", "client-id:client-secret"),
        (
            "id+with/slash:colon",
            "sec%ret=val&more \u00a3\u20ac",
            "id%2Bwith%2Fslash%3Acolon:sec%25ret%3Dval%26more+%C2%A3%E2%82%AC",
        ),
    ],
    ids=["plain-credentials", "rfc6749-reserved-and-unicode"],
)
async def test_basic_client_auth_form_encodes_credentials_per_rfc6749(
    client_id: str, client_secret: str, expected_pair: str
) -> None:
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers["authorization"])
        if request.url.path == "/oauth/revoke":
            return httpx.Response(200, request=request)
        return _json_response(
            request, {"access_token": "access-token", "token_type": "Bearer", "expires_in": 60, "scope": "openid"}
        )

    config = replace(_config(client_secret=SecretStr(client_secret)), client_id=client_id)
    async with _client(handler, config=config) as client:
        await client.exchange_code(code=SecretStr("code-1"), transaction=_transaction(), now=_NOW)
        await client.revoke(
            SecretStr("access-token"),
            token_type_hint="access_token",  # noqa: S106
        )

    expected = f"Basic {base64.b64encode(expected_pair.encode('ascii')).decode('ascii')}"
    assert seen_headers == [expected, expected]


class _RecordingProviderTransport:
    def __init__(self, outcome: HTTPOutcome) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, str, Mapping[str, str], str | None, int]] = []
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
        del data, json_body
        self.calls.append((method, url, headers, sni_hostname, maximum_bytes))
        return self.outcome

    async def aclose(self) -> None:
        self.closed = True


def test_oauth_http_policy_aliases_provider_http_policy() -> None:
    assert OAuthHTTPPolicy is HTTPPolicy


@pytest.mark.parametrize("content_length", ["-1", "\u0661\u0660"])
async def test_response_rejects_negative_and_non_ascii_content_length(content_length: str) -> None:
    outcome = HTTPOutcome(
        status_code=200,
        headers={"content-type": "application/json", "content-length": content_length},
        body=b'{"access_token":"access-token","token_type":"Bearer","expires_in":60,"scope":"openid"}',
    )
    transport = _RecordingProviderTransport(outcome)
    async with OAuthProviderClient(_config(), transport=transport, resolver=_public_resolver) as client:
        with pytest.raises(OAuthProviderError, match="failed"):
            await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)


async def test_response_accepts_empty_content_encoding() -> None:
    outcome = HTTPOutcome(
        status_code=200,
        headers={"content-type": "application/json", "content-encoding": ""},
        body=b'{"access_token":"access-token","token_type":"Bearer","expires_in":60,"scope":"openid"}',
    )
    transport = _RecordingProviderTransport(outcome)
    async with OAuthProviderClient(_config(), transport=transport, resolver=_public_resolver) as client:
        tokens = await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)

    assert tokens.access_token.get_secret_value() == "access-token"


async def test_provider_client_accepts_custom_transport_and_httpx2_backend() -> None:
    transport = _RecordingProviderTransport(
        HTTPOutcome(status_code=200, headers={"content-type": "application/json"}, body=b'{"ok":true}')
    )
    async with OAuthProviderClient(_config(), transport=transport, resolver=_public_resolver) as client:
        outcome = await client.exchange_pinned("GET", _TOKEN_ENDPOINT)
    assert outcome.status_code == 200
    assert transport.calls[0][1] == f"https://{_PUBLIC_IP}/oauth/token"
    assert transport.calls[0][3] == "issuer.example"
    assert transport.closed is True

    if HTTPX2_INSTALLED:
        async with OAuthProviderClient(_config(), resolver=_public_resolver, http_backend="httpx2") as httpx2_client:
            assert httpx2_client.closed is False
        assert httpx2_client.closed is True
    else:
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx2\]"):
            OAuthProviderClient(_config(), resolver=_public_resolver, http_backend="httpx2")


async def test_provider_client_aopen_reopens_after_aclose() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _json_response(request, {"ok": True})

    client = _client(handler)
    await client.aclose()
    assert client.closed is True

    with pytest.raises(OAuthProviderError, match="closed"):
        client.build_authorization_url(_start())
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.exchange_code(code=SecretStr("code"), transaction=_transaction(), now=_NOW)
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.exchange_authorization_code(code=SecretStr("code"), now=_NOW)
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.refresh(SecretStr("refresh"), now=_NOW)
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.revoke(SecretStr("token"), token_type_hint=None)
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.exchange_pinned("GET", _TOKEN_ENDPOINT)
    with pytest.raises(OAuthProviderError, match="closed"):
        await client.__aenter__()

    await client.aopen()
    assert client.closed is False
    outcome = await client.exchange_pinned("GET", _TOKEN_ENDPOINT)
    assert outcome.status_code == 200
    await client.aclose()


async def test_custom_oauth2_provider_one_method_subclass_lifecycle() -> None:
    class CustomOAuth2Provider(OAuth2Provider):
        __slots__ = ()

        async def fetch_identity(self, http: OAuthProviderClient, tokens: ProviderTokenSet) -> ProviderIdentity:
            outcome = await http.exchange_pinned(
                "GET",
                "https://issuer.example/userinfo",
                headers={"Authorization": f"Bearer {tokens.access_token.get_secret_value()}"},
            )
            payload = json.loads(outcome.body)
            return ProviderIdentity(
                provider=self.name,
                issuer="https://issuer.example",
                subject=payload["sub"],
                display_name=payload["name"],
                email=payload["email"],
                email_verified=True,
                raw_claims=payload,
            )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            return _json_response(
                request,
                {
                    "access_token": "access-token",
                    "refresh_token": "refresh-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "openid profile",
                },
            )
        if request.url.path == "/userinfo":
            assert request.headers["authorization"] == "Bearer access-token"
            return _json_response(request, {"sub": "user-42", "name": "Alex", "email": "alex@example.com"})
        return httpx.Response(200, request=request)

    provider = CustomOAuth2Provider(
        _config(),
        expected_issuer="https://issuer.example",
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    assert isinstance(provider, OAuthProvider)
    assert provider.name == "example"
    url = provider.build_authorization_url(_start())
    assert url.startswith(f"{_AUTHORIZATION_ENDPOINT}?")
    tokens = await provider.exchange_code(code=SecretStr("auth-code"), transaction=_transaction(), now=_NOW)
    identity = await provider.resolve_identity(tokens, transaction=_transaction(), now=_NOW)
    assert identity.subject == "user-42"
    assert identity.email == "alex@example.com"
    refreshed = await provider.refresh(SecretStr("refresh-token"), now=_NOW)
    assert refreshed.access_token.get_secret_value() == "access-token"
    await provider.revoke(
        SecretStr("access-token"),
        token_type_hint="access_token",  # noqa: S106
    )
    await provider.aclose()


async def test_oauth2_provider_base_requires_fetch_identity_and_validates_issuer_and_bindings() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="expected issuer"):
        OAuth2Provider(_config(), expected_issuer="   ", resolver=_public_resolver)

    provider = OAuth2Provider(
        _config(),
        expected_issuer="https://issuer.example",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, request=req)),
        resolver=_public_resolver,
    )
    try:
        with pytest.raises(NotImplementedError, match="fetch_identity"):
            await provider.resolve_identity(_tokens(), transaction=_transaction(), now=_NOW)

        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(_tokens(), transaction=_transaction(), now=_NOW.replace(tzinfo=None))
        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(cast("Any", "tokens"), transaction=_transaction(), now=_NOW)
        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(_tokens(), transaction=cast("Any", "tx"), now=_NOW)
        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(_tokens(), transaction=replace(_transaction(), provider="other"), now=_NOW)
        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(
                _tokens(), transaction=replace(_transaction(), expected_issuer="https://other.example"), now=_NOW
            )
        with pytest.raises(OAuthProviderError):
            await provider.resolve_identity(
                replace(_tokens(), scopes=frozenset({"profile"})), transaction=_transaction(), now=_NOW
            )
    finally:
        await provider.aclose()


def test_github_oauth_provider_subclasses_oauth2_provider() -> None:
    github = GitHubOAuthProvider(client_id="client-id", client_secret=_CLIENT_SECRET, resolver=_public_resolver)

    assert isinstance(github, OAuth2Provider)
    assert isinstance(github, OAuthProvider)
    assert github.name == "github"
