"""HTTPX JWKS fetching tests."""

from collections.abc import Awaitable, Callable, Mapping
from typing import Any, cast

import httpx
import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.providers import _http as providers_http
from litestar_security.providers._http import HTTPOutcome, HTTPTransportError
from litestar_security.providers.jwks import HttpxJWKSFetcher, JWKSFetchOutcome, JWKSFetchTarget
from litestar_security.providers.jwks import _httpx as jwks_httpx
from tests.fixtures.collaborators import ChunkedByteStream as _ChunkedOIDCStream
from tests.fixtures.collaborators import RecordingMockTransport as _RecordingMockTransport

_JWT_ISSUER = "https://issuer.example"

_OIDC_PUBLIC_IP = "93.184.216.34"

_OIDC_PUBLIC_IPV6 = "2606:2800:220:1:248:1893:25c8:1946"

_JWKS_URI = f"{_JWT_ISSUER}/.well-known/jwks.json"


@pytest.mark.parametrize(
    "uri",
    [
        "/jwks.json",
        "http://issuer.example/jwks.json",
        "https://user@issuer.example/jwks.json",
        "",
        " https://issuer.example/jwks.json",
        "https://issuer.example:bad-port/jwks.json",
        cast("str", 7),
    ],
    ids=["relative", "http", "userinfo", "empty", "whitespace", "invalid-port", "non-string"],
)
async def test_httpx_jwks_fetcher_rejects_non_absolute_https_uri_before_resolution(uri: str) -> None:
    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        message = "Invalid JWKS URI must not reach DNS"
        raise AssertionError(message)

    transport = _RecordingMockTransport(lambda _request: httpx.Response(200))
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=resolver)

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert transport.requests == []
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_rejects_encoded_response_before_decoding() -> None:
    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    stream = _ChunkedOIDCStream(b"encoded")
    response = httpx.Response(200, headers={"content-encoding": "gzip"}, stream=stream)
    fetcher = HttpxJWKSFetcher(transport=_RecordingMockTransport(lambda _request: response), resolver=resolver)

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert stream.was_iterated is False
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_sends_if_none_match_returns_unfollowed_redirect_and_closes_idempotently() -> None:
    """The transport preserves conditional and non-success responses for the cache layer."""

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["if-none-match"] == '"v1"'
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(304, headers={"etag": '"v1"'})

    transport = _RecordingMockTransport(handler)
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=resolver)

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI, etag='"v1"'))

    assert response == JWKSFetchOutcome(status_code=304, body=b"", headers={"etag": '"v1"'})
    await fetcher.aclose()
    await fetcher.aclose()
    assert transport.was_closed is True


async def test_httpx_jwks_fetcher_returns_redirect_verbatim_without_following_location() -> None:
    """A redirect remains a response for the cache layer to classify as unavailable."""

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    transport = _RecordingMockTransport(
        lambda _request: httpx.Response(301, headers={"location": "https://private.example/jwks.json"})
    )
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=resolver)

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert response.status_code == 301
    assert response.headers["location"] == "https://private.example/jwks.json"
    assert len(transport.requests) == 1
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_checks_byte_ceiling_before_extending(monkeypatch: pytest.MonkeyPatch) -> None:
    """A streaming oversized chunk is rejected before allocating it into the body buffer."""

    class _CapacityCheckedBytearray(bytearray):
        def extend(self, chunk: bytes) -> None:
            if len(self) + len(chunk) > 64:
                message = "Streaming chunk was appended before its size was checked"
                raise AssertionError(message)
            super().extend(chunk)

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    monkeypatch.setattr(providers_http, "bytearray", _CapacityCheckedBytearray, raising=False)
    response = httpx.Response(200, stream=_ChunkedOIDCStream(b"x" * 40, b"x" * 40))
    fetcher = HttpxJWKSFetcher(
        maximum_response_bytes=64, transport=_RecordingMockTransport(lambda _request: response), resolver=resolver
    )

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    await fetcher.aclose()


async def test_httpx_jwks_fetcher_enforces_ssrf_boundary_unless_private_hosts_are_explicitly_allowed() -> None:
    """Private resolved addresses require an explicit operator opt-in."""

    async def private_resolver(_host: str, _port: int) -> tuple[str, ...]:
        return ("127.0.0.1",)

    request = JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI)
    denied = HttpxJWKSFetcher(
        transport=_RecordingMockTransport(lambda _request: httpx.Response(200)), resolver=private_resolver
    )
    allowed_transport = _RecordingMockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}'))
    allowed = HttpxJWKSFetcher(transport=allowed_transport, resolver=private_resolver, allow_private_hosts=True)

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await denied.fetch(request)
    response = await allowed.fetch(request)

    assert response.body == b'{"keys":[]}'
    assert len(allowed_transport.requests) == 1
    await denied.aclose()
    await allowed.aclose()


async def _failed_resolver(_host: str, _port: int) -> tuple[str, ...]:
    message = "private resolver failure"
    raise OSError(message)


async def _empty_resolver(_host: str, _port: int) -> tuple[str, ...]:
    return ()


async def _malformed_resolver(_host: str, _port: int) -> tuple[str, ...]:
    return ("not-an-ip",)


@pytest.mark.parametrize(
    "resolver", [_failed_resolver, _empty_resolver, _malformed_resolver], ids=["oserror", "empty", "malformed-ip"]
)
async def test_httpx_jwks_fetcher_maps_resolution_failures_and_rejects_invalid_dns_answers(
    resolver: Callable[[str, int], Awaitable[tuple[str, ...]]],
) -> None:
    """Resolver failures, empty results, and malformed answers cannot leave the boundary."""
    request = JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI)
    fetcher = HttpxJWKSFetcher(
        transport=_RecordingMockTransport(lambda _request: httpx.Response(200)), resolver=resolver
    )
    try:
        with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
            await fetcher.fetch(request)
    finally:
        await fetcher.aclose()


async def test_httpx_jwks_fetcher_accepts_a_public_literal_without_dns() -> None:
    """Literal public IP endpoints are classified directly instead of resolved again."""

    async def fail_resolution(_host: str, _port: int) -> tuple[str, ...]:
        message = "Literal public IP must not reach DNS"
        raise AssertionError(message)

    fetcher = HttpxJWKSFetcher(
        transport=_RecordingMockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}')),
        resolver=fail_resolution,
    )

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri="https://93.184.216.34/jwks.json"))

    assert response.status_code == 200
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_uses_the_exact_configured_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default HTTPX client configures timeout, connection limits, and TLS verification."""
    recorded_kwargs: list[dict[str, object]] = []
    real_async_client = httpx.AsyncClient

    def capture_client(**kwargs: object) -> Any:
        recorded_kwargs.append(dict(kwargs))
        return real_async_client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", capture_client)
    fetcher = HttpxJWKSFetcher(timeout=5)
    await fetcher.aclose()

    assert len(recorded_kwargs) == 1
    kwargs = recorded_kwargs[0]
    assert kwargs["follow_redirects"] is False
    assert kwargs["trust_env"] is False
    assert kwargs["verify"] is True
    assert kwargs["timeout"] == httpx.Timeout(5.0)
    limits = kwargs["limits"]
    assert isinstance(limits, httpx.Limits)
    assert limits.max_connections == 20
    assert limits.max_keepalive_connections == 20


@pytest.mark.parametrize("timeout", [True, 0, -1, float("inf"), float("nan"), cast("float", "5")])
def test_httpx_jwks_fetcher_rejects_invalid_timeout(timeout: float) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        HttpxJWKSFetcher(timeout=timeout)


@pytest.mark.parametrize("maximum_response_bytes", [False, 0, -1, 1_048_577, cast("int", 1.5), cast("int", "1024")])
def test_httpx_jwks_fetcher_rejects_invalid_byte_ceiling(maximum_response_bytes: int) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        HttpxJWKSFetcher(maximum_response_bytes=maximum_response_bytes)


@pytest.mark.parametrize("value", [0, 1, "true", None])
def test_httpx_jwks_fetcher_rejects_non_boolean_host_flags(value: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="allow_private_hosts"):
        HttpxJWKSFetcher(allow_private_hosts=cast("bool", value))
    with pytest.raises(ImproperlyConfiguredException, match="allow_loopback_http"):
        HttpxJWKSFetcher(allow_loopback_http=cast("bool", value))


@pytest.mark.parametrize(
    "uri",
    [
        "http://127.0.0.1/jwks.json",
        "http://127.0.0.1:8080/jwks.json",
        "http://[::1]/jwks.json",
        "http://[::1]:8080/jwks.json",
    ],
    ids=["ipv4", "ipv4-port", "ipv6", "ipv6-port"],
)
async def test_httpx_jwks_fetcher_allows_literal_loopback_http_without_dns_when_enabled(uri: str) -> None:
    async def fail_resolution(_host: str, _port: int) -> tuple[str, ...]:
        message = "Literal loopback IP must not reach DNS"
        raise AssertionError(message)

    transport = _RecordingMockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}'))
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=fail_resolution, allow_loopback_http=True)

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert response.status_code == 200
    assert response.body == b'{"keys":[]}'
    assert len(transport.requests) == 1
    await fetcher.aclose()


@pytest.mark.parametrize(
    ("uri", "resolved"),
    [
        ("http://localhost/jwks.json", ("127.0.0.1",)),
        ("http://localhost:8080/jwks.json", ("::1",)),
        ("HTTP://LOCALHOST:8080/jwks.json", ("::ffff:127.0.0.1",)),
    ],
    ids=["localhost-ipv4", "localhost-ipv6", "localhost-ipv4-mapped"],
)
async def test_httpx_jwks_fetcher_allows_localhost_http_when_resolved_to_loopback(
    uri: str, resolved: tuple[str, ...]
) -> None:
    seen: list[tuple[str, int]] = []

    async def resolver(host: str, port: int) -> tuple[str, ...]:
        seen.append((host, port))
        return resolved

    transport = _RecordingMockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}'))
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=resolver, allow_loopback_http=True)

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert response.status_code == 200
    assert seen == [("localhost", 8080 if ":8080" in uri else 80)]
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_skips_localhost_dns_when_private_and_loopback_http_are_enabled() -> None:
    async def fail_resolution(_host: str, _port: int) -> tuple[str, ...]:
        message = "allow_private_hosts=True should skip DNS resolution"
        raise AssertionError(message)

    transport = _RecordingMockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}'))
    fetcher = HttpxJWKSFetcher(
        transport=transport, resolver=fail_resolution, allow_private_hosts=True, allow_loopback_http=True
    )

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri="http://localhost:8080/jwks.json"))

    assert response.status_code == 200
    assert len(transport.requests) == 1
    await fetcher.aclose()


async def _non_loopback_private_resolver(_host: str, _port: int) -> tuple[str, ...]:
    return ("10.0.0.1",)


async def _non_loopback_public_resolver(_host: str, _port: int) -> tuple[str, ...]:
    return (_OIDC_PUBLIC_IP,)


@pytest.mark.parametrize(
    "resolver",
    [
        _failed_resolver,
        _empty_resolver,
        _malformed_resolver,
        _non_loopback_private_resolver,
        _non_loopback_public_resolver,
    ],
    ids=["oserror", "empty", "malformed-ip", "private-non-loopback", "public-non-loopback"],
)
async def test_httpx_jwks_fetcher_rejects_localhost_http_when_resolution_leaves_loopback(
    resolver: Callable[[str, int], Awaitable[tuple[str, ...]]],
) -> None:
    transport = _RecordingMockTransport(lambda _request: httpx.Response(200))
    fetcher = HttpxJWKSFetcher(transport=transport, resolver=resolver, allow_loopback_http=True)
    try:
        with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
            await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri="http://localhost:8080/jwks.json"))
        assert transport.requests == []
    finally:
        await fetcher.aclose()


@pytest.mark.parametrize(
    "uri",
    [
        "http://issuer.example/jwks.json",
        "http://10.0.0.1/jwks.json",
        "http://127.0.0.2/jwks.json",
        "http://[0:0:0:0:0:0:0:1]/jwks.json",
        "http://localhost./jwks.json",
        "http://sub.localhost/jwks.json",
        "http://user@127.0.0.1/jwks.json",
        "http://127.0.0.1/jwks.json#frag",
    ],
    ids=[
        "remote-host",
        "private-non-loopback",
        "other-loopback-ipv4",
        "non-canonical-ipv6",
        "trailing-dot-localhost",
        "subdomain-localhost",
        "userinfo",
        "fragment",
    ],
)
async def test_httpx_jwks_fetcher_rejects_non_loopback_http_even_when_loopback_and_private_allowed(uri: str) -> None:
    transport = _RecordingMockTransport(lambda _request: httpx.Response(200))
    fetcher = HttpxJWKSFetcher(transport=transport, allow_private_hosts=True, allow_loopback_http=True)

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert transport.requests == []
    await fetcher.aclose()


@pytest.mark.parametrize(
    "uri",
    ["http://127.0.0.1/jwks.json", "http://[::1]/jwks.json", "http://localhost/jwks.json"],
    ids=["ipv4", "ipv6", "localhost"],
)
async def test_httpx_jwks_fetcher_rejects_loopback_http_when_disabled_even_if_private_hosts_allowed(uri: str) -> None:
    transport = _RecordingMockTransport(lambda _request: httpx.Response(200))
    fetcher = HttpxJWKSFetcher(transport=transport, allow_private_hosts=True, allow_loopback_http=False)

    with pytest.raises(jwks_httpx._FetchGuardError):  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert transport.requests == []
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_fails_closed_after_aclose_and_reopens_via_aopen() -> None:
    """Closing blocks outbound fetches before DNS or transport until aopen() re-opens the client."""
    resolver_calls = 0
    requests: list[httpx.Request] = []

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        nonlocal resolver_calls
        resolver_calls += 1
        return (_OIDC_PUBLIC_IP,)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b'{"keys":[]}')

    fetcher = HttpxJWKSFetcher(transport=httpx.MockTransport(handler), resolver=resolver)
    await fetcher.aclose()

    with pytest.raises(jwks_httpx._FetchGuardError, match="JWKS HTTPX fetcher is closed") as exc_info:  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert isinstance(exc_info.value, HTTPTransportError)
    assert exc_info.value.reason == "closed"
    assert resolver_calls == 0
    assert requests == []

    await fetcher.aopen()
    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert response.status_code == 200
    assert response.body == b'{"keys":[]}'
    assert resolver_calls == 1
    assert len(requests) == 1
    await fetcher.aclose()


@pytest.mark.parametrize(
    ("uri", "resolved", "expected_url", "expected_host", "expected_sni"),
    [
        (
            _JWKS_URI,
            (_OIDC_PUBLIC_IP,),
            f"https://{_OIDC_PUBLIC_IP}/.well-known/jwks.json",
            "issuer.example",
            "issuer.example",
        ),
        (
            "https://issuer.example:8443/.well-known/jwks.json",
            (_OIDC_PUBLIC_IPV6,),
            f"https://[{_OIDC_PUBLIC_IPV6}]:8443/.well-known/jwks.json",
            "issuer.example:8443",
            "issuer.example",
        ),
        ("http://localhost:8080/jwks.json", ("127.0.0.1",), "http://127.0.0.1:8080/jwks.json", "localhost:8080", None),
        ("http://localhost:8080/jwks.json", ("::1",), "http://[::1]:8080/jwks.json", "localhost:8080", None),
    ],
    ids=["public-ipv4", "public-ipv6-port", "loopback-ipv4-port", "loopback-ipv6-port"],
)
async def test_httpx_jwks_fetcher_pins_resolved_ip_host_and_sni(
    uri: str, resolved: tuple[str, ...], expected_url: str, expected_host: str, expected_sni: str | None
) -> None:
    """Outbound requests connect to the pinned IP with bracketed IPv6, Host, and SNI metadata."""
    requests: list[httpx.Request] = []

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return resolved

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b'{"keys":[]}')

    fetcher = HttpxJWKSFetcher(
        transport=httpx.MockTransport(handler), resolver=resolver, allow_loopback_http=uri.startswith("http://")
    )

    response = await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=uri))

    assert response.status_code == 200
    assert len(requests) == 1
    assert str(requests[0].url) == expected_url
    assert requests[0].headers["host"] == expected_host
    assert requests[0].extensions.get("sni_hostname") == expected_sni
    await fetcher.aclose()


async def test_httpx_jwks_fetcher_supports_httpx_custom_transport_and_httpx2_backend() -> None:
    """Default httpx, custom 2-method HTTPTransport, and opt-in httpx2 all work."""

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    class _CustomTransport:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, str | None]] = []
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
            assert data is None
            assert json_body is None
            assert maximum_bytes == 1_048_576
            assert headers["Host"] == "issuer.example"
            self.calls.append((method, url, sni_hostname))
            return HTTPOutcome(status_code=200, body=b'{"keys":[]}', headers={"content-type": "application/json"})

        async def aclose(self) -> None:
            self.closed = True

    custom = _CustomTransport()
    httpx_fetcher = HttpxJWKSFetcher(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, content=b'{"keys":[]}')), resolver=resolver
    )
    custom_fetcher = HttpxJWKSFetcher(transport=custom, resolver=resolver)

    httpx_outcome = await httpx_fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))
    custom_outcome = await custom_fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert httpx_outcome.status_code == 200
    assert custom_outcome.status_code == 200
    assert custom.calls == [("GET", f"https://{_OIDC_PUBLIC_IP}/.well-known/jwks.json", "issuer.example")]

    await httpx_fetcher.aclose()
    await custom_fetcher.aclose()
    assert custom.closed is True

    httpx2_mod: Any = pytest.importorskip("httpx2")
    httpx2_fetcher = HttpxJWKSFetcher(
        transport=httpx2_mod.MockTransport(lambda _request: httpx2_mod.Response(200, content=b'{"keys":[]}')),
        resolver=resolver,
        http_backend="httpx2",
    )
    httpx2_outcome = await httpx2_fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))
    assert httpx2_outcome.status_code == 200
    await httpx2_fetcher.aclose()


async def test_httpx_jwks_fetcher_translates_transport_errors_to_fetch_guard_error() -> None:
    """Backend transport errors are sanitized into _FetchGuardError with reason 'transport_error'."""

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        return (_OIDC_PUBLIC_IP,)

    def fail_connect(request: httpx.Request) -> httpx.Response:
        msg = "connection refused"
        raise httpx.ConnectError(msg, request=request)

    fetcher = HttpxJWKSFetcher(transport=httpx.MockTransport(fail_connect), resolver=resolver)

    with pytest.raises(jwks_httpx._FetchGuardError, match="JWKS transport request failed") as exc_info:  # noqa: SLF001
        await fetcher.fetch(JWKSFetchTarget(issuer=_JWT_ISSUER, jwks_uri=_JWKS_URI))

    assert isinstance(exc_info.value, HTTPTransportError)
    assert exc_info.value.reason == "transport_error"
    await fetcher.aclose()
