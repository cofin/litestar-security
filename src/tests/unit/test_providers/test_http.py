"""Unit tests for backend-neutral provider HTTP contracts and URL pinning."""

import asyncio
import math
import sys
from base64 import b64decode
from importlib import import_module
from types import SimpleNamespace
from typing import Any

import pytest
from litestar.exceptions import ImproperlyConfiguredException

import litestar_security.providers as providers_pkg
from litestar_security._internal import FrozenDict
from litestar_security._typing import HTTPX2_INSTALLED, HTTPX_INSTALLED, MissingDependencyError, reset_dependency_cache
from litestar_security.providers import _http as http_module
from litestar_security.providers._http import (
    HTTPOutcome,
    HTTPPolicy,
    HTTPTransport,
    HTTPTransportError,
    HTTPTransportInput,
    _default_http_backend,
    _HttpxTransport,
    _PinnedHTTPClient,
    _read_bounded_stream,
    basic_auth_header,
    decode_bounded_json_object,
    parse_http_url,
    pin_endpoint,
)


def _static_resolver(addresses: tuple[str, ...]):
    async def resolve(_host: str, _port: int) -> tuple[str, ...]:
        return addresses

    return resolve


def test_provider_http_policy_defaults() -> None:
    policy = HTTPPolicy()
    assert policy.connect_timeout == 2.0
    assert policy.read_timeout == 5.0
    assert policy.write_timeout == 5.0
    assert policy.pool_timeout == 2.0
    assert policy.maximum_connections == 20
    assert policy.maximum_response_bytes == 65_536


@pytest.mark.parametrize(
    ("field_name", "invalid_value"),
    [
        ("connect_timeout", 0),
        ("connect_timeout", -1.0),
        ("connect_timeout", math.nan),
        ("connect_timeout", math.inf),
        ("connect_timeout", True),
        ("read_timeout", 0.0),
        ("read_timeout", -0.1),
        ("read_timeout", math.nan),
        ("read_timeout", math.inf),
        ("read_timeout", False),
        ("write_timeout", 0),
        ("write_timeout", -2.0),
        ("write_timeout", math.nan),
        ("write_timeout", math.inf),
        ("write_timeout", True),
        ("pool_timeout", 0),
        ("pool_timeout", -5.0),
        ("pool_timeout", math.nan),
        ("pool_timeout", math.inf),
        ("pool_timeout", False),
        ("maximum_connections", 0),
        ("maximum_connections", 1_001),
        ("maximum_connections", True),
        ("maximum_connections", 1.5),
        ("maximum_response_bytes", 0),
        ("maximum_response_bytes", 1_048_577),
        ("maximum_response_bytes", True),
        ("maximum_response_bytes", 10.0),
    ],
)
def test_provider_http_policy_rejects_invalid_limits(field_name: str, invalid_value: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        HTTPPolicy(**{field_name: invalid_value})  # type: ignore[arg-type]


def test_http_exchange_outcome_freezes_headers_and_redacts_body() -> None:
    outcome = HTTPOutcome(
        status_code=200,
        body=b"test-token-placeholder",
        headers={"Content-Type": "application/json", "X-Custom": "value"},
    )
    assert isinstance(outcome.headers, FrozenDict)
    assert dict(outcome.headers) == {"content-type": "application/json", "x-custom": "value"}
    assert "test-token-placeholder" not in repr(outcome)
    with pytest.raises(TypeError):
        outcome.headers["x-other"] = "nope"  # type: ignore[index]


def test_http_exchange_outcome_defaults() -> None:
    outcome = HTTPOutcome(status_code=204)
    assert outcome.body == b""
    assert isinstance(outcome.headers, FrozenDict)
    assert dict(outcome.headers) == {}


@pytest.mark.parametrize(
    ("status_code", "body", "headers", "error_type"),
    [
        (99, b"", {}, ValueError),
        (600, b"", {}, ValueError),
        (True, b"", {}, ValueError),
        (200, "not-bytes", {}, TypeError),
        (200, bytearray(b"x"), {}, TypeError),
        (200, b"", [("a", "b")], TypeError),
        (200, b"", {"": "value"}, ValueError),
        (200, b"", {123: "value"}, ValueError),
        (200, b"", {"x-header": 123}, ValueError),
    ],
)
def test_http_exchange_outcome_rejects_invalid_fields(
    status_code: object, body: object, headers: object, error_type: type[Exception]
) -> None:
    with pytest.raises(error_type):
        HTTPOutcome(status_code=status_code, body=body, headers=headers)  # type: ignore[arg-type]


def test_provider_http_transport_protocol_and_error() -> None:
    class DummyTransport:
        async def send(
            self, method: str, url: str, *, headers, data=None, json_body=None, sni_hostname=None, maximum_bytes
        ) -> HTTPOutcome:
            del method, url, headers, data, json_body, sni_hostname, maximum_bytes
            return HTTPOutcome(status_code=200)

        async def aclose(self) -> None:
            return None

    assert isinstance(DummyTransport(), HTTPTransport)
    assert HTTPTransportInput is not None
    if HTTPX_INSTALLED:
        assert issubclass(import_module("httpx").AsyncBaseTransport, object)

    default_error = HTTPTransportError("transport_error")
    assert default_error.reason == "transport_error"
    assert str(default_error) == "Provider HTTP transport error: transport_error"

    detailed_error = HTTPTransportError("invalid_url", "bad endpoint")
    assert detailed_error.reason == "invalid_url"
    assert str(detailed_error) == "bad endpoint"


@pytest.mark.parametrize(
    ("username", "password", "form_encode", "expected_decoded"),
    [
        (
            "user+a/b:c%d=e&f g",
            "p+w/d:1%2=3&4 résumé",
            True,
            "user%2Ba%2Fb%3Ac%25d%3De%26f+g:p%2Bw%2Fd%3A1%252%3D3%264+r%C3%A9sum%C3%A9",
        ),
        ("user+a/b:c%d=e&f g", "p+w/d:1%2=3&4 résumé", False, "user+a/b:c%d=e&f g:p+w/d:1%2=3&4 résumé"),
        ("client-id", "test-token-placeholder", True, "client-id:test-token-placeholder"),
        ("client-id", "test-token-placeholder", False, "client-id:test-token-placeholder"),
    ],
)
def test_basic_auth_header(username: str, password: str, *, form_encode: bool, expected_decoded: str) -> None:
    header = basic_auth_header(username, password, form_encode=form_encode)
    assert header.startswith("Basic ")
    encoded = header.removeprefix("Basic ")
    encoding = "ascii" if form_encode else "utf-8"
    assert b64decode(encoded).decode(encoding) == expected_decoded


def test_parse_http_url_normalizes_idna_and_preserves_raw_path_and_query() -> None:
    parsed = parse_http_url("https://BÜCHER.example:443/path/%2f/a b?foo=1&bar=2")
    assert parsed.scheme == "https"
    assert parsed.host == "xn--bcher-kva.example"
    assert parsed.port == 443
    assert parsed.default_port == 443
    assert parsed.authority == "xn--bcher-kva.example"
    assert parsed.origin == "https://xn--bcher-kva.example"
    assert parsed.raw_path == "/path/%2f/a b"
    assert parsed.path == "/path/%2f/a%20b"
    assert parsed.query == "foo=1&bar=2"


@pytest.mark.parametrize(
    ("raw_url", "allow_query"),
    [
        ("", True),
        ("   ", True),
        (" https://issuer.example/path", True),
        ("https://issuer.example/path ", True),
        ("https://issuer.example\t/path", True),
        ("https://issuer.example/\rpath", True),
        ("https://issuer.example/\npath", True),
        ("https://issuer.example/\x00path", True),
        ("https://issuer.example/\x7fpath", True),
        ("https://issuer.example/#", True),
        ("https://issuer.example/#frag", True),
        ("https://issuer.example/?", False),
        ("https://issuer.example/?a=1", False),
        ("https://[::1/", True),
        ("https://[fe80::1%25eth0]/path", True),
        ("https://issuer.example\\evil", True),
        ("https://.example/path", True),
        ("https://example./path", True),
        ("https://example..com/path", True),
        ("https://999.1.1.1/path", True),
        ("https://127.0.0.01/path", True),
        ("https://127.1/path", True),
        ("https://1.2.3.4.5/path", True),
        ("https://2130706433/path", True),
        ("https://127\u30020\u30020\u30021/path", True),
        ("https://foo_bar.example/path", True),
        ("https://-bad.example/path", True),
        ("https://bad-.example/path", True),
        ("https://bad$host.example/path", True),
        ("https://user:pass@issuer.example/path", True),
        ("https://@issuer.example/path", True),
        ("https://issuer.example:0/path", True),
        ("https://issuer.example:65536/path", True),
        ("https://issuer.example:notaport/path", True),
        ("ftp://issuer.example/path", True),
        ("https:///path", True),
        ("https://:443/path", True),
        (None, True),
        (123, True),
    ],
)
def test_parse_http_url_rejects_invalid_urls(raw_url: object, *, allow_query: bool) -> None:
    with pytest.raises(ValueError, match=r".+"):
        parse_http_url(raw_url, allow_query=allow_query)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("endpoint", "addresses", "expected_url", "expected_host", "expected_sni"),
    [
        (
            "https://issuer.example/oauth/token?scope=openid",
            ("93.184.216.34",),
            "https://93.184.216.34/oauth/token?scope=openid",
            "issuer.example",
            "issuer.example",
        ),
        (
            "https://issuer.example:8443/jwks.json?v=1",
            ("2001:4860:4860::8888",),
            "https://[2001:4860:4860::8888]:8443/jwks.json?v=1",
            "issuer.example:8443",
            "issuer.example",
        ),
        (
            "https://BÜCHER.example:443/path",
            ("93.184.216.34",),
            "https://93.184.216.34/path",
            "xn--bcher-kva.example",
            "xn--bcher-kva.example",
        ),
    ],
)
async def test_pin_endpoint_pins_public_dns_and_brackets_ipv6(
    endpoint: str, addresses: tuple[str, ...], expected_url: str, expected_host: str, expected_sni: str
) -> None:
    pinned_url, host_header, sni_hostname = await pin_endpoint(endpoint, resolver=_static_resolver(addresses))
    assert pinned_url == expected_url
    assert host_header == expected_host
    assert sni_hostname == expected_sni


@pytest.mark.parametrize(
    ("endpoint", "expected_host", "expected_sni"),
    [
        ("https://93.184.216.34/jwks.json", "93.184.216.34", "93.184.216.34"),
        ("https://[2001:4860:4860::8888]:8443/jwks.json", "[2001:4860:4860::8888]:8443", "2001:4860:4860::8888"),
    ],
)
async def test_pin_endpoint_skips_resolver_for_literal_public_ip(
    endpoint: str, expected_host: str, expected_sni: str
) -> None:
    called = False

    async def fail_resolver(_host: str, _port: int) -> tuple[str, ...]:
        nonlocal called
        called = True
        pytest.fail("resolver should not be called")

    pinned_url, host_header, sni_hostname = await pin_endpoint(endpoint, resolver=fail_resolver)
    assert not called
    assert pinned_url == endpoint
    assert host_header == expected_host
    assert sni_hostname == expected_sni


@pytest.mark.parametrize(
    ("endpoint", "expected_host"),
    [("http://127.0.0.1:8080/jwks.json", "127.0.0.1:8080"), ("http://[::1]:8080/jwks.json", "[::1]:8080")],
)
async def test_pin_endpoint_loopback_literals_skip_dns(endpoint: str, expected_host: str) -> None:
    async def fail_resolver(_host: str, _port: int) -> tuple[str, ...]:
        pytest.fail("resolver should not be called")

    pinned_url, host_header, sni_hostname = await pin_endpoint(
        endpoint, resolver=fail_resolver, allow_loopback_http=True
    )
    assert pinned_url == endpoint
    assert host_header == expected_host
    assert sni_hostname is None


@pytest.mark.parametrize(
    ("resolved_addresses", "expected_url"),
    [
        (("127.0.0.1",), "http://127.0.0.1:8080/jwks.json"),
        (("::1",), "http://[::1]:8080/jwks.json"),
        (("::ffff:127.0.0.1",), "http://[::ffff:127.0.0.1]:8080/jwks.json"),
    ],
)
async def test_pin_endpoint_localhost_loopback_resolution(
    resolved_addresses: tuple[str, ...], expected_url: str
) -> None:
    pinned_url, host_header, sni_hostname = await pin_endpoint(
        "http://localhost:8080/jwks.json", resolver=_static_resolver(resolved_addresses), allow_loopback_http=True
    )
    assert pinned_url == expected_url
    assert host_header == "localhost:8080"
    assert sni_hostname is None


@pytest.mark.parametrize(
    ("resolved_addresses", "expected_reason"),
    [(("93.184.216.34",), "non_loopback"), (("10.0.0.1",), "non_loopback"), ((), "empty"), (("not-an-ip",), "invalid")],
)
async def test_pin_endpoint_localhost_rejects_bad_loopback_results(
    resolved_addresses: tuple[str, ...], expected_reason: str
) -> None:
    with pytest.raises(HTTPTransportError) as exc_info:
        await pin_endpoint(
            "http://localhost:8080/jwks.json", resolver=_static_resolver(resolved_addresses), allow_loopback_http=True
        )
    assert exc_info.value.reason == expected_reason


async def test_pin_endpoint_localhost_unavailable_error() -> None:
    async def failing_resolver(_host: str, _port: int) -> tuple[str, ...]:
        raise OSError

    with pytest.raises(HTTPTransportError) as exc_info:
        await pin_endpoint("http://localhost:8080/jwks.json", resolver=failing_resolver, allow_loopback_http=True)
    assert exc_info.value.reason == "unavailable"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.2/jwks.json",
        "http://[0:0:0:0:0:0:0:1]/jwks.json",
        "http://localhost./jwks.json",
        "http://sub.localhost/jwks.json",
        "http://issuer.example/jwks.json",
        "https://issuer.example/#",
    ],
)
async def test_pin_endpoint_rejects_disallowed_loopback_and_invalid_urls(endpoint: str) -> None:
    with pytest.raises(HTTPTransportError) as exc_info:
        await pin_endpoint(endpoint, allow_loopback_http=True)
    assert exc_info.value.reason == "invalid_url"


async def test_pin_endpoint_allows_private_host_without_dns_when_configured() -> None:
    async def fail_resolver(_host: str, _port: int) -> tuple[str, ...]:
        pytest.fail("resolver should not be called")

    pinned_url, host_header, sni_hostname = await pin_endpoint(
        "http://keycloak.internal:8080/realms/app",
        resolver=fail_resolver,
        allow_private_hosts=True,
        require_https=False,
    )
    assert pinned_url == "http://keycloak.internal:8080/realms/app"
    assert host_header == "keycloak.internal:8080"
    assert sni_hostname is None


async def test_pin_endpoint_uses_resolved_cache() -> None:
    calls = 0

    async def counting_resolver(_host: str, _port: int) -> tuple[str, ...]:
        nonlocal calls
        calls += 1
        return ("93.184.216.34",)

    cache: dict[tuple[str, int], tuple[str, ...]] = {}
    first = await pin_endpoint("https://issuer.example/jwks", resolver=counting_resolver, resolved_cache=cache)
    second = await pin_endpoint("https://issuer.example/token", resolver=counting_resolver, resolved_cache=cache)
    assert calls == 1
    assert cache == {("issuer.example", 443): ("93.184.216.34",)}
    assert first[0] == "https://93.184.216.34/jwks"
    assert second[0] == "https://93.184.216.34/token"


async def test_pin_endpoint_translates_public_dns_error() -> None:
    with pytest.raises(HTTPTransportError) as exc_info:
        await pin_endpoint("https://issuer.example/jwks", resolver=_static_resolver(("10.0.0.1",)))
    assert exc_info.value.reason == "non_public"


def test_decode_bounded_json_object_accepts_json_with_charset() -> None:
    outcome = HTTPOutcome(
        status_code=200,
        body=b'{"sub": "alice", "nested": {"ok": true}}',
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    assert decode_bounded_json_object(outcome) == {"sub": "alice", "nested": {"ok": True}}


@pytest.mark.parametrize(
    ("headers", "body", "maximum_depth", "error_type"),
    [
        ({"content-type": "text/plain"}, b"{}", 32, ValueError),
        ({}, b"{}", 32, ValueError),
        ({"content-type": "application/json"}, b"\xff\xfe", 32, ValueError),
        ({"content-type": "application/json"}, b"{bad", 32, ValueError),
        ({"content-type": "application/json"}, b'{"a": 1, "a": 2}', 32, ValueError),
        ({"content-type": "application/json"}, b'{"a": NaN}', 32, ValueError),
        ({"content-type": "application/json"}, b'{"a": Infinity}', 32, ValueError),
        ({"content-type": "application/json"}, b"[]", 32, TypeError),
        ({"content-type": "application/json"}, b'{"a": {"b": {"c": 1}}}', 2, ValueError),
    ],
)
def test_decode_bounded_json_object_rejects_invalid_payloads(
    headers: dict[str, str], body: bytes, maximum_depth: int, error_type: type[Exception]
) -> None:
    outcome = HTTPOutcome(status_code=200, body=body, headers=headers)
    with pytest.raises(error_type):
        decode_bounded_json_object(outcome, maximum_depth=maximum_depth)


def _load_backend_module(backend: str) -> Any:
    if backend == "httpx":
        if not HTTPX_INSTALLED:
            pytest.skip("httpx optional extra is not installed")
        return import_module("httpx")
    if not HTTPX2_INSTALLED:
        pytest.skip("httpx2 optional extra is not installed")
    return import_module("httpx2")


def _make_counting_stream(module: Any, chunks: tuple[bytes, ...], on_iter: Any) -> Any:
    class CountingStream(module.AsyncByteStream):
        async def __aiter__(self):
            on_iter()
            for chunk in chunks:
                yield chunk

    return CountingStream()


class _CustomTransport:
    def __init__(self, handler: Any, *, with_aopen: bool = False) -> None:
        self._handler = handler
        self.calls: list[dict[str, object]] = []
        self.closed_count = 0
        self.reopened_count = 0
        if with_aopen:
            self.aopen = self._aopen

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        data: dict[str, str] | None = None,
        json_body: object | None = None,
        sni_hostname: str | None = None,
        maximum_bytes: int,
    ) -> HTTPOutcome:
        self.calls.append({
            "method": method,
            "url": url,
            "headers": dict(headers),
            "data": data,
            "json_body": json_body,
            "sni_hostname": sni_hostname,
            "maximum_bytes": maximum_bytes,
        })
        return await self._handler()

    async def _aopen(self) -> None:
        self.reopened_count += 1

    async def aclose(self) -> None:
        self.closed_count += 1


def test_providers_package_reexports_http_contracts() -> None:
    expected = {
        "HTTPOutcome": HTTPOutcome,
        "HTTPPolicy": HTTPPolicy,
        "HTTPTransport": HTTPTransport,
        "HTTPTransportError": HTTPTransportError,
    }
    for name, obj in expected.items():
        assert name in providers_pkg.__all__
        assert getattr(providers_pkg, name) is obj


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
async def test_pinned_client_enforces_security_and_resource_defaults(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_backend_module(backend)
    recorded_kwargs: list[dict[str, object]] = []
    real_async_client = module.AsyncClient

    def capture_client(**kwargs: object) -> Any:
        recorded_kwargs.append(dict(kwargs))
        return real_async_client(**kwargs)

    monkeypatch.setattr(module, "AsyncClient", capture_client)
    policy = HTTPPolicy(
        connect_timeout=1.5,
        read_timeout=3.5,
        write_timeout=4.5,
        pool_timeout=2.5,
        maximum_connections=7,
        maximum_response_bytes=4_096,
    )
    client = _PinnedHTTPClient(policy=policy, http_backend=backend)  # type: ignore[arg-type]
    await client.aclose()

    assert len(recorded_kwargs) == 1
    kwargs = recorded_kwargs[0]
    assert kwargs["follow_redirects"] is False
    assert kwargs["trust_env"] is False
    assert kwargs["verify"] is True
    assert kwargs["transport"] is None
    limits = kwargs["limits"]
    timeout = kwargs["timeout"]
    assert isinstance(limits, module.Limits)
    assert limits.max_connections == 7
    assert limits.max_keepalive_connections == 7
    assert isinstance(timeout, module.Timeout)
    assert timeout.connect == 1.5
    assert timeout.read == 3.5
    assert timeout.write == 4.5
    assert timeout.pool == 2.5


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
async def test_pinned_client_pins_dns_overrides_headers_and_sets_sni(backend: str) -> None:
    module = _load_backend_module(backend)
    captured: list[Any] = []

    def handler(request: Any) -> Any:
        captured.append(request)
        return module.Response(200, content=b'{"ok":true}', headers={"content-type": "application/json"})

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        outcome = await client.exchange(
            "POST",
            "https://issuer.example/oauth/token?grant=1",
            headers={"hOsT": "evil.example", "ACCEPT-ENCODING": "gzip", "X-Trace": "1"},
            data={"token": "test-token-placeholder"},
        )
    finally:
        await client.aclose()

    assert outcome.status_code == 200
    assert outcome.body == b'{"ok":true}'
    assert len(captured) == 1
    request = captured[0]
    assert request.url.host == "93.184.216.34"
    assert str(request.url) == "https://93.184.216.34/oauth/token?grant=1"
    assert request.headers["host"] == "issuer.example"
    assert request.headers["accept-encoding"] == "identity"
    assert request.headers["x-trace"] == "1"
    assert request.extensions["sni_hostname"] == "issuer.example"


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
@pytest.mark.parametrize("status_code", [301, 302])
async def test_pinned_client_returns_redirects_unfollowed(backend: str, status_code: int) -> None:
    module = _load_backend_module(backend)

    def handler(_request: Any) -> Any:
        return module.Response(status_code, headers={"Location": "https://other.example/next"})

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        outcome = await client.exchange("GET", "https://issuer.example/start")
    finally:
        await client.aclose()

    assert outcome.status_code == status_code
    assert outcome.headers["location"] == "https://other.example/next"


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
async def test_pinned_client_rejects_encoded_response_before_iterating_and_allows_empty_encoding(backend: str) -> None:
    module = _load_backend_module(backend)
    iterated = False

    def mark_iterated() -> None:
        nonlocal iterated
        iterated = True

    def handler(request: Any) -> Any:
        if request.url.path == "/gzip":
            return module.Response(
                200,
                headers={"content-encoding": "gzip"},
                stream=_make_counting_stream(module, (b"compressed",), mark_iterated),
            )
        return module.Response(200, headers={"content-encoding": ""}, content=b"plain")

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(HTTPTransportError) as exc_info:
            await client.exchange("GET", "https://issuer.example/gzip")
        assert exc_info.value.reason == "unsupported_encoding"
        assert not iterated
        outcome = await client.exchange("GET", "https://issuer.example/empty")
    finally:
        await client.aclose()

    assert outcome.body == b"plain"


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
@pytest.mark.parametrize("content_length", ["invalid", "-1", "11"])
async def test_pinned_client_rejects_invalid_or_oversized_content_length_before_iterating(
    backend: str, content_length: str
) -> None:
    module = _load_backend_module(backend)
    iterated = False

    def mark_iterated() -> None:
        nonlocal iterated
        iterated = True

    def handler(_request: Any) -> Any:
        return module.Response(
            200,
            headers={"content-length": content_length},
            stream=_make_counting_stream(module, (b"abc",), mark_iterated),
        )

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(HTTPTransportError) as exc_info:
            await client.exchange("GET", "https://issuer.example/bounded", maximum_bytes=10)
    finally:
        await client.aclose()

    assert exc_info.value.reason == "too_large"
    assert not iterated


@pytest.mark.parametrize("content_length", ["\u0661\u0660", "\u00b2"])
async def test_read_bounded_stream_rejects_non_ascii_content_length_before_iterating(content_length: str) -> None:
    iterated = False

    class FakeResponse:
        status_code = 200

        def __init__(self) -> None:
            self.headers = {"content-length": content_length}

        async def aiter_bytes(self):
            nonlocal iterated
            iterated = True
            yield b"abc"

    with pytest.raises(HTTPTransportError) as exc_info:
        await _read_bounded_stream(FakeResponse(), 10)

    assert exc_info.value.reason == "too_large"
    assert not iterated


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
async def test_pinned_client_rejects_oversized_stream_before_extending_buffer(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_backend_module(backend)
    observed_sizes: list[int] = []

    class BoundedByteArray(bytearray):
        def extend(self, data: Any) -> None:
            observed_sizes.append(len(self) + len(data))
            super().extend(data)

    monkeypatch.setattr(http_module, "bytearray", BoundedByteArray, raising=False)

    def handler(_request: Any) -> Any:
        return module.Response(200, stream=_make_counting_stream(module, (b"1234", b"56789"), lambda: None))

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(HTTPTransportError) as exc_info:
            await client.exchange("GET", "https://issuer.example/stream", maximum_bytes=6)
    finally:
        await client.aclose()

    assert exc_info.value.reason == "too_large"
    assert observed_sizes == [4]


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
@pytest.mark.parametrize("error_name", ["ConnectError", "ConnectTimeout"])
async def test_pinned_client_sanitizes_transport_errors_and_propagates_cancel(backend: str, error_name: str) -> None:
    module = _load_backend_module(backend)
    error_cls = getattr(module, error_name)

    def fail_transport(_request: Any) -> Any:
        msg = "failed connecting to secret-internal.example"
        raise error_cls(msg)

    def cancel_transport(_request: Any) -> Any:
        raise asyncio.CancelledError

    client = _PinnedHTTPClient(
        transport=module.MockTransport(fail_transport),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(HTTPTransportError) as exc_info:
            await client.exchange("GET", "https://issuer.example/fail")
    finally:
        await client.aclose()

    assert exc_info.value.reason == "transport_error"
    assert "secret-internal.example" not in str(exc_info.value)

    cancelled_client = _PinnedHTTPClient(
        transport=module.MockTransport(cancel_transport),
        resolver=_static_resolver(("93.184.216.34",)),
        http_backend=backend,  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(asyncio.CancelledError):
            await cancelled_client.exchange("GET", "https://issuer.example/cancel")
    finally:
        await cancelled_client.aclose()


@pytest.mark.parametrize("backend", ["httpx", "httpx2"])
async def test_pinned_client_lifecycle_close_and_explicit_aopen(backend: str) -> None:
    module = _load_backend_module(backend)
    calls = 0
    fail_dns = False

    def handler(_request: Any) -> Any:
        nonlocal calls
        calls += 1
        return module.Response(200, content=b"ok")

    async def resolver(_host: str, _port: int) -> tuple[str, ...]:
        if fail_dns:
            pytest.fail("resolver must not run while closed")
        return ("93.184.216.34",)

    client = _PinnedHTTPClient(
        transport=module.MockTransport(handler),
        resolver=resolver,
        http_backend=backend,  # type: ignore[arg-type]
    )
    await client.aopen()
    assert not client.closed
    async with client as entered:
        assert entered is client
        first = await entered.exchange("GET", "https://issuer.example/first")
    assert first.body == b"ok"
    assert client.closed

    await client.aclose()
    assert client.closed

    closed_transport = _HttpxTransport(HTTPPolicy(), backend=backend)  # type: ignore[arg-type]
    await closed_transport.aclose()
    with pytest.raises(HTTPTransportError) as transport_closed_exc:
        await closed_transport.send("GET", "https://93.184.216.34/x", headers={}, maximum_bytes=16)
    assert transport_closed_exc.value.reason == "closed"

    fail_dns = True
    with pytest.raises(HTTPTransportError) as exchange_exc:
        await client.exchange("GET", "https://issuer.example/closed")
    assert exchange_exc.value.reason == "closed"

    with pytest.raises(HTTPTransportError) as enter_exc:
        async with client:
            pytest.fail("must not enter while closed")
    assert enter_exc.value.reason == "closed"

    fail_dns = False
    await client.aopen()
    assert not client.closed
    second = await client.exchange("GET", "https://issuer.example/second")
    assert second.body == b"ok"
    assert calls == 2
    await client.aclose()
    assert client.closed


def test_missing_and_malformed_httpx2_module_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "httpx2", None)
    reset_dependency_cache("httpx2")
    try:
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx2\]"):
            _PinnedHTTPClient(http_backend="httpx2")
        if HTTPX_INSTALLED:
            default_client = _PinnedHTTPClient()
            assert not default_client.closed
    finally:
        reset_dependency_cache("httpx2")

    monkeypatch.setitem(sys.modules, "httpx2", SimpleNamespace())
    with pytest.raises(ImproperlyConfiguredException):
        _PinnedHTTPClient(transport=object())  # type: ignore[arg-type]


async def test_default_http_backend_selects_httpx_then_httpx2_then_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    if HTTPX_INSTALLED:
        assert _default_http_backend() == "httpx"
    elif HTTPX2_INSTALLED:
        assert _default_http_backend() == "httpx2"

    monkeypatch.setitem(sys.modules, "httpx", None)
    reset_dependency_cache("httpx")
    try:
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx\]"):
            _PinnedHTTPClient(http_backend="httpx")

        if HTTPX2_INSTALLED:
            httpx2_module = import_module("httpx2")
            created_clients = 0
            real_async_client = httpx2_module.AsyncClient

            def capture_client(**kwargs: object) -> Any:
                nonlocal created_clients
                created_clients += 1
                return real_async_client(**kwargs)

            monkeypatch.setattr(httpx2_module, "AsyncClient", capture_client)
            assert _default_http_backend() == "httpx2"
            fallback_client = _PinnedHTTPClient()
            try:
                assert not fallback_client.closed
                assert created_clients == 1
            finally:
                await fallback_client.aclose()
        else:
            monkeypatch.setitem(sys.modules, "httpx2", SimpleNamespace())
            assert _default_http_backend() == "httpx2"

        monkeypatch.setitem(sys.modules, "httpx2", None)
        reset_dependency_cache("httpx2")
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx\].*litestar-security\[httpx2\]"):
            _default_http_backend()
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx\].*litestar-security\[httpx2\]"):
            _PinnedHTTPClient()
    finally:
        reset_dependency_cache("httpx")
        reset_dependency_cache("httpx2")


def test_default_http_backend_checks_find_spec_without_importing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "httpx", raising=False)
    monkeypatch.delitem(sys.modules, "httpx2", raising=False)
    calls: list[str] = []

    def fake_find_spec(name: str) -> object | None:
        calls.append(name)
        return object() if name == "httpx2" else None

    monkeypatch.setattr(http_module, "find_spec", fake_find_spec)
    assert _default_http_backend() == "httpx2"
    assert calls == ["httpx", "httpx2"]

    def failing_find_spec(_name: str) -> object | None:
        raise ValueError

    monkeypatch.setattr(http_module, "find_spec", failing_find_spec)
    with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx\].*litestar-security\[httpx2\]"):
        _default_http_backend()


def test_pinned_client_rejects_backend_and_transport_mismatches() -> None:
    if HTTPX_INSTALLED:
        httpx_module = import_module("httpx")
        httpx_transport = httpx_module.MockTransport(lambda _request: httpx_module.Response(200))
        with pytest.raises(ImproperlyConfiguredException):
            _PinnedHTTPClient(transport=httpx_transport, http_backend="httpx2")

    if HTTPX2_INSTALLED:
        httpx2_module = import_module("httpx2")
        httpx2_transport = httpx2_module.MockTransport(lambda _request: httpx2_module.Response(200))
        with pytest.raises(ImproperlyConfiguredException):
            _PinnedHTTPClient(transport=httpx2_transport, http_backend="httpx")

    async def ok_outcome() -> HTTPOutcome:
        return HTTPOutcome(status_code=200)

    custom_transport = _CustomTransport(ok_outcome)
    with pytest.raises(ImproperlyConfiguredException):
        _PinnedHTTPClient(transport=custom_transport, http_backend="httpx")
    with pytest.raises(ImproperlyConfiguredException):
        _PinnedHTTPClient(transport=custom_transport, http_backend="httpx2")
    with pytest.raises(ImproperlyConfiguredException):
        _PinnedHTTPClient(transport=object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kwargs", "expected_fragment"),
    [
        ({"policy": object()}, "policy"),
        ({"allow_private_hosts": 1}, "allow_private_hosts"),
        ({"allow_loopback_http": "true"}, "allow_loopback_http"),
        ({"require_https": None}, "require_https"),
        ({"http_backend": "aiohttp"}, "backend"),
        ({"http_backend": []}, "backend"),
        ({"resolver": "not-callable"}, "resolver"),
    ],
)
def test_pinned_client_constructor_validation(kwargs: dict[str, object], expected_fragment: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=expected_fragment):
        _PinnedHTTPClient(**kwargs)  # type: ignore[arg-type]


async def test_custom_provider_http_transport_protocol_and_defense_in_depth() -> None:
    async def ok_outcome() -> HTTPOutcome:
        return HTTPOutcome(status_code=200, body=b"ok")

    transport_no_aopen = _CustomTransport(ok_outcome, with_aopen=False)
    client_no_aopen = _PinnedHTTPClient(transport=transport_no_aopen, resolver=_static_resolver(("93.184.216.34",)))
    first = await client_no_aopen.exchange("GET", "https://issuer.example/resource", maximum_bytes=8)
    assert first.body == b"ok"
    assert transport_no_aopen.calls[0]["sni_hostname"] == "issuer.example"
    await client_no_aopen.aclose()
    await client_no_aopen.aopen()
    assert not client_no_aopen.closed
    await client_no_aopen.aclose()

    transport_with_aopen = _CustomTransport(ok_outcome, with_aopen=True)
    client_with_aopen = _PinnedHTTPClient(transport=transport_with_aopen, resolver=_static_resolver(("93.184.216.34",)))
    await client_with_aopen.aclose()
    await client_with_aopen.aopen()
    assert transport_with_aopen.reopened_count == 1
    await client_with_aopen.aclose()
    assert transport_with_aopen.closed_count == 2


@pytest.mark.parametrize(
    ("result_factory", "expected_reason"),
    [
        (lambda: HTTPOutcome(status_code=200, headers={"Content-Encoding": "br"}), "unsupported_encoding"),
        (lambda: HTTPOutcome(status_code=200, headers={"Content-Length": "9"}), "too_large"),
        (lambda: HTTPOutcome(status_code=200, headers={"Content-Length": "bad"}), "too_large"),
        (lambda: HTTPOutcome(status_code=200, headers={"Content-Length": "\u0661\u0660"}), "too_large"),
        (lambda: HTTPOutcome(status_code=200, body=b"123456789"), "too_large"),
        (lambda: {"status_code": 200}, "transport_error"),
    ],
)
async def test_custom_transport_outcome_post_checks(result_factory: Any, expected_reason: str) -> None:
    async def produce() -> Any:
        return result_factory()

    client = _PinnedHTTPClient(transport=_CustomTransport(produce), resolver=_static_resolver(("93.184.216.34",)))
    try:
        with pytest.raises(HTTPTransportError) as exc_info:
            await client.exchange("GET", "https://issuer.example/check", maximum_bytes=8)
    finally:
        await client.aclose()

    assert exc_info.value.reason == expected_reason


@pytest.mark.parametrize(
    ("error", "expected_type", "expected_reason"),
    [
        (RuntimeError("secret-detail"), HTTPTransportError, "transport_error"),
        (HTTPTransportError("invalid_url"), HTTPTransportError, "invalid_url"),
        (asyncio.CancelledError(), asyncio.CancelledError, None),
    ],
)
async def test_custom_transport_error_handling(
    error: BaseException, expected_type: type[BaseException], expected_reason: str | None
) -> None:
    async def fail() -> HTTPOutcome:
        raise error

    client = _PinnedHTTPClient(transport=_CustomTransport(fail), resolver=_static_resolver(("93.184.216.34",)))
    try:
        with pytest.raises(expected_type) as exc_info:
            await client.exchange("GET", "https://issuer.example/error")
    finally:
        await client.aclose()

    if expected_reason is not None:
        assert isinstance(exc_info.value, HTTPTransportError)
        assert exc_info.value.reason == expected_reason
        assert "secret-detail" not in str(exc_info.value)
