"""Backend-neutral HTTP contracts, Basic auth, stdlib URL pinning, and strict JSON decoding."""

import ipaddress
import json
import sys
from base64 import b64encode
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from importlib.util import find_spec
from typing import TYPE_CHECKING, Literal, NoReturn, Protocol, TypeAlias, cast, runtime_checkable
from urllib.parse import quote, quote_plus, urlsplit

from litestar_security._internal import FrozenDict, exact_bool, exact_bytes, exact_int, exact_str, raise_config
from litestar_security._typing import MissingDependencyError, Self, require_dependency
from litestar_security.providers._internal import (
    AddressResolutionError,
    AddressResolver,
    JSONValue,
    positive_finite,
    reject_non_finite,
    resolve_addresses,
    resolve_public_addresses,
    unique_object,
    validate_depth,
)

if TYPE_CHECKING:
    from types import ModuleType

    import httpx

__all__ = ("HTTPBackend", "HTTPOutcome", "HTTPPolicy", "HTTPTransport", "HTTPTransportError", "HTTPTransportReason")

HTTPBackend: TypeAlias = Literal["httpx", "httpx2"]
HTTPTransportReason: TypeAlias = Literal[
    "closed",
    "invalid_url",
    "unavailable",
    "empty",
    "invalid",
    "non_public",
    "non_loopback",
    "unsupported_encoding",
    "too_large",
    "transport_error",
]

_DEFAULT_CONNECT_TIMEOUT = 2.0
_DEFAULT_READ_TIMEOUT = 5.0
_DEFAULT_WRITE_TIMEOUT = 5.0
_DEFAULT_POOL_TIMEOUT = 2.0
_DEFAULT_CONNECTIONS = 20
_DEFAULT_RESPONSE_BYTES = 65_536
_MAXIMUM_CONNECTIONS = 1_000
_MAXIMUM_RESPONSE_BYTES = 1_048_576
_MIN_HTTP_STATUS = 100
_MAX_HTTP_STATUS = 599
_DEFAULT_HTTP_PORT = 80
_DEFAULT_HTTPS_PORT = 443
_MAXIMUM_TCP_PORT = 65_535
_MAXIMUM_HOST_LENGTH = 253
_MAXIMUM_LABEL_LENGTH = 63
_ALLOWED_BACKENDS = frozenset({"httpx", "httpx2"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_LOOPBACK_HTTP_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_LITERAL_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
_SAFE_PATH_CHARS = "/:@!$&'()*+,;=-._~%"


def _empty_headers() -> FrozenDict[str, str]:
    return FrozenDict()


def _freeze_headers(raw_headers: object) -> FrozenDict[str, str]:
    if not isinstance(raw_headers, Mapping):
        msg = "HTTP response headers must be a mapping"
        raise TypeError(msg)
    normalized: dict[str, str] = {}
    for key, value in cast("Mapping[object, object]", raw_headers).items():
        if not exact_str(key) or not key or not exact_str(value):
            msg = "HTTP response headers must map non-empty strings to strings"
            raise ValueError(msg)
        normalized[key.lower()] = value
    return FrozenDict(normalized)


class HTTPTransportError(RuntimeError):
    """Error raised when a provider HTTP request fails validation or transport."""

    def __init__(self, reason: HTTPTransportReason, detail: str | None = None) -> None:
        """Initialize the error with a structural reason and optional detail text."""
        self.reason: HTTPTransportReason = reason
        super().__init__(detail or f"Provider HTTP transport error: {reason}")


@dataclass(frozen=True, slots=True)
class HTTPPolicy:
    """Bounded HTTP resource policy shared across provider clients."""

    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = _DEFAULT_READ_TIMEOUT
    write_timeout: float = _DEFAULT_WRITE_TIMEOUT
    pool_timeout: float = _DEFAULT_POOL_TIMEOUT
    maximum_connections: int = _DEFAULT_CONNECTIONS
    maximum_response_bytes: int = _DEFAULT_RESPONSE_BYTES

    def __post_init__(self) -> None:
        """Require positive finite timeouts and bounded integer resource limits."""
        if (
            not positive_finite(self.connect_timeout)
            or not positive_finite(self.read_timeout)
            or not positive_finite(self.write_timeout)
            or not positive_finite(self.pool_timeout)
            or not exact_int(self.maximum_connections)
            or not 1 <= self.maximum_connections <= _MAXIMUM_CONNECTIONS
            or not exact_int(self.maximum_response_bytes)
            or not 1 <= self.maximum_response_bytes <= _MAXIMUM_RESPONSE_BYTES
        ):
            raise_config("Provider HTTP resource limits must be positive and bounded")


@dataclass(frozen=True, slots=True)
class HTTPOutcome:
    """Immutable HTTP response outcome with redacted body representation."""

    status_code: int
    body: bytes = field(default=b"", repr=False)
    headers: Mapping[str, str] = field(default_factory=_empty_headers)

    def __post_init__(self) -> None:
        """Validate status, body, and headers, freezing lowercased header names."""
        raw_status: object = self.status_code
        if not exact_int(raw_status) or not _MIN_HTTP_STATUS <= raw_status <= _MAX_HTTP_STATUS:
            msg = "HTTP status code must be an integer between 100 and 599"
            raise ValueError(msg)
        raw_body: object = self.body
        if not exact_bytes(raw_body):
            msg = "HTTP response body must be exact bytes"
            raise TypeError(msg)
        object.__setattr__(self, "headers", _freeze_headers(self.headers))


@runtime_checkable
class HTTPTransport(Protocol):
    """Canonical backend-neutral transport protocol for outbound provider HTTP calls."""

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
        """Execute one outbound HTTP request and return a bounded outcome."""
        ...

    async def aclose(self) -> None:
        """Close any underlying transport resources."""
        ...


class _AsyncHttpxTransportLike(Protocol):
    """Structural match for ``httpx`` and ``httpx2`` async transports without importing either backend.

    ``NoReturn`` keeps the parameter contravariant under strict mypy and zuban checks
    so callers may pass either transport family without using ``Any``.
    """

    async def handle_async_request(self, request: NoReturn) -> object:
        """Dispatch a prepared request object."""
        ...

    async def aclose(self) -> None:
        """Close any underlying transport resources."""
        ...


if TYPE_CHECKING:
    HTTPTransportInput: TypeAlias = HTTPTransport | httpx.AsyncBaseTransport | _AsyncHttpxTransportLike
else:
    HTTPTransportInput: TypeAlias = HTTPTransport | _AsyncHttpxTransportLike


def basic_auth_header(username: str, password: str, *, form_encode: bool = False) -> str:
    """Build an HTTP ``Basic`` Authorization header value.

    Uses RFC 6749 section 2.3.1 form-urlencoded encoding when ``form_encode`` is
    true, and raw UTF-8 RFC 7617 encoding otherwise.
    """
    if form_encode:
        raw = f"{quote_plus(username, safe='')}:{quote_plus(password, safe='')}".encode("ascii")
    else:
        raw = f"{username}:{password}".encode()
    return f"Basic {b64encode(raw).decode('ascii')}"


@dataclass(frozen=True, slots=True)
class ParsedHTTPURL:
    """Validated HTTP or HTTPS URL parsed with the standard library."""

    scheme: str
    raw_hostname: str
    host: str
    port: int
    default_port: int
    authority: str
    origin: str
    path: str
    raw_path: str
    query: str


def _format_authority(host: str, port: int, default_port: int) -> str:
    authority_host = f"[{host}]" if ":" in host else host
    return authority_host if port == default_port else f"{authority_host}:{port}"


def _has_invalid_url_chars(value: str) -> bool:
    return "\\" in value or any(char.isascii() and not char.isprintable() for char in value)


def _is_ascii_ldh_label(label: str) -> bool:
    return (
        1 <= len(label) <= _MAXIMUM_LABEL_LENGTH
        and not label.startswith("-")
        and not label.endswith("-")
        and all(("a" <= char <= "z") or ("0" <= char <= "9") or char == "-" for char in label)
    )


def _normalize_host(raw_hostname: str | None) -> str:
    if (
        raw_hostname is None
        or not raw_hostname
        or any(char.isspace() for char in raw_hostname)
        or _has_invalid_url_chars(raw_hostname)
    ):
        msg = "URL hostname is invalid"
        raise ValueError(msg)
    if ":" in raw_hostname:
        if "%" in raw_hostname:
            msg = "IPv6 zone identifiers are not permitted"
            raise ValueError(msg)
        return str(ipaddress.IPv6Address(raw_hostname))
    if raw_hostname.startswith(".") or raw_hostname.endswith(".") or ".." in raw_hostname:
        msg = "URL hostname has empty or trailing dot labels"
        raise ValueError(msg)
    labels = raw_hostname.split(".")
    if all(label.isascii() and label.isdigit() for label in labels):
        return str(ipaddress.IPv4Address(raw_hostname))
    try:
        ascii_host = raw_hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        msg = "URL hostname failed IDNA normalization"
        raise ValueError(msg) from exc
    if (
        not ascii_host
        or len(ascii_host) > _MAXIMUM_HOST_LENGTH
        or ascii_host.startswith(".")
        or ascii_host.endswith(".")
        or ".." in ascii_host
    ):
        msg = "Normalized URL hostname is invalid"
        raise ValueError(msg)
    ascii_labels = ascii_host.split(".")
    if all(label.isascii() and label.isdigit() for label in ascii_labels):
        msg = "Numeric-only IDNA hostnames are not permitted"
        raise ValueError(msg)
    if not all(_is_ascii_ldh_label(label) for label in ascii_labels):
        msg = "URL hostname labels must follow ASCII LDH syntax"
        raise ValueError(msg)
    return ascii_host


def parse_http_url(raw_url: str, *, allow_query: bool = True) -> ParsedHTTPURL:
    """Parse and validate an HTTP or HTTPS URL using only the standard library.

    Rejects non-printable ASCII controls, backslashes, fragments, and disallowed
    queries before calling ``urlsplit`` so parser differentials and empty
    delimiters cannot pass silently.
    """
    candidate: object = raw_url
    if not exact_str(candidate) or not candidate or candidate != candidate.strip():
        msg = "URL must be a non-empty trimmed string"
        raise ValueError(msg)
    if _has_invalid_url_chars(candidate) or "#" in candidate or (not allow_query and "?" in candidate):
        msg = "URL contains disallowed characters or delimiters"
        raise ValueError(msg)
    try:
        split = urlsplit(candidate)
        raw_port = split.port
    except ValueError as exc:
        msg = "URL syntax or port is invalid"
        raise ValueError(msg) from exc
    scheme = split.scheme.lower()
    if (
        scheme not in _ALLOWED_SCHEMES
        or not split.netloc
        or split.username is not None
        or split.password is not None
        or "@" in split.netloc
    ):
        msg = "URL must use http or https without userinfo"
        raise ValueError(msg)
    default_port = _DEFAULT_HTTPS_PORT if scheme == "https" else _DEFAULT_HTTP_PORT
    port = default_port if raw_port is None else raw_port
    if not 1 <= port <= _MAXIMUM_TCP_PORT:
        msg = "URL port must be between 1 and 65535"
        raise ValueError(msg)
    raw_hostname = split.hostname
    host = _normalize_host(raw_hostname)
    authority = _format_authority(host, port, default_port)
    origin = f"{scheme}://{authority}"
    raw_path = split.path
    path = quote(raw_path, safe=_SAFE_PATH_CHARS)
    return ParsedHTTPURL(
        scheme=scheme,
        raw_hostname=cast("str", raw_hostname),
        host=host,
        port=port,
        default_port=default_port,
        authority=authority,
        origin=origin,
        path=path,
        raw_path=raw_path,
        query=split.query,
    )


async def _resolve_loopback_address(host: str, port: int, *, resolver: AddressResolver) -> str:
    reason: HTTPTransportReason
    try:
        addresses = tuple(await resolver(host, port))
    except (OSError, RuntimeError) as exc:
        reason = "unavailable"
        raise HTTPTransportError(reason) from exc
    if not addresses:
        reason = "empty"
        raise HTTPTransportError(reason)
    try:
        parsed = tuple(ipaddress.ip_address(address) for address in addresses)
    except ValueError as exc:
        reason = "invalid"
        raise HTTPTransportError(reason) from exc
    for address in parsed:
        candidate = (
            address.ipv4_mapped
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None
            else address
        )
        if not candidate.is_loopback:
            reason = "non_loopback"
            raise HTTPTransportError(reason)
    return str(parsed[0])


async def _resolve_public_pinned_address(
    host: str, port: int, *, resolver: AddressResolver, resolved_cache: dict[tuple[str, int], tuple[str, ...]] | None
) -> str:
    cache_key = (host, port)
    addresses = resolved_cache.get(cache_key) if resolved_cache is not None else None
    if addresses is None:
        try:
            addresses = await resolve_public_addresses(host, port, resolver=resolver)
        except AddressResolutionError as exc:
            raise HTTPTransportError(exc.reason) from exc
        if resolved_cache is not None:
            resolved_cache[cache_key] = addresses
    return addresses[0]


async def pin_endpoint(
    endpoint: str,
    *,
    resolver: AddressResolver = resolve_addresses,
    allow_private_hosts: bool = False,
    allow_loopback_http: bool = False,
    require_https: bool = True,
    resolved_cache: dict[tuple[str, int], tuple[str, ...]] | None = None,
) -> tuple[str, str, str | None]:
    """Validate an outbound endpoint and pin DNS resolution to prevent rebinding.

    Returns ``(pinned_url, host_header, sni_hostname)``. Literal IP addresses
    and ``allow_private_hosts=True`` bypass DNS resolution, and IPv6 addresses
    are bracketed in both loopback and public DNS pinning branches.
    """
    invalid_reason: HTTPTransportReason = "invalid_url"
    try:
        parsed = parse_http_url(endpoint, allow_query=True)
    except ValueError as exc:
        raise HTTPTransportError(invalid_reason) from exc
    scheme_allowed = (
        parsed.scheme == "https"
        or not require_https
        or (allow_loopback_http and parsed.raw_hostname in _LOOPBACK_HTTP_HOSTS)
    )
    if not scheme_allowed:
        raise HTTPTransportError(invalid_reason)
    sni_hostname = parsed.host if parsed.scheme == "https" else None
    query_suffix = f"?{parsed.query}" if parsed.query else ""
    if allow_private_hosts or (
        parsed.scheme == "http" and allow_loopback_http and parsed.raw_hostname in _LITERAL_LOOPBACK_HOSTS
    ):
        return (f"{parsed.origin}{parsed.path}{query_suffix}", parsed.authority, sni_hostname)
    if parsed.scheme == "http" and allow_loopback_http and parsed.raw_hostname == "localhost":
        selected = await _resolve_loopback_address(parsed.host, parsed.port, resolver=resolver)
    else:
        selected = await _resolve_public_pinned_address(
            parsed.host, parsed.port, resolver=resolver, resolved_cache=resolved_cache
        )
    pinned_authority = _format_authority(selected, parsed.port, parsed.default_port)
    return (f"{parsed.scheme}://{pinned_authority}{parsed.path}{query_suffix}", parsed.authority, sni_hostname)


def decode_bounded_json_object(outcome: HTTPOutcome, *, maximum_depth: int = 32) -> dict[str, JSONValue]:
    """Decode a bounded ``application/json`` object with duplicate-key and depth checks."""
    media_type = outcome.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        msg = "Expected application/json content type"
        raise ValueError(msg)
    try:
        document = json.loads(
            outcome.body.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_non_finite
        )
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = "Response body is not valid strict UTF-8 JSON"
        raise ValueError(msg) from exc
    if not isinstance(document, dict):
        msg = "Expected a JSON object response body"
        raise TypeError(msg)
    typed_document = cast("dict[str, JSONValue]", document)
    validate_depth(typed_document, maximum=maximum_depth)
    return typed_document


class _StreamResponseLike(Protocol):
    @property
    def status_code(self) -> int: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    def aiter_bytes(self) -> AsyncIterator[bytes]: ...


class _AsyncClientLike(Protocol):
    def stream(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json: object | None = None,
        extensions: Mapping[str, object] | None = None,
    ) -> AbstractAsyncContextManager[_StreamResponseLike]: ...

    async def aclose(self) -> None: ...


class _LimitsFactoryLike(Protocol):
    def __call__(self, *, max_connections: int, max_keepalive_connections: int) -> object: ...


class _TimeoutFactoryLike(Protocol):
    def __call__(self, *, connect: float, read: float, write: float, pool: float) -> object: ...


class _AsyncClientFactoryLike(Protocol):
    def __call__(
        self,
        *,
        follow_redirects: bool,
        limits: object,
        timeout: object,
        transport: object | None,
        trust_env: bool,
        verify: bool,
    ) -> _AsyncClientLike: ...


class _HttpxModuleLike(Protocol):
    HTTPError: type[Exception]
    Limits: _LimitsFactoryLike
    Timeout: _TimeoutFactoryLike
    AsyncClient: _AsyncClientFactoryLike


def _validate_response_headers(headers: Mapping[str, str], maximum_bytes: int) -> None:
    content_encoding = headers.get("content-encoding", "identity").strip().lower()
    if content_encoding not in {"", "identity"}:
        unsupported_reason: HTTPTransportReason = "unsupported_encoding"
        raise HTTPTransportError(unsupported_reason)
    content_length = headers.get("content-length")
    if content_length is not None and (
        not content_length.isascii() or not content_length.isdecimal() or int(content_length) > maximum_bytes
    ):
        too_large_reason: HTTPTransportReason = "too_large"
        raise HTTPTransportError(too_large_reason)


async def _read_bounded_stream(response: _StreamResponseLike, maximum_bytes: int) -> bytes:
    """Read an unencoded HTTP response stream without exceeding ``maximum_bytes``."""
    _validate_response_headers(response.headers, maximum_bytes)
    body = bytearray()
    async for chunk in response.aiter_bytes():
        if len(chunk) > maximum_bytes - len(body):
            overflow_reason: HTTPTransportReason = "too_large"
            raise HTTPTransportError(overflow_reason)
        body.extend(chunk)
    return bytes(body)


def _backend_available(name: str) -> bool:
    if name in sys.modules:
        return sys.modules.get(name) is not None
    try:
        return find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _default_http_backend() -> HTTPBackend:
    if _backend_available("httpx"):
        return "httpx"
    if _backend_available("httpx2"):
        return "httpx2"
    package = "httpx"
    hint = (
        "Install an outbound HTTP backend with 'pip install litestar-security[httpx]' "
        "or 'pip install litestar-security[httpx2]'."
    )
    raise MissingDependencyError(package, extra=package, install_hint=hint)


def _is_transport_instance(transport: object, module_name: str) -> bool:
    module = sys.modules.get(module_name)
    base_cls = getattr(module, "AsyncBaseTransport", None)
    return isinstance(base_cls, type) and isinstance(transport, base_cls)


class _HttpxTransport:
    """Single HTTPX transport adapter supporting lazy ``httpx`` and ``httpx2``."""

    __slots__ = ("_backend", "_client", "_closed", "_error_type", "_module", "_policy", "_raw_transport")

    def __init__(self, policy: HTTPPolicy, *, backend: HTTPBackend = "httpx", transport: object | None = None) -> None:
        raw_module: ModuleType = require_dependency("httpx") if backend == "httpx" else require_dependency("httpx2")
        module = cast("_HttpxModuleLike", raw_module)
        self._backend: HTTPBackend = backend
        self._module: _HttpxModuleLike = module
        self._policy: HTTPPolicy = policy
        self._raw_transport: object | None = transport
        self._error_type: type[Exception] = module.HTTPError
        self._closed = False
        self._client: _AsyncClientLike = self._build_client()

    def _build_client(self) -> _AsyncClientLike:
        return self._module.AsyncClient(
            follow_redirects=False,
            limits=self._module.Limits(
                max_connections=self._policy.maximum_connections,
                max_keepalive_connections=self._policy.maximum_connections,
            ),
            timeout=self._module.Timeout(
                connect=self._policy.connect_timeout,
                read=self._policy.read_timeout,
                write=self._policy.write_timeout,
                pool=self._policy.pool_timeout,
            ),
            transport=self._raw_transport,
            trust_env=False,
            verify=True,
        )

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
        if self._closed:
            closed_reason: HTTPTransportReason = "closed"
            raise HTTPTransportError(closed_reason)
        extensions: dict[str, object] | None = {"sni_hostname": sni_hostname} if sni_hostname is not None else None
        try:
            async with self._client.stream(
                method, url, headers=headers, data=data, json=json_body, extensions=extensions
            ) as response:
                body = await _read_bounded_stream(response, maximum_bytes)
                return HTTPOutcome(status_code=response.status_code, body=body, headers=dict(response.headers))
        except HTTPTransportError:
            raise
        except self._error_type:
            transport_reason: HTTPTransportReason = "transport_error"
            raise HTTPTransportError(transport_reason) from None

    async def aopen(self) -> None:
        if self._closed:
            self._client = self._build_client()
            self._closed = False

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            await self._client.aclose()


def _resolve_transport(  # noqa: RET503
    policy: HTTPPolicy, transport: object | None, http_backend: HTTPBackend | None
) -> HTTPTransport:
    if transport is None:
        selected_backend: HTTPBackend = _default_http_backend() if http_backend is None else http_backend
        return _HttpxTransport(policy, backend=selected_backend)
    if isinstance(transport, HTTPTransport):
        if http_backend is not None:
            raise_config("Custom HTTPTransport cannot be combined with http_backend")
        return transport
    if _is_transport_instance(transport, "httpx"):
        if http_backend == "httpx2":
            raise_config("httpx.AsyncBaseTransport cannot be combined with http_backend='httpx2'")
        return _HttpxTransport(policy, backend="httpx", transport=transport)
    if _is_transport_instance(transport, "httpx2"):
        if http_backend == "httpx":
            raise_config("httpx2.AsyncBaseTransport cannot be combined with http_backend='httpx'")
        return _HttpxTransport(policy, backend="httpx2", transport=transport)
    raise_config("Provider HTTP transport must implement HTTPTransport or AsyncBaseTransport")


def _validate_outcome(outcome: object, maximum_bytes: int) -> HTTPOutcome:
    if not isinstance(outcome, HTTPOutcome):
        invalid_reason: HTTPTransportReason = "transport_error"
        raise HTTPTransportError(invalid_reason)
    _validate_response_headers(outcome.headers, maximum_bytes)
    if len(outcome.body) > maximum_bytes:
        too_large_reason: HTTPTransportReason = "too_large"
        raise HTTPTransportError(too_large_reason)
    return outcome


class _PinnedHTTPClient:
    """Pinned, bounded, re-openable async HTTP client for outbound provider calls."""

    __slots__ = (
        "_allow_loopback_http",
        "_allow_private_hosts",
        "_closed",
        "_has_explicit_transport",
        "_owns_transport",
        "_require_https",
        "_resolver",
        "_transport",
        "policy",
    )

    def __init__(
        self,
        *,
        policy: HTTPPolicy | None = None,
        allow_private_hosts: bool = False,
        allow_loopback_http: bool = False,
        require_https: bool = True,
        transport: HTTPTransportInput | None = None,
        resolver: AddressResolver | None = None,
        http_backend: HTTPBackend | None = None,
    ) -> None:
        raw_policy: object = policy
        if raw_policy is not None and raw_policy.__class__ is not HTTPPolicy:
            raise_config("Provider HTTP policy must be an HTTPPolicy")
        raw_allow_private: object = allow_private_hosts
        if not exact_bool(raw_allow_private):
            raise_config("Provider HTTP allow_private_hosts must be a bool")
        raw_allow_loopback: object = allow_loopback_http
        if not exact_bool(raw_allow_loopback):
            raise_config("Provider HTTP allow_loopback_http must be a bool")
        raw_require_https: object = require_https
        if not exact_bool(raw_require_https):
            raise_config("Provider HTTP require_https must be a bool")
        raw_backend: object = http_backend
        if raw_backend is not None and (not exact_str(raw_backend) or raw_backend not in _ALLOWED_BACKENDS):
            raise_config("Provider HTTP backend must be 'httpx' or 'httpx2'")
        raw_resolver: object = resolver
        if raw_resolver is not None and not callable(raw_resolver):
            raise_config("Provider HTTP resolver must be callable")
        self.policy: HTTPPolicy = policy or HTTPPolicy()
        self._allow_private_hosts: bool = raw_allow_private
        self._allow_loopback_http: bool = raw_allow_loopback
        self._require_https: bool = raw_require_https
        self._resolver: AddressResolver = resolve_addresses if resolver is None else resolver
        self._has_explicit_transport: bool = transport is not None or http_backend is not None
        self._owns_transport: bool = True
        self._transport: HTTPTransport = _resolve_transport(self.policy, transport, http_backend)
        self._closed = False

    def bind_default_transport(self, transport: HTTPTransport) -> None:
        """Bind a shared default transport unless an explicit transport or backend was configured."""
        if not isinstance(cast("object", transport), HTTPTransport):
            raise_config("Provider HTTP default transport must implement HTTPTransport")
        if self._has_explicit_transport or self._closed:
            return
        self._transport = transport
        self._owns_transport = False

    @property
    def closed(self) -> bool:
        """Return whether the client has been closed."""
        return self._closed

    async def exchange(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json_body: object | None = None,
        maximum_bytes: int | None = None,
        resolved_cache: dict[tuple[str, int], tuple[str, ...]] | None = None,
    ) -> HTTPOutcome:
        """Pin ``endpoint``, execute one bounded exchange, and validate response invariants."""
        if self._closed:
            closed_reason: HTTPTransportReason = "closed"
            raise HTTPTransportError(closed_reason)
        limit = self.policy.maximum_response_bytes if maximum_bytes is None else maximum_bytes
        pinned_url, host_header, sni_hostname = await pin_endpoint(
            endpoint,
            resolver=self._resolver,
            allow_private_hosts=self._allow_private_hosts,
            allow_loopback_http=self._allow_loopback_http,
            require_https=self._require_https,
            resolved_cache=resolved_cache,
        )
        request_headers = (
            {key: value for key, value in headers.items() if key.lower() not in {"host", "accept-encoding"}}
            if headers is not None
            else {}
        )
        request_headers["Host"] = host_header
        request_headers["Accept-Encoding"] = "identity"
        try:
            outcome = await self._transport.send(
                method,
                pinned_url,
                headers=request_headers,
                data=data,
                json_body=json_body,
                sni_hostname=sni_hostname,
                maximum_bytes=limit,
            )
        except HTTPTransportError:
            raise
        except Exception:  # noqa: BLE001
            transport_reason: HTTPTransportReason = "transport_error"
            raise HTTPTransportError(transport_reason) from None
        return _validate_outcome(outcome, limit)

    async def aopen(self) -> None:
        """Re-open a closed client and its underlying transport; no-op when already open."""
        if not self._closed:
            return
        if isinstance(self._transport, _HttpxTransport):
            await self._transport.aopen()
        else:
            reopen = getattr(self._transport, "aopen", None)
            if callable(reopen):
                await cast("Callable[[], Awaitable[None]]", reopen)()
        self._closed = False

    async def aclose(self) -> None:
        """Close the client and its owned underlying transport idempotently."""
        if not self._closed:
            self._closed = True
            if self._owns_transport:
                await self._transport.aclose()

    async def __aenter__(self) -> Self:
        """Enter the client context, failing closed after ``aclose()``."""
        if self._closed:
            closed_reason: HTTPTransportReason = "closed"
            raise HTTPTransportError(closed_reason)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the client on context exit."""
        await self.aclose()


def _bind_default_transport(target: object, transport: HTTPTransport) -> None:
    """Propagate a shared default transport onto a provider or wrapped JWKS fetcher."""
    if target is None:
        return
    bind = getattr(target, "_bind_default_transport", None)
    if callable(bind):
        bind(transport)
        return
    fetcher_wrapper = getattr(target, "_fetcher", None)
    if fetcher_wrapper is None:
        return
    wrapper_bind = getattr(fetcher_wrapper, "_bind_default_transport", None)
    if callable(wrapper_bind):
        wrapper_bind(transport)
        return
    raw_fetcher = getattr(getattr(fetcher_wrapper, "fetch_async", None), "__self__", None)
    if raw_fetcher is None:
        raw_fetcher = getattr(fetcher_wrapper, "source", None)
    raw_bind = getattr(raw_fetcher, "_bind_default_transport", None)
    if callable(raw_bind):
        raw_bind(transport)
