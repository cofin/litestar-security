"""HTTPX-backed bounded transport for exact configured JWKS sources."""

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx2

from litestar_security.providers._internal import (
    AddressResolutionError,
    AddressResolutionReason,
    AddressResolver,
    BoundedBodyError,
    positive_finite,
    raise_config,
    read_bounded_body,
    resolve_addresses,
    resolve_public_addresses,
)
from litestar_security.providers.jwks._fetching import JWKSFetchOutcome, JWKSFetchTarget

__all__ = ("HttpxJWKSFetcher",)


_HOST_RESOLUTION_UNAVAILABLE = "JWKS host resolution unavailable"
_RESPONSE_TOO_LARGE = "JWKS response exceeds the configured byte limit"
_NO_RESOLVED_ADDRESSES = "JWKS host resolution returned no addresses"
_INVALID_RESOLVED_ADDRESS = "JWKS host resolution returned an invalid address"
_NON_PUBLIC_RESOLVED_ADDRESS = "JWKS host resolved outside the public network boundary"
_NON_LOOPBACK_RESOLVED_ADDRESS = "JWKS loopback host resolved outside the loopback network boundary"
_INVALID_URL = "JWKS URI must be an absolute HTTPS URL"
_UNSUPPORTED_CONTENT_ENCODING = "JWKS response encoding is not allowed"
_DEFAULT_HTTP_PORT = 80
_DEFAULT_HTTPS_PORT = 443
_LOOPBACK_HTTP_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_LITERAL_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
_ADDRESS_ERROR_MESSAGES: dict[AddressResolutionReason, str] = {
    "unavailable": _HOST_RESOLUTION_UNAVAILABLE,
    "empty": _NO_RESOLVED_ADDRESSES,
    "invalid": _INVALID_RESOLVED_ADDRESS,
    "non_public": _NON_PUBLIC_RESOLVED_ADDRESS,
}


@dataclass(slots=True)
class HttpxJWKSFetcher:
    """HTTPX-backed async fetcher for operator-configured JWKS endpoints."""

    timeout: float = 5.0
    maximum_response_bytes: int = 1_048_576
    allow_private_hosts: bool = False
    allow_loopback_http: bool = False
    transport: httpx2.AsyncBaseTransport | None = None
    resolver: AddressResolver | None = None
    _client: httpx2.AsyncClient = field(init=False, repr=False)
    _closed: bool = field(init=False, default=False, repr=False)
    _resolve: AddressResolver = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Validate resource limits and construct the owned HTTP client."""
        if not positive_finite(self.timeout):
            raise_config("JWKS HTTPX timeout must be finite and positive")
        if (
            isinstance(self.maximum_response_bytes, bool)
            or not isinstance(  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime configuration boundary
                self.maximum_response_bytes, int
            )
            or self.maximum_response_bytes <= 0
        ):
            raise_config("JWKS HTTPX maximum_response_bytes must be a positive integer")
        if self.allow_private_hosts.__class__ is not bool:
            raise_config("JWKS HTTPX allow_private_hosts must be a boolean")
        if self.allow_loopback_http.__class__ is not bool:
            raise_config("JWKS HTTPX allow_loopback_http must be a boolean")
        self._resolve = self.resolver or resolve_addresses
        self._client = httpx2.AsyncClient(
            follow_redirects=False,
            timeout=httpx2.Timeout(float(self.timeout)),
            transport=self.transport,
            trust_env=False,
        )

    async def fetch(self, request: JWKSFetchTarget) -> JWKSFetchOutcome:
        """Return one bounded response without following redirects.

        Args:
            request: The exact configured JWKS URI and optional ETag condition.

        Returns:
            The bounded transport response, including un-followed redirect status
            codes for the provider to reject.

        Raises:
            _FetchGuardError: If the configured URI or host fails its network
                boundary, the response is encoded, or it exceeds its byte ceiling.
            httpx2.HTTPError: If the outbound request fails. Any exception raised
                here becomes ``VerificationUnavailable`` at the JWKS provider.
        """
        await self._guard_host(request.jwks_uri)
        headers = {"accept-encoding": "identity"}
        if request.etag is not None:
            headers["if-none-match"] = request.etag
        async with self._client.stream("GET", request.jwks_uri, headers=headers) as response:
            try:
                body = await read_bounded_body(response, self.maximum_response_bytes)
            except BoundedBodyError as exc:
                message = _UNSUPPORTED_CONTENT_ENCODING if exc.reason == "unsupported_encoding" else _RESPONSE_TOO_LARGE
                raise _FetchGuardError(message) from exc
            return JWKSFetchOutcome(status_code=response.status_code, body=body, headers=dict(response.headers))

    async def aclose(self) -> None:
        """Close the owned HTTP client idempotently.

        Returns:
            None.
        """
        if not self._closed:
            self._closed = True
            await self._client.aclose()

    async def _guard_host(self, url: str) -> None:
        parsed = self._parse_url(url)
        if self.allow_private_hosts:
            return
        host = parsed.host
        if parsed.scheme == "http":
            if host in _LITERAL_LOOPBACK_HOSTS:
                return
            await self._resolve_loopback_host(host, parsed.port or _DEFAULT_HTTP_PORT)
            return
        port = parsed.port or _DEFAULT_HTTPS_PORT
        try:
            await resolve_public_addresses(host, port, resolver=self._resolve)
        except AddressResolutionError as exc:
            raise _FetchGuardError(_ADDRESS_ERROR_MESSAGES[exc.reason]) from exc

    async def _resolve_loopback_host(self, host: str, port: int) -> None:
        try:
            addresses = tuple(await self._resolve(host, port))
        except (OSError, RuntimeError) as exc:
            raise _FetchGuardError(_HOST_RESOLUTION_UNAVAILABLE) from exc
        if not addresses:
            raise _FetchGuardError(_NO_RESOLVED_ADDRESSES)
        try:
            parsed = tuple(ipaddress.ip_address(address) for address in addresses)
        except ValueError as exc:
            raise _FetchGuardError(_INVALID_RESOLVED_ADDRESS) from exc
        if any(not self._is_loopback_address(address) for address in parsed):
            raise _FetchGuardError(_NON_LOOPBACK_RESOLVED_ADDRESS)

    @staticmethod
    def _is_loopback_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return address.is_loopback

    def _parse_url(self, value: str) -> httpx2.URL:
        if (
            not isinstance(value, str)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime request boundary
            or not value
            or value != value.strip()
        ):
            raise _FetchGuardError(_INVALID_URL)
        try:
            split = urlsplit(value)
            url = httpx2.URL(value)
        except (TypeError, ValueError, httpx2.InvalidURL) as exc:
            raise _FetchGuardError(_INVALID_URL) from exc
        scheme = split.scheme.lower()
        scheme_allowed = scheme == "https" or (
            self.allow_loopback_http and scheme == "http" and split.hostname in _LOOPBACK_HTTP_HOSTS
        )
        if (
            not scheme_allowed
            or not split.netloc
            or split.username is not None
            or split.password is not None
            or split.fragment
            or not url.host
        ):
            raise _FetchGuardError(_INVALID_URL)
        return url


class _FetchGuardError(Exception):
    """Sanitized outbound JWKS boundary failure."""
