"""HTTPX-backed bounded transport for exact configured JWKS sources."""

from dataclasses import dataclass, field

from litestar_security._internal import exact_int, raise_config
from litestar_security.providers._http import (
    HTTPBackend,
    HTTPPolicy,
    HTTPTransport,
    HTTPTransportError,
    HTTPTransportInput,
    HTTPTransportReason,
    _PinnedHTTPClient,
)
from litestar_security.providers._internal import AddressResolver, positive_finite
from litestar_security.providers.jwks._fetching import JWKSFetchOutcome, JWKSFetchTarget

__all__ = ("HttpxJWKSFetcher",)

_MAXIMUM_RESPONSE_BYTES = 1_048_576
_DEFAULT_MAXIMUM_CONNECTIONS = 20
_TRANSPORT_ERROR_MESSAGES: dict[HTTPTransportReason, str] = {
    "closed": "JWKS HTTPX fetcher is closed",
    "invalid_url": "JWKS URI must be an absolute HTTPS URL",
    "unavailable": "JWKS host resolution unavailable",
    "empty": "JWKS host resolution returned no addresses",
    "invalid": "JWKS host resolution returned an invalid address",
    "non_public": "JWKS host resolved outside the public network boundary",
    "non_loopback": "JWKS loopback host resolved outside the loopback network boundary",
    "unsupported_encoding": "JWKS response encoding is not allowed",
    "too_large": "JWKS response exceeds the configured byte limit",
    "transport_error": "JWKS transport request failed",
}


class _FetchGuardError(HTTPTransportError):
    """Sanitized outbound JWKS boundary failure."""


@dataclass(slots=True)
class HttpxJWKSFetcher:
    """HTTPX-backed async fetcher for operator-configured JWKS endpoints."""

    timeout: float = 5.0
    maximum_response_bytes: int = _MAXIMUM_RESPONSE_BYTES
    allow_private_hosts: bool = False
    allow_loopback_http: bool = False
    transport: HTTPTransportInput | None = None
    resolver: AddressResolver | None = None
    http_backend: HTTPBackend | None = None
    maximum_connections: int = _DEFAULT_MAXIMUM_CONNECTIONS
    _http: _PinnedHTTPClient = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Validate resource limits and construct the pinned HTTP client."""
        if not positive_finite(self.timeout):
            raise_config("JWKS HTTPX timeout must be finite and positive")
        if (
            not exact_int(self.maximum_response_bytes)
            or not 1 <= self.maximum_response_bytes <= _MAXIMUM_RESPONSE_BYTES
        ):
            raise_config("JWKS HTTPX maximum_response_bytes must be a positive integer")
        timeout = float(self.timeout)
        policy = HTTPPolicy(
            connect_timeout=timeout,
            read_timeout=timeout,
            write_timeout=timeout,
            pool_timeout=timeout,
            maximum_connections=self.maximum_connections,
            maximum_response_bytes=self.maximum_response_bytes,
        )
        self._http = _PinnedHTTPClient(
            policy=policy,
            allow_private_hosts=self.allow_private_hosts,
            allow_loopback_http=self.allow_loopback_http,
            transport=self.transport,
            resolver=self.resolver,
            http_backend=self.http_backend,
        )

    async def fetch(self, request: JWKSFetchTarget) -> JWKSFetchOutcome:
        """Return one bounded response without following redirects.

        Args:
            request: The exact configured JWKS URI and optional ETag condition.

        Returns:
            The bounded transport response, including un-followed redirect status
            codes for the provider to reject.

        Raises:
            _FetchGuardError: If the fetcher is closed, the configured URI or host
                fails its network boundary, the response is encoded or exceeds its
                byte ceiling, or the outbound transport fails.
        """
        headers = {"if-none-match": request.etag} if request.etag is not None else None
        try:
            outcome = await self._http.exchange("GET", request.jwks_uri, headers=headers)
        except HTTPTransportError as exc:
            raise _FetchGuardError(exc.reason, _TRANSPORT_ERROR_MESSAGES[exc.reason]) from exc
        return JWKSFetchOutcome(status_code=outcome.status_code, body=outcome.body, headers=outcome.headers)

    def _bind_default_transport(self, transport: HTTPTransport) -> None:
        self._http.bind_default_transport(transport)

    async def aopen(self) -> None:
        """Re-open the owned HTTP client after a prior close.

        Returns:
            None.
        """
        await self._http.aopen()

    async def aclose(self) -> None:
        """Close the owned HTTP client idempotently.

        Returns:
            None.
        """
        await self._http.aclose()
