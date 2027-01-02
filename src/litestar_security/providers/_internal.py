"""Primitives shared across provider packages.

These helpers centralize message-free SSRF address validation, conditional
ETag handling, JSON depth/uniqueness checks, finite numeric validation, and
bounded worker execution with isolated metrics. Provider-specific error types
and wording remain in each calling provider.
"""

import asyncio
import hashlib
import ipaddress
import json
import socket
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from inspect import iscoroutinefunction
from math import isfinite
from time import perf_counter
from typing import Any, Literal, TypeAlias, TypeVar
from urllib.parse import urlsplit

from litestar import Request, Response
from litestar.enums import MediaType
from litestar.status_codes import HTTP_200_OK, HTTP_304_NOT_MODIFIED

from litestar_security._internal import exact_str, raise_config
from litestar_security.workers import NoOpSecurityMetrics, SecurityMetrics, WorkerLimiter, run_in_worker

__all__ = ("AddressResolver", "JSONValue", "public_address", "raise_config", "resolve_addresses")

JSONValue: TypeAlias = bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"] | None
AddressResolver: TypeAlias = Callable[[str, int], Awaitable[Sequence[str]]]
AddressResolutionReason: TypeAlias = Literal["unavailable", "empty", "invalid", "non_public"]
ResultT = TypeVar("ResultT")
MAXIMUM_WORKER_TOKENS = 1_024
_MAXIMUM_TCP_PORT = 65_535
_LOOPBACK_HTTP_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class AddressResolutionError(Exception):
    """Message-free SSRF address-resolution failure carrying a structural reason."""

    def __init__(self, reason: AddressResolutionReason) -> None:
        self.reason: AddressResolutionReason = reason
        super().__init__(reason)


def public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Report whether an IP address is safe for an outbound provider request.

    Args:
        address: Parsed IPv4 or IPv6 address.

    Returns:
        Whether the address is globally routable and not multicast.
    """
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast


async def resolve_addresses(host: str, port: int) -> tuple[str, ...]:
    """Resolve and deduplicate stream addresses for a provider endpoint.

    Args:
        host: Endpoint hostname.
        port: Endpoint port.

    Returns:
        Resolved address strings in resolver order without duplicates.
    """
    results = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(str(result[4][0]) for result in results))


async def resolve_public_addresses(
    host: str, port: int, *, resolver: AddressResolver = resolve_addresses
) -> tuple[str, ...]:
    """Resolve stream addresses for ``host`` and verify all addresses are globally routable."""
    reason: AddressResolutionReason
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            addresses = tuple(await resolver(host, port))
        except (OSError, RuntimeError) as exc:
            reason = "unavailable"
            raise AddressResolutionError(reason) from exc
    else:
        addresses = (str(literal),)
    if not addresses:
        reason = "empty"
        raise AddressResolutionError(reason)
    try:
        parsed = tuple(ipaddress.ip_address(address) for address in addresses)
    except ValueError as exc:
        reason = "invalid"
        raise AddressResolutionError(reason) from exc
    if any(not public_address(address) for address in parsed):
        reason = "non_public"
        raise AddressResolutionError(reason)
    return tuple(str(address) for address in parsed)


def validate_https_endpoint(
    value: object, *, allow_loopback_http: bool = False, message: str = "Endpoint must be an exact HTTPS URL"
) -> str:
    """Validate an operator-configured HTTPS endpoint with optional loopback HTTP."""
    if not exact_str(value):
        raise_config(message)
    if not value or value != value.strip() or "*" in value or "\\" in value:
        raise_config(message)
    try:
        split = urlsplit(value)
        port = split.port
    except ValueError:
        raise_config(message)
    scheme_allowed = split.scheme == "https" or (
        allow_loopback_http and split.scheme == "http" and split.hostname in _LOOPBACK_HTTP_HOSTS
    )
    if (
        not scheme_allowed
        or not split.netloc
        or split.hostname is None
        or split.username is not None
        or split.password is not None
        or split.query
        or split.fragment
        or (port is not None and not 1 <= port <= _MAXIMUM_TCP_PORT)
    ):
        raise_config(message)
    return value


def parse_retry_after(headers: Mapping[str, str], *, maximum_seconds: int = 86_400) -> int | None:
    """Parse a bounded positive integer ``Retry-After`` delay in seconds."""
    value = headers.get("retry-after")
    if value is not None and value.isascii() and value.isdigit():
        parsed = int(value)
        if 1 <= parsed <= maximum_seconds:
            return parsed
    return None


def positive_finite(value: object) -> bool:
    """Return whether ``value`` is a finite positive int or float, excluding booleans."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and isfinite(value) and value > 0


def validate_metrics(metrics: SecurityMetrics | None, *, message: str) -> SecurityMetrics:
    """Normalize optional security metrics or reject non-conforming sinks."""
    sink = NoOpSecurityMetrics() if metrics is None else metrics
    if not callable(getattr(sink, "increment", None)) or not callable(getattr(sink, "observe", None)):
        raise_config(message)
    return sink


def validate_worker_limiter(limiter: object, *, message: str) -> WorkerLimiter:
    """Validate that ``limiter`` is a bounded ``WorkerLimiter``."""
    total_tokens: object = getattr(limiter, "total_tokens", None)
    if (
        not isinstance(limiter, WorkerLimiter)
        or not isinstance(total_tokens, int)
        or isinstance(total_tokens, bool)
        or not 1 <= total_tokens <= MAXIMUM_WORKER_TOKENS
    ):
        raise_config(message)
    return limiter


async def run_worker_operation(
    operation: Callable[[], ResultT],
    *,
    limiter: WorkerLimiter,
    worker_timeout: float,
    metrics: SecurityMetrics,
    operation_metric: str | None = None,
) -> ResultT:
    """Run one blocking operation inside a bounded worker thread with metrics and timeout."""
    if limiter.borrowed_tokens >= limiter.total_tokens:
        safe_increment(metrics, "security.worker.saturation")
    queued_at = perf_counter()

    def run() -> ResultT:
        started = perf_counter()
        safe_observe(metrics, "security.worker.wait", started - queued_at)
        try:
            return operation()
        finally:
            elapsed = perf_counter() - started
            safe_observe(metrics, "security.worker.duration", elapsed)
            if operation_metric is not None:
                safe_observe(metrics, operation_metric, elapsed)

    return await run_in_worker(run, limiter=limiter, timeout=worker_timeout, abandon_on_cancel=True)


@dataclass(frozen=True, slots=True)
class WorkerBridge:
    """Bounded worker-thread execution and close bridge for sync collaborators."""

    limiter: WorkerLimiter = field(repr=False)
    timeout: float = field(repr=False)
    metrics: SecurityMetrics = field(repr=False)
    operation_metric: str | None = field(default=None, repr=False)
    source: object = field(default=None, repr=False)

    async def run(self, operation: Callable[[], ResultT]) -> ResultT:
        """Execute one blocking operation inside the configured worker limiter."""
        return await run_worker_operation(
            operation,
            limiter=self.limiter,
            worker_timeout=self.timeout,
            metrics=self.metrics,
            operation_metric=self.operation_metric,
        )

    async def aclose(self) -> None:
        """Close the wrapped blocking source inside the bounded worker limiter."""
        close = getattr(self.source, "close", None)
        if callable(close):
            await run_in_worker(close, limiter=self.limiter, timeout=self.timeout, abandon_on_cancel=True)


def prepare_sync_bridge(
    target: object,
    *,
    method_name: str,
    missing_method_message: str,
    limiter: WorkerLimiter,
    timeout: float,
    timeout_message: str,
    metrics: SecurityMetrics | None,
    metrics_message: str,
    limiter_message: str,
    operation_metric: str | None = None,
) -> tuple[Callable[..., Any], WorkerBridge] | None:
    """Validate a sync or async collaborator and return a worker bridge when sync."""
    method = getattr(target, method_name, None)
    if not callable(method):
        raise_config(missing_method_message)
    validate_worker_limiter(limiter, message=limiter_message)
    if not positive_finite(timeout):
        raise_config(timeout_message)
    metric_sink = validate_metrics(metrics, message=metrics_message)
    if iscoroutinefunction(method):
        return None
    return (
        method,
        WorkerBridge(
            limiter=limiter,
            timeout=float(timeout),
            metrics=metric_sink,
            operation_metric=operation_metric,
            source=target,
        ),
    )


def if_none_match(value: str | None, etag: str) -> bool:
    """Return whether an HTTP ``If-None-Match`` header matches ``etag``."""
    if value is None:
        return False
    return any(
        candidate == "*" or candidate.removeprefix("W/") == etag for candidate in map(str.strip, value.split(","))
    )


def canonical_json_etag(document: object) -> tuple[bytes, str]:
    """Serialize ``document`` as canonical ASCII JSON and return its strong SHA-256 ETag."""
    canonical_bytes = json.dumps(document, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    return canonical_bytes, f'"{hashlib.sha256(canonical_bytes).hexdigest()}"'


def conditional_etag_response(
    request: Request[Any, Any, Any],
    *,
    canonical_bytes: bytes,
    etag: str,
    headers: Mapping[str, str],
    media_type: MediaType | str,
) -> Response[bytes]:
    """Return ``304 Not Modified`` when ``If-None-Match`` matches ``etag``, else ``200 OK``."""
    if if_none_match(request.headers.get("if-none-match"), etag):
        return Response(b"", headers=headers, status_code=HTTP_304_NOT_MODIFIED)
    return Response(canonical_bytes, headers=headers, media_type=media_type, status_code=HTTP_200_OK)


def unique_object(pairs: list[tuple[str, JSONValue]]) -> dict[str, JSONValue]:
    value: dict[str, JSONValue] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError
        value[key] = item
    return value


def reject_non_finite(value: str) -> float:
    del value
    raise ValueError


def validate_depth(value: JSONValue, *, maximum: int) -> None:
    stack: list[tuple[JSONValue, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > maximum:
            raise ValueError
        if isinstance(current, Mapping):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend((item, depth + 1) for item in current)


def safe_increment(metrics: SecurityMetrics, name: str) -> None:
    """Increment ``name`` while suppressing metric sink failures."""
    with suppress(Exception):
        metrics.increment(name)


def safe_observe(metrics: SecurityMetrics, name: str, value: float) -> None:
    """Observe ``value`` for ``name`` while suppressing metric sink failures."""
    with suppress(Exception):
        metrics.observe(name, value)
