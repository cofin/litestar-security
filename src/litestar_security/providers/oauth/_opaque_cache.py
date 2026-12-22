"""Bounded SHA-256-keyed cache and single-flight coalescer for opaque token verifiers.

Caching introspection or ``tokeninfo`` responses reduces latency and upstream
rate-limit pressure at the cost of a bounded revocation window. Entries are
keyed strictly by the SHA-256 digest of the token so plaintext bearer tokens are
never retained in process memory, capped at the lesser of ``policy.ttl`` and the
token's verified ``expires_at``, and coalesced across concurrent identical lookups.
"""

import asyncio
import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from inspect import iscoroutinefunction
from time import perf_counter
from typing import cast

from typing_extensions import Self

from litestar_security.authentication import (
    Authenticated,
    AuthenticationOutcome,
    InvalidCredentials,
    VerificationUnavailable,
)
from litestar_security.providers._internal import raise_config, safe_increment, safe_observe, validate_metrics
from litestar_security.providers.jwt import OpaqueTokenClaims, OpaqueTokenVerifier, is_valid_opaque_token
from litestar_security.workers import SecurityMetrics

__all__ = ("CachedOpaqueTokenVerifier", "OpaqueTokenCachePolicy")


_DEFAULT_TTL = timedelta(seconds=60)
_MAXIMUM_TTL = timedelta(minutes=5)
_DEFAULT_MAXIMUM_ENTRIES = 1_024
_MAXIMUM_ENTRIES_CAP = 100_000
_INVALID = InvalidCredentials()
_UNAVAILABLE = VerificationUnavailable()


@dataclass(frozen=True, slots=True)
class OpaqueTokenCachePolicy:
    """Bounded local cache policy for verified opaque bearer tokens."""

    ttl: timedelta = _DEFAULT_TTL
    maximum_entries: int = _DEFAULT_MAXIMUM_ENTRIES

    def __post_init__(self) -> None:
        """Require positive, bounded cache lifetime and capacity."""
        if (
            not isinstance(self.ttl, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
            or self.ttl <= timedelta(0)
            or self.ttl > _MAXIMUM_TTL
        ):
            raise_config("Opaque token cache TTL must be positive and at most 5 minutes")
        if (
            isinstance(self.maximum_entries, bool)
            or not isinstance(self.maximum_entries, int)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
            or not 1 <= self.maximum_entries <= _MAXIMUM_ENTRIES_CAP
        ):
            raise_config("Opaque token cache maximum_entries must be positive and bounded")


class CachedOpaqueTokenVerifier:
    """Wrap an :class:`OpaqueTokenVerifier` with SHA-256 LRU caching and single-flight coalescing."""

    __slots__ = (
        "_closed",
        "_entries",
        "_in_flight",
        "_metrics",
        "_policy",
        "_verifier",
        "_verifier_closed",
        "_verifier_owned",
    )

    def __init__(
        self,
        verifier: OpaqueTokenVerifier,
        *,
        policy: OpaqueTokenCachePolicy | None = None,
        metrics: SecurityMetrics | None = None,
        verifier_owned: bool = True,
    ) -> None:
        """Create a bounded cache around one async opaque token verifier.

        Args:
            verifier: Underlying async :class:`OpaqueTokenVerifier`.
            policy: Cache TTL and entry capacity bounds. Defaults to 60 seconds and 1,024 entries.
            metrics: Optional :class:`~litestar_security.workers.SecurityMetrics` sink.
            verifier_owned: Close ``verifier`` when :meth:`aclose` runs (default ``True``).
        """
        verify_method = getattr(verifier, "verify", None)
        if not callable(verify_method) or not iscoroutinefunction(verify_method):
            raise_config("Cached opaque token verifier requires an async OpaqueTokenVerifier")
        if policy is not None and policy.__class__ is not OpaqueTokenCachePolicy:
            raise_config("Cached opaque token verifier policy must be an OpaqueTokenCachePolicy")
        if verifier_owned.__class__ is not bool:
            raise_config("Cached opaque token verifier verifier_owned must be a boolean")
        self._verifier = verifier
        self._policy = policy or OpaqueTokenCachePolicy()
        self._metrics = validate_metrics(metrics, message="Cached opaque token metrics must implement SecurityMetrics")
        self._verifier_owned = verifier_owned
        self._verifier_closed = False
        self._closed = False
        self._entries: OrderedDict[bytes, _CachedOpaqueOutcome] = OrderedDict()
        self._in_flight: dict[bytes, _InFlightVerification] = {}

    @property
    def policy(self) -> OpaqueTokenCachePolicy:
        """Return the active cache policy."""
        return self._policy

    @property
    def closed(self) -> bool:
        """Return whether this cached verifier has been closed."""
        return self._closed

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        """Return a fresh cached outcome or coalesce one upstream verification.

        Args:
            token: Opaque bearer credential presented by the caller.
            now: Timezone-aware verification timestamp.

        Returns:
            ``Authenticated[OpaqueTokenClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        if self._closed:
            return _UNAVAILABLE
        if now.tzinfo is None or now.utcoffset() is None or not is_valid_opaque_token(token):
            return _INVALID
        normalized_now = now.astimezone(timezone.utc)
        digest = _token_digest(token)
        cached = self._lookup(digest, normalized_now)
        if cached is not None:
            safe_increment(self._metrics, "security.opaque.cache_hit")
            return cached
        safe_increment(self._metrics, "security.opaque.cache_miss")
        return await self._verify_singleflight(digest, token, normalized_now)

    def invalidate(self, token: str) -> None:
        """Evict any cached entry for ``token`` without error if absent.

        Args:
            token: Raw opaque token whose cached verification should be dropped.
        """
        if isinstance(cast("object", token), str) and token.isascii():
            self._entries.pop(_token_digest(token), None)

    def clear(self) -> None:
        """Drop every cached verification entry."""
        self._entries.clear()

    async def aclose(self) -> None:
        """Cancel in-flight verifications, clear cached entries, and close an owned inner verifier."""
        if self._closed:
            return
        self._closed = True
        self._entries.clear()
        in_flight = tuple(self._in_flight.values())
        self._in_flight.clear()
        for entry in in_flight:
            entry.task.cancel()
        if in_flight:
            await asyncio.gather(*(entry.task for entry in in_flight), return_exceptions=True)
        if self._verifier_owned and not self._verifier_closed:
            self._verifier_closed = True
            close_method = getattr(self._verifier, "aclose", None)
            if iscoroutinefunction(close_method):
                await close_method()

    async def __aenter__(self) -> Self:
        """Enter the cached verifier lifecycle context."""
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the cached verifier on context exit."""
        await self.aclose()

    def _lookup(self, digest: bytes, now: datetime) -> Authenticated[OpaqueTokenClaims] | None:
        entry = self._entries.get(digest)
        if entry is None:
            return None
        if now >= entry.cached_until or (
            entry.outcome.claims.expires_at is not None and now >= entry.outcome.claims.expires_at
        ):
            self._entries.pop(digest, None)
            return None
        self._entries.move_to_end(digest)
        return entry.outcome

    async def _verify_singleflight(
        self, digest: bytes, token: str, now: datetime
    ) -> AuthenticationOutcome[OpaqueTokenClaims]:
        flight, joined = self._acquire_flight(digest, token, now)
        started = perf_counter()
        try:
            outcome = await asyncio.shield(flight.task)
        except asyncio.CancelledError:
            self._release_cancelled_flight(digest, flight)
            if self._closed or flight.task.cancelled():
                return _UNAVAILABLE
            raise
        flight.waiters -= 1
        if joined:
            safe_observe(self._metrics, "security.opaque.single_flight_wait", perf_counter() - started)
        if self._closed:
            return _UNAVAILABLE
        if (
            isinstance(outcome, Authenticated)
            and outcome.claims.expires_at is not None
            and now >= outcome.claims.expires_at
        ):
            return _INVALID
        return outcome

    def _acquire_flight(self, digest: bytes, token: str, now: datetime) -> "tuple[_InFlightVerification, bool]":
        existing = self._in_flight.get(digest)
        if existing is not None:
            existing.waiters += 1
            return existing, True
        task = asyncio.create_task(self._run_upstream(digest, token, now), name="litestar-security-opaque-verify")
        flight = _InFlightVerification(task=task)
        self._in_flight[digest] = flight
        return flight, False

    def _release_cancelled_flight(self, digest: bytes, flight: "_InFlightVerification") -> None:
        flight.waiters -= 1
        if flight.waiters == 0:
            if self._in_flight.get(digest) is flight:
                self._in_flight.pop(digest, None)
            flight.task.cancel()

    async def _run_upstream(self, digest: bytes, token: str, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        try:
            outcome = await self._verifier.verify(token, now=now)
        except asyncio.CancelledError:
            return _UNAVAILABLE
        except Exception:  # noqa: BLE001 - sanitize wrapped verifier failures
            return _UNAVAILABLE
        finally:
            current = self._in_flight.get(digest)
            if current is not None and current.task is asyncio.current_task():
                self._in_flight.pop(digest, None)
        if not self._closed and isinstance(outcome, Authenticated):
            self._store(digest, outcome, now)
        return outcome

    def _store(self, digest: bytes, outcome: Authenticated[OpaqueTokenClaims], now: datetime) -> None:
        cached_until = now + self._policy.ttl
        expires_at = outcome.claims.expires_at
        if expires_at is not None and expires_at < cached_until:
            cached_until = expires_at
        if cached_until <= now:
            return
        self._prune_expired(now)
        self._entries[digest] = _CachedOpaqueOutcome(outcome=outcome, cached_until=cached_until)
        self._entries.move_to_end(digest)
        while len(self._entries) > self._policy.maximum_entries:
            self._entries.popitem(last=False)

    def _prune_expired(self, now: datetime) -> None:
        expired = tuple(key for key, entry in self._entries.items() if now >= entry.cached_until)
        for key in expired:
            del self._entries[key]


@dataclass(frozen=True, slots=True)
class _CachedOpaqueOutcome:
    outcome: Authenticated[OpaqueTokenClaims]
    cached_until: datetime


@dataclass(slots=True)
class _InFlightVerification:
    task: asyncio.Task[AuthenticationOutcome[OpaqueTokenClaims]]
    waiters: int = field(default=1)


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()
