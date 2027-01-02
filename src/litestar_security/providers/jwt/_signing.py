"""Token signer protocols and normalization of sync or async customization.

This module owns only the protocol surface. Concrete local signing lives with the
key ring, which is what actually holds private key material.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from typing import Protocol, cast, runtime_checkable

from litestar_security.providers._internal import JSONValue, WorkerBridge, prepare_sync_bridge, raise_config
from litestar_security.workers import SecurityMetrics, WorkerLimits

__all__ = ("SyncTokenSigner", "TokenSigner", "normalize_signer")


@runtime_checkable
class TokenSigner(Protocol):
    """Sign caller-built local claims without owning application persistence.

    Implementations emit access JWTs whose protected header has a non-empty
    ``kid``, a supported non-``none`` ``alg``, and ``typ="at+jwt"``. Untrusted
    caller claims must not choose those headers.
    """

    async def sign(self, claims: Mapping[str, JSONValue], *, now: datetime) -> str:
        """Return one compact signed access token.

        Args:
            claims: The claim set to sign.
            now: The signing timestamp.

        Returns:
            A compact access JWT with the required protected-header profile.

        Raises:
            Exception: When signing cannot produce that access JWT.
        """
        ...  # pragma: no cover


@runtime_checkable
class SyncTokenSigner(Protocol):
    """Blocking custom access-JWT signer normalized once into the crypto worker.

    Implementations emit access JWTs whose protected header has a non-empty
    ``kid``, a supported non-``none`` ``alg``, and ``typ="at+jwt"``. Untrusted
    caller claims must not choose those headers.
    """

    def sign(self, claims: Mapping[str, JSONValue], *, now: datetime) -> str:
        """Return one compact signed access token.

        Args:
            claims: The claim set to sign.
            now: The signing timestamp.

        Returns:
            A compact access JWT with the required protected-header profile.

        Raises:
            Exception: When signing cannot produce that access JWT.
        """
        ...  # pragma: no cover


def normalize_signer(
    signer: TokenSigner | SyncTokenSigner,
    *,
    worker_limits: WorkerLimits | None = None,
    metrics: SecurityMetrics | None = None,
) -> TokenSigner:
    """Normalize one custom signer once without blocking the event loop.

    Args:
        signer: The application's signer, blocking or async.
        worker_limits: The shared crypto-worker budget a blocking signer runs inside.
        metrics: The sink offered signing measurements.

    Returns:
        An async signer.
    """
    workers = WorkerLimits() if worker_limits is None else worker_limits
    if not isinstance(workers, WorkerLimits):
        raise_config("Token signer worker limits must be WorkerLimits")
    prepared = prepare_sync_bridge(
        signer,
        method_name="sign",
        missing_method_message="Token signer must define sign",
        limiter=workers.crypto_limiter,
        timeout=workers.timeout,
        timeout_message="JWT worker timeout must be finite and positive",
        metrics=metrics,
        metrics_message="JWT metrics must implement SecurityMetrics",
        limiter_message="JWT worker limiter must have finite bounded capacity",
        operation_metric="security.jwt.sign_duration",
    )
    if prepared is None:
        return cast("TokenSigner", signer)
    sign_method, bridge = prepared
    return _WorkerTokenSigner(sign_sync=cast("Callable[..., str]", sign_method), bridge=bridge)


@dataclass(frozen=True, slots=True)
class _WorkerTokenSigner:
    sign_sync: Callable[..., str] = field(repr=False)
    bridge: WorkerBridge = field(repr=False)

    async def sign(self, claims: Mapping[str, JSONValue], *, now: datetime) -> str:
        try:
            return await self.bridge.run(partial(self.sign_sync, claims, now=now))
        except Exception:  # noqa: BLE001
            message = "Token signing unavailable"
            raise RuntimeError(message) from None
