"""Shared single-pass JWKS-backed JWS and JWT verification."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from typing import cast

from jwt.exceptions import PyJWTError

from litestar_security.authentication import (
    Authenticated,
    AuthenticationOutcome,
    InvalidCredentials,
    VerificationUnavailable,
)
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers._internal import JSONValue, raise_config, run_worker_operation
from litestar_security.providers.jwks._internal import strict_value
from litestar_security.providers.jwks._provider import JWKSProvider
from litestar_security.providers.jwt import JWTClaims, JWTValidationConfig, VerificationKey, parse_unverified_jwt_route
from litestar_security.providers.jwt._claims import (
    _FORBIDDEN_JOSE_HEADERS,
    normalize_claims,
    token_type_accepted,
    validate_header,
)
from litestar_security.providers.jwt._internal import is_strict_identifier
from litestar_security.providers.jwt._keys import prepared_verification_key
from litestar_security.providers.jwt._verification import verify_signature
from litestar_security.workers import NoOpSecurityMetrics, SecurityMetrics, WorkerLimits

__all__ = ("JWKSJWTVerifier",)

_INVALID = InvalidCredentials()
_NO_OP_METRICS = NoOpSecurityMetrics()


@dataclass(frozen=True, slots=True)
class JWKSJWTVerifier:
    """Verify signed JWTs against a remote JWKS provider.

    Routes each token to its pinned key by ``kid`` and ``alg``, parses each
    token once, and runs cryptographic verification inside bounded worker
    limits.
    """

    config: JWTValidationConfig
    jwks: JWKSProvider
    jwks_uri: str
    mechanism_name: str = "jwt"
    slot_name: str = "jwks"
    worker_limits: WorkerLimits = field(default_factory=WorkerLimits, repr=False, compare=False)
    maximum_token_bytes: int = 16_384

    def __post_init__(self) -> None:
        """Validate verification configuration, JWKS provider, and worker bounds."""
        if not isinstance(cast("object", self.config), JWTValidationConfig):
            raise_config("JWKS JWT verifier config must be a JWTValidationConfig")
        if not isinstance(cast("object", self.jwks), JWKSProvider):
            raise_config("JWKS JWT verifier jwks must implement JWKSProvider")
        strict_value(self.jwks_uri, "JWKS URI")
        strict_value(self.mechanism_name, "mechanism name")
        strict_value(self.slot_name, "slot name")
        if not isinstance(cast("object", self.worker_limits), WorkerLimits):
            raise_config("JWKS JWT verifier worker limits must be WorkerLimits")
        maximum_bytes = cast("object", self.maximum_token_bytes)
        if not isinstance(maximum_bytes, int) or isinstance(maximum_bytes, bool) or maximum_bytes <= 0:
            raise_config("JWKS JWT verifier maximum_token_bytes must be a positive integer")

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[JWTClaims]:
        """Verify ``token`` against ``self.jwks`` using ``self.config``.

        Args:
            token: Compact JWS token to verify.
            now: Timezone-aware verification timestamp.

        Returns:
            ``Authenticated[JWTClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        return await verify_jwks_jwt(
            token,
            config=self.config,
            jwks=self.jwks,
            jwks_uri=self.jwks_uri,
            mechanism_name=self.mechanism_name,
            slot_name=self.slot_name,
            worker_limits=self.worker_limits,
            now=now,
            maximum_token_bytes=self.maximum_token_bytes,
        )


def _validate_jws_header(
    header: Mapping[str, JSONValue],
    *,
    algorithms: frozenset[str],
    token_types: frozenset[str],
    allow_missing_token_type: bool,
) -> tuple[str, str] | InvalidCredentials:
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in algorithms or algorithm == "none":
        return _INVALID
    normalized_token_types = frozenset(item.lower() for item in token_types)
    if not token_type_accepted(header, normalized_token_types, allow_missing=allow_missing_token_type):
        return _INVALID
    if _FORBIDDEN_JOSE_HEADERS.intersection(header):
        return _INVALID
    key_id = header.get("kid")
    if not isinstance(key_id, str) or not is_strict_identifier(key_id):
        return _INVALID
    return algorithm, key_id


async def _select_verification_key(
    jwks: JWKSProvider, issuer: str, jwks_uri: str, key_id: str, algorithm: str, *, now: datetime
) -> VerificationKey | InvalidCredentials | VerificationUnavailable:
    selection = cast("object", await jwks.select_key(issuer, jwks_uri, key_id, algorithm, now=now))
    if isinstance(selection, (InvalidCredentials, VerificationUnavailable)):
        return selection
    if not isinstance(selection, VerificationKey):
        return VerificationUnavailable()
    return selection


async def _verify_selected_signature(
    token: str, selection: VerificationKey, algorithm: str, *, worker_limits: WorkerLimits, metrics: SecurityMetrics
) -> InvalidCredentials | VerificationUnavailable | None:
    try:
        await run_worker_operation(
            partial(verify_signature, token, prepared_verification_key(selection), algorithm),
            limiter=worker_limits.crypto_limiter,
            worker_timeout=worker_limits.timeout,
            metrics=metrics,
            operation_metric="security.jwt.verify_duration",
        )
    except (PyJWTError, TypeError, ValueError):
        return _INVALID
    except Exception:  # noqa: BLE001
        return VerificationUnavailable()
    return None


async def verify_jwks_jws(
    token: str,
    *,
    issuer: str,
    jwks: JWKSProvider,
    jwks_uri: str,
    algorithms: frozenset[str],
    token_types: frozenset[str],
    allow_missing_token_type: bool,
    worker_limits: WorkerLimits,
    now: datetime,
    maximum_token_bytes: int = 16_384,
    metrics: SecurityMetrics = _NO_OP_METRICS,
) -> tuple[str, Mapping[str, JSONValue]] | InvalidCredentials | VerificationUnavailable:
    """Parse, route, and signature-verify one compact JWS against a JWKS provider.

    Returns ``(algorithm, payload)`` when the signature succeeds, leaving claim
    normalization to the caller for non-standard JWS payloads.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        return _INVALID
    normalized_now = now.astimezone(timezone.utc)
    route = parse_unverified_jwt_route(token, maximum_token_bytes=maximum_token_bytes)
    if isinstance(route, InvalidCredentials):
        return route
    header = _validate_jws_header(
        route.header, algorithms=algorithms, token_types=token_types, allow_missing_token_type=allow_missing_token_type
    )
    if isinstance(header, InvalidCredentials):
        return header
    algorithm, key_id = header
    selection = await _select_verification_key(jwks, issuer, jwks_uri, key_id, algorithm, now=normalized_now)
    if not isinstance(selection, VerificationKey):
        return selection
    failure = await _verify_selected_signature(
        token, selection, algorithm, worker_limits=worker_limits, metrics=metrics
    )
    if failure is not None:
        return failure
    return algorithm, route.payload


async def verify_jwks_jwt(  # noqa: PLR0911
    token: str,
    *,
    config: JWTValidationConfig,
    jwks: JWKSProvider,
    jwks_uri: str,
    mechanism_name: str,
    slot_name: str,
    worker_limits: WorkerLimits,
    now: datetime,
    maximum_token_bytes: int = 16_384,
    audiences: frozenset[str] | None = None,
    metrics: SecurityMetrics = _NO_OP_METRICS,
) -> AuthenticationOutcome[JWTClaims]:
    """Route an unverified JWT to its pinned JWKS key and verify claims and signature in one pass.

    ``audiences`` replaces ``config.audiences`` for this one token when the
    expected audience depends on the request.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        return _INVALID
    normalized_now = now.astimezone(timezone.utc)
    route = parse_unverified_jwt_route(token, maximum_token_bytes=maximum_token_bytes)
    if isinstance(route, InvalidCredentials):
        return route
    algorithm = validate_header(route.header, config, require_key_id=True)
    if isinstance(algorithm, InvalidCredentials):
        return algorithm
    key_id = cast("str", route.header["kid"])
    selection = await _select_verification_key(jwks, config.issuer, jwks_uri, key_id, algorithm, now=normalized_now)
    if not isinstance(selection, VerificationKey):
        return selection
    claims = normalize_claims(route.payload, config, now=normalized_now, audiences=audiences)
    if isinstance(claims, InvalidCredentials):
        return claims
    failure = await _verify_selected_signature(
        token, selection, algorithm, worker_limits=worker_limits, metrics=metrics
    )
    if failure is not None:
        return failure
    return Authenticated(
        claims=claims,
        evidence=AuthenticationEvidence(
            mechanism=mechanism_name, slot=slot_name, authenticated_at=normalized_now, expires_at=claims.expires_at
        ),
    )
