"""Opaque OAuth 2.0 bearer token claims, validation profile, and verifier contracts.

Opaque tokens carry no locally verifiable signature or JOSE metadata, so their
claim profile is distinct from :class:`~litestar_security.providers.jwt.JWTClaims`
and accepts optional ``iat``, ``exp``, and ``sub`` bounds as governed by
:class:`OpaqueTokenValidationConfig`.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import partial
from inspect import iscoroutinefunction
from typing import Protocol, cast, runtime_checkable

from anyio import fail_after, to_thread

from litestar_security._internal import FrozenDict
from litestar_security.authentication import AuthenticationOutcome, InvalidCredentials, VerificationUnavailable
from litestar_security.providers._internal import JSONValue, raise_config
from litestar_security.providers.jwt._claims import normalize_audiences
from litestar_security.providers.jwt._internal import (
    freeze_json,
    is_scope_token,
    is_strict_identifier,
    strict_identifier,
)
from litestar_security.providers.jwt._workers import metric_sink, run_worker
from litestar_security.workers import SecurityMetrics, WorkerLimits

__all__ = (
    "OpaqueTokenClaims",
    "OpaqueTokenValidationConfig",
    "OpaqueTokenVerifier",
    "SyncOpaqueTokenVerifier",
    "normalize_opaque_verifier",
)


_INVALID = InvalidCredentials()
_OPAQUE_ASCII_MIN = 0x21
_OPAQUE_ASCII_MAX = 0x7E
_DEFAULT_MAXIMUM_TOKEN_BYTES = 16_384


@dataclass(frozen=True, slots=True)
class OpaqueTokenClaims:
    """Verified, normalized claims produced by an opaque OAuth 2.0 bearer verifier."""

    issuer: str
    subject: str | None
    audiences: frozenset[str]
    client_id: str | None
    scopes: frozenset[str]
    expires_at: datetime | None
    issued_at: datetime | None = None
    not_before: datetime | None = None
    token_id: str | None = None
    email: str | None = None
    email_verified: bool = False
    raw: Mapping[str, JSONValue] = field(
        default_factory=lambda: cast("Mapping[str, JSONValue]", FrozenDict({})), repr=False
    )
    userinfo: Mapping[str, JSONValue] | None = field(default=None, repr=False)
    bearer_slot: str | None = None

    def __post_init__(self) -> None:
        """Freeze nested collections and enforce email verification invariants."""
        if self.email_verified.__class__ is not bool or (self.email_verified and self.email is None):
            message = "Opaque token email verification state is invalid"
            raise ValueError(message)
        object.__setattr__(self, "audiences", frozenset(self.audiences))
        object.__setattr__(self, "scopes", frozenset(self.scopes))
        object.__setattr__(self, "raw", cast("Mapping[str, JSONValue]", freeze_json(dict(self.raw))))
        if self.userinfo is not None:
            object.__setattr__(self, "userinfo", cast("Mapping[str, JSONValue]", freeze_json(dict(self.userinfo))))


@dataclass(frozen=True, slots=True)
class OpaqueTokenValidationConfig:
    """Pin one issuer's accepted opaque OAuth 2.0 bearer verification profile."""

    issuer: str
    audiences: frozenset[str] = frozenset()
    client_ids: frozenset[str] = frozenset()
    required_scopes: frozenset[str] = frozenset()
    subject_required: bool = True
    allow_missing_expiry: bool = False
    clock_skew: timedelta = timedelta(seconds=30)
    maximum_lifetime: timedelta | None = None

    def __post_init__(self) -> None:
        """Normalize immutable inputs and reject an unbounded validation profile."""
        issuer = strict_identifier(self.issuer)
        audiences = frozenset(strict_identifier(audience) for audience in self.audiences)
        client_ids = frozenset(strict_identifier(client_id) for client_id in self.client_ids)
        required_scopes = frozenset(self._strict_scope(scope) for scope in self.required_scopes)
        if not audiences and not client_ids:
            raise_config("Opaque token validation requires at least one audience or client_id")
        if self.subject_required.__class__ is not bool:
            raise_config("Opaque token subject requirement must be boolean")
        if self.allow_missing_expiry.__class__ is not bool:
            raise_config("Opaque token missing expiry opt-in must be boolean")
        if (
            not isinstance(self.clock_skew, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
            or self.clock_skew < timedelta(0)
        ):
            raise_config("Opaque token clock skew must not be negative")
        if self.maximum_lifetime is not None and (
            not isinstance(self.maximum_lifetime, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
            or self.maximum_lifetime <= timedelta(0)
        ):
            raise_config("Opaque token maximum lifetime must be positive")
        object.__setattr__(self, "issuer", issuer)
        object.__setattr__(self, "audiences", audiences)
        object.__setattr__(self, "client_ids", client_ids)
        object.__setattr__(self, "required_scopes", required_scopes)

    @staticmethod
    def _strict_scope(value: str) -> str:
        scope = cast("object", value)
        if not isinstance(scope, str) or not is_scope_token(scope):
            raise_config("Opaque token required scopes must be valid OAuth scope tokens")
        return scope


@runtime_checkable
class OpaqueTokenVerifier(Protocol):
    """Verify one opaque OAuth 2.0 bearer token asynchronously."""

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        """Return a structured authentication outcome for ``token``.

        Args:
            token: The opaque bearer credential extracted from the request.
            now: Timezone-aware verification timestamp used for expiry checks.

        Returns:
            ``Authenticated[OpaqueTokenClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        ...  # pragma: no cover


@runtime_checkable
class SyncOpaqueTokenVerifier(Protocol):
    """Blocking opaque bearer verifier normalized once onto the network worker."""

    def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        """Return a structured authentication outcome for ``token``.

        Args:
            token: The opaque bearer credential extracted from the request.
            now: Timezone-aware verification timestamp used for expiry checks.

        Returns:
            ``Authenticated[OpaqueTokenClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        ...  # pragma: no cover


def normalize_opaque_verifier(
    verifier: OpaqueTokenVerifier | SyncOpaqueTokenVerifier,
    *,
    worker_limits: WorkerLimits | None = None,
    metrics: SecurityMetrics | None = None,
) -> OpaqueTokenVerifier:
    """Normalize one opaque bearer verifier once without blocking the event loop.

    Args:
        verifier: The application's opaque verifier, async or blocking.
        worker_limits: The bounded network-worker budget a blocking verifier runs inside.
        metrics: The sink offered verification timing measurements.

    Returns:
        An async :class:`OpaqueTokenVerifier`.
    """
    verify_method = getattr(verifier, "verify", None)
    if not callable(verify_method):
        raise_config("Opaque token verifier must define verify")
    workers = WorkerLimits() if worker_limits is None else worker_limits
    if not isinstance(workers, WorkerLimits):  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
        raise_config("Opaque token verifier worker limits must be WorkerLimits")
    sink = metric_sink(metrics)
    if iscoroutinefunction(verify_method):
        return cast("OpaqueTokenVerifier", verifier)
    return _WorkerOpaqueTokenVerifier(
        verify_sync=cast("Callable[..., AuthenticationOutcome[OpaqueTokenClaims]]", verify_method),
        workers=workers,
        metrics=sink,
        source=verifier,
    )


def is_valid_opaque_token(token: str, *, maximum_token_bytes: int = _DEFAULT_MAXIMUM_TOKEN_BYTES) -> bool:
    """Return whether ``token`` is a bounded, printable non-whitespace ASCII credential."""
    return (
        isinstance(token, str)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
        and bool(token)
        and maximum_token_bytes >= 1
        and len(token) <= maximum_token_bytes
        and all(_OPAQUE_ASCII_MIN <= ord(character) <= _OPAQUE_ASCII_MAX for character in token)
    )


def normalize_opaque_claims(  # noqa: C901, PLR0911, PLR0912 - explicit fail-closed returns per claim boundary
    payload: Mapping[str, JSONValue],
    config: OpaqueTokenValidationConfig,
    *,
    now: datetime,
    userinfo: Mapping[str, JSONValue] | None = None,
    defer_subject_check: bool = False,
) -> OpaqueTokenClaims | InvalidCredentials:
    """Normalize verified opaque-token metadata against one pinned profile."""
    if now.tzinfo is None or now.utcoffset() is None:
        return _INVALID
    normalized_now = now.astimezone(timezone.utc)
    issuer_value = payload.get("iss")
    if issuer_value is not None and (not isinstance(issuer_value, str) or issuer_value != config.issuer):
        return _INVALID

    subject_raw = payload.get("sub")
    subject = _optional_identifier(subject_raw)
    if subject_raw is not None and subject is None:
        return _INVALID

    aud_raw = payload.get("aud")
    audiences: frozenset[str]
    if aud_raw is None:
        audiences = frozenset()
    else:
        parsed_audiences = normalize_audiences(aud_raw)
        if parsed_audiences is None:
            return _INVALID
        audiences = parsed_audiences
    if config.audiences and not audiences.intersection(config.audiences):
        return _INVALID

    client_id_raw = payload.get("client_id")
    azp_raw = payload.get("azp")
    parsed_client_id = _optional_identifier(client_id_raw)
    parsed_azp = _optional_identifier(azp_raw)
    if (
        (client_id_raw is not None and parsed_client_id is None)
        or (azp_raw is not None and parsed_azp is None)
        or (parsed_client_id is not None and parsed_azp is not None and parsed_client_id != parsed_azp)
    ):
        return _INVALID
    client_id = parsed_client_id if parsed_client_id is not None else parsed_azp
    if config.client_ids and client_id not in config.client_ids:
        return _INVALID

    timestamps = _validate_timestamps(payload, config, now=normalized_now)
    if timestamps is None:
        return _INVALID
    expires_at, issued_at, not_before = timestamps

    jti_raw = payload.get("jti")
    token_id = _optional_identifier(jti_raw)
    if jti_raw is not None and token_id is None:
        return _INVALID

    scopes = _normalize_opaque_scopes(payload)
    if scopes is None or not config.required_scopes.issubset(scopes):
        return _INVALID

    email_state = _extract_email_state(payload)
    if email_state is None:
        return _INVALID
    email, email_verified, email_verified_explicit = email_state

    if userinfo is not None:
        merged = _merge_userinfo(
            userinfo,
            subject=subject,
            email=email,
            email_verified=email_verified,
            email_verified_explicit=email_verified_explicit,
        )
        if merged is None:
            return _INVALID
        subject, email, email_verified = merged

    if not defer_subject_check and config.subject_required and subject is None:
        return _INVALID

    return OpaqueTokenClaims(
        issuer=config.issuer,
        subject=subject,
        audiences=audiences,
        client_id=client_id,
        scopes=scopes,
        expires_at=expires_at,
        issued_at=issued_at,
        not_before=not_before,
        token_id=token_id,
        email=email,
        email_verified=email_verified,
        raw=payload,
        userinfo=userinfo,
    )


@dataclass(frozen=True, slots=True)
class _WorkerOpaqueTokenVerifier:
    verify_sync: Callable[..., AuthenticationOutcome[OpaqueTokenClaims]] = field(repr=False)
    workers: WorkerLimits = field(repr=False)
    metrics: SecurityMetrics = field(repr=False)
    source: object = field(repr=False)

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        try:
            return await run_worker(
                partial(self.verify_sync, token, now=now),
                limiter=self.workers.network_limiter,
                worker_timeout=self.workers.timeout,
                metrics=self.metrics,
                operation_metric="security.opaque.verify_duration",
            )
        except Exception:  # noqa: BLE001 - application port failures become one sanitized outcome
            return VerificationUnavailable()

    async def aclose(self) -> None:
        """Close a blocking verifier when it exposes a synchronous ``close`` method."""
        close = getattr(self.source, "close", None)
        if callable(close):
            with fail_after(self.workers.timeout):
                await to_thread.run_sync(close, abandon_on_cancel=True, limiter=self.workers.network_limiter)


def _validate_timestamps(
    payload: Mapping[str, JSONValue], config: OpaqueTokenValidationConfig, *, now: datetime
) -> tuple[datetime | None, datetime | None, datetime | None] | None:
    exp_raw = payload.get("exp")
    iat_raw = payload.get("iat")
    nbf_raw = payload.get("nbf")
    expires_at = None if exp_raw is None else _numeric_date(exp_raw)
    issued_at = None if iat_raw is None else _numeric_date(iat_raw)
    not_before = None if nbf_raw is None else _numeric_date(nbf_raw)
    if (
        (exp_raw is not None and expires_at is None)
        or (iat_raw is not None and issued_at is None)
        or (nbf_raw is not None and not_before is None)
        or (expires_at is None and not config.allow_missing_expiry)
    ):
        return None
    skew = config.clock_skew
    if (
        (expires_at is not None and expires_at <= now - skew)
        or (issued_at is not None and issued_at > now + skew)
        or (not_before is not None and not_before > now + skew)
        or (not_before is not None and expires_at is not None and not_before >= expires_at)
    ):
        return None
    if issued_at is not None and expires_at is not None:
        lifetime = expires_at - issued_at
        if lifetime <= timedelta(0) or (config.maximum_lifetime is not None and lifetime > config.maximum_lifetime):
            return None
    return expires_at, issued_at, not_before


def _normalize_opaque_scopes(payload: Mapping[str, JSONValue]) -> frozenset[str] | None:
    scope = payload.get("scope")
    scp = payload.get("scp")
    if scope is not None and scp is not None:
        return None
    if scope is None and scp is None:
        return frozenset()
    if isinstance(scope, str):
        scope_values = () if not scope else tuple(scope.split(" "))
        return None if any(not is_scope_token(value) for value in scope_values) else frozenset(scope_values)
    if isinstance(scp, (list, tuple)) and all(isinstance(value, str) and is_scope_token(value) for value in scp):
        return frozenset(cast("Sequence[str]", scp))
    return None


def _extract_email_state(payload: Mapping[str, JSONValue]) -> tuple[str | None, bool, bool] | None:
    email_raw = payload.get("email")
    email = _optional_identifier(email_raw)
    if email_raw is not None and (email is None or any(character.isspace() for character in email)):
        return None
    verified_raw = payload.get("email_verified")
    if verified_raw is None:
        return email, False, False
    if not isinstance(verified_raw, bool) or verified_raw.__class__ is not bool:
        return None
    if verified_raw and email is None:
        return None
    return email, verified_raw, True


def _merge_userinfo(
    userinfo: Mapping[str, JSONValue],
    *,
    subject: str | None,
    email: str | None,
    email_verified: bool,
    email_verified_explicit: bool,
) -> tuple[str, str | None, bool] | None:
    userinfo_subject = _optional_identifier(userinfo.get("sub"))
    if userinfo_subject is None or (subject is not None and userinfo_subject != subject):
        return None
    userinfo_email_state = _extract_email_state(userinfo)
    if userinfo_email_state is None:
        return None
    userinfo_email, userinfo_verified, userinfo_verified_explicit = userinfo_email_state
    if email is not None and userinfo_email is not None and userinfo_email != email:
        return None
    merged_email = email if email is not None else userinfo_email
    if email_verified_explicit and userinfo_verified_explicit and userinfo_verified != email_verified:
        return None
    merged_verified = userinfo_verified if userinfo_verified_explicit else email_verified
    return userinfo_subject, merged_email, merged_verified


def _numeric_date(value: JSONValue) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _optional_identifier(value: JSONValue | None) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) and is_strict_identifier(value) else None
