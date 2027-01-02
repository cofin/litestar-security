"""Transport policy an application declares for its WebSocket routes."""

from asyncio import sleep
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from litestar.stores.base import Store

from litestar_security._internal import exact_str, exact_type
from litestar_security._store import _SecurityStore
from litestar_security.websocket._bindings import AuthorizationSnapshotRefresher, WebSocketRevocationSource
from litestar_security.websocket._connect_tokens import MAXIMUM_CONNECT_TOKEN_TTL
from litestar_security.websocket._internal import (
    DEFAULT_UNAUTHENTICATED_CLOSE,
    DEFAULT_UNAUTHORIZED_CLOSE,
    DEFAULT_UNAVAILABLE_CLOSE,
    RESERVED_QUERY_PARAMETERS,
    configuration_error,
    duration,
    normalize_allowed_origins,
)

__all__ = ("WebSocketCloseCodes", "WebSocketSecurityConfig")

_PRIVATE_CLOSE_CODE_MINIMUM = 4000
_PRIVATE_CLOSE_CODE_MAXIMUM = 4999


@dataclass(frozen=True, slots=True)
class WebSocketCloseCodes:
    """Map stable security outcomes to WebSocket close codes."""

    unauthenticated: int = DEFAULT_UNAUTHENTICATED_CLOSE
    unauthorized: int = DEFAULT_UNAUTHORIZED_CLOSE
    verification_unavailable: int = DEFAULT_UNAVAILABLE_CLOSE


@dataclass(frozen=True, slots=True)
class WebSocketSecurityConfig:
    """Configure WebSocket transport validation and optional lifetime hooks."""

    allowed_origins: frozenset[str] = frozenset()
    connect_token_store: Store | _SecurityStore | None = field(default=None, repr=False)
    connect_token_ttl: timedelta = timedelta(seconds=30)
    maximum_connect_token_ttl: timedelta = MAXIMUM_CONNECT_TOKEN_TTL
    connect_token_query_parameter: str = "connect_token"  # noqa: S105
    current_security_epoch: "Callable[[str], Awaitable[int | None]] | None" = field(
        default=None, repr=False, compare=False
    )
    refresh_interval: timedelta | None = None
    snapshot_refresher: "AuthorizationSnapshotRefresher[Any] | None" = field(default=None, repr=False)
    revocation_source: "WebSocketRevocationSource | None" = field(default=None, repr=False)
    close_codes: WebSocketCloseCodes = WebSocketCloseCodes()
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc), repr=False, compare=False)
    sleeper: Callable[[float], Awaitable[None]] = field(default=sleep, repr=False, compare=False)
    allowed_native_origins: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Validate and freeze security-sensitive transport settings."""
        object.__setattr__(self, "allowed_origins", normalize_allowed_origins(self.allowed_origins))
        object.__setattr__(
            self, "allowed_native_origins", normalize_allowed_origins(self.allowed_native_origins, native=True)
        )
        self._validate_connect_token_settings()
        self._validate_refresh_settings()
        self._validate_close_codes(self.close_codes)
        if not callable(self.clock) or not callable(self.sleeper):
            configuration_error("WebSocket clock and sleeper must be callable")

    def _validate_connect_token_settings(self) -> None:
        connect_token_store = cast("object | None", self.connect_token_store)
        if connect_token_store is not None and not isinstance(connect_token_store, (Store, _SecurityStore)):
            configuration_error("WebSocket connect token store must be a Litestar Store")
        if self.current_security_epoch is not None and not callable(self.current_security_epoch):
            configuration_error("WebSocket current security epoch must be an async callback")
        maximum_connect_token_ttl = duration(self.maximum_connect_token_ttl, "maximum connect token TTL")
        if maximum_connect_token_ttl > MAXIMUM_CONNECT_TOKEN_TTL:
            configuration_error("WebSocket maximum connect token TTL cannot exceed two minutes")
        connect_token_ttl = duration(self.connect_token_ttl, "connect token TTL")
        if connect_token_ttl > maximum_connect_token_ttl:
            configuration_error("WebSocket connect token TTL cannot exceed its configured maximum")

        query_name_value = cast("object", self.connect_token_query_parameter)
        if not exact_str(query_name_value):
            configuration_error("WebSocket connect token query parameter must be text")
        query_name = query_name_value
        if (
            not query_name
            or query_name != query_name.strip()
            or not query_name.isascii()
            or any(character in query_name for character in "&#=;")
        ):
            configuration_error("WebSocket connect token query parameter must be a non-empty safe name")
        if query_name.casefold() in RESERVED_QUERY_PARAMETERS:
            configuration_error("WebSocket connect token query parameter uses a reserved credential name")

    def _validate_refresh_settings(self) -> None:
        refresher = cast("object | None", self.snapshot_refresher)
        revocation_source = cast("object | None", self.revocation_source)
        if refresher is not None and not isinstance(refresher, AuthorizationSnapshotRefresher):
            configuration_error("WebSocket snapshot refresher must define refresh")
        if revocation_source is not None and not isinstance(revocation_source, WebSocketRevocationSource):
            configuration_error("WebSocket revocation source must define wait")
        if self.refresh_interval is not None:
            duration(self.refresh_interval, "refresh interval")
            if refresher is None:
                configuration_error("WebSocket refresh interval requires a snapshot refresher")

    @staticmethod
    def _validate_close_codes(value: object) -> None:
        if not exact_type(value, WebSocketCloseCodes):
            configuration_error("WebSocket close codes must use WebSocketCloseCodes")
        codes = value
        values = (codes.unauthenticated, codes.unauthorized, codes.verification_unavailable)
        if (
            any(code.__class__ is not int for code in values)
            or not _PRIVATE_CLOSE_CODE_MINIMUM <= codes.unauthenticated <= _PRIVATE_CLOSE_CODE_MAXIMUM
            or not _PRIVATE_CLOSE_CODE_MINIMUM <= codes.unauthorized <= _PRIVATE_CLOSE_CODE_MAXIMUM
            or (
                codes.verification_unavailable != DEFAULT_UNAVAILABLE_CLOSE
                and not _PRIVATE_CLOSE_CODE_MINIMUM <= codes.verification_unavailable <= _PRIVATE_CLOSE_CODE_MAXIMUM
            )
            or len(set(values)) != len(values)
            or codes.unauthenticated == DEFAULT_UNAUTHORIZED_CLOSE
            or codes.unauthorized == DEFAULT_UNAUTHENTICATED_CLOSE
            or codes.verification_unavailable in {DEFAULT_UNAUTHENTICATED_CLOSE, DEFAULT_UNAUTHORIZED_CLOSE}
        ):
            configuration_error("WebSocket close code assignments are invalid")
