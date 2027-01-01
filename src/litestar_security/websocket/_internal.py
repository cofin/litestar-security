"""Primitives shared by every WebSocket transport-policy module.

Nothing here depends on another module in the package, so each of them may
import these freely.
"""

from datetime import datetime, timedelta
from ipaddress import AddressValueError, IPv4Address, IPv6Address
from string import hexdigits
from typing import TYPE_CHECKING, NoReturn, cast
from urllib.parse import urlsplit

from litestar.exceptions import WebSocketException

from litestar_security._internal import aware_utc as _aware_utc
from litestar_security._internal import exact_type, raise_config, strict_trimmed_text

if TYPE_CHECKING:
    from collections.abc import Iterable


__all__ = ()

DEFAULT_UNAUTHENTICATED_CLOSE = 4401
DEFAULT_UNAUTHORIZED_CLOSE = 4403
DEFAULT_UNAVAILABLE_CLOSE = 1013
RESERVED_QUERY_PARAMETERS = frozenset({"access_token", "authorization", "bearer", "jwt", "token"})
HTTP_ORIGIN_PREFIXES = ("http://", "https://")
_HTTP_DEFAULT_PORTS = {"http": 80, "https": 443}
_DISALLOWED_NATIVE_SCHEMES = frozenset({
    "about",
    "blob",
    "data",
    "file",
    "ftp",
    "http",
    "https",
    "javascript",
    "vbscript",
    "ws",
    "wss",
})
_MAXIMUM_HOST_LENGTH = 253
_MAXIMUM_HOST_LABEL_LENGTH = 63


def strict_text(value: object) -> bool:
    return strict_trimmed_text(value)


def aware_utc(value: datetime) -> datetime:
    return _aware_utc(value, message="WebSocket connect token timestamp must be timezone-aware")


def duration(value: object, name: str) -> timedelta:
    if not exact_type(value, timedelta) or value <= timedelta(0):
        configuration_error(f"WebSocket {name} must be positive")
    return value


def normalize_allowed_origins(value: object, *, native: bool = False) -> frozenset[str]:
    if isinstance(value, str):
        configuration_error("WebSocket allowed origins must be a collection")
    try:
        origins = tuple(cast("Iterable[object]", value))
    except TypeError:
        configuration_error("WebSocket allowed origins must be a collection")
    if any(origin.__class__ is not str for origin in origins):
        configuration_error("WebSocket allowed origins must contain text")
    serialized = cast("tuple[str, ...]", origins)
    for origin in serialized:
        validate_origin(origin, native=native)
    if len(serialized) != len(set(serialized)):
        configuration_error("WebSocket allowed origins contain a duplicate")
    return frozenset(serialized)


def validate_origin(value: str, *, native: bool = False) -> None:
    if not _is_canonical_origin(value, native=native):
        origin_kind = "native scheme://host" if native else "HTTP(S)"
        configuration_error(f"WebSocket allowed origins must be canonical {origin_kind} origins")


def configuration_error(detail: str) -> NoReturn:
    raise_config(detail)


def transport_error(code: int, detail: str) -> NoReturn:
    raise WebSocketException(code=code, detail=detail)


def _is_canonical_origin(value: str, *, native: bool) -> bool:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (UnicodeError, ValueError):
        return False
    if (
        not value.isascii()
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.hostname.endswith(".")
        or "*" in parsed.hostname
        or "%" in parsed.hostname
    ):
        return False
    if native:
        if not parsed.scheme or parsed.scheme in _DISALLOWED_NATIVE_SCHEMES or port is not None:
            return False
    elif parsed.scheme not in _HTTP_DEFAULT_PORTS or (port is not None and port < 1):
        return False
    hostname = canonical_hostname(parsed.hostname)
    if hostname is None:
        return False
    serialized_host = f"[{hostname}]" if ":" in hostname else hostname
    serialized_port = "" if port is None or port == _HTTP_DEFAULT_PORTS[parsed.scheme] else f":{port}"
    return value == f"{parsed.scheme}://{serialized_host}{serialized_port}"


def valid_percent_encoding(value: str) -> bool:
    index = 0
    while (index := value.find("%", index)) >= 0:
        if index + 2 >= len(value) or value[index + 1] not in hexdigits or value[index + 2] not in hexdigits:
            return False
        index += 3
    return True


def canonical_hostname(value: str) -> str | None:
    if ":" in value:
        try:
            return IPv6Address(value).compressed
        except AddressValueError:
            return None
    try:
        return str(IPv4Address(value))
    except AddressValueError:
        pass
    labels = value.split(".")
    if (
        len(value) > _MAXIMUM_HOST_LENGTH
        or all(label.isdigit() for label in labels)
        or any(
            not label
            or len(label) > _MAXIMUM_HOST_LABEL_LENGTH
            or not label[0].isalnum()
            or not label[-1].isalnum()
            or any(not (character.isalnum() or character == "-") for character in label)
            for label in labels
        )
    ):
        return None
    return value
