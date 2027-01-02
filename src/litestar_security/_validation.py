"""Zero-domain-dependency runtime validators and bounded JSON object parsing."""

import json
from datetime import datetime, timedelta, timezone
from typing import NoReturn, TypeGuard, TypeVar, cast

from litestar.exceptions import ImproperlyConfiguredException

__all__ = (
    "ASCII_CONTROL_LIMIT",
    "aware_utc",
    "bounded_int",
    "exact_bool",
    "exact_bytes",
    "exact_int",
    "exact_str",
    "exact_type",
    "is_aware_datetime",
    "loads_bounded_json_object",
    "normalize_name",
    "normalize_route_prefix",
    "positive_timedelta",
    "raise_config",
    "strict_text",
    "strict_trimmed_text",
)

_T = TypeVar("_T")

ASCII_CONTROL_LIMIT: int = 32
_ZERO_TIMEDELTA = timedelta(0)
_MAXIMUM_JSON_BYTES = 16_777_216
_FORBIDDEN_PREFIX_CHARS = ("\\", "{", "}", "?", "#")
_RELATIVE_PATH_SEGMENTS = frozenset({".", ".."})


def raise_config(message: str) -> NoReturn:
    """Raise ``ImproperlyConfiguredException`` with ``message``."""
    raise ImproperlyConfiguredException(detail=message)


def _raise_validation_error(message: str, *, config_error: bool) -> NoReturn:
    if config_error:
        raise_config(message)
    raise ValueError(message)


def exact_str(value: object) -> TypeGuard[str]:
    """Return whether ``value`` is an exact ``str`` (excluding subclasses)."""
    return value.__class__ is str


def exact_int(value: object) -> TypeGuard[int]:
    """Return whether ``value`` is an exact ``int`` (excluding ``bool`` and subclasses)."""
    return value.__class__ is int


def exact_bool(value: object) -> TypeGuard[bool]:
    """Return whether ``value`` is an exact ``bool``."""
    return value.__class__ is bool


def exact_bytes(value: object) -> TypeGuard[bytes]:
    """Return whether ``value`` is an exact ``bytes`` instance."""
    return value.__class__ is bytes


def exact_type(value: object, expected: type[_T]) -> TypeGuard[_T]:
    """Return whether ``value`` has exact runtime class ``expected``."""
    return value.__class__ is expected


def strict_text(value: object) -> TypeGuard[str]:
    """Return whether ``value`` is an exact non-blank ``str``."""
    return exact_str(value) and bool(value.strip())


def strict_trimmed_text(value: object, *, reject_controls: bool = True) -> TypeGuard[str]:
    """Return whether ``value`` is exact, non-empty, trimmed text (optionally rejecting ASCII controls)."""
    if not exact_str(value) or not value or value != value.strip():
        return False
    return not reject_controls or all(ord(character) >= ASCII_CONTROL_LIMIT for character in value)


def is_aware_datetime(value: object) -> TypeGuard[datetime]:
    """Return whether ``value`` is a timezone-aware ``datetime``."""
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


def aware_utc(value: object, *, message: str | None = None, config_error: bool = False) -> datetime:
    """Validate that ``value`` is a timezone-aware ``datetime`` and normalize it to UTC."""
    if not is_aware_datetime(value):
        if config_error:
            raise_config(message or "Timestamp must be timezone-aware")
        if message is None:
            raise ValueError
        raise ValueError(message)
    return value.astimezone(timezone.utc)


def normalize_name(value: str, label: str) -> str:
    """Strip and validate a required non-blank configuration or policy name."""
    value_object = cast("object", value)
    if not isinstance(value_object, str):
        raise TypeError
    normalized = value_object.strip()
    if not normalized:
        raise_config(f"{label} must not be blank")
    return normalized


def bounded_int(value: object, *, minimum: int, maximum: int, message: str, config_error: bool = True) -> int:
    """Validate that ``value`` is an exact ``int`` within ``[minimum, maximum]``."""
    if not exact_int(value) or not minimum <= value <= maximum:
        _raise_validation_error(message, config_error=config_error)
    return value


def positive_timedelta(
    value: object,
    *,
    maximum: timedelta | None = None,
    whole_seconds: bool = False,
    message: str,
    config_error: bool = True,
) -> timedelta:
    """Validate that ``value`` is an exact positive ``timedelta`` meeting optional bounds."""
    if (
        not exact_type(value, timedelta)
        or value <= _ZERO_TIMEDELTA
        or (maximum is not None and value > maximum)
        or (whole_seconds and value.microseconds != 0)
    ):
        _raise_validation_error(message, config_error=config_error)
    return value


def normalize_route_prefix(value: object, *, label: str = "Route prefix") -> str:
    """Validate and normalize an absolute non-root route prefix without trailing slashes."""
    if not exact_str(value):
        raise_config(f"{label} must be an absolute non-root path")
    normalized = value.rstrip("/")
    if (
        not normalized.startswith("/")
        or not normalized
        or "//" in normalized
        or any(char in normalized for char in _FORBIDDEN_PREFIX_CHARS)
        or any(segment in _RELATIVE_PATH_SEGMENTS for segment in normalized.split("/"))
        or any(character.isspace() or ord(character) < ASCII_CONTROL_LIMIT for character in normalized)
    ):
        raise_config(f"{label} must be an absolute non-root path")
    return normalized


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            msg = "JSON object contains duplicate keys"
            raise ValueError(msg)
        result[key] = item
    return result


def _reject_non_finite(value: str) -> float:
    msg = f"JSON constant is not allowed: {value}"
    raise ValueError(msg)


def _validate_depth(value: object, *, maximum: int) -> None:
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > maximum:
            msg = "JSON payload exceeds maximum nesting depth"
            raise ValueError(msg)
        if isinstance(current, dict):
            stack.extend((item, depth + 1) for item in cast("dict[str, object]", current).values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in cast("list[object]", current))


def _decode_bounded_json_text(payload: bytes | str, *, maximum_bytes: int) -> str:
    if exact_str(payload):
        if len(payload) > maximum_bytes:
            msg = "JSON payload exceeds maximum allowed size"
            raise ValueError(msg)
        try:
            raw = payload.encode("utf-8")
        except UnicodeEncodeError as exc:
            msg = "JSON payload is not valid UTF-8"
            raise ValueError(msg) from exc
        if len(raw) > maximum_bytes:
            msg = "JSON payload exceeds maximum allowed size"
            raise ValueError(msg)
        return payload
    if exact_bytes(payload):
        if len(payload) > maximum_bytes:
            msg = "JSON payload exceeds maximum allowed size"
            raise ValueError(msg)
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            msg = "JSON payload is not valid UTF-8"
            raise ValueError(msg) from exc
    msg = "JSON payload must be exact bytes or str"
    raise ValueError(msg)


def loads_bounded_json_object(
    payload: bytes | str, *, maximum_bytes: int, maximum_depth: int = 32
) -> dict[str, object]:
    """Decode a bounded UTF-8 JSON object rejecting duplicate keys, non-finite numbers, and excessive depth."""
    limit = bounded_int(
        maximum_bytes,
        minimum=1,
        maximum=_MAXIMUM_JSON_BYTES,
        message="JSON payload byte limit must be an integer between 1 and 16777216",
        config_error=False,
    )
    if not exact_int(maximum_depth) or maximum_depth < 1:
        msg = "JSON nesting depth limit must be a positive integer"
        raise ValueError(msg)

    text = _decode_bounded_json_text(payload, maximum_bytes=limit)
    try:
        document = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_non_finite)
    except (RecursionError, json.JSONDecodeError) as exc:
        msg = "JSON payload is not valid strict JSON"
        raise ValueError(msg) from exc
    if not exact_type(document, dict):
        msg = "Expected a JSON object payload"
        raise ValueError(msg)
    typed_document = cast("dict[str, object]", document)
    _validate_depth(typed_document, maximum=maximum_depth)
    return typed_document
