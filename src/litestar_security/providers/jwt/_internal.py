"""JSON, base64url, and strict-text primitives shared by every JWT module.

Nothing here knows about keys, claims, or transport. Segment decoding is bounded
and total so that a malformed token is rejected by shape before any signature or
claim logic runs.
"""

import base64
import binascii
import json
import re
import unicodedata
from datetime import datetime, timezone
from typing import NoReturn, cast

from litestar_security._internal import FrozenDict
from litestar_security._internal import aware_utc as _aware_utc
from litestar_security.providers._internal import (
    JSONValue,
    raise_config,
    reject_non_finite,
    unique_object,
    validate_depth,
)

__all__ = (
    "aware_utc",
    "decode_base64url",
    "decode_json_segment",
    "freeze_json",
    "is_scope_token",
    "is_strict_identifier",
    "numeric_date",
    "optional_identifier",
    "raise_value",
    "strict_identifier",
    "strict_identifier_value",
    "strict_key_id",
    "strict_scope_value",
)


_BASE64URL_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


def raise_value(message: str) -> NoReturn:
    raise ValueError(message)


def is_strict_identifier(value: str) -> bool:
    return (
        bool(value)
        and value == value.strip()
        and unicodedata.normalize("NFC", value) == value
        and all(not unicodedata.category(character).startswith("C") for character in value)
    )


def is_scope_token(value: str) -> bool:
    return bool(value) and all(
        character == "!" or "#" <= character <= "[" or "]" <= character <= "~" for character in value
    )


def strict_identifier(value: str) -> str:
    if not is_strict_identifier(value):
        raise_config("JWT identifiers must be non-empty normalized strings without controls or surrounding whitespace")
    return value


def decode_base64url(segment: str) -> bytes:
    if not _BASE64URL_PATTERN.fullmatch(segment):
        raise ValueError
    padding = "=" * (-len(segment) % 4)
    try:
        decoded = base64.b64decode(f"{segment}{padding}", altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError from exc
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise ValueError
    return decoded


def freeze_json(value: JSONValue) -> JSONValue:
    if isinstance(value, dict):
        return cast("JSONValue", FrozenDict({key: freeze_json(item) for key, item in value.items()}))
    if isinstance(value, list):
        return cast("JSONValue", tuple(freeze_json(item) for item in value))
    return value


def decode_json_segment(segment: str, *, maximum_json_depth: int) -> dict[str, JSONValue]:
    raw = decode_base64url(segment)
    try:
        text = raw.decode("utf-8")
        value = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError from exc
    if not isinstance(value, dict):
        raise TypeError
    decoded = cast("dict[str, JSONValue]", value)
    validate_depth(decoded, maximum=maximum_json_depth)
    return decoded


def aware_utc(value: datetime) -> datetime:
    return _aware_utc(value, message="Access-token timestamps must be timezone-aware")


def numeric_date(value: JSONValue | None, *, allow_float: bool = False) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, (int, float) if allow_float else int):
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def optional_identifier(value: JSONValue | None) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) and is_strict_identifier(value) else None


def strict_identifier_value(value: str) -> str:
    identifier: object = value
    if (
        not isinstance(identifier, str)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
        or not is_strict_identifier(identifier)
    ):
        raise_value("Access-token identifiers must be non-empty normalized strings")
    return identifier


def strict_scope_value(value: str) -> str:
    scope: object = value
    if (
        not isinstance(scope, str)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
        or not is_scope_token(scope)
    ):
        raise_value("Access-token scope values must be OAuth scope tokens")
    return scope


def strict_key_id(value: str) -> str:
    key_id: object = value
    if (
        not isinstance(key_id, str)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
        or not is_strict_identifier(key_id)
    ):
        raise_config("Local key id must be a non-empty normalized string")
    return key_id
