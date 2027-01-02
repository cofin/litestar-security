from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import cast

import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security import _internal, _validation


class _IntSubclass(int):
    pass


class _StrSubclass(str):
    __slots__ = ()


class _BytesSubclass(bytes):
    pass


class _TimedeltaSubclass(timedelta):
    pass


def test_validation_reexports_match_by_identity() -> None:
    expected_shared = (
        "aware_utc",
        "exact_bool",
        "exact_bytes",
        "exact_int",
        "exact_str",
        "exact_type",
        "is_aware_datetime",
        "normalize_name",
        "raise_config",
        "strict_text",
        "strict_trimmed_text",
    )
    for name in expected_shared:
        assert getattr(_internal, name) is getattr(_validation, name)

    assert _internal.__all__ == (
        "CSRF_INTERNAL_EXCLUDE_KEY",
        "GENERATED_ROUTE_OPT_KEY",
        "RUNTIME_PLAN_OPT_KEY",
        "SAFE_HTTP_METHODS",
        "FrozenDict",
        "aware_utc",
        "encode_base64url",
        "exact_bool",
        "exact_bytes",
        "exact_int",
        "exact_str",
        "exact_type",
        "is_aware_datetime",
        "normalize_name",
        "raise_config",
        "resolve_handler_plan",
        "scope_state",
        "strict_text",
        "strict_trimmed_text",
    )
    assert _validation.ASCII_CONTROL_LIMIT == 32


@pytest.mark.parametrize(
    ("predicate", "value", "expected"),
    [
        (_validation.exact_str, "ok", True),
        (_validation.exact_str, _StrSubclass("ok"), False),
        (_validation.exact_str, b"ok", False),
        (_validation.exact_int, 7, True),
        (_validation.exact_int, True, False),
        (_validation.exact_int, False, False),
        (_validation.exact_int, _IntSubclass(7), False),
        (_validation.exact_bool, True, True),
        (_validation.exact_bool, False, True),
        (_validation.exact_bool, 1, False),
        (_validation.exact_bytes, b"ok", True),
        (_validation.exact_bytes, _BytesSubclass(b"ok"), False),
        (_validation.exact_bytes, bytearray(b"ok"), False),
        (_validation.strict_text, " ok ", True),
        (_validation.strict_text, "   ", False),
        (_validation.strict_text, _StrSubclass("ok"), False),
        (_validation.strict_trimmed_text, "ok", True),
        (_validation.strict_trimmed_text, "", False),
        (_validation.strict_trimmed_text, " ok", False),
        (_validation.strict_trimmed_text, "ok ", False),
        (_validation.strict_trimmed_text, "ok\x00", False),
        (_validation.strict_trimmed_text, "ok\x1f", False),
    ],
)
def test_exact_type_and_text_guards(predicate: Callable[[object], bool], value: object, *, expected: bool) -> None:
    assert predicate(value) is expected


def test_exact_type_and_strict_trimmed_text_allow_controls() -> None:
    assert _validation.exact_type(timedelta(seconds=1), timedelta) is True
    assert _validation.exact_type(_TimedeltaSubclass(seconds=1), timedelta) is False
    assert _validation.strict_trimmed_text("a\x00b", reject_controls=False) is True
    assert _validation.strict_trimmed_text("a\x00b", reject_controls=True) is False


def test_datetime_and_name_helpers() -> None:
    naive = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc).replace(tzinfo=None)
    offset = datetime(2027, 1, 1, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    assert _validation.is_aware_datetime(naive) is False
    assert _validation.is_aware_datetime(offset) is True
    assert _validation.aware_utc(offset) == datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(ValueError, match=r"^$"):
        _validation.aware_utc(naive)
    with pytest.raises(ValueError, match="bad ts"):
        _validation.aware_utc(naive, message="bad ts")
    with pytest.raises(ImproperlyConfiguredException, match="Timestamp must be timezone-aware"):
        _validation.aware_utc(naive, config_error=True)
    with pytest.raises(ImproperlyConfiguredException, match="custom ts"):
        _validation.aware_utc(naive, message="custom ts", config_error=True)

    assert _validation.normalize_name("  policy  ", "Policy") == "policy"
    with pytest.raises(TypeError):
        _validation.normalize_name(cast("str", 123), "Policy")
    with pytest.raises(ImproperlyConfiguredException, match="Policy must not be blank"):
        _validation.normalize_name("   ", "Policy")
    with pytest.raises(ImproperlyConfiguredException, match="boom"):
        _validation.raise_config("boom")


@pytest.mark.parametrize("value", [1, 5, 10])
def test_bounded_int_accepts_inclusive_range(value: int) -> None:
    assert _validation.bounded_int(value, minimum=1, maximum=10, message="out of range") == value


@pytest.mark.parametrize("value", [0, 11, -5, True, False, _IntSubclass(5), 5.0, "5", None])
@pytest.mark.parametrize(("config_error", "error_type"), [(True, ImproperlyConfiguredException), (False, ValueError)])
def test_bounded_int_rejects_invalid_values(value: object, *, config_error: bool, error_type: type[Exception]) -> None:
    with pytest.raises(error_type, match="limit invalid"):
        _validation.bounded_int(value, minimum=1, maximum=10, message="limit invalid", config_error=config_error)


@pytest.mark.parametrize(
    ("value", "maximum", "whole_seconds"),
    [
        (timedelta(microseconds=1), None, False),
        (timedelta(seconds=5), timedelta(seconds=10), False),
        (timedelta(seconds=10), timedelta(seconds=10), True),
        (timedelta(days=1), None, True),
    ],
)
def test_positive_timedelta_accepts_valid_durations(
    value: timedelta, maximum: timedelta | None, *, whole_seconds: bool
) -> None:
    assert (
        _validation.positive_timedelta(value, maximum=maximum, whole_seconds=whole_seconds, message="invalid duration")
        == value
    )


@pytest.mark.parametrize(
    ("value", "maximum", "whole_seconds"),
    [
        (timedelta(0), None, False),
        (timedelta(microseconds=-1), None, False),
        (_TimedeltaSubclass(seconds=1), None, False),
        (timedelta(seconds=11), timedelta(seconds=10), False),
        (timedelta(seconds=10, microseconds=1), timedelta(seconds=10), False),
        (timedelta(seconds=1, microseconds=1), None, True),
        (timedelta(milliseconds=500), None, True),
        (1, None, False),
        (None, None, False),
    ],
)
@pytest.mark.parametrize(("config_error", "error_type"), [(True, ImproperlyConfiguredException), (False, ValueError)])
def test_positive_timedelta_rejects_invalid_durations(
    value: object, maximum: timedelta | None, *, whole_seconds: bool, config_error: bool, error_type: type[Exception]
) -> None:
    with pytest.raises(error_type, match="duration invalid"):
        _validation.positive_timedelta(
            value, maximum=maximum, whole_seconds=whole_seconds, message="duration invalid", config_error=config_error
        )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("/auth/", "/auth"), ("/auth", "/auth"), ("/v1/auth", "/v1/auth"), ("/v1/auth/a.b", "/v1/auth/a.b")],
)
def test_normalize_route_prefix_accepts_valid_paths(raw: str, expected: str) -> None:
    assert _validation.normalize_route_prefix(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "/",
        "",
        "///",
        "auth",
        "//auth",
        "/auth/../x",
        "/auth/./x",
        "/auth/..",
        "/auth/.",
        "/auth\\x",
        "/auth/{id}",
        "/auth/x}",
        "/auth?x=1",
        "/auth#frag",
        "/auth\x00",
        "/auth\x1f",
        "/auth name",
        "/auth ",
        b"/auth",
        123,
        None,
        _StrSubclass("/auth"),
    ],
)
def test_normalize_route_prefix_rejects_invalid_paths(raw: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Auth prefix must be an absolute non-root path"):
        _validation.normalize_route_prefix(raw, label="Auth prefix")


@pytest.mark.parametrize(
    ("payload", "maximum_bytes", "maximum_depth", "expected"),
    [
        (b'{"a": 1, "b": {"c": [true, null, "x"]}}', 64, 4, {"a": 1, "b": {"c": [True, None, "x"]}}),
        ('{"a": "é"}', 11, 2, {"a": "é"}),
        (b"{}", 2, 1, {}),
        (b'{"a": 1}', 8, 2, {"a": 1}),
        (b'{"a": {}}', 9, 2, {"a": {}}),
    ],
)
def test_loads_bounded_json_object_accepts_valid_objects(
    payload: bytes | str, maximum_bytes: int, maximum_depth: int, expected: dict[str, object]
) -> None:
    result = _validation.loads_bounded_json_object(payload, maximum_bytes=maximum_bytes, maximum_depth=maximum_depth)
    assert result == expected


@pytest.mark.parametrize(
    ("payload", "maximum_bytes", "maximum_depth", "match"),
    [
        (b"{}", 0, 4, "byte limit"),
        (b"{}", -1, 4, "byte limit"),
        (b"{}", 16_777_217, 4, "byte limit"),
        (b"{}", True, 4, "byte limit"),
        (b"{}", _IntSubclass(10), 4, "byte limit"),
        (b"{}", 10, 0, "depth limit"),
        (b"{}", 10, -1, "depth limit"),
        (b"{}", 10, True, "depth limit"),
        (b"{}", 10, _IntSubclass(1), "depth limit"),
        (b'{"a": 1}', 7, 4, "maximum allowed size"),
        ('{"a": "é"}', 10, 4, "maximum allowed size"),
        ("a" * 11, 10, 4, "maximum allowed size"),
        (b"\xff\xfe", 16, 4, "valid UTF-8"),
        ('{"a":"\ud800"}', 16, 4, "valid UTF-8"),
        (b"{bad", 16, 4, "strict JSON"),
        (b'{"a":1,"a":2}', 32, 4, "duplicate keys"),
        ('{"a":{"b":1,"b":2}}', 32, 4, "duplicate keys"),
        (b'{"a":NaN}', 32, 4, "constant is not allowed"),
        (b'{"a":Infinity}', 32, 4, "constant is not allowed"),
        (b'{"a":-Infinity}', 32, 4, "constant is not allowed"),
        (b"[]", 32, 4, "JSON object payload"),
        (b'"text"', 32, 4, "JSON object payload"),
        (b"123", 32, 4, "JSON object payload"),
        (b"true", 32, 4, "JSON object payload"),
        (b"null", 32, 4, "JSON object payload"),
        (b'{"a": 1}', 32, 1, "nesting depth"),
        (b'{"a": {"b": 1}}', 32, 2, "nesting depth"),
        (b'{"a": [1]}', 32, 2, "nesting depth"),
        (bytearray(b"{}"), 32, 4, "exact bytes or str"),
        (_StrSubclass("{}"), 32, 4, "exact bytes or str"),
        (_BytesSubclass(b"{}"), 32, 4, "exact bytes or str"),
        (123, 32, 4, "exact bytes or str"),
        (b"[" * 2000 + b"]" * 2000, 10_000, 4, "strict JSON|JSON object payload"),
    ],
)
def test_loads_bounded_json_object_rejects_invalid_inputs(
    payload: object, maximum_bytes: int, maximum_depth: int, match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        _validation.loads_bounded_json_object(
            cast("bytes | str", payload), maximum_bytes=maximum_bytes, maximum_depth=maximum_depth
        )
