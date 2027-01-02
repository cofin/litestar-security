"""Unit tests for the shared constant-work opaque token codec and base64url helpers."""

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass

import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._internal import encode_base64url
from litestar_security._tokens import (
    IssuedOpaqueToken,
    OpaqueTokenCodec,
    OpaqueTokenGenerationError,
    OpaqueTokenProof,
    decode_base64url_fixed,
    decode_base64url_unbounded,
)

_PEPPER = b"p" * 32
_DOMAIN = b"litestar-security:test-opaque:v1\x00"
_UNDERSCORE = "_"
_DOT = "."


class _StrSubclass(str):
    __slots__ = ()


def _fixed_entropy(id_fill: bytes, secret_fill: bytes) -> Callable[[int], bytes]:
    sequence = iter([id_fill, secret_fill])

    def draw(length: int) -> bytes:
        value = next(sequence)
        assert len(value) == length
        return value

    return draw


@dataclass(frozen=True, slots=True)
class _LayoutCase:
    name: str
    codec: OpaqueTokenCodec
    raw_id: bytes
    raw_secret: bytes
    expected_token_id: str
    expected_value: str
    expected_digest: bytes


def _build_layout_cases() -> list[_LayoutCase]:
    rt_id = bytes(range(16))
    rt_secret = bytes(range(32))
    rt_id_seg = encode_base64url(rt_id)
    rt_sec_seg = encode_base64url(rt_secret)
    rt_token_id = f"rt_{rt_id_seg}"
    rt_domain = b"litestar-security:refresh:v1\x00"
    rt_codec = OpaqueTokenCodec(
        prefix="rt",
        domain=rt_domain,
        pepper=_PEPPER,
        id_bytes=16,
        secret_bytes=32,
        id_separator=_UNDERSCORE,
        secret_separator=_DOT,
        include_prefix_in_id=True,
        digest_secret_as_bytes=True,
        entropy=_fixed_entropy(rt_id, rt_secret),
    )

    api_id = b"\xff" * 12
    api_secret = b"\xfe" * 32
    api_id_seg = encode_base64url(api_id)
    api_sec_seg = encode_base64url(api_secret)
    api_domain = b"litestar-security:api-key:v1\x00"
    api_codec = OpaqueTokenCodec(
        prefix="lsk",
        domain=api_domain,
        pepper=_PEPPER,
        id_bytes=12,
        secret_bytes=32,
        id_separator=_UNDERSCORE,
        secret_separator=_UNDERSCORE,
        include_prefix_in_id=False,
        digest_secret_as_bytes=False,
        entropy=_fixed_entropy(api_id, api_secret),
    )

    ws_id = bytes(range(10, 26))
    ws_secret = bytes(range(100, 132))
    ws_id_seg = encode_base64url(ws_id)
    ws_sec_seg = encode_base64url(ws_secret)
    ws_domain = b"litestar-security:wsct:v1\x00"
    ws_codec = OpaqueTokenCodec(
        prefix="wsct",
        domain=ws_domain,
        pepper=None,
        id_bytes=16,
        secret_bytes=32,
        id_separator=_DOT,
        secret_separator=_DOT,
        include_prefix_in_id=False,
        digest_secret_as_bytes=True,
        entropy=_fixed_entropy(ws_id, ws_secret),
    )

    return [
        _LayoutCase(
            name="refresh-token",
            codec=rt_codec,
            raw_id=rt_id,
            raw_secret=rt_secret,
            expected_token_id=rt_token_id,
            expected_value=f"rt_{rt_id_seg}.{rt_sec_seg}",
            expected_digest=hmac.digest(
                _PEPPER, rt_domain + rt_token_id.encode("ascii") + b"\x00" + rt_secret, "sha256"
            ),
        ),
        _LayoutCase(
            name="api-key-with-underscore-id",
            codec=api_codec,
            raw_id=api_id,
            raw_secret=api_secret,
            expected_token_id=api_id_seg,
            expected_value=f"lsk_{api_id_seg}_{api_sec_seg}",
            expected_digest=hmac.digest(
                _PEPPER, api_domain + api_id_seg.encode("ascii") + b"\x00" + api_sec_seg.encode("ascii"), "sha256"
            ),
        ),
        _LayoutCase(
            name="websocket-connect-sha256",
            codec=ws_codec,
            raw_id=ws_id,
            raw_secret=ws_secret,
            expected_token_id=ws_id_seg,
            expected_value=f"wsct.{ws_id_seg}.{ws_sec_seg}",
            expected_digest=hashlib.sha256(ws_domain + ws_id_seg.encode("ascii") + b"\x00" + ws_secret).digest(),
        ),
    ]


@pytest.mark.parametrize("case", _build_layout_cases(), ids=lambda case: case.name)
def test_issue_and_parse_round_trip_across_layouts(case: _LayoutCase) -> None:
    issued = case.codec.issue()
    parsed = case.codec.parse(issued.value)

    assert issued.token_id == case.expected_token_id
    assert issued.value == case.expected_value
    assert issued.digest == case.expected_digest
    assert parsed is not None
    assert parsed.token_id == case.expected_token_id
    assert parsed.digest == case.expected_digest


def test_api_key_layout_preserves_underscores_in_id_and_secret() -> None:
    raw_id = b"\xff" * 12
    raw_secret = b"\xff" * 32
    id_seg = encode_base64url(raw_id)
    assert "_" in id_seg
    codec = OpaqueTokenCodec(
        prefix="lsk",
        domain=b"litestar-security:api-key:v1\x00",
        pepper=_PEPPER,
        id_bytes=12,
        secret_bytes=32,
        id_separator=_UNDERSCORE,
        secret_separator=_UNDERSCORE,
        include_prefix_in_id=False,
        digest_secret_as_bytes=False,
        entropy=_fixed_entropy(raw_id, raw_secret),
    )

    issued = codec.issue()
    parsed = codec.parse(issued.value)

    assert parsed == OpaqueTokenProof(token_id=id_seg, digest=issued.digest)


@pytest.mark.parametrize(
    ("token", "pepper"),
    [
        (None, _PEPPER),
        (123, _PEPPER),
        (b"rt_AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", _PEPPER),
        (_StrSubclass("rt_" + "A" * 22 + "." + "A" * 43), _PEPPER),
        ("rt_" + "A" * 21 + "." + "A" * 43, _PEPPER),
        ("rt_" + "A" * 22 + "." + "A" * 44, _PEPPER),
        ("xx_" + "A" * 22 + "." + "A" * 43, _PEPPER),
        ("rt_" + "A" * 22 + "_" + "A" * 43, _PEPPER),
        ("rt_" + "A" * 21 + "B." + "A" * 43, _PEPPER),
        ("rt_" + "A" * 22 + "." + "A" * 42 + "B", _PEPPER),
        ("rt_" + "!" * 22 + "." + "A" * 43, _PEPPER),
        ("rt_" + "\u00e9" * 22 + "." + "A" * 43, _PEPPER),
        ("bad", None),
    ],
)
def test_parse_malformed_tokens_return_none_and_still_digest(
    monkeypatch: pytest.MonkeyPatch, token: object, pepper: bytes | None
) -> None:
    calls: list[bytes] = []
    real_hmac_digest = hmac.digest
    real_sha256 = hashlib.sha256

    def spy_hmac_digest(key: bytes, msg: bytes, digest: str) -> bytes:
        calls.append(msg)
        return real_hmac_digest(key, msg, digest)

    def spy_sha256(data: bytes = b"") -> object:
        calls.append(data)
        return real_sha256(data)

    monkeypatch.setattr(hmac, "digest", spy_hmac_digest)
    monkeypatch.setattr(hashlib, "sha256", spy_sha256)

    codec = OpaqueTokenCodec(prefix="rt", domain=_DOMAIN, pepper=pepper)
    result = codec.parse(token)

    assert result is None
    assert len(calls) == 1
    expected_payload_len = len(_DOMAIN) + len("rt_") + 22 + 1 + 32
    assert len(calls[0]) == expected_payload_len


def test_parse_malformed_token_runs_digest_with_equal_length_for_encoded_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []
    real_hmac_digest = hmac.digest

    def spy_hmac_digest(key: bytes, msg: bytes, digest: str) -> bytes:
        calls.append(len(msg))
        return real_hmac_digest(key, msg, digest)

    monkeypatch.setattr(hmac, "digest", spy_hmac_digest)
    codec = OpaqueTokenCodec(
        prefix="lsk",
        domain=_DOMAIN,
        pepper=_PEPPER,
        id_bytes=12,
        secret_bytes=32,
        id_separator=_UNDERSCORE,
        secret_separator=_UNDERSCORE,
        include_prefix_in_id=False,
        digest_secret_as_bytes=False,
        entropy=_fixed_entropy(b"a" * 12, b"b" * 32),
    )

    issued = codec.issue()
    assert codec.parse("not-a-valid-token") is None
    assert codec.parse(issued.value) is not None
    assert len(calls) == 3
    assert calls[0] == calls[1] == calls[2]


def _raising_entropy(_length: int) -> bytes:
    message = "secret-entropy-detail"
    raise RuntimeError(message)


def _short_entropy(_length: int) -> bytes:
    return b"short"


def _non_bytes_entropy(_length: int) -> object:
    return "not-bytes"


@pytest.mark.parametrize(
    "entropy", [_raising_entropy, _short_entropy, _non_bytes_entropy], ids=["raises", "short-bytes", "non-bytes"]
)
def test_issue_entropy_failure_raises_opaque_token_generation_error(entropy: Callable[[int], object]) -> None:
    codec = OpaqueTokenCodec(prefix="rt", domain=_DOMAIN, pepper=_PEPPER, entropy=entropy)  # type: ignore[arg-type]

    with pytest.raises(OpaqueTokenGenerationError, match="Opaque token generation unavailable") as exc_info:
        codec.issue()

    assert "secret-entropy-detail" not in str(exc_info.value)


def test_issued_and_proof_repr_redact_secret_and_digest() -> None:
    codec = OpaqueTokenCodec(
        prefix="rt", domain=_DOMAIN, pepper=_PEPPER, entropy=_fixed_entropy(b"\x01" * 16, b"\x02" * 32)
    )
    issued = codec.issue()
    proof = codec.parse(issued.value)

    assert proof is not None
    assert repr(issued) == f"IssuedOpaqueToken(token_id={issued.token_id!r}, value='<redacted>')"
    assert str(issued) == repr(issued)
    assert issued.value not in repr(issued)
    assert issued.digest.hex() not in repr(issued)
    assert issued.digest.hex() not in repr(proof)
    assert issued.value not in repr(proof)
    assert _PEPPER.hex() not in repr(codec)


@pytest.mark.parametrize(
    ("value", "expected_bytes", "expected"),
    [
        (encode_base64url(bytes(range(12))), 12, bytes(range(12))),
        (encode_base64url(bytes(range(16))), 16, bytes(range(16))),
        (encode_base64url(bytes(range(32))), 32, bytes(range(32))),
        ("A" * 21 + "B", 16, None),
        ("A" * 42 + "B", 32, None),
        ("A" * 15, 12, None),
        ("A" * 17, 12, None),
        ("!" * 16, 12, None),
        (_StrSubclass("A" * 16), 12, None),
        (b"A" * 16, 12, None),
    ],
)
def test_decode_base64url_fixed(value: object, expected_bytes: int, expected: bytes | None) -> None:
    assert decode_base64url_fixed(value, expected_bytes=expected_bytes) == expected


@pytest.mark.parametrize("expected_bytes", [0, -1, True])
def test_decode_base64url_fixed_rejects_invalid_expected_bytes(expected_bytes: int) -> None:
    with pytest.raises(ValueError, match="expected_bytes"):
        decode_base64url_fixed("AAAA", expected_bytes=expected_bytes)


@pytest.mark.parametrize(
    ("value", "expected"), [("AQID", b"\x01\x02\x03"), (encode_base64url(b"\xff\xfe\xfd\xfc"), b"\xff\xfe\xfd\xfc")]
)
def test_decode_base64url_unbounded_accepts_canonical(value: str, expected: bytes) -> None:
    assert decode_base64url_unbounded(value) == expected


@pytest.mark.parametrize("value", ["", "A", "A" * 21 + "B", "AA==", "AA+/", _StrSubclass("AQID"), b"AQID", None])
def test_decode_base64url_unbounded_rejects_invalid(value: object) -> None:
    with pytest.raises(ValueError, match="Invalid base64url segment"):
        decode_base64url_unbounded(value)


@pytest.mark.parametrize(
    "overrides", [{"token_id": ""}, {"token_id": _StrSubclass("id")}, {"digest": b"short"}, {"digest": "not-bytes"}]
)
def test_opaque_token_proof_rejects_invalid_fields(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {"token_id": "tok-1", "digest": b"d" * 32}
    values.update(overrides)

    with pytest.raises(ValueError, match="Opaque token proof"):
        OpaqueTokenProof(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [{"token_id": ""}, {"value": ""}, {"value": _StrSubclass("tok")}, {"digest": b"short"}, {"digest": "not-bytes"}],
)
def test_issued_opaque_token_rejects_invalid_fields(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {"token_id": "tok-1", "value": "tok.secret", "digest": b"d" * 32}
    values.update(overrides)

    with pytest.raises(ValueError, match="Issued opaque token"):
        IssuedOpaqueToken(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"prefix": ""},
        {"prefix": "bad_prefix"},
        {"prefix": "bad.prefix"},
        {"prefix": "has space"},
        {"prefix": "non\u00e9ascii"},
        {"domain": b""},
        {"domain": "not-bytes"},
        {"pepper": b"short"},
        {"pepper": "not-bytes"},
        {"id_bytes": 7},
        {"id_bytes": 33},
        {"id_bytes": True},
        {"secret_bytes": 15},
        {"secret_bytes": 65},
        {"secret_bytes": False},
        {"id_separator": ""},
        {"id_separator": "__"},
        {"id_separator": "\u00e9"},
        {"secret_separator": ""},
        {"secret_separator": ".."},
        {"secret_separator": "\u00e9"},
        {"include_prefix_in_id": 1},
        {"digest_secret_as_bytes": 0},
        {"entropy": None},
    ],
)
def test_codec_rejects_invalid_configuration(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {"prefix": "rt", "domain": _DOMAIN, "pepper": _PEPPER}
    values.update(overrides)

    with pytest.raises(ImproperlyConfiguredException):
        OpaqueTokenCodec(**values)  # type: ignore[arg-type]
