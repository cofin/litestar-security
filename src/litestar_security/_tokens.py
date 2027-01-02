"""Shared constant-work opaque token codec and canonical base64url helpers."""

import hashlib
import hmac
from base64 import urlsafe_b64decode
from binascii import Error as BinasciiError
from collections.abc import Callable
from dataclasses import dataclass, field
from secrets import token_bytes

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._internal import encode_base64url, exact_bool, exact_bytes, exact_int, exact_str

__all__ = (
    "IssuedOpaqueToken",
    "OpaqueTokenCodec",
    "OpaqueTokenGenerationError",
    "OpaqueTokenProof",
    "decode_base64url_fixed",
    "decode_base64url_unbounded",
)

_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_DIGEST_BYTES = 32
_MINIMUM_PEPPER_BYTES = 32
_MINIMUM_ID_BYTES = 8
_MAXIMUM_ID_BYTES = 32
_MINIMUM_SECRET_BYTES = 16
_MAXIMUM_SECRET_BYTES = 64
_ASCII_PRINTABLE_MIN = 33
_ASCII_PRINTABLE_MAX = 126
_DEFAULT_ID_SEP = "_"
_DEFAULT_SECOND_SEP = "."


class OpaqueTokenGenerationError(RuntimeError):
    """Indicate that a configured entropy source failed closed."""

    def __init__(self) -> None:
        """Initialize a stable error without exposing entropy-source detail."""
        super().__init__("Opaque token generation unavailable")


def decode_base64url_fixed(value: object, *, expected_bytes: int) -> bytes | None:
    """Decode one canonical unpadded base64url segment of exact byte length.

    Args:
        value: The candidate encoded segment of any runtime type.
        expected_bytes: The exact number of decoded bytes required.

    Returns:
        The decoded bytes when canonical and exact-length, or ``None``.
    """
    if not exact_int(expected_bytes) or expected_bytes <= 0:
        message = "expected_bytes must be a positive integer"
        raise ValueError(message)
    expected_chars = (expected_bytes * 4 + 2) // 3
    if (
        not exact_str(value)
        or len(value) != expected_chars
        or any(character not in _BASE64URL_ALPHABET for character in value)
    ):
        return None
    encoded = value.encode("ascii")
    try:
        decoded = urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
    except (BinasciiError, ValueError):
        return None
    return decoded if len(decoded) == expected_bytes and encode_base64url(decoded) == value else None


def decode_base64url_unbounded(value: object) -> bytes:
    """Decode one non-empty canonical unpadded base64url segment.

    Args:
        value: The candidate encoded segment of any runtime type.

    Returns:
        The decoded bytes.

    Raises:
        ValueError: If ``value`` is empty, malformed, or non-canonical.
    """
    if not exact_str(value) or not value or any(character not in _BASE64URL_ALPHABET for character in value):
        message = "Invalid base64url segment"
        raise ValueError(message)
    encoded = value.encode("ascii")
    try:
        decoded = urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
    except (BinasciiError, ValueError):
        message = "Invalid base64url segment"
        raise ValueError(message) from None
    if encode_base64url(decoded) != value:
        message = "Invalid base64url segment"
        raise ValueError(message)
    return decoded


@dataclass(frozen=True, slots=True)
class OpaqueTokenProof:
    """Storage-safe public lookup identifier and digest for an opaque token."""

    token_id: str
    digest: bytes = field(repr=False, metadata={"sensitive": True})

    def __post_init__(self) -> None:
        """Validate non-empty identifier text and a 32-byte digest."""
        if (
            not exact_str(self.token_id)
            or not self.token_id
            or not exact_bytes(self.digest)
            or len(self.digest) != _DIGEST_BYTES
        ):
            message = "Opaque token proof is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True, repr=False)
class IssuedOpaqueToken:
    """Reveal-once opaque token paired with its public lookup ID and digest."""

    token_id: str
    value: str = field(repr=False, metadata={"sensitive": True})
    digest: bytes = field(repr=False, metadata={"sensitive": True})

    def __post_init__(self) -> None:
        """Validate non-empty identifier, token text, and a 32-byte digest."""
        if (
            not exact_str(self.token_id)
            or not self.token_id
            or not exact_str(self.value)
            or not self.value
            or not exact_bytes(self.digest)
            or len(self.digest) != _DIGEST_BYTES
        ):
            message = "Issued opaque token is invalid"
            raise ValueError(message)

    def __repr__(self) -> str:
        """Return a stable representation that redacts raw token and digest."""
        return f"IssuedOpaqueToken(token_id={self.token_id!r}, value='<redacted>')"

    __str__ = __repr__


@dataclass(frozen=True, slots=True)
class OpaqueTokenCodec:
    """Issue and parse opaque tokens with constant-work digest computation.

    Args:
        prefix: Printable ASCII namespace prefix excluding configured separators.
        domain: Non-empty domain-separation bytes prepended to the digest input.
        pepper: Optional HMAC key of at least 32 bytes; uses SHA-256 when ``None``.
        id_bytes: Entropy byte count for the public lookup segment (8 to 32).
        secret_bytes: Entropy byte count for the secret segment (16 to 64).
        id_separator: Single ASCII character separating ``prefix`` and lookup ID.
        secret_separator: Single ASCII character separating lookup ID and secret.
        include_prefix_in_id: Whether ``token_id`` includes ``prefix`` and
            ``id_separator``.
        digest_secret_as_bytes: Whether the digest binds raw secret bytes rather
            than the ASCII base64url-encoded secret segment.
        entropy: Source of cryptographic random bytes. Any exception, non-bytes
            return value, or wrong byte length fails closed as
            :class:`OpaqueTokenGenerationError`.
    """

    prefix: str
    domain: bytes
    pepper: bytes | None = field(default=None, repr=False, metadata={"sensitive": True})
    id_bytes: int = 16
    secret_bytes: int = 32
    id_separator: str = _DEFAULT_ID_SEP
    secret_separator: str = _DEFAULT_SECOND_SEP
    include_prefix_in_id: bool = True
    digest_secret_as_bytes: bool = True
    entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate prefix, separators, domain, pepper, lengths, flags, and entropy."""
        valid_separators = (
            exact_str(self.id_separator)
            and len(self.id_separator) == 1
            and self.id_separator.isascii()
            and exact_str(self.secret_separator)
            and len(self.secret_separator) == 1
            and self.secret_separator.isascii()
        )
        valid_prefix = (
            valid_separators
            and exact_str(self.prefix)
            and bool(self.prefix)
            and all(_ASCII_PRINTABLE_MIN <= ord(char) <= _ASCII_PRINTABLE_MAX for char in self.prefix)
            and self.id_separator not in self.prefix
            and self.secret_separator not in self.prefix
        )
        valid_pepper = self.pepper is None or (exact_bytes(self.pepper) and len(self.pepper) >= _MINIMUM_PEPPER_BYTES)
        if (
            not valid_prefix
            or not exact_bytes(self.domain)
            or not self.domain
            or not valid_pepper
            or not exact_int(self.id_bytes)
            or not _MINIMUM_ID_BYTES <= self.id_bytes <= _MAXIMUM_ID_BYTES
            or not exact_int(self.secret_bytes)
            or not _MINIMUM_SECRET_BYTES <= self.secret_bytes <= _MAXIMUM_SECRET_BYTES
            or not exact_bool(self.include_prefix_in_id)
            or not exact_bool(self.digest_secret_as_bytes)
            or not callable(self.entropy)
        ):
            raise ImproperlyConfiguredException(detail="Opaque token codec configuration is invalid")

    def issue(self) -> IssuedOpaqueToken:
        """Create one reveal-once opaque token paired with its storage-safe digest.

        Returns:
            The issued token containing lookup ID, raw value, and digest.

        Raises:
            OpaqueTokenGenerationError: If the entropy source fails closed.
        """
        raw_id = self._draw(self.id_bytes)
        raw_secret = self._draw(self.secret_bytes)
        id_seg = encode_base64url(raw_id)
        sec_seg = encode_base64url(raw_secret)
        token_id = f"{self.prefix}{self.id_separator}{id_seg}" if self.include_prefix_in_id else id_seg
        value = f"{self.prefix}{self.id_separator}{id_seg}{self.secret_separator}{sec_seg}"
        secret_material = raw_secret if self.digest_secret_as_bytes else sec_seg.encode("ascii")
        digest = self._digest(token_id, secret_material)
        return IssuedOpaqueToken(token_id=token_id, value=value, digest=digest)

    def parse(self, token: object) -> OpaqueTokenProof | None:
        """Parse one opaque token after executing one constant-work digest.

        Always computes a single digest over an equal-length payload (using
        zero-filled dummy lookup and secret bytes when parsing fails) before
        returning the proof or ``None``. Fixed segment offsets allow
        ``id_separator`` and ``secret_separator`` to collide with base64url
        characters inside the encoded segments.

        Args:
            token: The presented token value of any runtime type.

        Returns:
            A storage-safe proof when canonical, or ``None`` otherwise.
        """
        prefix_with_sep = f"{self.prefix}{self.id_separator}"
        prefix_len = len(prefix_with_sep)
        id_chars = (self.id_bytes * 4 + 2) // 3
        sec_chars = (self.secret_bytes * 4 + 2) // 3
        sep_offset = prefix_len + id_chars
        expected_len = sep_offset + 1 + sec_chars

        dummy_id_seg = encode_base64url(bytes(self.id_bytes))
        digest_token_id = f"{prefix_with_sep}{dummy_id_seg}" if self.include_prefix_in_id else dummy_id_seg
        dummy_secret = bytes(self.secret_bytes)
        digest_secret = dummy_secret if self.digest_secret_as_bytes else encode_base64url(dummy_secret).encode("ascii")
        valid = False

        if exact_str(token) and token.isascii() and len(token) == expected_len:
            prefix_ok = hmac.compare_digest(token[:prefix_len], prefix_with_sep)
            sep_ok = token[sep_offset] == self.secret_separator
            id_seg = token[prefix_len:sep_offset]
            sec_seg = token[sep_offset + 1 :]
            decoded_id = decode_base64url_fixed(id_seg, expected_bytes=self.id_bytes)
            decoded_secret = decode_base64url_fixed(sec_seg, expected_bytes=self.secret_bytes)
            if prefix_ok and sep_ok and decoded_id is not None and decoded_secret is not None:
                digest_token_id = f"{prefix_with_sep}{id_seg}" if self.include_prefix_in_id else id_seg
                digest_secret = decoded_secret if self.digest_secret_as_bytes else sec_seg.encode("ascii")
                valid = True

        digest = self._digest(digest_token_id, digest_secret)
        if not valid:
            return None
        return OpaqueTokenProof(token_id=digest_token_id, digest=digest)

    def _draw(self, length: int) -> bytes:
        try:
            value = self.entropy(length)
        except Exception:  # noqa: BLE001
            raise OpaqueTokenGenerationError from None
        if not exact_bytes(value) or len(value) != length:
            raise OpaqueTokenGenerationError
        return value

    def _digest(self, token_id: str, secret: bytes) -> bytes:
        payload = self.domain + token_id.encode("ascii") + b"\x00" + secret
        if self.pepper is None:
            return hashlib.sha256(payload).digest()
        return hmac.digest(self.pepper, payload, "sha256")
