import subprocess
import sys
from typing import cast

import pytest
from cryptography.exceptions import InvalidTag
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._crypto import (
    AES_256_KEY_BYTES,
    AES_GCM_NONCE_BYTES,
    MINIMUM_MASTER_SECRET_BYTES,
    MINIMUM_PEPPER_BYTES,
    AESGCMSecretProtector,
    ProtectedSecret,
    SecretKey,
    SecretKeyRing,
    SecretProtector,
)
from litestar_security._internal import FrozenDict

_SECRET_V1 = b"test-token-placeholder-secret-v1"
_SECRET_V2 = b"test-token-placeholder-secret-v2"


class _StrSubclass(str):
    __slots__ = ()


class _BytesSubclass(bytes):
    __slots__ = ()


@pytest.mark.parametrize("version", ["v1", "key_2027-01", "a", "Z" * 32, "09_-Az"])
def test_secret_key_accepts_valid_versions_and_redacts_repr(version: str) -> None:
    key = SecretKey(key_version=version, key=_SECRET_V1)

    assert key.key_version == version
    assert key.key == _SECRET_V1
    assert repr(_SECRET_V1) not in repr(key)
    assert "test-token-placeholder" not in repr(key)


@pytest.mark.parametrize(
    ("version", "key"),
    [
        ("", _SECRET_V1),
        ("v" * 33, _SECRET_V1),
        ("v1 ", _SECRET_V1),
        (" v1", _SECRET_V1),
        ("v1:a", _SECRET_V1),
        ("v1/a", _SECRET_V1),
        ("é", _SECRET_V1),
        (_StrSubclass("v1"), _SECRET_V1),
        (123, _SECRET_V1),
        ("v1", b"a" * 31),
        ("v1", b"a" * 33),
        ("v1", bytearray(_SECRET_V1)),
        ("v1", _BytesSubclass(_SECRET_V1)),
        ("v1", "a" * 32),
    ],
)
def test_secret_key_rejects_invalid_inputs(version: object, key: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        SecretKey(key_version=version, key=key)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("ciphertext", "version"),
    [
        (b"", "v1"),
        (bytearray(b"abc"), "v1"),
        (_BytesSubclass(b"abc"), "v1"),
        ("abc", "v1"),
        (b"abc", ""),
        (b"abc", " v1"),
        (b"abc", "v1 "),
        (b"abc", "v1\n"),
        (b"abc", _StrSubclass("v1")),
        (b"abc", 1),
    ],
)
def test_protected_secret_rejects_invalid_inputs(ciphertext: object, version: object) -> None:
    with pytest.raises(ValueError, match="Protected secret requires ciphertext and a key version"):
        ProtectedSecret(ciphertext=ciphertext, key_version=version)  # type: ignore[arg-type]


def test_protected_secret_redacts_ciphertext_repr() -> None:
    protected = ProtectedSecret(ciphertext=b"opaque-ciphertext-bytes", key_version="v1")

    assert "opaque-ciphertext-bytes" not in repr(protected)
    assert "v1" in repr(protected)


def test_constants_match_contract() -> None:
    assert AES_256_KEY_BYTES == 32
    assert AES_GCM_NONCE_BYTES == 12
    assert MINIMUM_MASTER_SECRET_BYTES == 32
    assert MINIMUM_PEPPER_BYTES == 32


@pytest.mark.parametrize(
    ("secret", "version", "retained"),
    [
        (b"x" * 31, "v1", None),
        (bytearray(_SECRET_V1), "v1", None),
        (_BytesSubclass(_SECRET_V1), "v1", None),
        ("x" * 32, "v1", None),
        (_SECRET_V1, "", None),
        (_SECRET_V1, "v1:bad", None),
        (_SECRET_V1, "v" * 33, None),
        (_SECRET_V1, _StrSubclass("v1"), None),
        (_SECRET_V1, "v1", {"v1": _SECRET_V2}),
        (_SECRET_V1, "v2", {"bad:ver": _SECRET_V2}),
        (_SECRET_V1, "v2", {"v1": b"short"}),
        (_SECRET_V1, "v2", {"v1": bytearray(_SECRET_V2)}),
        (_SECRET_V1, "v2", {"v1": _BytesSubclass(_SECRET_V2)}),
        (_SECRET_V1, "v2", [_SECRET_V2]),
    ],
)
def test_secret_keyring_from_secret_rejects_invalid_inputs(secret: object, version: object, retained: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        SecretKeyRing.from_secret(secret, version=version, retained=retained)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("secrets", "active_version"),
    [
        ({}, None),
        ([], None),
        ({"v1": _SECRET_V1}, "v2"),
        ({"v1": _SECRET_V1}, _StrSubclass("v1")),
        ({"v1": _SECRET_V1}, 1),
        ({"v1": b"short"}, None),
        ({"v1": _SECRET_V1, "bad/ver": _SECRET_V2}, "v1"),
    ],
)
def test_secret_keyring_from_secrets_rejects_invalid_inputs(secrets: object, active_version: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        SecretKeyRing.from_secrets(secrets, active_version=active_version)  # type: ignore[arg-type]


def test_secret_keyring_from_secrets_and_immutability() -> None:
    source = {"v2": _SECRET_V2, "v1": _SECRET_V1}
    ring_default = SecretKeyRing.from_secrets(source)
    source["v3"] = b"z" * 32

    assert ring_default.active_version == "v2"
    assert ring_default.versions == ("v2", "v1")
    assert isinstance(ring_default.retained, FrozenDict)
    assert "v3" not in ring_default.retained
    assert "test-token-placeholder" not in repr(ring_default)

    ring_explicit = SecretKeyRing.from_secrets({"v1": _SECRET_V1, "v2": _SECRET_V2}, active_version="v2")
    assert ring_explicit.active_version == "v2"
    assert ring_explicit.versions == ("v2", "v1")

    with pytest.raises(TypeError):
        ring_explicit.retained["v9"] = _SECRET_V1  # type: ignore[index]


def test_secret_keyring_domain_separation_and_determinism() -> None:
    ring = SecretKeyRing.from_secret(_SECRET_V2, version="v2", retained={"v1": _SECRET_V1})

    purpose_tokens = ring.derive_key("purpose-tokens")
    refresh_tokens = ring.derive_key("refresh-tokens")
    totp_v1 = ring.derive_key("totp", version="v1")
    totp_v2 = ring.derive_key("totp", version="v2")

    assert purpose_tokens != refresh_tokens
    assert totp_v1 != totp_v2
    assert ring.derive_key("totp", version="v2") == totp_v2
    assert ring.pepper("totp") == totp_v2
    assert ring.pepper("totp", version="v1") == totp_v1
    assert len(ring.derive_key("short", length=16)) == 16
    assert len(ring.derive_key("long", length=64)) == 64

    ring_v1_only = SecretKeyRing.from_secret(_SECRET_V1, version="v1")
    assert ring_v1_only.derive_key("totp") == totp_v1
    assert ring.key_versions("totp") == (SecretKey("v2", totp_v2), SecretKey("v1", totp_v1))


@pytest.mark.parametrize(
    ("purpose", "version", "length"),
    [
        ("", None, 32),
        (" totp", None, 32),
        ("totp ", None, 32),
        ("totp:v1", None, 32),
        ("totp\x00", None, 32),
        ("totp\n", None, 32),
        ("café", None, 32),
        (_StrSubclass("totp"), None, 32),
        ("totp", None, 15),
        ("totp", None, 65),
        ("totp", None, True),
        ("totp", None, "32"),
        ("totp", "unknown", 32),
        ("totp", _StrSubclass("v1"), 32),
        ("totp", 123, 32),
    ],
)
def test_secret_keyring_derive_key_rejects_invalid_inputs(purpose: object, version: object, length: object) -> None:
    ring = SecretKeyRing.from_secret(_SECRET_V1, version="v1")

    with pytest.raises(ValueError, match=r"purpose|length|Key version|Unknown key version"):
        ring.derive_key(purpose, version=version, length=length)  # type: ignore[arg-type]


def test_aead_protector_rejects_invalid_constructor_args() -> None:
    key_v1 = SecretKey("v1", _SECRET_V1)
    dup_v1 = SecretKey("v1", _SECRET_V2)

    class _SecretKeySubclass(SecretKey):
        pass

    with pytest.raises(ImproperlyConfiguredException):
        AESGCMSecretProtector(active_key=_SecretKeySubclass("v1", _SECRET_V1))

    with pytest.raises(ImproperlyConfiguredException):
        AESGCMSecretProtector(active_key=key_v1, retained_keys=(dup_v1,))

    with pytest.raises(ImproperlyConfiguredException):
        AESGCMSecretProtector(active_key=key_v1, entropy="not-callable")  # type: ignore[arg-type]

    protector = AESGCMSecretProtector(active_key=key_v1)
    assert "test-token-placeholder" not in repr(protector)
    assert isinstance(protector, SecretProtector)


async def test_aead_versioned_rotation_and_error_handling() -> None:
    ring_v1 = SecretKeyRing.from_secret(_SECRET_V1, version="v1")
    ring_v2 = SecretKeyRing.from_secret(_SECRET_V2, version="v2", retained={"v1": _SECRET_V1})

    protector_v1 = ring_v1.aead("totp")
    protector_v2 = ring_v2.aead("totp")
    other_purpose = ring_v2.aead("oauth-tx")

    assert isinstance(protector_v1, SecretProtector)
    assert isinstance(other_purpose, SecretProtector)
    assert protector_v1.active_key_version == "v1"
    assert protector_v2.active_key_version == "v2"

    aad = b"account:1:totp"
    plaintext = b"test-token-placeholder-otp"

    protected_v1 = await protector_v1.protect(plaintext, associated_data=aad)
    assert protected_v1.key_version == "v1"
    assert await protector_v2.unprotect(protected_v1, associated_data=aad) == plaintext

    protected_v2 = await protector_v2.protect(plaintext, associated_data=aad)
    assert protected_v2.key_version == "v2"
    assert await protector_v2.unprotect(protected_v2, associated_data=aad) == plaintext

    with pytest.raises(InvalidTag):
        await protector_v2.unprotect(protected_v1, associated_data=b"wrong-aad")

    with pytest.raises(InvalidTag):
        await other_purpose.unprotect(protected_v2, associated_data=aad)

    with pytest.raises(ValueError, match="Secret protector envelope is invalid"):
        await protector_v1.unprotect(protected_v2, associated_data=aad)

    with pytest.raises(ValueError, match="Secret protector envelope is invalid"):
        await protector_v2.unprotect(
            ProtectedSecret(ciphertext=b"x" * AES_GCM_NONCE_BYTES, key_version="v2"), associated_data=aad
        )

    with pytest.raises(ValueError, match="Associated data must be exact bytes"):
        await protector_v2.unprotect(protected_v2, associated_data=bytearray(aad))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("secret", "associated_data", "nonce"),
    [
        (bytearray(b"secret"), b"aad", b"n" * AES_GCM_NONCE_BYTES),
        (_BytesSubclass(b"secret"), b"aad", b"n" * AES_GCM_NONCE_BYTES),
        (b"secret", bytearray(b"aad"), b"n" * AES_GCM_NONCE_BYTES),
        (b"secret", _BytesSubclass(b"aad"), b"n" * AES_GCM_NONCE_BYTES),
        (b"secret", b"aad", b"short"),
        (b"secret", b"aad", b"n" * (AES_GCM_NONCE_BYTES + 1)),
        (b"secret", b"aad", bytearray(b"n" * AES_GCM_NONCE_BYTES)),
        (b"secret", b"aad", _BytesSubclass(b"n" * AES_GCM_NONCE_BYTES)),
    ],
)
async def test_aead_protect_rejects_invalid_inputs_and_entropy(
    secret: object, associated_data: object, nonce: object
) -> None:
    protector = AESGCMSecretProtector(
        active_key=SecretKey("v1", _SECRET_V1), entropy=lambda _size: cast("bytes", nonce)
    )

    with pytest.raises(ValueError, match=r"exact bytes|12-byte nonce"):
        await protector.protect(secret, associated_data=associated_data)  # type: ignore[arg-type]


@pytest.mark.parametrize("operation", ["derive_key", "protect", "unprotect"])
def test_crypto_imports_cryptography_lazily(operation: str) -> None:
    script = f"""
import asyncio
import sys
from litestar_security._crypto import AESGCMSecretProtector, ProtectedSecret, SecretKey, SecretKeyRing

assert not any(name == "cryptography" or name.startswith("cryptography.") for name in sys.modules)

ring = SecretKeyRing.from_secret(b"test-token-placeholder-secret-v1")
protector = AESGCMSecretProtector(active_key=SecretKey("v1", b"test-token-placeholder-secret-v1"))
assert not any(name == "cryptography" or name.startswith("cryptography.") for name in sys.modules)

if {operation!r} == "derive_key":
    ring.derive_key("totp")
elif {operation!r} == "protect":
    asyncio.run(protector.protect(b"payload", associated_data=b"aad"))
elif {operation!r} == "unprotect":
    envelope = ProtectedSecret(ciphertext=b"x" * 28, key_version="v1")
    try:
        asyncio.run(protector.unprotect(envelope, associated_data=b"aad"))
    except Exception as exc:
        assert type(exc).__name__ == "InvalidTag"

assert any(name == "cryptography" or name.startswith("cryptography.") for name in sys.modules)
"""
    result = subprocess.run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603

    assert result.returncode == 0, result.stderr
