"""HKDF-SHA256 domain-separated key derivation and shared AES-256-GCM protection."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from secrets import token_bytes
from typing import Protocol, cast, runtime_checkable

from litestar_security._internal import FrozenDict, exact_bytes, exact_int, exact_str, raise_config, strict_trimmed_text
from litestar_security._typing import Self

__all__ = (
    "AES_256_KEY_BYTES",
    "AES_GCM_NONCE_BYTES",
    "MINIMUM_MASTER_SECRET_BYTES",
    "MINIMUM_PEPPER_BYTES",
    "AESGCMSecretProtector",
    "ProtectedSecret",
    "SecretKey",
    "SecretKeyRing",
    "SecretProtector",
)

AES_256_KEY_BYTES = 32
AES_GCM_NONCE_BYTES = 12
MINIMUM_MASTER_SECRET_BYTES = 32
MINIMUM_PEPPER_BYTES = 32
_HKDF_SALT = b"litestar-security/hkdf/v1"
_MAX_KEY_VERSION_LENGTH = 32
_MIN_DERIVED_KEY_BYTES = 16
_MAX_DERIVED_KEY_BYTES = 64


def _empty_secrets() -> FrozenDict[str, bytes]:
    return FrozenDict()


def _valid_key_version(value: object) -> bool:
    return (
        exact_str(value)
        and 1 <= len(value) <= _MAX_KEY_VERSION_LENGTH
        and all(character.isascii() and (character.isalnum() or character in "_-") for character in value)
    )


def _valid_purpose(value: object) -> bool:
    return strict_trimmed_text(value) and value.isascii() and "\x00" not in value and ":" not in value


def _valid_master_secret(value: object) -> bool:
    return exact_bytes(value) and len(value) >= MINIMUM_MASTER_SECRET_BYTES


@dataclass(frozen=True, slots=True)
class SecretKey:
    """One AES-256-GCM secret key selected by a non-secret version."""

    key_version: str
    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        """Require a valid version identifier and exact 32-byte key material."""
        if not _valid_key_version(self.key_version) or not exact_bytes(self.key) or len(self.key) != AES_256_KEY_BYTES:
            raise_config("Secret key requires a valid version and 32-byte key")


@dataclass(frozen=True, slots=True)
class ProtectedSecret:
    """Opaque application-protected secret envelope."""

    ciphertext: bytes = field(repr=False)
    key_version: str

    def __post_init__(self) -> None:
        """Require non-empty exact ciphertext bytes and a trimmed key version."""
        if not exact_bytes(self.ciphertext) or not self.ciphertext or not strict_trimmed_text(self.key_version):
            msg = "Protected secret requires ciphertext and a key version"
            raise ValueError(msg)


@runtime_checkable
class SecretProtector(Protocol):
    """Protect secrets with application-owned versioned key material."""

    @property
    def active_key_version(self) -> str:
        """Return the stable version used by the next protection operation."""
        ...  # pragma: no cover

    async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedSecret:
        """Protect a secret under exact associated data.

        Args:
            secret: The plaintext secret to protect.
            associated_data: Exact unencrypted context binding.

        Returns:
            An opaque ciphertext envelope carrying the selected key version.
        """
        ...  # pragma: no cover

    async def unprotect(self, protected: ProtectedSecret, *, associated_data: bytes) -> bytes:
        """Recover a secret only under its original associated data.

        Args:
            protected: The stored opaque envelope.
            associated_data: Exact unencrypted context binding.

        Returns:
            The recovered plaintext bytes.
        """
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class AESGCMSecretProtector:
    """Protect secrets with AES-256-GCM under application-owned versioned keys."""

    active_key: SecretKey = field(repr=False)
    retained_keys: tuple[SecretKey, ...] = field(default=(), repr=False)
    entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    _keys: FrozenDict[str, SecretKey] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Compile a unique versioned key map and validate the entropy source."""
        keys = (self.active_key, *self.retained_keys)
        if (
            any(key.__class__ is not SecretKey for key in keys)
            or len({key.key_version for key in keys}) != len(keys)
            or not callable(self.entropy)
        ):
            raise_config("Secret protector requires unique SecretKey instances and callable entropy")
        object.__setattr__(self, "_keys", FrozenDict({key.key_version: key for key in keys}))

    @property
    def active_key_version(self) -> str:
        """Return the version used by the next protection operation."""
        return self.active_key.key_version

    async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedSecret:
        """Encrypt one secret under exact associated data.

        Args:
            secret: Plaintext secret bytes.
            associated_data: Exact unencrypted context binding.

        Returns:
            A versioned, nonce-prefixed ciphertext envelope.

        Raises:
            ValueError: If inputs or the generated 12-byte nonce are invalid.
        """
        if not exact_bytes(secret) or not exact_bytes(associated_data):
            msg = "Secret and associated_data must be exact bytes"
            raise ValueError(msg)
        nonce = self.entropy(AES_GCM_NONCE_BYTES)
        if not exact_bytes(nonce) or len(nonce) != AES_GCM_NONCE_BYTES:
            msg = "Secret protector entropy must return a 12-byte nonce"
            raise ValueError(msg)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

        ciphertext = nonce + AESGCM(self.active_key.key).encrypt(nonce, secret, associated_data)
        return ProtectedSecret(ciphertext=ciphertext, key_version=self.active_key.key_version)

    async def unprotect(self, protected: ProtectedSecret, *, associated_data: bytes) -> bytes:
        """Decrypt one envelope only under its original associated data.

        Args:
            protected: Versioned ciphertext envelope.
            associated_data: Exact unencrypted context binding.

        Returns:
            The authenticated plaintext bytes.

        Raises:
            ValueError: If associated data, key version, or envelope length is invalid.
            cryptography.exceptions.InvalidTag: If authentication fails.
        """
        if not exact_bytes(associated_data):
            msg = "Associated data must be exact bytes"
            raise ValueError(msg)
        key = self._keys.get(protected.key_version)
        if key is None or len(protected.ciphertext) <= AES_GCM_NONCE_BYTES:
            msg = "Secret protector envelope is invalid"
            raise ValueError(msg)
        nonce = protected.ciphertext[:AES_GCM_NONCE_BYTES]
        ciphertext = protected.ciphertext[AES_GCM_NONCE_BYTES:]
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415

        return AESGCM(key.key).decrypt(nonce, ciphertext, associated_data)


@dataclass(frozen=True, slots=True)
class SecretKeyRing:
    """Versioned master secrets deriving domain-separated keys via HKDF-SHA256."""

    active_version: str
    active_secret: bytes = field(repr=False)
    retained: Mapping[str, bytes] = field(default_factory=_empty_secrets, repr=False)

    def __post_init__(self) -> None:
        """Validate version identifiers, master secret sizes, and freeze retained entries."""
        if not _valid_key_version(self.active_version):
            raise_config("Secret key ring active_version must be 1-32 ASCII alphanumeric, '_', or '-' characters")
        if not _valid_master_secret(self.active_secret):
            raise_config("Secret key ring active_secret must be at least 32 exact bytes")
        if not isinstance(cast("object", self.retained), Mapping):
            raise_config("Secret key ring retained secrets must be a mapping")
        frozen_retained: dict[str, bytes] = {}
        for version, secret in self.retained.items():
            if not _valid_key_version(version) or version == self.active_version:
                raise_config("Retained key versions must be valid and distinct from active_version")
            if not _valid_master_secret(secret):
                raise_config("Retained master secrets must be at least 32 exact bytes")
            frozen_retained[version] = secret
        object.__setattr__(self, "retained", FrozenDict(frozen_retained))

    @classmethod
    def from_secret(cls, secret: bytes, *, version: str = "v1", retained: Mapping[str, bytes] | None = None) -> Self:
        """Build a key ring from one active master secret and optional retained secrets.

        Args:
            secret: Active master secret of at least 32 exact bytes.
            version: Stable version identifier for the active secret.
            retained: Optional mapping of retired version identifiers to master secrets.

        Returns:
            A validated, immutable key ring.
        """
        return cls(
            active_version=version, active_secret=secret, retained=_empty_secrets() if retained is None else retained
        )

    @classmethod
    def from_secrets(cls, secrets: Mapping[str, bytes], *, active_version: str | None = None) -> Self:
        """Build a key ring from a non-empty mapping of versioned master secrets.

        Args:
            secrets: Non-empty mapping of version identifiers to master secrets.
            active_version: Version to mark active; defaults to the first key in ``secrets``.

        Returns:
            A validated, immutable key ring.

        Raises:
            ImproperlyConfiguredException: If ``secrets`` is invalid or empty, or ``active_version`` is missing.
        """
        if not isinstance(cast("object", secrets), Mapping) or not secrets:
            raise_config("Secret key ring requires a non-empty mapping of secrets")
        selected = next(iter(secrets)) if active_version is None else active_version
        if not exact_str(selected) or selected not in secrets:
            raise_config("Secret key ring active_version must exist in secrets")
        retained = {version: secret for version, secret in secrets.items() if version != selected}
        return cls(active_version=selected, active_secret=secrets[selected], retained=retained)

    @property
    def versions(self) -> tuple[str, ...]:
        """Return the active version followed by all retained versions."""
        return (self.active_version, *self.retained.keys())

    def derive_key(self, purpose: str, *, version: str | None = None, length: int = 32) -> bytes:
        """Derive a domain-separated key for one purpose and secret version via HKDF-SHA256.

        Args:
            purpose: ASCII trimmed domain label without NUL or colon characters.
            version: Secret version to derive from; defaults to ``active_version``.
            length: Derived key length in bytes, from 16 to 64 inclusive.

        Returns:
            Deterministic derived key bytes.

        Raises:
            ValueError: If ``purpose``, ``length``, or ``version`` is invalid.
        """
        if not _valid_purpose(purpose):
            msg = "Key derivation purpose must be trimmed ASCII without NUL or ':'"
            raise ValueError(msg)
        if not exact_int(length) or not (_MIN_DERIVED_KEY_BYTES <= length <= _MAX_DERIVED_KEY_BYTES):
            msg = "Derived key length must be an integer between 16 and 64 bytes"
            raise ValueError(msg)
        resolved_version = self.active_version if version is None else version
        if not exact_str(resolved_version):
            msg = "Key version must be a string"
            raise ValueError(msg)
        if resolved_version == self.active_version:
            master = self.active_secret
        elif resolved_version in self.retained:
            master = self.retained[resolved_version]
        else:
            msg = f"Unknown key version: {resolved_version!r}"
            raise ValueError(msg)
        from cryptography.hazmat.primitives.hashes import SHA256  # noqa: PLC0415
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: PLC0415

        info = f"litestar-security:{purpose}:{resolved_version}".encode("ascii")
        return HKDF(algorithm=SHA256(), length=length, salt=_HKDF_SALT, info=info).derive(master)

    def pepper(self, purpose: str, *, version: str | None = None) -> bytes:
        """Derive a 32-byte domain-separated pepper for ``purpose``."""
        return self.derive_key(purpose, version=version, length=MINIMUM_PEPPER_BYTES)

    def key_versions(self, purpose: str) -> tuple[SecretKey, ...]:
        """Derive 32-byte AES-GCM keys for every version in this ring."""
        return tuple(
            SecretKey(version, self.derive_key(purpose, version=version, length=AES_256_KEY_BYTES))
            for version in self.versions
        )

    def aead(self, purpose: str, *, entropy: Callable[[int], bytes] = token_bytes) -> AESGCMSecretProtector:
        """Build an AES-256-GCM protector bound to all derived versions for ``purpose``."""
        keys = self.key_versions(purpose)
        return AESGCMSecretProtector(active_key=keys[0], retained_keys=keys[1:], entropy=entropy)
