"""Atomic OAuth transaction and dedicated browser-binding contracts."""

import json
from base64 import urlsafe_b64decode
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
from hmac import digest as hmac_digest
from secrets import token_bytes
from typing import Literal, NoReturn, cast
from urllib.parse import urlsplit

from litestar.datastructures import Cookie
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._crypto import AESGCMSecretProtector, ProtectedSecret, SecretKey, SecretProtector
from litestar_security._internal import FrozenDict, encode_base64url, is_aware_datetime, strict_text
from litestar_security._internal import aware_utc as _aware_utc
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security.providers._internal import reject_non_finite, unique_object

__all__ = (
    "OAUTH_BINDING_COOKIE_NAME",
    "AESGCMOAuthTransactionProtector",
    "InvalidOAuthCallback",
    "OAuthOperation",
    "OAuthRedirectPolicy",
    "OAuthTransaction",
    "OAuthTransactionProtector",
    "OAuthTransactionProtectorKey",
    "OAuthTransactionService",
    "OAuthTransactionStart",
    "OAuthTransactionUnavailable",
    "ProtectedOAuthSecret",
    "SecretStr",
    "aware_utc",
    "frontchannel_marker_key",
    "oauth_binding_cookie",
    "oauth_transaction_associated_data",
    "pkce_s256",
)


OAUTH_BINDING_COOKIE_NAME = "__Host-litestar-security-oauth"
_DEFAULT_TRANSACTION_LIFETIME = timedelta(minutes=10)
_STATE_BYTES = 32
_BINDING_BYTES = 32
_PKCE_BYTES = 32
_NONCE_BYTES = 32
_MINIMUM_PEPPER_BYTES = 32
_MINIMUM_PKCE_CHARACTERS = 43
_MAXIMUM_PKCE_CHARACTERS = 128
_MAXIMUM_COOKIE_AGE = 600
_STATE_DIGEST_DOMAIN = b"litestar-security:oauth:state:v1\x00"
_BINDING_DIGEST_DOMAIN = b"litestar-security:oauth:binding:v1\x00"
_PROTECTED_SECRET_DOMAIN = b"litestar-security:oauth:transaction:v1\x00"
_OAUTH_TX_NAMESPACE = "oauth_tx"
_ENVELOPE_VERSION = 1
_PKCE_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_BINDING_COOKIE_SAMESITE = frozenset({"lax", "strict", "none"})


class OAuthOperation(str, Enum):
    """Purpose bound to one OAuth authorization transaction."""

    LOGIN = "login"
    LINK = "link"
    SCOPE_UPGRADE = "scope-upgrade"
    REVALIDATE = "revalidate"
    REAUTHENTICATE = "reauthenticate"


@dataclass(frozen=True, slots=True)
class SecretStr:
    """A string whose normal representations never reveal its value."""

    _value: str = field(repr=False)

    def __post_init__(self) -> None:
        """Require a non-empty exact string."""
        if self._value.__class__ is not str or not self._value:
            message = "Secret string must not be empty"
            raise ValueError(message)

    def __repr__(self) -> str:
        """Return a stable redacted representation."""
        return "SecretStr('**********')"

    def __str__(self) -> str:
        """Return a stable redacted string."""
        return "**********"

    def get_secret_value(self) -> str:
        """Return the secret to the narrow protocol boundary that needs it.

        Returns:
            The original secret string.
        """
        return self._value


ProtectedOAuthSecret = ProtectedSecret
OAuthTransactionProtector = SecretProtector
OAuthTransactionProtectorKey = SecretKey
AESGCMOAuthTransactionProtector = AESGCMSecretProtector


@dataclass(frozen=True, slots=True)
class OAuthTransaction:
    """Server-side state for one purpose-bound OAuth authorization request."""

    state_digest: bytes = field(repr=False)
    binding_digest: bytes = field(repr=False)
    operation: OAuthOperation
    provider: str
    expected_issuer: str | None
    redirect_uri: str
    return_to: str
    requested_scopes: frozenset[str]
    pkce_verifier: SecretStr = field(repr=False)
    nonce: SecretStr | None = field(default=None, repr=False)
    account_id: str | None = None
    session_binding: str | None = field(default=None, repr=False)
    security_epoch: int | None = None
    provider_account_id: str | None = None
    step_up_purpose: str | None = None
    maximum_authentication_age: int | None = None
    expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Reject malformed storage-facing transaction state."""
        if (
            self.state_digest.__class__ is not bytes
            or len(self.state_digest) != sha256().digest_size
            or self.binding_digest.__class__ is not bytes
            or len(self.binding_digest) != sha256().digest_size
            or self.operation.__class__ is not OAuthOperation
            or not strict_text(self.provider)
            or self.requested_scopes.__class__ is not frozenset
            or any(not strict_text(scope) for scope in self.requested_scopes)
            or self.pkce_verifier.__class__ is not SecretStr
            or (self.nonce is not None and self.nonce.__class__ is not SecretStr)
            or (self.expected_issuer is not None and not strict_text(self.expected_issuer))
            or (self.account_id is not None and not strict_text(self.account_id))
            or (self.session_binding is not None and not strict_text(self.session_binding))
            or (
                self.security_epoch is not None
                and (self.security_epoch.__class__ is not int or self.security_epoch < 0)
            )
            or (self.provider_account_id is not None and not strict_text(self.provider_account_id))
            or (self.step_up_purpose is not None and not strict_text(self.step_up_purpose))
            or (
                self.maximum_authentication_age is not None
                and (
                    self.maximum_authentication_age.__class__ is not int
                    or self.maximum_authentication_age < 0
                    or self.maximum_authentication_age > _MAXIMUM_COOKIE_AGE
                )
            )
            or not is_aware_datetime(self.expires_at)
        ):
            message = "OAuth transaction is invalid"
            raise ValueError(message)


class InvalidOAuthCallback(RuntimeError):  # noqa: N818
    """Reject every invalid OAuth callback with one stable public outcome."""

    def __init__(self) -> None:
        """Initialize a generic secret-free failure."""
        super().__init__("OAuth callback is invalid")


class OAuthTransactionUnavailable(RuntimeError):  # noqa: N818
    """Indicate that transaction persistence or protection is unavailable."""

    def __init__(self) -> None:
        """Initialize a stable secret-free failure."""
        super().__init__("OAuth transaction service is unavailable")


@dataclass(frozen=True, slots=True)
class OAuthRedirectPolicy:
    """Configured exact callback and same-origin return destinations."""

    callback_uris: Mapping[str, frozenset[str]]
    return_to: frozenset[str] = frozenset({"/"})
    allow_insecure_localhost: bool = False

    def __post_init__(self) -> None:
        """Normalize and validate every configured destination."""
        normalized: dict[str, frozenset[str]] = {}
        callback_origins: set[str] = set()
        callback_uris_value = cast("object", self.callback_uris)
        if not isinstance(callback_uris_value, Mapping) or not self.callback_uris:
            message = "OAuth callback URI configuration must not be empty"
            raise ImproperlyConfiguredException(detail=message)
        for provider, uris in self.callback_uris.items():
            if not strict_text(provider) or provider != provider.strip() or uris.__class__ is not frozenset or not uris:
                message = "OAuth callback URI configuration is invalid"
                raise ImproperlyConfiguredException(detail=message)
            for uri in uris:
                callback_origins.add(self._configured_absolute_uri(uri, allow_localhost=self.allow_insecure_localhost))
            normalized[provider] = uris
        if self.return_to.__class__ is not frozenset or not self.return_to:
            message = "OAuth return destination configuration must not be empty"
            raise ImproperlyConfiguredException(detail=message)
        for destination in self.return_to:
            self._configured_return_to(destination, callback_origins=callback_origins)
        object.__setattr__(self, "callback_uris", FrozenDict(normalized))

    def validate(self, *, provider: str, redirect_uri: str, return_to: str) -> None:
        """Require exact configured callback and return destinations.

        Args:
            provider: The statically configured provider name.
            redirect_uri: The exact callback URI sent to the provider.
            return_to: The server-side post-login destination.

        Raises:
            InvalidOAuthCallback: If any value is absent or not an exact match.
        """
        configured = self.callback_uris.get(provider)
        if configured is None or redirect_uri not in configured or return_to not in self.return_to:
            raise InvalidOAuthCallback

    @classmethod
    def _configured_absolute_uri(cls, value: str, *, allow_localhost: bool) -> str:
        if value.__class__ is not str or not value or value != value.strip() or "*" in value or "\\" in value:
            cls._raise_redirect_config()
        try:
            split = urlsplit(value)
            hostname = split.hostname
            port = split.port
        except ValueError:
            cls._raise_redirect_config()
        local = hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not split.scheme
            or not split.netloc
            or split.username is not None
            or split.password is not None
            or split.fragment
            or hostname is None
            or (split.scheme != "https" and not (allow_localhost and local and split.scheme == "http"))
        ):
            cls._raise_redirect_config()
        default_port = 443 if split.scheme == "https" else 80
        authority_host = f"[{hostname.lower()}]" if ":" in hostname else hostname.lower()
        authority = authority_host if port in {None, default_port} else f"{authority_host}:{port}"
        return f"{split.scheme}://{authority}"

    @classmethod
    def _configured_return_to(cls, value: str, *, callback_origins: set[str]) -> None:
        if value.__class__ is not str or not value or value != value.strip() or "*" in value or "\\" in value:
            cls._raise_redirect_config()
        split = urlsplit(value)
        if split.fragment or split.username is not None or split.password is not None:
            cls._raise_redirect_config()
        if not split.scheme and not split.netloc:
            if not value.startswith("/") or value.startswith("//"):
                cls._raise_redirect_config()
            return
        origin = cls._configured_absolute_uri(value, allow_localhost=False)
        if origin not in callback_origins:
            cls._raise_redirect_config()

    @staticmethod
    def _raise_redirect_config() -> NoReturn:
        message = "OAuth redirect configuration requires exact secure destinations"
        raise ImproperlyConfiguredException(detail=message)


@dataclass(frozen=True, slots=True)
class OAuthTransactionStart:
    """Fresh browser-facing material plus its server-side transaction."""

    state: SecretStr = field(repr=False)
    browser_binding: SecretStr = field(repr=False)
    pkce_challenge: str
    nonce: SecretStr | None = field(repr=False)
    transaction: OAuthTransaction


@dataclass(frozen=True, slots=True)
class OAuthTransactionService:
    """Generate, persist, and atomically consume OAuth transactions."""

    store: Store | _SecurityStore
    pepper: bytes = field(repr=False)
    redirects: OAuthRedirectPolicy
    protector: SecretProtector = field(repr=False)
    lifetime: timedelta = _DEFAULT_TRANSACTION_LIFETIME
    entropy: Callable[[int], bytes] | None = field(default=None, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate strong explicit configuration."""
        coerced_store = coerce_store(self.store, label="OAuth transaction store")
        if self.pepper.__class__ is not bytes or len(self.pepper) < _MINIMUM_PEPPER_BYTES:
            message = "OAuth transaction pepper must contain at least 32 bytes"
            raise ImproperlyConfiguredException(detail=message)
        if self.redirects.__class__ is not OAuthRedirectPolicy:
            message = "OAuth redirect policy is invalid"
            raise ImproperlyConfiguredException(detail=message)
        protector_value = cast("object", self.protector)
        if not isinstance(protector_value, SecretProtector):
            message = "OAuth transaction protector must implement SecretProtector"
            raise ImproperlyConfiguredException(detail=message)
        if not timedelta() < self.lifetime <= _DEFAULT_TRANSACTION_LIFETIME:
            message = "OAuth transaction lifetime must be positive and at most ten minutes"
            raise ImproperlyConfiguredException(detail=message)
        entropy_value: object = self.entropy
        if entropy_value is not None and not callable(entropy_value):
            message = "OAuth transaction entropy must be callable"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "_store", coerced_store)
        if self.entropy is None:
            object.__setattr__(self, "entropy", token_bytes)

    async def start(
        self,
        *,
        operation: OAuthOperation,
        provider: str,
        redirect_uri: str,
        return_to: str,
        requested_scopes: frozenset[str],
        now: datetime,
        include_nonce: bool,
        expected_issuer: str | None = None,
        account_id: str | None = None,
        session_binding: str | None = None,
        browser_binding: SecretStr | None = None,
        security_epoch: int | None = None,
        provider_account_id: str | None = None,
        step_up_purpose: str | None = None,
        maximum_authentication_age: int | None = None,
    ) -> OAuthTransactionStart:
        """Create and persist one independent browser transaction.

        Args:
            operation: The exact login, link, or scope-upgrade purpose.
            provider: The configured provider receiving the authorization request.
            redirect_uri: The configured exact callback URI.
            return_to: The configured server-side post-login destination.
            requested_scopes: The immutable provider scope request.
            now: The authoritative creation time.
            include_nonce: Whether the provider uses an OIDC nonce.
            expected_issuer: The fixed issuer expected on callback.
            account_id: The account bound to a link or scope upgrade.
            session_binding: The optional Litestar session binding.
            browser_binding: An existing dedicated browser binding to reuse
                across concurrent transactions.
            security_epoch: Authoritative epoch bound by consumed step-up.
            provider_account_id: Provider link targeted by scope upgrade.
            step_up_purpose: Purpose a successful provider reauthentication may issue.
            maximum_authentication_age: Maximum signed provider authentication age in seconds.

        Returns:
            Browser-facing state, binding, challenge, nonce, and stored transaction.

        Raises:
            InvalidOAuthCallback: If redirect or transaction inputs are invalid.
            OAuthTransactionUnavailable: If entropy, protection, or persistence fails.
        """
        self.redirects.validate(provider=provider, redirect_uri=redirect_uri, return_to=return_to)
        if (
            operation.__class__ is not OAuthOperation
            or requested_scopes.__class__ is not frozenset
            or any(not strict_text(scope) for scope in requested_scopes)
            or not is_aware_datetime(now)
        ):
            raise InvalidOAuthCallback
        try:
            entropy = cast("Callable[[int], bytes]", self.entropy)
            state = SecretStr(encode_base64url(self._entropy(entropy, _STATE_BYTES)))
            if browser_binding is None:
                browser_binding = SecretStr(encode_base64url(self._entropy(entropy, _BINDING_BYTES)))
            elif self._callback_secret(browser_binding) is None:
                raise ValueError  # noqa: TRY301
            verifier = SecretStr(encode_base64url(self._entropy(entropy, _PKCE_BYTES)))
            nonce = SecretStr(encode_base64url(self._entropy(entropy, _NONCE_BYTES))) if include_nonce else None
            transaction = OAuthTransaction(
                state_digest=self._digest(_STATE_DIGEST_DOMAIN, state),
                binding_digest=self._digest(_BINDING_DIGEST_DOMAIN, browser_binding),
                operation=operation,
                provider=provider,
                expected_issuer=expected_issuer,
                redirect_uri=redirect_uri,
                return_to=return_to,
                requested_scopes=requested_scopes,
                pkce_verifier=verifier,
                nonce=nonce,
                account_id=account_id,
                session_binding=session_binding,
                security_epoch=security_epoch,
                provider_account_id=provider_account_id,
                step_up_purpose=step_up_purpose,
                maximum_authentication_age=maximum_authentication_age,
                expires_at=now + self.lifetime,
            )
            protected_pkce = await self.protector.protect(
                verifier.get_secret_value().encode("ascii"),
                associated_data=oauth_transaction_associated_data(
                    transaction.state_digest, transaction.binding_digest, transaction.provider, purpose="pkce"
                ),
            )
            protected_nonce = (
                await self.protector.protect(
                    nonce.get_secret_value().encode("ascii"),
                    associated_data=oauth_transaction_associated_data(
                        transaction.state_digest, transaction.binding_digest, transaction.provider, purpose="nonce"
                    ),
                )
                if nonce is not None
                else None
            )
            payload = _encode_envelope(transaction, protected_pkce=protected_pkce, protected_nonce=protected_nonce)
            tx_key = _transaction_store_key(transaction.provider, transaction.state_digest, transaction.binding_digest)
            written = await self._store.put(_OAUTH_TX_NAMESPACE, tx_key, payload, ttl=self.lifetime, overwrite=False)
            if not written:
                raise ValueError  # noqa: TRY301
        except Exception:  # noqa: BLE001
            raise OAuthTransactionUnavailable from None
        return OAuthTransactionStart(
            state=state,
            browser_binding=browser_binding,
            pkce_challenge=pkce_s256(verifier),
            nonce=nonce,
            transaction=transaction,
        )

    async def consume(
        self,
        *,
        state: SecretStr | str,
        browser_binding: SecretStr | str,
        provider: str,
        operation: OAuthOperation | None,
        session_binding: str | None,
        now: datetime,
    ) -> OAuthTransaction:
        """Atomically consume one exact callback transaction.

        Args:
            state: The provider-returned opaque state.
            browser_binding: The dedicated cookie value.
            provider: The provider route receiving the callback.
            operation: The operation expected by that route, or ``None`` when a
                shared callback dispatches from the consumed transaction.
            session_binding: The optional current Litestar session binding.
            now: The authoritative callback time.

        Returns:
            The consumed, recovered transaction.

        Raises:
            InvalidOAuthCallback: For every absent, expired, replayed, or mismatched callback.
            OAuthTransactionUnavailable: If persistence or protection fails.
        """
        state_value = self._callback_secret(state)
        binding_value = self._callback_secret(browser_binding)
        if (
            state_value is None
            or binding_value is None
            or not strict_text(provider)
            or (operation is not None and operation.__class__ is not OAuthOperation)
            or not is_aware_datetime(now)
        ):
            raise InvalidOAuthCallback
        state_digest = self._digest(_STATE_DIGEST_DOMAIN, state_value)
        binding_digest = self._digest(_BINDING_DIGEST_DOMAIN, binding_value)
        tx_key = _transaction_store_key(provider, state_digest, binding_digest)
        try:
            raw = await self._store.pop(_OAUTH_TX_NAMESPACE, tx_key)
        except Exception:  # noqa: BLE001
            raise OAuthTransactionUnavailable from None
        if raw is None:
            raise InvalidOAuthCallback
        try:
            document, pkce_secret, nonce_secret, expires_at = _decode_envelope(
                raw, state_digest=state_digest, binding_digest=binding_digest, provider=provider
            )
        except Exception:  # noqa: BLE001
            raise OAuthTransactionUnavailable from None
        if now >= expires_at:
            raise InvalidOAuthCallback
        try:
            pkce_verifier = await self.protector.unprotect(
                pkce_secret,
                associated_data=oauth_transaction_associated_data(
                    state_digest, binding_digest, provider, purpose="pkce"
                ),
            )
            nonce = (
                await self.protector.unprotect(
                    nonce_secret,
                    associated_data=oauth_transaction_associated_data(
                        state_digest, binding_digest, provider, purpose="nonce"
                    ),
                )
                if nonce_secret is not None
                else None
            )
            transaction = _build_transaction(
                document,
                state_digest=state_digest,
                binding_digest=binding_digest,
                provider=provider,
                pkce_verifier=pkce_verifier,
                nonce=nonce,
                expires_at=expires_at,
            )
        except Exception:  # noqa: BLE001
            raise OAuthTransactionUnavailable from None
        if (operation is not None and transaction.operation is not operation) or not self._session_matches(
            transaction.session_binding, session_binding
        ):
            raise InvalidOAuthCallback
        return transaction

    def _digest(self, domain: bytes, secret: SecretStr) -> bytes:
        return hmac_digest(self.pepper, domain + secret.get_secret_value().encode("ascii"), sha256)

    @staticmethod
    def _callback_secret(value: SecretStr | str) -> SecretStr | None:
        text = value.get_secret_value() if isinstance(value, SecretStr) else value
        if (
            text.__class__ is not str
            or len(text) != _MINIMUM_PKCE_CHARACTERS
            or any(character not in _PKCE_CHARACTERS for character in text)
        ):
            return None
        return SecretStr(text)

    @staticmethod
    def _session_matches(stored: str | None, presented: str | None) -> bool:
        if stored is None or presented is None:
            return stored is presented
        return compare_digest(stored.encode("utf-8"), presented.encode("utf-8"))

    @staticmethod
    def _entropy(source: Callable[[int], bytes], length: int) -> bytes:
        value = source(length)
        if value.__class__ is not bytes or len(value) != length:
            raise ValueError
        return value


def pkce_s256(verifier: SecretStr | str) -> str:
    """Build an RFC 7636 S256 challenge from one strict verifier.

    Args:
        verifier: A 43-128 character PKCE verifier.

    Returns:
        The unpadded base64url SHA-256 challenge.

    Raises:
        ValueError: If the verifier is not canonical PKCE material.
    """
    value = verifier.get_secret_value() if isinstance(verifier, SecretStr) else verifier
    if (
        value.__class__ is not str
        or not _MINIMUM_PKCE_CHARACTERS <= len(value) <= _MAXIMUM_PKCE_CHARACTERS
        or any(character not in _PKCE_CHARACTERS for character in value)
    ):
        message = "PKCE verifier must contain 43-128 unreserved ASCII characters"
        raise ValueError(message)
    return encode_base64url(sha256(value.encode("ascii")).digest())


def oauth_binding_cookie(
    binding: SecretStr | str, *, max_age: int = 600, samesite: Literal["lax", "strict", "none"] = "lax"
) -> Cookie:
    """Build the dedicated host-only OAuth browser-binding cookie.

    Args:
        binding: The fresh browser-binding value.
        max_age: The bounded cookie lifetime in seconds.
        samesite: Cookie SameSite policy. Defaults to ``"lax"`` for query-mode
            callbacks; ``form_post`` flows use ``"none"`` so browsers attach the
            cookie on cross-site POST callbacks over HTTPS.

    Returns:
        A secure native Litestar cookie value.

    Raises:
        ValueError: If the cookie value, lifetime, or SameSite policy is invalid.
    """
    value = binding.get_secret_value() if isinstance(binding, SecretStr) else binding
    if (
        value.__class__ is not str
        or not value
        or max_age.__class__ is not int
        or not 0 < max_age <= _MAXIMUM_COOKIE_AGE
        or samesite not in _BINDING_COOKIE_SAMESITE
    ):
        message = "OAuth binding cookie value, lifetime, or SameSite policy is invalid"
        raise ValueError(message)
    return Cookie(
        key=OAUTH_BINDING_COOKIE_NAME,
        value=value,
        max_age=max_age,
        secure=True,
        httponly=True,
        samesite=samesite,
        path="/",
        domain=None,
    )


def aware_utc(value: datetime) -> datetime:
    """Validate that a timestamp is timezone-aware and normalize it to UTC.

    Args:
        value: A timezone-aware :class:`~datetime.datetime`.

    Returns:
        The same instant converted to :attr:`datetime.timezone.utc`.

    Raises:
        ValueError: If ``value`` is not a timezone-aware ``datetime``.
    """
    return _aware_utc(value, message="OAuth timestamp must be timezone-aware")


def oauth_transaction_associated_data(
    state_digest: bytes, binding_digest: bytes, provider: str, *, purpose: Literal["pkce", "nonce"] | None = None
) -> bytes:
    """Build domain-separated AEAD associated data for one OAuth transaction.

    Callers sealing OAuth transaction secrets should pass this value to
    :meth:`OAuthTransactionProtector.protect` and
    :meth:`OAuthTransactionProtector.unprotect` so ciphertexts stay bound to
    the transaction's state digest, browser binding digest, provider, and
    secret purpose.

    Args:
        state_digest: The 32-byte SHA-256 state lookup digest.
        binding_digest: The 32-byte SHA-256 browser-binding digest.
        provider: The non-empty configured OAuth provider name.
        purpose: Optional secret kind (``"pkce"`` or ``"nonce"``) appended to
            the transaction prefix. Omit to return the shared prefix.

    Returns:
        Stable domain-separated associated data bytes.

    Raises:
        ValueError: If any digest, provider name, or purpose is invalid.
    """
    if (
        state_digest.__class__ is not bytes
        or len(state_digest) != sha256().digest_size
        or binding_digest.__class__ is not bytes
        or len(binding_digest) != sha256().digest_size
        or not strict_text(provider)
    ):
        message = "OAuth transaction associated data inputs are invalid"
        raise ValueError(message)
    prefix = _PROTECTED_SECRET_DOMAIN + state_digest + binding_digest + provider.encode("utf-8") + b"\x00"
    if purpose is None:
        return prefix
    purpose_value: object = purpose
    if purpose_value not in {"pkce", "nonce"}:
        message = "OAuth transaction secret purpose must be 'pkce' or 'nonce'"
        raise ValueError(message)
    return prefix + purpose.encode("ascii")


def frontchannel_marker_key(provider: str, issuer: str, session_id: str, binding: str) -> str:
    """Build a domain-separated ephemeral lookup key for a front-channel logout marker.

    Args:
        provider: Configured OAuth provider name.
        issuer: Verified issuer identifier for the logout notification.
        session_id: Provider session identifier.
        binding: Local browser or session binding value.

    Returns:
        A prefixed SHA-256 hex digest key for ephemeral storage.
    """
    raw = f"{provider}\x00{issuer}\x00{session_id}\x00{binding}".encode()
    return f"fc:{sha256(raw).hexdigest()}"


def _transaction_store_key(provider: str, state_digest: bytes, binding_digest: bytes) -> str:
    return sha256(provider.encode("utf-8") + b"\x00" + state_digest + binding_digest).hexdigest()


def _encode_protected_secret(protected: ProtectedSecret) -> dict[str, str]:
    return {"ciphertext": encode_base64url(protected.ciphertext), "key_version": protected.key_version}


def _decode_protected_secret(value: object) -> ProtectedSecret:
    if not isinstance(value, Mapping):
        raise TypeError
    record = cast("Mapping[str, object]", value)
    encoded = record.get("ciphertext")
    key_version = record.get("key_version")
    if not isinstance(encoded, str) or not isinstance(key_version, str):
        raise TypeError
    padded = f"{encoded}{'=' * (-len(encoded) % 4)}"
    return ProtectedSecret(ciphertext=urlsafe_b64decode(padded.encode("ascii")), key_version=key_version)


def _encode_envelope(
    transaction: OAuthTransaction, *, protected_pkce: ProtectedSecret, protected_nonce: ProtectedSecret | None
) -> bytes:
    document: dict[str, object] = {
        "version": _ENVELOPE_VERSION,
        "state_digest": encode_base64url(transaction.state_digest),
        "binding_digest": encode_base64url(transaction.binding_digest),
        "operation": transaction.operation.value,
        "provider": transaction.provider,
        "expected_issuer": transaction.expected_issuer,
        "redirect_uri": transaction.redirect_uri,
        "return_to": transaction.return_to,
        "requested_scopes": sorted(transaction.requested_scopes),
        "pkce_verifier": _encode_protected_secret(protected_pkce),
        "nonce": _encode_protected_secret(protected_nonce) if protected_nonce is not None else None,
        "account_id": transaction.account_id,
        "session_binding": transaction.session_binding,
        "security_epoch": transaction.security_epoch,
        "provider_account_id": transaction.provider_account_id,
        "step_up_purpose": transaction.step_up_purpose,
        "maximum_authentication_age": transaction.maximum_authentication_age,
        "expires_at": transaction.expires_at.isoformat(),
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _decode_envelope(
    raw: bytes, *, state_digest: bytes, binding_digest: bytes, provider: str
) -> tuple[dict[str, object], ProtectedSecret, ProtectedSecret | None, datetime]:
    loaded = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
    if not isinstance(loaded, dict):
        raise TypeError
    document = cast("dict[str, object]", loaded)
    version = document.get("version")
    scopes = document.get("requested_scopes")
    expires_raw = document.get("expires_at")
    operation_raw = document.get("operation")
    if (
        version.__class__ is not int
        or version != _ENVELOPE_VERSION
        or document.get("provider") != provider
        or document.get("state_digest") != encode_base64url(state_digest)
        or document.get("binding_digest") != encode_base64url(binding_digest)
        or not isinstance(document.get("redirect_uri"), str)
        or not isinstance(document.get("return_to"), str)
        or not isinstance(scopes, list)
        or not isinstance(expires_raw, str)
        or not isinstance(operation_raw, str)
    ):
        raise ValueError
    expires_at = aware_utc(datetime.fromisoformat(expires_raw))
    pkce_secret = _decode_protected_secret(document.get("pkce_verifier"))
    nonce_raw = document.get("nonce")
    nonce_secret = _decode_protected_secret(nonce_raw) if nonce_raw is not None else None
    return document, pkce_secret, nonce_secret, expires_at


def _build_transaction(
    document: Mapping[str, object],
    *,
    state_digest: bytes,
    binding_digest: bytes,
    provider: str,
    pkce_verifier: bytes,
    nonce: bytes | None,
    expires_at: datetime,
) -> OAuthTransaction:
    scopes = cast("list[object]", document["requested_scopes"])
    return OAuthTransaction(
        state_digest=state_digest,
        binding_digest=binding_digest,
        operation=OAuthOperation(cast("str", document["operation"])),
        provider=provider,
        expected_issuer=cast("str | None", document.get("expected_issuer")),
        redirect_uri=cast("str", document["redirect_uri"]),
        return_to=cast("str", document["return_to"]),
        requested_scopes=frozenset(cast("list[str]", scopes)),
        pkce_verifier=SecretStr(pkce_verifier.decode("ascii")),
        nonce=SecretStr(nonce.decode("ascii")) if nonce is not None else None,
        account_id=cast("str | None", document.get("account_id")),
        session_binding=cast("str | None", document.get("session_binding")),
        security_epoch=cast("int | None", document.get("security_epoch")),
        provider_account_id=cast("str | None", document.get("provider_account_id")),
        step_up_purpose=cast("str | None", document.get("step_up_purpose")),
        maximum_authentication_age=cast("int | None", document.get("maximum_authentication_age")),
        expires_at=expires_at,
    )
