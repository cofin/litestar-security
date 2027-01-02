"""Contracts and service for password logins that require a second factor."""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from hmac import new as new_hmac
from secrets import token_bytes
from typing import TYPE_CHECKING, cast

from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._internal import exact_bytes, exact_int, exact_str, exact_type
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._validation import loads_bounded_json_object
from litestar_security.accounts._internal import (
    MINIMUM_PEPPER_BYTES,
    aware_utc_time,
    encode_random,
    strict_context_text,
    utc_now,
    valid_security_epoch,
)
from litestar_security.accounts._mfa import MFAService
from litestar_security.accounts._stores import CredentialStore
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.typing import ensure_pyotp

if TYPE_CHECKING:
    from litestar_security.accounts._records import LocalAccountState

__all__ = ("MFA_LOGIN_METHODS", "MFALoginChallenge", "MFALoginService", "MFARequired")


MFA_LOGIN_METHODS: frozenset[str] = frozenset({"totp", "recovery-code"})
"""Second-factor methods the initial local-login challenge can request."""

_DEFAULT_MFA_LOGIN_TTL = timedelta(minutes=5)
_MAXIMUM_MFA_LOGIN_TTL = timedelta(minutes=10)
_MFA_LOGIN_TOKEN_BYTES = 32
_MFA_LOGIN_NAMESPACE = "mfa_login"
_MAX_EPHEMERAL_JSON_BYTES = 16_384


@dataclass(frozen=True, slots=True)
class MFARequired:
    """Sanitized outcome: the password verified but a second factor is owed."""

    challenge: str = field(repr=False)
    account_id: str
    expires_at: datetime
    methods: frozenset[str]
    code: str = "mfa_required"
    totp_method_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MFALoginChallenge:
    """Digest-only pending second-factor state for one password login."""

    challenge_digest: bytes = field(repr=False)
    account_id: str
    security_epoch: int
    client_key: str | None
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        """Require exact digest, context, and bounded UTC lifetime bindings."""
        challenge_digest = cast("object", self.challenge_digest)
        issued_at = aware_utc_time(self.issued_at)
        expires_at = aware_utc_time(self.expires_at)
        if (
            not isinstance(challenge_digest, bytes)
            or challenge_digest.__class__ is not bytes
            or len(challenge_digest) != sha256().digest_size
            or not strict_context_text(self.account_id)
            or not valid_security_epoch(self.security_epoch)
            or (self.client_key is not None and not strict_context_text(self.client_key))
            or expires_at <= issued_at
            or expires_at - issued_at > _MAXIMUM_MFA_LOGIN_TTL
        ):
            message = "MFA login challenge requires exact digest, context, epoch, and lifetime bindings"
            raise ValueError(message)
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "expires_at", expires_at)


def _decode_mfa_login_challenge(raw: bytes, *, challenge_digest: bytes) -> MFALoginChallenge:
    document = loads_bounded_json_object(raw, maximum_bytes=_MAX_EPHEMERAL_JSON_BYTES)
    account_id = document.get("account_id")
    security_epoch = document.get("security_epoch")
    client_key = document.get("client_key")
    issued_raw = document.get("issued_at")
    expires_raw = document.get("expires_at")
    if (
        not exact_str(account_id)
        or not exact_int(security_epoch)
        or (client_key is not None and not exact_str(client_key))
        or not exact_str(issued_raw)
        or not exact_str(expires_raw)
    ):
        msg = "MFA login challenge payload is invalid"
        raise ValueError(msg)
    return MFALoginChallenge(
        challenge_digest=challenge_digest,
        account_id=account_id,
        security_epoch=security_epoch,
        client_key=client_key,
        issued_at=aware_utc_time(datetime.fromisoformat(issued_raw)),
        expires_at=aware_utc_time(datetime.fromisoformat(expires_raw)),
    )


@dataclass(frozen=True, slots=True)
class MFALoginService:
    """Issue and consume opaque, account-bound MFA login challenges."""

    store: Store | _SecurityStore = field(repr=False)
    mfa: MFAService = field(repr=False)
    pepper: bytes = field(repr=False)
    credentials: CredentialStore | None = field(default=None, repr=False, compare=False)
    methods: frozenset[str] = MFA_LOGIN_METHODS
    ttl: timedelta = _DEFAULT_MFA_LOGIN_TTL
    clock: Callable[[], datetime] = field(default=utc_now, repr=False, compare=False)
    entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Require a Litestar store and bounded, explicit cryptographic inputs."""
        ensure_pyotp()
        mfa = cast("object", self.mfa)
        pepper = cast("object", self.pepper)
        methods = cast("object", self.methods)
        ttl = cast("object", self.ttl)
        clock = cast("object", self.clock)
        entropy = cast("object", self.entropy)
        if not callable(clock) or not callable(entropy):
            message = "MFA login clock and entropy must be callable"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "_store", coerce_store(self.store, clock=self.clock, label="MFA login service store"))
        if not isinstance(mfa, MFAService):
            message = "MFA login service MFA capability must be an MFAService"
            raise ImproperlyConfiguredException(detail=message)
        credentials = cast("object", self.credentials)
        if credentials is None:
            credentials = cast("object", self.mfa.credentials)
            object.__setattr__(self, "credentials", credentials)
        if not isinstance(credentials, CredentialStore):
            message = "MFA login credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=message)
        if not exact_bytes(pepper) or len(pepper) < MINIMUM_PEPPER_BYTES:
            message = "MFA login challenge pepper must be at least 32 exact bytes"
            raise ImproperlyConfiguredException(detail=message)
        if not self._valid_methods(methods):
            message = "MFA login methods must be a non-empty exact set of supported methods"
            raise ImproperlyConfiguredException(detail=message)
        if not exact_type(ttl, timedelta) or not timedelta() < ttl <= _MAXIMUM_MFA_LOGIN_TTL:
            message = "MFA login challenge lifetime must be positive and at most ten minutes"
            raise ImproperlyConfiguredException(detail=message)

    async def issue(
        self, account: "LocalAccountState[object]", *, client_key: str | None
    ) -> MFARequired | VerificationUnavailable:
        """Persist and reveal one short-lived MFA challenge for a verified password login."""
        try:
            now = aware_utc_time(self.clock())
            if (
                not strict_context_text(account.account_id)
                or not valid_security_epoch(account.security_epoch)
                or not self._valid_client_key(client_key)
            ):
                return VerificationUnavailable()
            raw_value = cast("object", self.entropy(_MFA_LOGIN_TOKEN_BYTES))
            if (
                not isinstance(raw_value, bytes)
                or raw_value.__class__ is not bytes
                or len(raw_value) != _MFA_LOGIN_TOKEN_BYTES
            ):
                return VerificationUnavailable()
            token = encode_random(raw_value)
            expires_at = now + self.ttl
            totp_method_ids = await self._totp_method_ids(account.account_id) if "totp" in self.methods else ()
            challenge = MFALoginChallenge(
                challenge_digest=self._challenge_digest(self.pepper, token),
                account_id=account.account_id,
                security_epoch=account.security_epoch,
                client_key=client_key,
                issued_at=now,
                expires_at=expires_at,
            )
            payload = json.dumps(
                {
                    "account_id": challenge.account_id,
                    "security_epoch": challenge.security_epoch,
                    "client_key": challenge.client_key,
                    "issued_at": challenge.issued_at.isoformat(),
                    "expires_at": challenge.expires_at.isoformat(),
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            written = await self._store.put(
                _MFA_LOGIN_NAMESPACE, challenge.challenge_digest.hex(), payload, ttl=self.ttl, overwrite=False
            )
            if not written:
                return VerificationUnavailable()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        return MFARequired(
            challenge=token,
            account_id=account.account_id,
            expires_at=expires_at,
            methods=self.methods,
            totp_method_ids=totp_method_ids,
        )

    async def consume(
        self, challenge: str, *, account_id: str, security_epoch: int, client_key: str | None
    ) -> MFALoginChallenge | InvalidCredentials | VerificationUnavailable:
        """Atomically burn one challenge before checking its expiry and bindings."""
        if (
            not self._strict_ascii_context(challenge)
            or not strict_context_text(account_id)
            or not valid_security_epoch(security_epoch)
        ):
            return InvalidCredentials()
        try:
            now = aware_utc_time(self.clock())
            challenge_digest = self._challenge_digest(self.pepper, challenge)
            raw = await self._store.pop(_MFA_LOGIN_NAMESPACE, challenge_digest.hex())
            if raw is None:
                return InvalidCredentials()
            record = _decode_mfa_login_challenge(raw, challenge_digest=challenge_digest)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if (
            record.expires_at <= now
            or record.account_id != account_id
            or record.security_epoch != security_epoch
            or not self._valid_client_key(client_key)
            or not self._client_keys_match(record.client_key, client_key)
        ):
            return InvalidCredentials()
        return record

    async def verify(
        self, record: MFALoginChallenge, *, method: str, method_id: str | None, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Verify the selected factor for a consumed login challenge."""
        if method.__class__ is not str or method not in self.methods:
            return InvalidCredentials()
        try:
            if method == "totp":
                return await self._verify_totp(record.account_id, method_id, code)
            if method == "recovery-code":
                return await self.mfa.consume_recovery_code(record.account_id, code)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        return InvalidCredentials()

    async def _verify_totp(
        self, account_id: str, method_id: str | None, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Verify one explicit TOTP factor or resolve enrolled TOTP methods."""
        if method_id is None:
            return await self.mfa.verify_any_totp(account_id, code, method_ids=await self._totp_method_ids(account_id))
        if method_id.__class__ is not str:
            return InvalidCredentials()
        return await self.mfa.verify_totp(account_id, method_id, code)

    async def _totp_method_ids(self, account_id: str) -> tuple[str, ...]:
        """Return the account's active TOTP method identifiers in stable order."""
        credentials = cast("CredentialStore", self.credentials)
        enrolled = await credentials.list_for_account(account_id, kind="totp")
        return tuple(sorted(record.credential_id for record in enrolled))

    @staticmethod
    def _challenge_digest(pepper: bytes, challenge: str) -> bytes:
        """Return the domain-separated digest for one strict-ASCII challenge."""
        return new_hmac(pepper, challenge.encode("ascii"), sha256).digest()

    @staticmethod
    def _strict_ascii_context(value: object) -> bool:
        """Accept only exact, nonblank, control-free ASCII context text."""
        try:
            return strict_context_text(value) and cast("str", value).isascii()
        except UnicodeError:
            return False

    @staticmethod
    def _valid_client_key(value: object) -> bool:
        """Allow no client binding or one strict client context value."""
        try:
            return value is None or strict_context_text(value)
        except UnicodeError:
            return False

    @staticmethod
    def _valid_methods(value: object) -> bool:
        """Require a concrete non-empty subset of the supported MFA methods."""
        if type(value) is not frozenset:
            return False
        methods = cast("frozenset[object]", value)
        return bool(methods) and all(type(method) is str and method in MFA_LOGIN_METHODS for method in methods)

    @staticmethod
    def _client_keys_match(expected: str | None, actual: object) -> bool:
        """Compare optional stored and presented client bindings without shortcuts."""
        if expected is None or actual is None:
            return expected is None and actual is None
        if not isinstance(actual, str):
            return False
        try:
            return compare_digest(expected.encode("utf-8"), actual.encode("utf-8"))
        except UnicodeError:
            return False
