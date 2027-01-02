"""MFA assurance, TOTP, recovery, and step-up contracts."""

import json
from base64 import b32decode
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hashlib import sha1, sha256, sha512
from hmac import compare_digest
from hmac import new as new_hmac
from secrets import token_bytes, token_urlsafe
from typing import TYPE_CHECKING, ClassVar, Literal, Protocol, cast

from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._crypto import AESGCMSecretProtector, ProtectedSecret, SecretKey, SecretProtector
from litestar_security._internal import encode_base64url, exact_int, exact_str, exact_type
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._validation import loads_bounded_json_object
from litestar_security.accounts._internal import (
    MINIMUM_PEPPER_BYTES,
    aware_utc_time,
    decode_random_unbounded,
    encode_random,
    new_event_id,
    strict_context_text,
    utc_now,
    valid_security_epoch,
)
from litestar_security.accounts._operations import (
    MFA_RECOVERY_CONSUME,
    MFA_RECOVERY_REPLACE,
    MFA_TOTP_ENROLL,
    MFA_TOTP_REMOVE,
    MFA_TOTP_VERIFY,
    OUTCOME_CREATED,
    OUTCOME_REVOKED,
    OUTCOME_UPDATED,
    OUTCOME_VERIFIED,
)
from litestar_security.accounts._records import (
    CredentialState,
    NoOpSecurityEventSink,
    RevokeLoginMethodOutcome,
    SecurityEvent,
    SecurityEventSink,
    emit_security_event,
)
from litestar_security.accounts._stores import CredentialStore
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.schema import WireStruct
from litestar_security.typing import ensure_pyotp

if TYPE_CHECKING:
    import pyotp

__all__ = (
    "AESGCMSecretProtector",
    "MFAService",
    "PendingTOTPEnrollment",
    "ProtectedSecret",
    "RecoveryCodeDigest",
    "RecoveryCodeGrant",
    "RecoveryCodePepper",
    "SecretProtector",
    "SecretProtectorKey",
    "StepUpCredential",
    "StepUpGrantState",
    "StepUpService",
    "TOTPMethod",
    "TOTPPolicy",
    "TOTPProvisioningGrant",
)

_MINIMUM_SECRET_BITS = 160
_MAXIMUM_DRIFT_STEPS = 10
_MAXIMUM_PERIOD_SECONDS = 300
_MAXIMUM_ENROLLMENT_TTL = timedelta(hours=1)
_DEFAULT_STEP_UP_TTL = timedelta(minutes=5)
_MAXIMUM_STEP_UP_TTL = timedelta(minutes=15)
_RECOVERY_CODE_BYTES = 16
_STEP_UP_TOKEN_BYTES = 32
_RECOVERY_CODE_COUNT = 10
_MAXIMUM_RECOVERY_CODE_COUNT = 100
_MAXIMUM_PEPPER_VERSION_LENGTH = 16
_RECOVERY_CODE_PARTS = 3
_ALGORITHMS = {"SHA1": sha1, "SHA256": sha256, "SHA512": sha512}
_STEP_UP_NAMESPACE = "step_up"
_TOTP_ENROLL_NAMESPACE = "totp_enroll"
_RECOVERY_SET_ID = "recovery_set"
_MAX_EPHEMERAL_JSON_BYTES = 16_384
_SECONDS_PER_DAY = 86_400
_MICROSECONDS_PER_SECOND = 1_000_000


@dataclass(frozen=True, slots=True)
class TOTPPolicy:
    """Validated interoperable TOTP profile."""

    digits: Literal[6, 8] = 6
    period_seconds: int = 30
    algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
    allowed_drift_steps: int = 1
    enrollment_ttl: timedelta = timedelta(minutes=10)

    def __post_init__(self) -> None:
        """Reject ambiguous or resource-unbounded profiles."""
        digits = cast("object", self.digits)
        period_seconds = cast("object", self.period_seconds)
        allowed_drift_steps = cast("object", self.allowed_drift_steps)
        if not exact_int(digits) or digits not in {6, 8}:
            message = "TOTP digits must be 6 or 8"
            raise ImproperlyConfiguredException(detail=message)
        if not exact_int(period_seconds) or not 1 <= period_seconds <= _MAXIMUM_PERIOD_SECONDS:
            message = "TOTP period must be a positive bounded integer"
            raise ImproperlyConfiguredException(detail=message)
        if self.algorithm not in _ALGORITHMS:
            message = "TOTP algorithm must be SHA1, SHA256, or SHA512"
            raise ImproperlyConfiguredException(detail=message)
        if not exact_int(allowed_drift_steps) or not 0 <= allowed_drift_steps <= _MAXIMUM_DRIFT_STEPS:
            message = "TOTP drift must be a bounded non-negative integer"
            raise ImproperlyConfiguredException(detail=message)
        if not timedelta() < self.enrollment_ttl <= _MAXIMUM_ENROLLMENT_TTL:
            message = "TOTP enrollment lifetime must be positive and at most one hour"
            raise ImproperlyConfiguredException(detail=message)


SecretProtectorKey = SecretKey


@dataclass(frozen=True, slots=True)
class PendingTOTPEnrollment:
    """Stored one-time enrollment containing no recoverable plaintext."""

    enrollment_id: str
    method_id: str
    account_id: str
    protected_secret: ProtectedSecret = field(repr=False)
    policy: TOTPPolicy
    created_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        """Validate enrollment identity and bounded UTC lifetime."""
        created_at = aware_utc_time(self.created_at)
        expires_at = aware_utc_time(self.expires_at)
        if (
            not strict_context_text(self.enrollment_id)
            or not strict_context_text(self.method_id)
            or not strict_context_text(self.account_id)
            or expires_at <= created_at
            or expires_at - created_at > _MAXIMUM_ENROLLMENT_TTL
        ):
            message = "Pending TOTP enrollment requires stable identity and lifetime"
            raise ValueError(message)
        object.__setattr__(self, "created_at", created_at)
        object.__setattr__(self, "expires_at", expires_at)


@dataclass(frozen=True, slots=True)
class TOTPMethod:
    """Active TOTP method with a monotonic accepted counter."""

    method_id: str
    account_id: str
    protected_secret: ProtectedSecret = field(repr=False)
    policy: TOTPPolicy
    last_accepted_counter: int
    created_at: datetime
    last_used_at: datetime | None = None

    def __post_init__(self) -> None:
        """Validate identity, counter, and UTC timestamps."""
        created_at = aware_utc_time(self.created_at)
        last_used_at = aware_utc_time(self.last_used_at) if self.last_used_at is not None else None
        if (
            not strict_context_text(self.method_id)
            or not strict_context_text(self.account_id)
            or self.last_accepted_counter.__class__ is not int
            or self.last_accepted_counter < 0
        ):
            message = "TOTP method requires stable identity and a non-negative counter"
            raise ValueError(message)
        object.__setattr__(self, "created_at", created_at)
        object.__setattr__(self, "last_used_at", last_used_at)


@dataclass(frozen=True, slots=True)
class TOTPProvisioningGrant:
    """Reveal-once enrollment URI response."""

    enrollment_id: str
    method_id: str
    provisioning_uri: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RecoveryCodePepper:
    """Versioned HMAC key for non-recoverable recovery-code digests."""

    key_version: str
    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        """Require a stable version and at least 256 bits of key material."""
        key = cast("object", self.key)
        if (
            not strict_context_text(self.key_version)
            or "_" in self.key_version
            or len(self.key_version) > _MAXIMUM_PEPPER_VERSION_LENGTH
            or not isinstance(key, bytes)
            or len(key) < MINIMUM_PEPPER_BYTES
        ):
            message = "Recovery-code pepper requires a short version and at least 32 key bytes"
            raise ImproperlyConfiguredException(detail=message)


@dataclass(frozen=True, slots=True)
class RecoveryCodeDigest:
    """Stored recovery-code digest carrying no recoverable credential."""

    account_id: str
    pepper_version: str
    digest: bytes = field(repr=False)

    def __post_init__(self) -> None:
        """Require exact HMAC-SHA-256 output and stable bindings."""
        digest = cast("object", self.digest)
        if (
            not strict_context_text(self.account_id)
            or not strict_context_text(self.pepper_version)
            or not isinstance(digest, bytes)
            or len(digest) != sha256().digest_size
        ):
            message = "Recovery-code digest requires account, version, and SHA-256 output"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class RecoveryCodeGrant:
    """Reveal-once recovery-code response."""

    codes: tuple[str, ...] = field(repr=False)


class StepUpCredential(WireStruct, frozen=True, kw_only=True):
    """Reveal-once transport-bound step-up credential."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"token"})

    token: str
    purpose: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class StepUpGrantState:
    """Digest-only one-time step-up state."""

    grant_digest: bytes = field(repr=False)
    transport_digest: bytes = field(repr=False)
    principal_id: str
    security_epoch: int
    purpose: str
    methods: frozenset[str]
    traits: frozenset[str]
    authenticated_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        """Validate exact bindings and a bounded UTC lifetime."""
        authenticated_at = aware_utc_time(self.authenticated_at)
        expires_at = aware_utc_time(self.expires_at)
        if (
            not strict_context_text(self.principal_id)
            or not valid_security_epoch(self.security_epoch)
            or not strict_context_text(self.purpose)
            or len(self.grant_digest) != sha256().digest_size
            or len(self.transport_digest) != sha256().digest_size
            or expires_at <= authenticated_at
            or expires_at - authenticated_at > _MAXIMUM_STEP_UP_TTL
        ):
            message = "Step-up record requires exact identity, transport, purpose, epoch, and lifetime bindings"
            raise ValueError(message)
        object.__setattr__(self, "authenticated_at", authenticated_at)
        object.__setattr__(self, "expires_at", expires_at)


class _ProvisioningURICallable(Protocol):
    """Keyword-only PyOTP provisioning URI callable contract."""

    def __call__(self, *, name: str | None = None, issuer_name: str | None = None) -> str:
        """Build an ``otpauth://`` provisioning URI."""
        ...  # pragma: no cover


def _encode_json(document: dict[str, object]) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _timedelta_to_us(value: timedelta) -> int:
    return (value.days * _SECONDS_PER_DAY + value.seconds) * _MICROSECONDS_PER_SECOND + value.microseconds


def _decode_iso_datetime(value: object) -> datetime:
    if not exact_str(value):
        msg = "Timestamp payload must be an ISO string"
        raise ValueError(msg)
    return aware_utc_time(datetime.fromisoformat(value))


def _decode_str_frozenset(value: object) -> frozenset[str]:
    if not exact_type(value, list):
        msg = "String set payload must be a list"
        raise ValueError(msg)
    items = cast("list[object]", value)
    if not all(exact_str(item) for item in items):
        msg = "String set payload elements must be strings"
        raise ValueError(msg)
    return frozenset(cast("list[str]", items))


def _encode_totp_policy(policy: TOTPPolicy) -> dict[str, object]:
    return {
        "digits": policy.digits,
        "period_seconds": policy.period_seconds,
        "algorithm": policy.algorithm,
        "allowed_drift_steps": policy.allowed_drift_steps,
        "enrollment_ttl_us": _timedelta_to_us(policy.enrollment_ttl),
    }


def _decode_totp_policy(value: object) -> TOTPPolicy:
    if not isinstance(value, Mapping):
        msg = "TOTP policy payload must be a mapping"
        raise TypeError(msg)
    policy_map = cast("Mapping[str, object]", value)
    digits = policy_map.get("digits")
    period_seconds = policy_map.get("period_seconds")
    algorithm = policy_map.get("algorithm")
    allowed_drift_steps = policy_map.get("allowed_drift_steps")
    enrollment_ttl_us = policy_map.get("enrollment_ttl_us")
    if (
        not exact_int(digits)
        or digits not in {6, 8}
        or not exact_int(period_seconds)
        or not exact_str(algorithm)
        or algorithm not in _ALGORITHMS
        or not exact_int(allowed_drift_steps)
        or not exact_int(enrollment_ttl_us)
        or enrollment_ttl_us <= 0
    ):
        msg = "TOTP policy payload is invalid"
        raise ValueError(msg)
    return TOTPPolicy(
        digits=cast("Literal[6, 8]", digits),
        period_seconds=period_seconds,
        algorithm=cast("Literal['SHA1', 'SHA256', 'SHA512']", algorithm),
        allowed_drift_steps=allowed_drift_steps,
        enrollment_ttl=timedelta(microseconds=enrollment_ttl_us),
    )


def _encode_totp_credential_data(
    protected_secret: ProtectedSecret, policy: TOTPPolicy, *, last_accepted_counter: int, last_used_at: datetime
) -> dict[str, object]:
    return {
        "ciphertext": encode_base64url(protected_secret.ciphertext),
        "key_version": protected_secret.key_version,
        "policy": _encode_totp_policy(policy),
        "last_accepted_counter": last_accepted_counter,
        "last_used_at": last_used_at.isoformat(),
    }


def _decode_pending_enrollment(enrollment_id: str, raw: bytes) -> PendingTOTPEnrollment:
    document = loads_bounded_json_object(raw, maximum_bytes=_MAX_EPHEMERAL_JSON_BYTES)
    method_id = document.get("method_id")
    account_id = document.get("account_id")
    ciphertext_raw = document.get("ciphertext")
    key_version = document.get("key_version")
    if (
        not exact_str(method_id)
        or not exact_str(account_id)
        or not exact_str(ciphertext_raw)
        or not exact_str(key_version)
    ):
        msg = "Pending TOTP enrollment payload is invalid"
        raise ValueError(msg)
    protected = ProtectedSecret(ciphertext=decode_random_unbounded(ciphertext_raw), key_version=key_version)
    return PendingTOTPEnrollment(
        enrollment_id=enrollment_id,
        method_id=method_id,
        account_id=account_id,
        protected_secret=protected,
        policy=_decode_totp_policy(document.get("policy")),
        created_at=_decode_iso_datetime(document.get("created_at")),
        expires_at=_decode_iso_datetime(document.get("expires_at")),
    )


def _decode_totp_method(record: CredentialState) -> TOTPMethod:
    if record.kind != "totp":
        msg = "Expected a TOTP credential record"
        raise ValueError(msg)
    ciphertext_raw = record.data.get("ciphertext")
    key_version = record.data.get("key_version")
    counter = record.data.get("last_accepted_counter")
    last_used_raw = record.data.get("last_used_at")
    if not exact_str(ciphertext_raw) or not exact_str(key_version) or not exact_int(counter) or counter < 0:
        msg = "TOTP credential record is invalid"
        raise ValueError(msg)
    last_used_at = None if last_used_raw is None else _decode_iso_datetime(last_used_raw)
    protected = ProtectedSecret(ciphertext=decode_random_unbounded(ciphertext_raw), key_version=key_version)
    return TOTPMethod(
        method_id=record.credential_id,
        account_id=record.account_id,
        protected_secret=protected,
        policy=_decode_totp_policy(record.data.get("policy")),
        last_accepted_counter=counter,
        created_at=record.created_at,
        last_used_at=last_used_at,
    )


def _decode_step_up_grant(raw: bytes, *, grant_digest: bytes) -> StepUpGrantState:
    document = loads_bounded_json_object(raw, maximum_bytes=_MAX_EPHEMERAL_JSON_BYTES)
    transport_hex = document.get("transport_digest")
    principal_id = document.get("principal_id")
    security_epoch = document.get("security_epoch")
    purpose = document.get("purpose")
    if (
        not exact_str(transport_hex)
        or not exact_str(principal_id)
        or not exact_int(security_epoch)
        or not exact_str(purpose)
    ):
        msg = "Step-up grant payload is invalid"
        raise ValueError(msg)
    return StepUpGrantState(
        grant_digest=grant_digest,
        transport_digest=bytes.fromhex(transport_hex),
        principal_id=principal_id,
        security_epoch=security_epoch,
        purpose=purpose,
        methods=_decode_str_frozenset(document.get("methods")),
        traits=_decode_str_frozenset(document.get("traits")),
        authenticated_at=_decode_iso_datetime(document.get("authenticated_at")),
        expires_at=_decode_iso_datetime(document.get("expires_at")),
    )


def _build_recovery_set_record(
    account_id: str, digests: tuple[RecoveryCodeDigest, ...], *, now: datetime
) -> CredentialState:
    return CredentialState(
        credential_id=_RECOVERY_SET_ID,
        account_id=account_id,
        kind="recovery_set",
        data={"digests": [{"pepper_version": entry.pepper_version, "digest": entry.digest.hex()} for entry in digests]},
        version=0,
        created_at=now,
    )


def _parse_recovery_entries(raw_entries: object) -> list[dict[str, str]]:
    if not exact_type(raw_entries, list) and not exact_type(raw_entries, tuple):
        msg = "Recovery code set payload must be a sequence"
        raise ValueError(msg)
    parsed: list[dict[str, str]] = []
    for entry in cast("Sequence[object]", raw_entries):
        if not isinstance(entry, Mapping):
            msg = "Recovery code entry must be a mapping"
            raise TypeError(msg)
        entry_map = cast("Mapping[str, object]", entry)
        entry_version = entry_map.get("pepper_version")
        entry_hex = entry_map.get("digest")
        if not exact_str(entry_version) or not exact_str(entry_hex):
            msg = "Recovery code entry is invalid"
            raise ValueError(msg)
        digest_bytes = bytes.fromhex(entry_hex)
        if len(digest_bytes) != sha256().digest_size:
            msg = "Recovery code digest must be SHA-256 length"
            raise ValueError(msg)
        parsed.append({"pepper_version": entry_version, "digest": digest_bytes.hex()})
    return parsed


def _default_totp_secret() -> str:
    import pyotp  # noqa: PLC0415

    return pyotp.random_base32(length=32)


@dataclass(slots=True)
class MFAService:
    """Orchestrate protected TOTP enrollment and replay-safe verification."""

    credentials: CredentialStore
    store: Store | _SecurityStore
    secret_protector: SecretProtector
    policy: TOTPPolicy = field(default_factory=TOTPPolicy)
    issuer: str = "Litestar Security"
    clock: Callable[[], datetime] = field(default=utc_now, repr=False, compare=False)
    secret_generator: Callable[[], str] = field(default=_default_totp_secret, repr=False, compare=False)
    identifiers: Callable[[], str] = field(default=lambda: token_urlsafe(18), repr=False, compare=False)
    recovery_peppers: tuple[RecoveryCodePepper, ...] = field(default=(), repr=False)
    recovery_code_count: int = _RECOVERY_CODE_COUNT
    recovery_entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    events: SecurityEventSink = field(default_factory=NoOpSecurityEventSink, repr=False, compare=False)
    event_ids: Callable[[], str] = field(default=new_event_id, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate structural capabilities and stable issuer configuration."""
        ensure_pyotp()
        credentials = cast("object", self.credentials)
        secret_protector = cast("object", self.secret_protector)
        if not isinstance(credentials, CredentialStore):
            message = "MFA service credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=message)
        if not callable(cast("object", self.clock)):
            message = "MFA service clock must be callable"
            raise ImproperlyConfiguredException(detail=message)
        self._store = coerce_store(self.store, clock=self.clock, label="MFA service store")
        if not isinstance(secret_protector, SecretProtector):
            message = "MFA secret protector must implement SecretProtector"
            raise ImproperlyConfiguredException(detail=message)
        if not strict_context_text(self.issuer):
            message = "MFA issuer must be non-blank text"
            raise ImproperlyConfiguredException(detail=message)
        self.recovery_peppers = tuple(self.recovery_peppers)

    async def begin_totp_enrollment(
        self, account_id: str, *, label: str
    ) -> TOTPProvisioningGrant | VerificationUnavailable:
        """Create and persist one reveal-once TOTP enrollment.

        Args:
            account_id: The account gaining the method.
            label: The account label shown by an authenticator.

        Returns:
            A reveal-once provisioning URI or sanitized operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            enrollment_id = self.identifiers()
            method_id = self.identifiers()
            secret = self.secret_generator()
            self._validate_secret(secret)
            key_version = self.secret_protector.active_key_version
            associated_data = self._totp_associated_data(account_id, method_id, key_version)
            protected = await self.secret_protector.protect(secret.encode("ascii"), associated_data=associated_data)
            if protected.key_version != key_version:
                return VerificationUnavailable()
            pending = PendingTOTPEnrollment(
                enrollment_id=enrollment_id,
                method_id=method_id,
                account_id=account_id,
                protected_secret=protected,
                policy=self.policy,
                created_at=now,
                expires_at=now + self.policy.enrollment_ttl,
            )
            totp = self._totp(secret, self.policy)
            provisioning_uri = cast("_ProvisioningURICallable", totp.provisioning_uri)
            uri = provisioning_uri(name=label, issuer_name=self.issuer)
            payload = _encode_json({
                "method_id": method_id,
                "account_id": account_id,
                "ciphertext": encode_base64url(protected.ciphertext),
                "key_version": protected.key_version,
                "policy": _encode_totp_policy(self.policy),
                "created_at": pending.created_at.isoformat(),
                "expires_at": pending.expires_at.isoformat(),
            })
            written = await self._store.put(
                _TOTP_ENROLL_NAMESPACE, enrollment_id, payload, ttl=self.policy.enrollment_ttl, overwrite=False
            )
            if not written:
                return VerificationUnavailable()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await emit_security_event(
            self.events,
            SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_TOTP_ENROLL,
                outcome=OUTCOME_CREATED,
                account_id=account_id,
            ),
        )
        return TOTPProvisioningGrant(
            enrollment_id=enrollment_id, method_id=method_id, provisioning_uri=uri, expires_at=pending.expires_at
        )

    async def activate_totp(
        self, account_id: str, enrollment_id: str, code: str
    ) -> TOTPMethod | InvalidCredentials | VerificationUnavailable:
        """Verify and atomically consume a pending enrollment.

        Args:
            account_id: The expected enrollment owner.
            enrollment_id: The pending enrollment.
            code: The presented TOTP value.

        Returns:
            The active method, generic invalid credentials, or operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            verified = await self._verify_pending_totp(account_id, enrollment_id, code, now=now)
            if verified is None:
                return InvalidCredentials()
            enrollment, counter = verified
            method = await self._commit_totp_activation(
                account_id, enrollment_id, enrollment, counter=counter, now=now, recovery_digests=None
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if method is None:
            return InvalidCredentials()
        return method

    async def activate_totp_with_recovery_codes(
        self, account_id: str, enrollment_id: str, code: str
    ) -> RecoveryCodeGrant | InvalidCredentials | VerificationUnavailable:
        """Activate one enrollment and replace recovery codes in one atomic commit.

        Args:
            account_id: The expected enrollment owner.
            enrollment_id: The pending enrollment.
            code: The presented TOTP value.

        Returns:
            Reveal-once recovery codes, generic invalid credentials, or an
            operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            verified = await self._verify_pending_totp(account_id, enrollment_id, code, now=now)
            if verified is None:
                return InvalidCredentials()
            enrollment, counter = verified
            codes, digests = self._build_recovery_codes(account_id)
            method = await self._commit_totp_activation(
                account_id, enrollment_id, enrollment, counter=counter, now=now, recovery_digests=digests
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if method is None:
            return InvalidCredentials()
        await emit_security_event(
            self.events,
            SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_TOTP_VERIFY,
                outcome=OUTCOME_VERIFIED,
                account_id=account_id,
            ),
        )
        await emit_security_event(
            self.events,
            SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_RECOVERY_REPLACE,
                outcome=OUTCOME_CREATED,
                account_id=account_id,
            ),
        )
        return RecoveryCodeGrant(codes=codes)

    async def verify_totp(
        self, account_id: str, method_id: str, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Verify a TOTP and atomically prevent counter replay.

        Args:
            account_id: The expected method owner.
            method_id: The active method.
            code: The presented TOTP value.

        Returns:
            Fresh TOTP evidence, generic invalid credentials, or operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            record = await self.credentials.get(account_id, "totp", method_id)
            if record is None:
                return InvalidCredentials()
            method = _decode_totp_method(record)
            secret = await self._recover_secret(account_id, method_id, method.protected_secret)
            counter = self._accepted_counter(secret, code, now, method.policy)
            if counter is None or counter <= method.last_accepted_counter:
                return InvalidCredentials()
            updated_data = dict(record.data)
            updated_data["last_accepted_counter"] = counter
            updated_data["last_used_at"] = now.isoformat()
            updated = replace(record, data=updated_data, version=record.version + 1, updated_at=now)
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_TOTP_VERIFY,
                outcome=OUTCOME_VERIFIED,
                account_id=account_id,
            )
            committed = await self.credentials.compare_and_update(
                account_id, "totp", method_id, expected_version=record.version, updated=updated, event=event
            )
            if not committed:
                return InvalidCredentials()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await emit_security_event(self.events, event)
        return AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"}))

    async def verify_any_totp(
        self, account_id: str, code: str, *, method_ids: Sequence[str] | None = None
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Verify a TOTP code against candidate active TOTP methods.

        When ``method_ids`` is omitted, active ``kind == "totp"`` methods are
        loaded from ``self.credentials``. Verification stops on the first
        matching method; a method that cannot be checked does not block the
        remaining candidates.

        Args:
            account_id: The expected method owner.
            code: The presented TOTP value.
            method_ids: Optional explicit candidate TOTP method identifiers.

        Returns:
            Fresh TOTP evidence, generic invalid credentials, or operational
            failure when no candidate matched and at least one could not be checked.
        """
        if method_ids is None:
            try:
                records = await self.credentials.list_for_account(account_id, kind="totp")
                candidates = tuple(sorted(record.credential_id for record in records))
            except Exception:  # noqa: BLE001
                return VerificationUnavailable()
        else:
            candidates = tuple(method_ids)
        unavailable = False
        for method_id in candidates:
            if method_id.__class__ is not str:
                return InvalidCredentials()
            outcome = await self.verify_totp(account_id, method_id, code)
            if isinstance(outcome, AuthenticationEvidence):
                return outcome
            unavailable = unavailable or isinstance(outcome, VerificationUnavailable)
        return VerificationUnavailable() if unavailable else InvalidCredentials()

    async def generate_recovery_codes(self, account_id: str) -> RecoveryCodeGrant | VerificationUnavailable:
        """Atomically replace and reveal one set of recovery codes.

        Args:
            account_id: The account receiving the replacement set.

        Returns:
            Reveal-once codes or a sanitized operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            codes, digests = self._build_recovery_codes(account_id)
            record = _build_recovery_set_record(account_id, digests, now=now)
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_RECOVERY_REPLACE,
                outcome=OUTCOME_UPDATED,
                account_id=account_id,
            )
            created = await self.credentials.create(record, replace_existing=True, event=event)
            if not created:
                return VerificationUnavailable()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await emit_security_event(self.events, event)
        return RecoveryCodeGrant(codes=codes)

    async def consume_recovery_code(
        self, account_id: str, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Verify and atomically consume one recovery code.

        Args:
            account_id: The expected code owner.
            code: The reveal-once recovery credential.

        Returns:
            Recovery evidence, generic invalid credentials, or operational failure.
        """
        try:
            version = self._recovery_code_version(code)
            pepper = next((candidate for candidate in self.recovery_peppers if candidate.key_version == version), None)
            if pepper is None:
                return InvalidCredentials()
            digest = self._recovery_digest(pepper, account_id, code)
        except (TypeError, ValueError):
            return InvalidCredentials()
        try:
            now = aware_utc_time(self.clock())
            record = await self.credentials.get(account_id, "recovery_set", _RECOVERY_SET_ID)
            if record is None:
                return InvalidCredentials()
            parsed = _parse_recovery_entries(record.data.get("digests"))
            matched_index = self._match_recovery_digest(parsed, version=version, digest=digest)
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_RECOVERY_CONSUME,
                outcome=OUTCOME_VERIFIED,
                account_id=account_id,
            )
            committed = matched_index is not None and await self.credentials.compare_and_update(
                account_id,
                "recovery_set",
                _RECOVERY_SET_ID,
                expected_version=record.version,
                updated=replace(
                    record,
                    data={"digests": [entry for index, entry in enumerate(parsed) if index != matched_index]},
                    version=record.version + 1,
                    updated_at=now,
                ),
                event=event,
            )
            if not committed:
                return InvalidCredentials()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await emit_security_event(self.events, event)
        return AuthenticationEvidence(
            mechanism="recovery-code", slot="mfa", authenticated_at=now, methods=frozenset({"recovery-code"})
        )

    async def remove_totp_method(
        self, account_id: str, method_id: str
    ) -> RevokeLoginMethodOutcome | VerificationUnavailable:
        """Remove a TOTP method through the shared final-method-safe operation.

        Args:
            account_id: The owning account.
            method_id: The TOTP method to remove.

        Returns:
            The atomic revocation result or sanitized operational failure.
        """
        try:
            now = aware_utc_time(self.clock())
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=MFA_TOTP_REMOVE,
                outcome=OUTCOME_REVOKED,
                account_id=account_id,
            )
            return await self.credentials.remove(account_id, "totp", method_id, require_remaining=True, event=event)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()

    async def _commit_totp_activation(
        self,
        account_id: str,
        enrollment_id: str,
        enrollment: PendingTOTPEnrollment,
        *,
        counter: int,
        now: datetime,
        recovery_digests: tuple[RecoveryCodeDigest, ...] | None,
    ) -> TOTPMethod | None:
        popped = await self._store.pop(_TOTP_ENROLL_NAMESPACE, enrollment_id)
        if popped is None:
            return None
        totp_record = CredentialState(
            credential_id=enrollment.method_id,
            account_id=account_id,
            kind="totp",
            data=_encode_totp_credential_data(
                enrollment.protected_secret, enrollment.policy, last_accepted_counter=counter, last_used_at=now
            ),
            version=0,
            created_at=now,
        )
        additional: tuple[CredentialState, ...] = ()
        replace_additional = False
        if recovery_digests is not None:
            additional = (_build_recovery_set_record(account_id, recovery_digests, now=now),)
            replace_additional = True
        event = SecurityEvent(
            event_id=self.event_ids(),
            occurred_at=now,
            operation=MFA_TOTP_VERIFY,
            outcome=OUTCOME_VERIFIED,
            account_id=account_id,
        )
        created = await self.credentials.create(
            totp_record,
            event=event,
            replace_existing=False,
            additional=additional,
            replace_additional=replace_additional,
        )
        if not created:
            return None
        return TOTPMethod(
            method_id=enrollment.method_id,
            account_id=account_id,
            protected_secret=enrollment.protected_secret,
            policy=enrollment.policy,
            last_accepted_counter=counter,
            created_at=now,
            last_used_at=now,
        )

    @staticmethod
    def _match_recovery_digest(entries: list[dict[str, str]], *, version: str, digest: bytes) -> int | None:
        version_bytes = version.encode("utf-8")
        matched_index: int | None = None
        for index, entry in enumerate(entries):
            digest_matches = compare_digest(bytes.fromhex(entry["digest"]), digest)
            version_matches = compare_digest(entry["pepper_version"].encode("utf-8"), version_bytes)
            if digest_matches and version_matches and matched_index is None:
                matched_index = index
        return matched_index

    async def _recover_secret(self, account_id: str, method_id: str, protected: ProtectedSecret) -> str:
        associated_data = self._totp_associated_data(account_id, method_id, protected.key_version)
        plaintext = await self.secret_protector.unprotect(protected, associated_data=associated_data)
        secret = plaintext.decode("ascii")
        self._validate_secret(secret)
        return secret

    async def _verify_pending_totp(
        self, account_id: str, enrollment_id: str, code: str, *, now: datetime
    ) -> tuple[PendingTOTPEnrollment, int] | None:
        raw = await self._store.get(_TOTP_ENROLL_NAMESPACE, enrollment_id)
        if raw is None:
            return None
        enrollment = _decode_pending_enrollment(enrollment_id, raw)
        if enrollment.account_id != account_id or enrollment.expires_at <= now:
            return None
        secret = await self._recover_secret(account_id, enrollment.method_id, enrollment.protected_secret)
        counter = self._accepted_counter(secret, code, now, enrollment.policy)
        if counter is None:
            return None
        return enrollment, counter

    def _build_recovery_codes(self, account_id: str) -> tuple[tuple[str, ...], tuple[RecoveryCodeDigest, ...]]:
        peppers = self._validate_recovery_configuration(self.recovery_peppers, self.recovery_code_count)
        active = peppers[0]
        codes = self._generate_recovery_codes(active.key_version, self.recovery_code_count, self.recovery_entropy)
        digests = tuple(
            RecoveryCodeDigest(
                account_id=account_id,
                pepper_version=active.key_version,
                digest=self._recovery_digest(active, account_id, recovery_code),
            )
            for recovery_code in codes
        )
        return codes, digests

    @staticmethod
    def _validate_secret(secret: str) -> None:
        if not exact_str(cast("object", secret)):
            raise ValueError
        try:
            decoded = b32decode(secret, casefold=False)
        except (UnicodeEncodeError, ValueError):
            raise ValueError from None
        if len(decoded) * 8 < _MINIMUM_SECRET_BITS:
            raise ValueError

    @staticmethod
    def _totp(secret: str, policy: TOTPPolicy) -> "pyotp.TOTP":
        import pyotp  # noqa: PLC0415

        return pyotp.TOTP(
            secret, digits=policy.digits, digest=_ALGORITHMS[policy.algorithm], interval=policy.period_seconds
        )

    @classmethod
    def _accepted_counter(cls, secret: str, code: str, now: datetime, policy: TOTPPolicy) -> int | None:
        code_value = cast("object", code)
        if not exact_str(code_value) or len(code_value) != policy.digits or not code_value.isascii():
            return None
        if not code.isdigit():
            return None
        current = int(now.timestamp()) // policy.period_seconds
        generator = cls._totp(secret, policy)
        accepted: int | None = None
        for offset in range(-policy.allowed_drift_steps, policy.allowed_drift_steps + 1):
            counter = current + offset
            if counter >= 0 and compare_digest(generator.generate_otp(counter), code):
                accepted = counter
        return accepted

    @staticmethod
    def _totp_associated_data(account_id: str, method_id: str, key_version: str) -> bytes:
        values = (account_id, method_id, "totp", key_version)
        if not all(strict_context_text(value) and "\x00" not in value for value in values):
            raise ValueError
        return b"\x00".join(value.encode("utf-8") for value in values)

    @staticmethod
    def _validate_recovery_configuration(
        peppers: tuple[RecoveryCodePepper, ...], count: int
    ) -> tuple[RecoveryCodePepper, ...]:
        if (
            not peppers
            or len({pepper.key_version for pepper in peppers}) != len(peppers)
            or count.__class__ is not int
            or not 1 <= count <= _MAXIMUM_RECOVERY_CODE_COUNT
        ):
            raise ValueError
        return peppers

    @staticmethod
    def _generate_recovery_codes(key_version: str, count: int, entropy: Callable[[int], bytes]) -> tuple[str, ...]:
        codes: list[str] = []
        attempts = 0
        while len(codes) < count and attempts < count * 4:
            attempts += 1
            value = entropy(_RECOVERY_CODE_BYTES)
            value_object = cast("object", value)
            if not isinstance(value_object, bytes) or len(value_object) != _RECOVERY_CODE_BYTES:
                raise ValueError
            code = f"rc_{key_version}_{value.hex().upper()}"
            if code not in codes:
                codes.append(code)
        if len(codes) != count:
            raise ValueError
        return tuple(codes)

    @staticmethod
    def _recovery_code_version(code: str) -> str:
        code_value = cast("object", code)
        if not exact_str(code_value):
            raise TypeError
        parts = code_value.split("_")
        if (
            len(parts) != _RECOVERY_CODE_PARTS
            or parts[0] != "rc"
            or not strict_context_text(parts[1])
            or len(parts[2]) != _RECOVERY_CODE_BYTES * 2
            or parts[2] != parts[2].upper()
            or any(character not in "0123456789ABCDEF" for character in parts[2])
        ):
            raise ValueError
        return parts[1]

    @classmethod
    def _recovery_digest(cls, pepper: RecoveryCodePepper, account_id: str, code: str) -> bytes:
        cls._recovery_code_version(code)
        if not strict_context_text(account_id) or "\x00" in account_id:
            raise ValueError
        payload = (
            b"litestar-security:recovery-code:v2\x00" + account_id.encode("utf-8") + b"\x00" + code.encode("ascii")
        )
        return new_hmac(pepper.key, payload, sha256).digest()


@dataclass(slots=True)
class StepUpService:
    """Issue and consume opaque grants bound to one authenticated transport."""

    store: Store | _SecurityStore
    ttl: timedelta = _DEFAULT_STEP_UP_TTL
    clock: Callable[[], datetime] = field(default=utc_now, repr=False, compare=False)
    entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate the security store and bounded grant lifetime."""
        if not callable(cast("object", self.clock)):
            message = "Step-up service clock must be callable"
            raise ImproperlyConfiguredException(detail=message)
        self._store = coerce_store(self.store, clock=self.clock, label="Step-up service store")
        if not timedelta() < self.ttl <= _MAXIMUM_STEP_UP_TTL:
            message = "Step-up grant lifetime must be positive and at most fifteen minutes"
            raise ImproperlyConfiguredException(detail=message)

    async def issue(
        self,
        *,
        principal_id: str,
        security_epoch: int,
        purpose: str,
        transport_binding: bytes,
        evidence: AuthenticationEvidence,
    ) -> StepUpCredential | InvalidCredentials | VerificationUnavailable:
        """Issue one opaque grant from freshly verified factor evidence.

        Args:
            principal_id: Current authenticated principal.
            security_epoch: Current authoritative account epoch.
            purpose: Exact action the grant may authorize.
            transport_binding: Current session or token proof bytes.
            evidence: Factor evidence verified by an MFA or passkey service.

        Returns:
            A reveal-once grant or a sanitized rejection.
        """
        try:
            now = aware_utc_time(self.clock())
            if (
                not strict_context_text(principal_id)
                or not valid_security_epoch(security_epoch)
                or not strict_context_text(purpose)
                or not transport_binding
                or evidence.authenticated_at > now
                or now - evidence.authenticated_at > self.ttl
            ):
                return InvalidCredentials()
            raw_value = cast("object", self.entropy(_STEP_UP_TOKEN_BYTES))
            if not isinstance(raw_value, bytes) or len(raw_value) != _STEP_UP_TOKEN_BYTES:
                return VerificationUnavailable()
            token = encode_random(raw_value)
            expires_at = now + self.ttl
            grant_digest = sha256(token.encode("ascii")).digest()
            record = StepUpGrantState(
                grant_digest=grant_digest,
                transport_digest=sha256(transport_binding).digest(),
                principal_id=principal_id,
                security_epoch=security_epoch,
                purpose=purpose,
                methods=evidence.methods,
                traits=evidence.traits,
                authenticated_at=now,
                expires_at=expires_at,
            )
            payload = _encode_json({
                "transport_digest": record.transport_digest.hex(),
                "principal_id": record.principal_id,
                "security_epoch": record.security_epoch,
                "purpose": record.purpose,
                "methods": sorted(record.methods),
                "traits": sorted(record.traits),
                "authenticated_at": record.authenticated_at.isoformat(),
                "expires_at": record.expires_at.isoformat(),
            })
            written = await self._store.put(
                _STEP_UP_NAMESPACE, grant_digest.hex(), payload, ttl=self.ttl, overwrite=False
            )
            if not written:
                return VerificationUnavailable()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        return StepUpCredential(token=token, purpose=purpose, expires_at=expires_at)

    async def consume(
        self, token: str, *, principal_id: str, security_epoch: int, purpose: str, transport_binding: bytes
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Consume one exact principal, epoch, purpose, and transport binding.

        Args:
            token: Reveal-once opaque grant.
            principal_id: Current authenticated principal.
            security_epoch: Current authoritative account epoch.
            purpose: Exact protected action.
            transport_binding: Current session or token proof bytes.

        Returns:
            Purpose evidence only for the one winning atomic consumption.
        """
        try:
            now = aware_utc_time(self.clock())
            if (
                not strict_context_text(token)
                or not token.isascii()
                or not strict_context_text(principal_id)
                or not valid_security_epoch(security_epoch)
                or not strict_context_text(purpose)
                or not transport_binding
            ):
                return InvalidCredentials()
            grant_digest = sha256(token.encode("ascii")).digest()
            raw = await self._store.pop(_STEP_UP_NAMESPACE, grant_digest.hex())
            if raw is None:
                return InvalidCredentials()
            record = _decode_step_up_grant(raw, grant_digest=grant_digest)
            presented_transport = sha256(transport_binding).digest()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if (
            record.expires_at <= now
            or record.principal_id != principal_id
            or record.security_epoch != security_epoch
            or record.purpose != purpose
            or not compare_digest(record.transport_digest, presented_transport)
        ):
            return InvalidCredentials()
        return AuthenticationEvidence(
            mechanism="step-up",
            slot="mfa",
            authenticated_at=record.authenticated_at,
            expires_at=record.expires_at,
            methods=record.methods,
            traits=record.traits | frozenset({f"purpose:{purpose}"}),
        )
