"""Password change, recovery, and epoch-invalidation services."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hmac import compare_digest
from logging import getLogger
from typing import TYPE_CHECKING, Any, Generic, TypeVar

import msgspec
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._store import _SecurityStore, coerce_store
from litestar_security.accounts._internal import (
    DIGEST_BYTES,
    MAXIMUM_SECURITY_EPOCH,
    aware_utc_time,
    new_event_id,
    strict_text,
    utc_now,
    valid_security_epoch,
)
from litestar_security.accounts._operations import (
    OUTCOME_CHANGED,
    OUTCOME_REBOUND,
    OUTCOME_RESET,
    OUTCOME_REVOKED,
    PASSWORD_CHANGE,
    PASSWORD_FORCE_RESET,
    PASSWORD_REFRESH_REVOKE,
    PASSWORD_RESET,
    PASSWORD_SESSION_REBIND,
    PASSWORD_SESSION_REVOKE_OTHERS,
    RECOVERY,
    RECOVERY_CONSUME,
    SESSION_REVOKE_ALL_SUFFIX,
)
from litestar_security.accounts._passwords import PasswordHasher, PasswordPolicy, PasswordPolicyDecision
from litestar_security.accounts._purpose_tokens import (
    DEFAULT_TOKEN_ATTEMPTS,
    MAXIMUM_TOKEN_ATTEMPTS,
    NotificationCommand,
    PendingTokenIssue,
    PurposeTokenCodec,
    PurposeTokenProof,
    TokenIssue,
    approved_return_url,
)
from litestar_security.accounts._rate_limits import RateLimited, RateLimitGuard, validate_rate_limits
from litestar_security.accounts._records import (
    DEFAULT_REAUTHENTICATION_TTL,
    CredentialState,
    LifecycleAccepted,
    LifecycleRejected,
    PasswordChangeOutcome,
    PasswordChangeStatus,
    PasswordReauthenticationProof,
    PasswordResetOutcome,
    PasswordResetStatus,
    TokenPurpose,
    lifecycle_event,
    normalize_identifier,
)
from litestar_security.accounts._refresh import RefreshStore
from litestar_security.accounts._sessions import CreateSessionCommand, SessionStore
from litestar_security.accounts._stores import AccountStore, CredentialStore, NotifyCallback, is_async_callback
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.workers import run_shielded

if TYPE_CHECKING:
    from collections.abc import Callable


__all__ = ("PasswordChangeService", "RecoveryTokenService")


UserT = TypeVar("UserT")
_TokenRecordT = TypeVar("_TokenRecordT", "VerificationTokenRecord", "RecoveryTokenRecord")


_RECOVERY_TOKEN_LIFETIME = timedelta(minutes=30)
_RECOVERY_NAMESPACE = "recovery"


_LOGGER = getLogger(__name__)


class VerificationTokenRecord(msgspec.Struct, frozen=True, gc=False, kw_only=True, forbid_unknown_fields=True):
    """Serialized verification token record stored under ``"verify"``."""

    digest: str
    account_id: str
    expires_at: str
    attempts_remaining: int


class RecoveryTokenRecord(msgspec.Struct, frozen=True, gc=False, kw_only=True, forbid_unknown_fields=True):
    """Serialized recovery token record stored under ``"recovery"``."""

    digest: str
    account_id: str
    expires_at: str
    attempts_remaining: int
    issued_security_epoch: int


def build_password_credential(account_id: str, password_hash: str, occurred_at: datetime) -> CredentialState:
    """Build the canonical password credential state for storage."""
    return CredentialState(
        credential_id="password",
        account_id=account_id,
        kind="password",
        data={"password_hash": password_hash},
        version=0,
        created_at=occurred_at,
    )


def encode_verification_record(issue: PendingTokenIssue | TokenIssue, account_id: str) -> bytes:
    """Encode a verification token record as JSON bytes for the security store."""
    return msgspec.json.encode(
        VerificationTokenRecord(
            digest=issue.digest.hex(),
            account_id=account_id,
            expires_at=issue.expires_at.isoformat(),
            attempts_remaining=issue.maximum_attempts,
        )
    )


def encode_recovery_record(issue: PendingTokenIssue | TokenIssue, account_id: str, issued_security_epoch: int) -> bytes:
    """Encode a recovery token record as JSON bytes for the security store."""
    return msgspec.json.encode(
        RecoveryTokenRecord(
            digest=issue.digest.hex(),
            account_id=account_id,
            expires_at=issue.expires_at.isoformat(),
            attempts_remaining=issue.maximum_attempts,
            issued_security_epoch=issued_security_epoch,
        )
    )


async def safe_notify(callback: NotifyCallback | None, notification: NotificationCommand) -> None:
    """Invoke an optional async notification callback without surfacing failures."""
    if callback is None:
        return
    try:
        await callback(notification)
    except Exception:  # noqa: BLE001
        _LOGGER.error("Lifecycle notification delivery failed")  # noqa: TRY400


async def consume_store_token(
    store: _SecurityStore,
    *,
    namespace: str,
    proof: PurposeTokenProof,
    record_type: type[_TokenRecordT],
    occurred_at: datetime,
) -> _TokenRecordT | None:
    """Pop, validate expiry and digest, decrement attempts on mismatch, and return the valid record."""
    raw = await store.pop(namespace, proof.token_id)
    if raw is None:
        return None
    parsed = _decode_token_record(raw, record_type)
    if parsed is None:
        return None
    record, stored_digest, expires_at = parsed
    if expires_at <= occurred_at:
        return None
    if not compare_digest(stored_digest, proof.digest):
        remaining = record.attempts_remaining - 1
        if remaining > 0:
            updated = msgspec.structs.replace(record, attempts_remaining=remaining)
            await store.put(
                namespace, proof.token_id, msgspec.json.encode(updated), ttl=expires_at - occurred_at, overwrite=False
            )
        return None
    return record


def _map_reset_epoch_failure(status: PasswordChangeStatus) -> PasswordResetOutcome:
    if status is PasswordChangeStatus.CONFLICT:
        return PasswordResetOutcome(PasswordResetStatus.CONFLICT)
    if status is PasswordChangeStatus.EPOCH_EXHAUSTED:
        return PasswordResetOutcome(PasswordResetStatus.EPOCH_EXHAUSTED)
    return PasswordResetOutcome(PasswordResetStatus.INVALID)


def _decode_token_record(raw: object, record_type: type[_TokenRecordT]) -> tuple[_TokenRecordT, bytes, datetime] | None:
    if not isinstance(raw, bytes) or raw.__class__ is not bytes:
        return None
    try:
        record = msgspec.json.decode(raw, type=record_type)
        if len(record.digest) != DIGEST_BYTES * 2:
            return None
        digest = bytes.fromhex(record.digest)
        expires_at = aware_utc_time(datetime.fromisoformat(record.expires_at))
    except (AttributeError, TypeError, ValueError, msgspec.DecodeError):
        return None
    if (
        len(digest) != DIGEST_BYTES
        or not strict_text(record.account_id)
        or record.attempts_remaining.__class__ is not int
        or not 1 <= record.attempts_remaining <= MAXIMUM_TOKEN_ATTEMPTS
    ):
        return None
    if isinstance(record, RecoveryTokenRecord) and not valid_security_epoch(record.issued_security_epoch):
        return None
    return record, digest, expires_at


@dataclass(frozen=True, slots=True)
class PasswordChangeService(Generic[UserT]):
    """Apply authenticated or administrative password changes and epoch invalidation."""

    accounts: AccountStore[UserT] = field(repr=False)
    credentials: CredentialStore = field(repr=False)
    hasher: PasswordHasher = field(repr=False)
    password_policy: PasswordPolicy = field(default_factory=PasswordPolicy, repr=False)
    sessions: SessionStore[Any] | None = field(default=None, repr=False)
    refresh_tokens: RefreshStore | None = field(default=None, repr=False)
    evidence_ttl: timedelta = DEFAULT_REAUTHENTICATION_TTL
    clock: "Callable[[], datetime]" = field(default=utc_now, repr=False, compare=False)
    event_ids: "Callable[[], str]" = field(default=new_event_id, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate unified account, credential, hashing, and optional transport cleanup ports."""
        if not isinstance(object.__getattribute__(self, "accounts"), AccountStore):
            msg = "Password change accounts must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "credentials"), CredentialStore):
            msg = "Password change credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "hasher"), PasswordHasher):
            msg = "Password change hasher must implement PasswordHasher"
            raise ImproperlyConfiguredException(detail=msg)
        if object.__getattribute__(self, "password_policy").__class__ is not PasswordPolicy:
            msg = "Password change policy must be PasswordPolicy"
            raise ImproperlyConfiguredException(detail=msg)
        if self.sessions is not None and not isinstance(object.__getattribute__(self, "sessions"), SessionStore):
            msg = "Password change sessions must implement SessionStore"
            raise ImproperlyConfiguredException(detail=msg)
        if self.refresh_tokens is not None and not isinstance(
            object.__getattribute__(self, "refresh_tokens"), RefreshStore
        ):
            msg = "Password change refresh tokens must implement RefreshStore"
            raise ImproperlyConfiguredException(detail=msg)
        if (
            self.evidence_ttl.__class__ is not timedelta
            or self.evidence_ttl <= timedelta(0)
            or self.evidence_ttl > DEFAULT_REAUTHENTICATION_TTL
            or not callable(self.clock)
            or not callable(self.event_ids)
        ):
            msg = "Password change evidence lifetime and hooks must be valid"
            raise ImproperlyConfiguredException(detail=msg)

    async def change(
        self,
        account_id: str,
        password: str,
        *,
        proof: PasswordReauthenticationProof,
        normalized_identifier: str | None = None,
        current_session_id: str | None = None,
        replacement_session: CreateSessionCommand | None = None,
        compromise: bool = False,
        now: datetime | None = None,
    ) -> (
        PasswordChangeOutcome
        | PasswordPolicyDecision
        | InvalidCredentials
        | LifecycleRejected
        | VerificationUnavailable
    ):
        """Change a password after recent proof and preserve only an explicitly rebound session.

        Args:
            account_id: The account whose password to replace.
            password: The replacement password, checked against policy first.
            proof: Recent password evidence, bound to the account and its epoch.
            normalized_identifier: The identifier, rejected as a password.
            current_session_id: The caller's session, kept when a replacement is supplied.
            replacement_session: The prepared rebind, so the caller keeps a usable session.
            compromise: Revoke the caller's own session with the others instead of rebinding.
            now: Override the clock, for tests and replayable changes.

        Returns:
            The change outcome, a policy violation, or a sanitized failure. A
            successful change advances the security epoch, which invalidates every
            credential issued before it.
        """
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
        except (AttributeError, TypeError, ValueError):
            return LifecycleRejected()
        if not self._recent_password_proof(account_id, proof, occurred_at):
            return InvalidCredentials()
        return await self._replace(
            account_id,
            password,
            expected_epoch=proof.security_epoch,
            normalized_identifier=normalized_identifier,
            current_session_id=current_session_id,
            replacement_session=replacement_session,
            compromise=compromise,
            occurred_at=occurred_at,
            operation=PASSWORD_CHANGE,
        )

    async def force_reset(
        self,
        account_id: str,
        password: str,
        *,
        expected_epoch: int,
        normalized_identifier: str | None = None,
        now: datetime | None = None,
    ) -> PasswordChangeOutcome | PasswordPolicyDecision | LifecycleRejected | VerificationUnavailable:
        """Perform an application-authorized reset without registering an admin route.

        No generated route reaches this. The library ships no administrative
        endpoint, so an application that needs one authorizes it itself and calls
        this directly.

        Args:
            account_id: The account whose password to replace.
            password: The replacement password, checked against policy first.
            expected_epoch: The epoch the caller read; a different stored epoch is a conflict.
            normalized_identifier: The identifier, rejected as a password.
            now: Override the clock, for tests and replayable resets.

        Returns:
            The change outcome, a policy violation, or a sanitized failure.
        """
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
        except (AttributeError, TypeError, ValueError):
            return LifecycleRejected()
        return await self._replace(
            account_id,
            password,
            expected_epoch=expected_epoch,
            normalized_identifier=normalized_identifier,
            current_session_id=None,
            replacement_session=None,
            compromise=True,
            occurred_at=occurred_at,
            operation=PASSWORD_FORCE_RESET,
        )

    async def _replace(  # noqa: PLR0911
        self,
        account_id: str,
        password: str,
        *,
        expected_epoch: int,
        normalized_identifier: str | None,
        current_session_id: str | None,
        replacement_session: CreateSessionCommand | None,
        compromise: bool,
        occurred_at: datetime,
        operation: str,
    ) -> PasswordChangeOutcome | PasswordPolicyDecision | LifecycleRejected | VerificationUnavailable:
        if (
            not strict_text(account_id)
            or not valid_security_epoch(expected_epoch)
            or not self._valid_rebind(
                account_id,
                occurred_at,
                current_session_id=current_session_id,
                replacement_session=replacement_session,
                compromise=compromise,
            )
        ):
            return LifecycleRejected()
        if expected_epoch == MAXIMUM_SECURITY_EPOCH:
            return PasswordChangeOutcome(PasswordChangeStatus.EPOCH_EXHAUSTED)
        try:
            policy_result = self.password_policy.check(password, normalized_identifier=normalized_identifier)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not policy_result.accepted:
            return policy_result
        try:
            password_hash = await self.hasher.hash(password)
            result = await self.accounts.bump_epoch(
                account_id,
                expected_epoch=expected_epoch,
                event=lifecycle_event(
                    self.event_ids, occurred_at, operation=operation, outcome=OUTCOME_CHANGED, account_id=account_id
                ),
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if result.status is not PasswordChangeStatus.CHANGED:
            return result
        new_epoch = result.security_epoch
        if new_epoch is None or new_epoch != expected_epoch + 1:
            return VerificationUnavailable()
        try:
            created = await self.credentials.create(
                build_password_credential(account_id, password_hash, occurred_at),
                replace_existing=True,
                event=lifecycle_event(
                    self.event_ids, occurred_at, operation=operation, outcome=OUTCOME_CHANGED, account_id=account_id
                ),
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not created:
            return VerificationUnavailable()
        await run_shielded(
            self._cleanup_after_change(
                account_id,
                new_epoch,
                occurred_at,
                current_session_id=current_session_id,
                replacement_session=replacement_session,
                compromise=compromise,
            )
        )
        return result

    def _valid_rebind(
        self,
        account_id: str,
        occurred_at: datetime,
        *,
        current_session_id: str | None,
        replacement_session: CreateSessionCommand | None,
        compromise: bool,
    ) -> bool:
        if compromise and (current_session_id is not None or replacement_session is not None):
            return False
        if (current_session_id is None) != (replacement_session is None):
            return False
        if current_session_id is None:
            return True
        if self.sessions is None or not strict_text(current_session_id) or replacement_session is None:
            return False
        try:
            expires_at = aware_utc_time(replacement_session.expires_at)
        except (AttributeError, ValueError):
            return False
        return (
            replacement_session.__class__ is CreateSessionCommand
            and replacement_session.account_id == account_id
            and strict_text(replacement_session.session_id)
            and replacement_session.session_id != current_session_id
            and expires_at > occurred_at
        )

    def _recent_password_proof(self, account_id: str, proof: object, occurred_at: datetime) -> bool:
        if (
            not isinstance(proof, PasswordReauthenticationProof)
            or proof.__class__ is not PasswordReauthenticationProof
            or not strict_text(account_id)
        ):
            return False
        return (
            compare_digest(proof.account_id.encode("utf-8"), account_id.encode("utf-8"))
            and proof.authenticated_at <= occurred_at
            and occurred_at - proof.authenticated_at <= self.evidence_ttl
            and occurred_at <= proof.expires_at
        )

    async def _cleanup_after_change(
        self,
        account_id: str,
        security_epoch: int,
        occurred_at: datetime,
        *,
        current_session_id: str | None,
        replacement_session: CreateSessionCommand | None,
        compromise: bool,
    ) -> None:
        if compromise or current_session_id is None or replacement_session is None:
            await _revoke_all_credentials(
                account_id=account_id,
                sessions=self.sessions,
                refresh_tokens=self.refresh_tokens,
                occurred_at=occurred_at,
                event_ids=self.event_ids,
                operation="local.password",
            )
            return
        if self.refresh_tokens is not None:
            await _revoke_refresh_tokens(
                self.refresh_tokens, account_id, occurred_at, self.event_ids, operation=PASSWORD_REFRESH_REVOKE
            )
        if self.sessions is None:
            return
        try:
            await self.sessions.revoke_other_sessions(
                account_id,
                current_session_id,
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=PASSWORD_SESSION_REVOKE_OTHERS,
                    outcome=OUTCOME_REVOKED,
                    account_id=account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            _LOGGER.error("Password session cleanup failed")  # noqa: TRY400
        try:
            await self.sessions.rebind(
                current_session_id,
                replace(replacement_session, account_id=account_id, security_epoch=security_epoch),
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=PASSWORD_SESSION_REBIND,
                    outcome=OUTCOME_REBOUND,
                    account_id=account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            _LOGGER.error("Password session rebind failed")  # noqa: TRY400


@dataclass(frozen=True, slots=True)
class RecoveryTokenService(Generic[UserT]):
    """Issue enumeration-resistant password-recovery tokens via a Litestar ``Store``."""

    accounts: AccountStore[UserT] = field(repr=False)
    credentials: CredentialStore = field(repr=False)
    store: Store | _SecurityStore = field(repr=False)
    tokens: PurposeTokenCodec = field(repr=False)
    hasher: PasswordHasher = field(repr=False)
    on_notify: NotifyCallback | None = field(default=None, repr=False)
    password_policy: PasswordPolicy = field(default_factory=PasswordPolicy, repr=False)
    sessions: SessionStore[Any] | None = field(default=None, repr=False)
    refresh_tokens: RefreshStore | None = field(default=None, repr=False)
    lifetime: timedelta = _RECOVERY_TOKEN_LIFETIME
    maximum_attempts: int = DEFAULT_TOKEN_ATTEMPTS
    return_url: str | None = None
    clock: "Callable[[], datetime]" = field(default=utc_now, repr=False, compare=False)
    normalizer: "Callable[[str], str]" = field(default=normalize_identifier, repr=False, compare=False)
    event_ids: "Callable[[], str]" = field(default=new_event_id, repr=False, compare=False)
    rate_limits: RateLimitGuard | None = field(default=None, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate unified stores, security store, token codec, callback, and hooks."""
        validate_rate_limits(self.rate_limits, name="Recovery token service")
        if not isinstance(object.__getattribute__(self, "accounts"), AccountStore):
            msg = "Recovery token accounts must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "credentials"), CredentialStore):
            msg = "Recovery token credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=msg)
        if object.__getattribute__(self, "tokens").__class__ is not PurposeTokenCodec:
            msg = "Recovery token codec must be PurposeTokenCodec"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "hasher"), PasswordHasher):
            msg = "Recovery token hasher must implement PasswordHasher"
            raise ImproperlyConfiguredException(detail=msg)
        on_notify_value: object = object.__getattribute__(self, "on_notify")
        if on_notify_value is not None and not is_async_callback(on_notify_value):
            msg = "Recovery token on_notify must be an async callback"
            raise ImproperlyConfiguredException(detail=msg)
        if object.__getattribute__(self, "password_policy").__class__ is not PasswordPolicy:
            msg = "Recovery token password policy must be PasswordPolicy"
            raise ImproperlyConfiguredException(detail=msg)
        if self.sessions is not None and not isinstance(object.__getattribute__(self, "sessions"), SessionStore):
            msg = "Recovery token sessions must implement SessionStore"
            raise ImproperlyConfiguredException(detail=msg)
        if self.refresh_tokens is not None and not isinstance(
            object.__getattribute__(self, "refresh_tokens"), RefreshStore
        ):
            msg = "Recovery token refresh tokens must implement RefreshStore"
            raise ImproperlyConfiguredException(detail=msg)
        validate_lifecycle_configuration(
            lifetime=self.lifetime,
            attempts=self.maximum_attempts,
            return_url=self.return_url,
            clock=self.clock,
            normalizer=self.normalizer,
            event_ids=self.event_ids,
            name="Recovery token service",
        )
        object.__setattr__(self, "_store", coerce_store(self.store, clock=self.clock, label="Recovery token store"))

    async def request(
        self, identifier: str, *, now: datetime | None = None, client_key: str | None = None
    ) -> LifecycleAccepted | RateLimited | VerificationUnavailable:
        """Always return the shared response after one token-HMAC work class.

        Active accounts store a short-lived ``"recovery"`` entry in
        :attr:`store` and invoke :attr:`on_notify`. Absent or inactive
        identifiers issue a matching ``store.get`` probe without mutating
        state or sending notifications.

        Args:
            identifier: The submitted identifier.
            now: Override the clock, for tests and replayable requests.
            client_key: The caller identity for the rate-limit bucket.

        Returns:
            The same acceptance for every identifier, ``RateLimited`` when the
            budget is spent, or ``VerificationUnavailable`` when rate limiting failed.
        """
        limited = await check_identifier_rate_limit(
            self.rate_limits,
            operation=RECOVERY,
            identifier=identifier,
            normalizer=self.normalizer,
            client_key=client_key,
        )
        if limited is not None:
            return limited
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
            normalized_identifier = self.normalizer(identifier)
            issued = self.tokens.issue(
                TokenPurpose.RECOVERY,
                now=occurred_at,
                lifetime=self.lifetime,
                template="local.recovery",
                destination=normalized_identifier,
                return_url=self.return_url,
                maximum_attempts=self.maximum_attempts,
            )
            account = await self.accounts.find_for_login(normalized_identifier) if normalized_identifier else None
            if account is not None and account.active:
                issue, notification = issued.bind(account.account_id, security_epoch=account.security_epoch)
                payload = encode_recovery_record(issue, account.account_id, account.security_epoch)
                stored = await self._store.put(
                    _RECOVERY_NAMESPACE, issue.token_id, payload, ttl=self.lifetime, overwrite=False
                )
                if stored:
                    await safe_notify(self.on_notify, notification)
            else:
                await self._store.get(_RECOVERY_NAMESPACE, issued.issue.token_id)
        except Exception:  # noqa: BLE001
            _LOGGER.error("Recovery token request failed")  # noqa: TRY400
        return LifecycleAccepted()

    async def reset(  # noqa: PLR0911
        self, token: object, password: str, *, now: datetime | None = None, client_key: str | None = None
    ) -> PasswordResetOutcome | PasswordPolicyDecision | RateLimited | VerificationUnavailable:
        """Pop the ``"recovery"`` token, advance the epoch, update the password, and revoke sessions.

        Only the client bucket applies: the presented value is a recovery token,
        and digesting it into a bucket key would let a limiter backend become a
        record of which tokens were attempted.

        Args:
            token: The presented recovery token.
            password: The replacement password, checked against policy first.
            now: Override the clock, for tests and replayable resets.
            client_key: The caller identity for the rate-limit bucket.

        Returns:
            The reset outcome, a policy violation, ``RateLimited`` when the budget
            is spent, or ``VerificationUnavailable`` when a dependency failed.
        """
        limited = await self._check_reset_rate_limit(client_key)
        if limited is not None:
            return limited
        proof = self.tokens.proof(token, expected_purpose=TokenPurpose.RECOVERY)
        if proof is None:
            return PasswordResetOutcome(PasswordResetStatus.INVALID)
        try:
            policy_result = self.password_policy.check(password)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not policy_result.accepted:
            return policy_result
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
            password_hash = await self.hasher.hash(password)
            record = await consume_store_token(
                self._store,
                namespace=_RECOVERY_NAMESPACE,
                proof=proof,
                record_type=RecoveryTokenRecord,
                occurred_at=occurred_at,
            )
            if record is None:
                return PasswordResetOutcome(PasswordResetStatus.INVALID)
            epoch_result = await self.accounts.bump_epoch(
                record.account_id,
                expected_epoch=record.issued_security_epoch,
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=RECOVERY_CONSUME,
                    outcome=OUTCOME_RESET,
                    account_id=record.account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if epoch_result.status is not PasswordChangeStatus.CHANGED:
            return _map_reset_epoch_failure(epoch_result.status)
        new_epoch = epoch_result.security_epoch
        if new_epoch is None or new_epoch != record.issued_security_epoch + 1:
            return VerificationUnavailable()
        return await self._update_password_and_revoke(record.account_id, password_hash, new_epoch, occurred_at)

    async def _update_password_and_revoke(
        self, account_id: str, password_hash: str, new_epoch: int, occurred_at: datetime
    ) -> PasswordResetOutcome | VerificationUnavailable:
        credential_created = False
        try:
            credential_created = await self.credentials.create(
                build_password_credential(account_id, password_hash, occurred_at),
                replace_existing=True,
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=RECOVERY_CONSUME,
                    outcome=OUTCOME_RESET,
                    account_id=account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            _LOGGER.error("Recovery password credential update failed")  # noqa: TRY400
        await run_shielded(
            _revoke_all_credentials(
                account_id=account_id,
                sessions=self.sessions,
                refresh_tokens=self.refresh_tokens,
                occurred_at=occurred_at,
                event_ids=self.event_ids,
                operation=RECOVERY,
            )
        )
        if not credential_created:
            return VerificationUnavailable()
        return PasswordResetOutcome(PasswordResetStatus.RESET, account_id, new_epoch)

    async def _check_reset_rate_limit(self, client_key: str | None) -> "RateLimited | VerificationUnavailable | None":
        rate_limits = self.rate_limits
        if rate_limits is None:
            return None
        return await rate_limits.check(PASSWORD_RESET, client_key=client_key)


async def check_identifier_rate_limit(
    rate_limits: RateLimitGuard | None,
    *,
    operation: str,
    identifier: str,
    normalizer: "Callable[[str], str]",
    client_key: str | None,
) -> "RateLimited | VerificationUnavailable | None":
    """Normalize ``identifier`` fail-safely and charge both rate-limit buckets for ``operation``."""
    if rate_limits is None:
        return None
    try:
        normalized_identifier = normalizer(identifier) or None
    except Exception:  # noqa: BLE001
        normalized_identifier = None
    return await rate_limits.check(operation, client_key=client_key, identifier=normalized_identifier)


def validate_lifecycle_configuration(
    *,
    lifetime: timedelta,
    attempts: int,
    return_url: str | None,
    clock: object,
    normalizer: object,
    event_ids: object,
    name: str,
) -> None:
    """Validate lifetime, attempt ceiling, optional return URL, and callable hooks."""
    if lifetime.__class__ is not timedelta or lifetime <= timedelta(0):
        msg = f"{name} lifetime must be positive"
        raise ImproperlyConfiguredException(detail=msg)
    if attempts.__class__ is not int or not 1 <= attempts <= MAXIMUM_TOKEN_ATTEMPTS:
        msg = f"{name} attempts must be a positive bounded integer"
        raise ImproperlyConfiguredException(detail=msg)
    if return_url is not None and not approved_return_url(return_url):
        msg = f"{name} return URL must be an approved absolute HTTP(S) URL"
        raise ImproperlyConfiguredException(detail=msg)
    if not callable(clock) or not callable(normalizer) or not callable(event_ids):
        msg = f"{name} hooks must be callable"
        raise ImproperlyConfiguredException(detail=msg)


async def _revoke_all_sessions(
    sessions: SessionStore[Any],
    account_id: str,
    occurred_at: datetime,
    event_ids: "Callable[[], str]",
    *,
    operation: str = "local.password.session_revoke_all",
) -> None:
    try:
        await sessions.revoke_sessions_for_account(
            account_id,
            event=lifecycle_event(
                event_ids, occurred_at, operation=operation, outcome=OUTCOME_REVOKED, account_id=account_id
            ),
        )
    except Exception:  # noqa: BLE001
        _LOGGER.error("Password session cleanup failed")  # noqa: TRY400


async def _revoke_refresh_tokens(
    refresh_tokens: RefreshStore,
    account_id: str,
    occurred_at: datetime,
    event_ids: "Callable[[], str]",
    *,
    operation: str,
) -> None:
    try:
        await refresh_tokens.revoke_for_account(
            account_id,
            event=lifecycle_event(
                event_ids, occurred_at, operation=operation, outcome=OUTCOME_REVOKED, account_id=account_id
            ),
        )
    except Exception:  # noqa: BLE001
        _LOGGER.error("Password refresh cleanup failed")  # noqa: TRY400


async def _revoke_all_credentials(
    *,
    account_id: str,
    sessions: SessionStore[Any] | None,
    refresh_tokens: RefreshStore | None,
    occurred_at: datetime,
    event_ids: "Callable[[], str]",
    operation: str,
) -> None:
    if sessions is not None:
        await _revoke_all_sessions(
            sessions, account_id, occurred_at, event_ids, operation=f"{operation}{SESSION_REVOKE_ALL_SUFFIX}"
        )
    if refresh_tokens is not None:
        await _revoke_refresh_tokens(
            refresh_tokens, account_id, occurred_at, event_ids, operation=f"{operation}.refresh_revoke"
        )
