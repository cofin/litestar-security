"""Deliberately non-conforming unified stores used by conformance tests."""

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from anyio import Event, Lock
from anyio.lowlevel import checkpoint
from litestar.stores.memory import MemoryStore

import litestar_security.testing as testing_module
from litestar_security import BaseSecurityStore
from litestar_security.accounts import (
    CreateRefreshFamilyCommand,
    CreateSessionCommand,
    CredentialKind,
    CredentialState,
    InvitationStore,
    LocalAccountState,
    PasswordChangeOutcome,
    PasswordChangeStatus,
    ProtectedSecret,
    RateLimitAttempt,
    RateLimitDecision,
    RefreshFamilyContext,
    RefreshPreflightOutcome,
    RefreshReceiptReplay,
    RefreshRotationOutcome,
    RefreshRotationStatus,
    RefreshTokenProof,
    RegistrationCommand,
    RegistrationOutcome,
    RegistrationStatus,
    RevokeLoginMethodOutcome,
    RevokeLoginMethodStatus,
    RotateRefreshCommand,
    SecurityEvent,
    UserAuthSession,
    VerificationOutcome,
    VerificationStatus,
)

_CONFORMANCE_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
_RACE_REMOVALS = frozenset({"remove-password", "remove-passkey"})


class _Rendezvous:
    """Release paired contenders once both reach a read-before-write gap."""

    def __init__(self, target: int = 2) -> None:
        self._event = Event()
        self._remaining = target

    async def wait(self) -> None:
        self._remaining -= 1
        if self._remaining == 0:
            self._event.set()
        await self._event.wait()


@dataclass(frozen=True, slots=True)
class _FaultSecretProtector:
    """SecretProtector double parameterized by one violated invariant."""

    fault: str = "aad_ignored"
    active_key_version: str = "test-v1"

    async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedSecret:
        del associated_data
        ciphertext = b"wrong" if self.fault == "wrong_round_trip" else secret
        version = "retired" if self.fault == "wrong_version" else self.active_key_version
        return ProtectedSecret(ciphertext=ciphertext, key_version=version)

    async def unprotect(self, protected: ProtectedSecret, *, associated_data: bytes) -> bytes:
        if self.fault == "deterministic" and associated_data != b"conformance|account=a|purpose=totp":
            raise ValueError
        return protected.ciphertext


@dataclass(slots=True)
class _FaultRateLimiter:
    """RateLimiter double exercising non-atomic or under-admitting decisions."""

    limit: int
    fault: str = "non_atomic"
    count: int = 0

    async def acquire(self, request: RateLimitAttempt) -> RateLimitDecision:
        del request
        if self.fault == "under_admit":
            if self.count < self.limit - 1:
                self.count += 1
                return RateLimitDecision(allowed=True)
            return RateLimitDecision(allowed=False)
        current = self.count
        await checkpoint()
        allowed = current < self.limit
        if allowed:
            self.count = current + 1
        return RateLimitDecision(allowed=allowed)


@dataclass(slots=True)
class _BrokenAccountStore:
    """Unified AccountStore delegate parameterized by one violated invariant."""

    delegate: testing_module.InMemoryAccountStore
    fault: str | None = None
    _bump_attempts: int = 0
    _gate: _Rendezvous = field(default_factory=_Rendezvous)
    _lock: Lock = field(default_factory=Lock)

    async def find_for_login(self, normalized_identifier: str) -> LocalAccountState[object] | None:
        return await self.delegate.find_for_login(normalized_identifier)

    async def get_by_id(self, account_id: str) -> LocalAccountState[object] | None:
        return await self.delegate.get_by_id(account_id)

    async def current_epoch(self, account_id: str) -> int | None:
        epoch = await self.delegate.current_epoch(account_id)
        if self.fault == "bump_skewed_epoch" and self._bump_attempts >= 2 and epoch is not None:
            return epoch + 1
        return epoch

    async def create_account(
        self, command: RegistrationCommand, *, verified: bool, now: datetime, event: SecurityEvent
    ) -> RegistrationOutcome[object]:
        result = await self.delegate.create_account(command, verified=verified, now=now, event=event)
        if self.fault == "duplicate_create" and result.status is RegistrationStatus.DUPLICATE:
            return RegistrationOutcome(
                RegistrationStatus.CREATED, await self.delegate.find_for_login(command.normalized_identifier)
            )
        return result

    async def mark_verified(self, account_id: str, *, now: datetime, event: SecurityEvent) -> VerificationOutcome:
        result = await self.delegate.mark_verified(account_id, now=now, event=event)
        if self.fault == "verify_accepts_absent" and result.status is VerificationStatus.INVALID:
            return VerificationOutcome(VerificationStatus.CONSUMED, account_id, 1)
        if self.fault == "verify_drops_write" and result.status is VerificationStatus.CONSUMED:
            return VerificationOutcome(VerificationStatus.INVALID)
        return result

    async def bump_epoch(self, account_id: str, *, expected_epoch: int, event: SecurityEvent) -> PasswordChangeOutcome:
        if self.fault == "bump_yield" and event.operation == "bump-race":
            if await self.delegate.current_epoch(account_id) != expected_epoch:
                return PasswordChangeOutcome(PasswordChangeStatus.CONFLICT)
            await self._gate.wait()
            async with self._lock:
                current = await self.delegate.current_epoch(account_id)
                if current is None:
                    return PasswordChangeOutcome(PasswordChangeStatus.NOT_FOUND)
                return await self.delegate.bump_epoch(account_id, expected_epoch=current, event=event)
        self._bump_attempts += 1
        result = await self.delegate.bump_epoch(account_id, expected_epoch=expected_epoch, event=event)
        if self.fault == "bump_accepts_absent" and result.status is PasswordChangeStatus.NOT_FOUND:
            return PasswordChangeOutcome(PasswordChangeStatus.CONFLICT)
        if result.status is PasswordChangeStatus.CONFLICT and (
            self.fault == "bump_ignores_epoch" or (self.fault == "bump_non_atomic" and event.operation == "bump-race")
        ):
            return PasswordChangeOutcome(PasswordChangeStatus.CHANGED, expected_epoch + 1)
        return result


@dataclass(slots=True)
class _BrokenCredentialStore:
    """Unified CredentialStore delegate parameterized by one violated invariant."""

    delegate: testing_module.InMemoryCredentialStore
    fault: str | None = None
    _gate: _Rendezvous = field(default_factory=_Rendezvous)

    async def get(self, account_id: str, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        return await self.delegate.get(account_id, kind, credential_id)

    async def get_by_id(self, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        return None if self.fault == "get_by_id_misses" else await self.delegate.get_by_id(kind, credential_id)

    async def get_by_lookup(self, kind: CredentialKind, lookup_key: str) -> CredentialState | None:
        return await self.delegate.get_by_lookup(kind, lookup_key)

    async def list_for_account(
        self, account_id: str, *, kind: CredentialKind | None = None
    ) -> Sequence[CredentialState]:
        return await self.delegate.list_for_account(account_id, kind=kind)

    async def create(
        self,
        record: CredentialState,
        *,
        event: SecurityEvent,
        replace_existing: bool = False,
        additional: Sequence[CredentialState] = (),
        replace_additional: bool = False,
    ) -> bool:
        if self.fault == "replace_existing_rejected" and replace_existing:
            return False
        if self.fault == "replace_additional_skipped" and replace_additional and replace_existing:
            return await self.delegate.create(record, event=event, replace_existing=replace_existing)
        if (
            self.fault == "duplicate_lookup_accepted"
            and record.lookup_key is not None
            and event.operation == "duplicate-lookup"
        ):
            return True
        committed = await self.delegate.create(
            record,
            event=event,
            replace_existing=replace_existing,
            additional=additional,
            replace_additional=replace_additional,
        )
        if not committed and self.fault == "duplicate_primary_writes_additional" and additional:
            await self.delegate.create(additional[0], event=event, replace_existing=replace_additional)
        return committed

    async def compare_and_update(
        self,
        account_id: str,
        kind: CredentialKind,
        credential_id: str,
        *,
        expected_version: int,
        updated: CredentialState,
        event: SecurityEvent | None = None,
    ) -> bool:
        if self.fault == "cas_yield":
            current = await self.delegate.get(account_id, kind, credential_id)
            if current is None or current.version != expected_version:
                return False
            await self._gate.wait()
            latest = await self.delegate.get(account_id, kind, credential_id)
            if latest is None:
                return False
            await self.delegate.compare_and_update(
                account_id,
                kind,
                credential_id,
                expected_version=latest.version,
                updated=replace(updated, version=latest.version + 1),
                event=event,
            )
            return True
        ok = await self.delegate.compare_and_update(
            account_id, kind, credential_id, expected_version=expected_version, updated=updated, event=event
        )
        return ok or self.fault == "cas_non_atomic"

    async def remove(
        self,
        account_id: str,
        kind: CredentialKind,
        credential_id: str,
        *,
        require_remaining: bool = True,
        event: SecurityEvent,
    ) -> RevokeLoginMethodOutcome:
        if self.fault == "remove_yield" and event.operation in _RACE_REMOVALS:
            await self._gate.wait()
            return await self.delegate.remove(account_id, kind, credential_id, require_remaining=False, event=event)
        result = await self.delegate.remove(
            account_id, kind, credential_id, require_remaining=require_remaining, event=event
        )
        if self.fault == "drops_final_method" and result.status is RevokeLoginMethodStatus.FINAL_METHOD:
            return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.REVOKED)
        return result


@dataclass(slots=True)
class _BrokenSessionStore:
    """Unified SessionStore delegate parameterized by one violated invariant."""

    delegate: testing_module.InMemorySessionStore
    fault: str | None = None
    expired_record: UserAuthSession | None = None
    _gate: _Rendezvous = field(default_factory=_Rendezvous)

    async def create(self, command: CreateSessionCommand, *, event: SecurityEvent) -> UserAuthSession:
        record = await self.delegate.create(command, event=event)
        if record.expires_at <= _CONFORMANCE_NOW:
            self.expired_record = record
        return replace(record, display_metadata={"corrupt": "true"}) if self.fault == "corrupt_created" else record

    async def get(self, session_id: str) -> UserAuthSession | None:
        if (
            self.fault == "returns_expired"
            and self.expired_record is not None
            and session_id == self.expired_record.session_id
        ):
            return self.expired_record
        return await self.delegate.get(session_id)

    async def list_for_account(self, account_id: str) -> tuple[UserAuthSession, ...]:
        return tuple(await self.delegate.list_for_account(account_id))

    async def touch(self, session_id: str, *, now: datetime) -> UserAuthSession | None:
        return await self.delegate.touch(session_id, now=now)

    async def revoke_session_for_account(self, account_id: str, session_id: str, *, event: SecurityEvent) -> bool:
        target = "conformance-session-other" if self.fault == "ignores_ownership" else account_id
        return await self.delegate.revoke_session_for_account(target, session_id, event=event)

    async def revoke_sessions_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        if self.fault == "misses_bulk_revocation":
            return 0
        return await self.delegate.revoke_sessions_for_account(account_id, event=event)

    async def revoke_other_sessions(self, account_id: str, session_id: str, *, event: SecurityEvent) -> int:
        if self.fault == "drops_keep_current":
            return 0
        return await self.delegate.revoke_other_sessions(account_id, session_id, event=event)

    async def rebind(
        self, prior_session_id: str, command: CreateSessionCommand, *, event: SecurityEvent
    ) -> UserAuthSession | None:
        if self.fault == "rebind_yield":
            if await self.delegate.get(prior_session_id) is None:
                return None
            await self._gate.wait()
            result = await self.delegate.rebind(prior_session_id, command, event=event)
            return result if result is not None else await self.delegate.create(command, event=event)
        result = await self.delegate.rebind(prior_session_id, command, event=event)
        if self.fault == "rebind_non_atomic" and result is None:
            return await self.delegate.create(command, event=event)
        if self.fault == "rebind_uncommitted" and result is not None:
            await self.delegate.revoke_session_for_account(command.account_id, command.session_id, event=event)
        if self.fault == "rebind_corrupt" and result is not None:
            return replace(result, display_metadata={"corrupt": "true"})
        return result

    async def revoke_by_external_sid(
        self,
        *,
        provider: str,
        issuer: str,
        subject: str | None = None,
        external_sid: str | None = None,
        event: SecurityEvent,
    ) -> int:
        if self.fault == "misses_external_sid" and external_sid == "sid-1":
            return 0
        if self.fault == "misses_subject" and subject == "sub-2":
            return 0
        revoked = await self.delegate.revoke_by_external_sid(
            provider=provider, issuer=issuer, subject=subject, external_sid=external_sid, event=event
        )
        if self.fault == "repeat_revoke_nonzero" and event.operation == "revoke-sid-1-again":
            return 1
        return revoked


@dataclass(slots=True)
class _BrokenRefreshStore:
    """Unified RefreshStore delegate parameterized by one violated invariant."""

    delegate: testing_module.InMemoryRefreshStore
    fault: str | None = None

    async def create_family(self, command: CreateRefreshFamilyCommand, *, event: SecurityEvent) -> bool:
        return await self.delegate.create_family(command, event=event) or self.fault == "collision_accepted"

    async def prepare_rotation(
        self, proof: RefreshTokenProof, idempotency_digest: bytes | None, *, now: datetime, event: SecurityEvent
    ) -> RefreshFamilyContext | RefreshReceiptReplay | RefreshPreflightOutcome:
        if (self.fault == "misses_idempotency_receipt" and event.operation == "prepare-idempotent") or (
            self.fault == "misses_replay_revocation" and event.operation == "prepare-replay"
        ):
            return RefreshPreflightOutcome(RefreshRotationStatus.INVALID)
        return await self.delegate.prepare_rotation(proof, idempotency_digest, now=now, event=event)

    async def rotate(
        self, command: RotateRefreshCommand, *, now: datetime, event: SecurityEvent
    ) -> RefreshRotationOutcome:
        result = await self.delegate.rotate(command, now=now, event=event)
        if self.fault == "rotate_non_atomic" and result.status is not RefreshRotationStatus.ROTATED:
            return RefreshRotationOutcome(RefreshRotationStatus.ROTATED, command.sealed_receipt)
        return result

    async def revoke_family(self, family_id: str, *, event: SecurityEvent) -> bool:
        result = await self.delegate.revoke_family(family_id, event=event)
        return (
            True
            if self.fault == "revoke_family_ignores_state" and event.operation == "revoke-already-revoked"
            else result
        )

    async def revoke_token(self, token_id: str, token_digest: bytes, *, event: SecurityEvent) -> bool:
        return await self.delegate.revoke_token(token_id, token_digest, event=event)

    async def revoke_token_for_account(
        self, account_id: str, token_id: str, token_digest: bytes, *, event: SecurityEvent
    ) -> bool:
        if self.fault == "ignores_ownership":
            return await self.delegate.revoke_token(token_id, token_digest, event=event)
        return await self.delegate.revoke_token_for_account(account_id, token_id, token_digest, event=event)

    async def revoke_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        return await self.delegate.revoke_for_account(account_id, event=event)


@dataclass(slots=True)
class _BrokenInvitationStore:
    """Unified InvitationStore delegate parameterized by one violated invariant."""

    delegate: testing_module.InMemoryInvitationStore
    fault: str | None = None

    def seed(self, invitation_digest: bytes, *, expires_at: datetime) -> None:
        self.delegate.seed(invitation_digest, expires_at=expires_at)

    async def consume(self, invitation_digest: bytes, *, now: datetime, event: SecurityEvent) -> bool:
        if (
            (self.fault == "accepts_expired" and event.operation == "consume-expired")
            or (self.fault == "accepts_unknown" and event.operation == "consume-missing")
            or (self.fault == "consume_non_atomic" and event.operation.startswith("consume-race-"))
        ):
            return True
        return await self.delegate.consume(invitation_digest, now=now, event=event)

    async def release(self, invitation_digest: bytes) -> None:
        if self.fault != "release_noop":
            await self.delegate.release(invitation_digest)


@dataclass
class _BrokenSecurityStore(BaseSecurityStore):
    """Litestar BaseSecurityStore delegate parameterized by one violated invariant."""

    delegate: MemoryStore
    fault: str | None = None
    _gate: _Rendezvous = field(default_factory=_Rendezvous)

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        await self.delegate.set(key, value, expires_in=expires_in)

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        if self.fault == "drops_before_ttl" and key.endswith(":expiring"):
            return None
        raw = await self.delegate.get(key, renew_for=renew_for)
        if self.fault == "destructive_get" and key.endswith(":key-1"):
            await self.delegate.delete(key)
        return raw

    async def delete(self, key: str) -> None:
        await self.delegate.delete(key)

    async def delete_all(self) -> None:
        await self.delegate.delete_all()

    async def exists(self, key: str) -> bool:
        return await self.delegate.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self.delegate.expires_in(key)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        if self.fault == "clobbers_set_if_absent":
            await self.delegate.set(key, value, expires_in=expires_in)
            return True
        return await super().set_if_absent(key, value, expires_in=expires_in)

    async def pop(self, key: str) -> bytes | None:
        if self.fault == "pop_non_atomic" and key.endswith(":race"):
            return await self.delegate.get(key)
        if self.fault == "pop_yield" and key.endswith(":race"):
            value = await self.delegate.get(key)
            await self._gate.wait()
            await self.delegate.delete(key)
            return value
        return await super().pop(key)

    async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
        count = await super().increment(key, window_seconds=window_seconds, cost=cost)
        return count + 1 if self.fault == "bad_increment" and count == 1 else count


async def seed_conformance_invitation(store: InvitationStore, digest: bytes, expires_at: datetime) -> None:
    """Seed one invitation digest through the store's synchronous test helper."""
    assert isinstance(store, (_BrokenInvitationStore, testing_module.InMemoryInvitationStore))
    store.seed(digest, expires_at=expires_at)
