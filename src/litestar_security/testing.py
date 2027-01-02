"""Deterministic conformance helpers for security integration test suites.

Conformance failures intentionally name their exact violated invariant.
"""

import asyncio
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from datetime import datetime, timedelta, timezone
from hmac import compare_digest
from typing import Any, Generic, NoReturn, Protocol, TypeVar, cast

from litestar.stores.base import Store
from litestar.stores.memory import MemoryStore

from litestar_security._internal import FrozenDict, aware_utc, encode_base64url
from litestar_security._store import _ProcessAsyncLock, resolve_security_store
from litestar_security.accounts import (
    VIABLE_LOGIN_KINDS,
    AccountStore,
    CreateRefreshFamilyCommand,
    CreateSessionCommand,
    CredentialKind,
    CredentialState,
    CredentialStore,
    InvitationStore,
    LocalAccountState,
    PasswordChangeOutcome,
    PasswordChangeStatus,
    RateLimitAttempt,
    RateLimiter,
    RefreshFamilyContext,
    RefreshPreflightOutcome,
    RefreshReceiptReplay,
    RefreshRotationOutcome,
    RefreshRotationStatus,
    RefreshStore,
    RefreshTokenProof,
    RegistrationCommand,
    RegistrationOutcome,
    RegistrationStatus,
    ResolvedUserAuthSession,
    RevokeLoginMethodOutcome,
    RevokeLoginMethodStatus,
    RotateRefreshCommand,
    SecretProtector,
    SecurityEvent,
    SessionStore,
    UserAuthSession,
    VerificationOutcome,
    VerificationStatus,
)
from litestar_security.authentication import AuthorizationResolution, IdentityResolution
from litestar_security.context import AuthenticationEvidence, AuthorizationSnapshot, Principal
from litestar_security.providers import HTTPOutcome
from litestar_security.providers.api_key import APIKeyState, APIKeyStore
from litestar_security.providers.oauth import (
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
)
from litestar_security.websocket import WebSocketBinding

__all__ = (
    "BackendBarrier",
    "BackendEvent",
    "FakeClock",
    "FakeOAuthHTTPTransport",
    "FakeOAuthProvider",
    "InMemoryAPIKeyStore",
    "InMemoryAccountStore",
    "InMemoryCredentialStore",
    "InMemoryInvitationStore",
    "InMemoryRefreshStore",
    "InMemorySecurityBackend",
    "InMemorySessionStore",
    "InMemoryWebSocketRevocationSource",
    "OAuthRequestObservation",
    "StaticAuthorizationResolver",
    "StaticAuthorizationSnapshotRefresher",
    "StaticIdentityResolver",
    "StoreConformanceFactories",
    "assert_account_store_conformance",
    "assert_api_key_store_conformance",
    "assert_credential_store_conformance",
    "assert_invitation_store_conformance",
    "assert_rate_limiter_conformance",
    "assert_refresh_store_conformance",
    "assert_secret_protector_conformance",
    "assert_security_backend_conformance",
    "assert_security_store_conformance",
    "assert_session_store_conformance",
)

_DEFAULT_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
_DEFAULT_CREDENTIAL_HASH = "$litestar-security$deterministic-test-hash"
_GLOBALLY_UNIQUE_CREDENTIAL_KINDS: frozenset[str] = frozenset({"totp", "passkey", "oauth"})
_MAXIMUM_SECURITY_EPOCH = 9_223_372_036_854_775_807
_STORE_WINDOW_SECONDS = 10
_STORE_EXPECTED_COUNT = 3
_STORE_ROLLOVER_SAFE_MICROSECOND = 600_000
_OIDC_ISSUER = "https://issuer.example"
_ObserveFn = Callable[[str, Mapping[str, str]], Awaitable[None]]
_ClockFn = Callable[[], datetime]
_IdentifierFn = Callable[[str, int], str]
_CredentialKey = tuple[str, CredentialKind, str]
_KindKey = tuple[CredentialKind, str]
ClaimsT = TypeVar("ClaimsT")
ResultT = TypeVar("ResultT")
UserT = TypeVar("UserT")
_StoreT = TypeVar("_StoreT")


async def _noop_observe(operation: str, details: Mapping[str, str]) -> None:
    del operation, details


def _fail(message: str) -> NoReturn:
    raise AssertionError(message)


def _check(condition: bool, message: str) -> None:  # noqa: FBT001
    if not condition:
        raise AssertionError(message)


def _value_error(message: str) -> NoReturn:
    raise ValueError(message)


def _type_error(message: str) -> NoReturn:
    raise TypeError(message)


def _require_callable(value: object, message: str) -> None:
    if value is not None and not callable(value):
        _type_error(message)


def _isolated_pair(factory: Callable[[], _StoreT], label: str) -> tuple[_StoreT, _StoreT]:
    first, second = factory(), factory()
    _check(first is not second, f"{label} factory invariant: each call must return isolated state")
    return first, second


def _find_digest(pool: Iterable[bytes], target: bytes) -> bytes | None:
    return next((digest for digest in pool if compare_digest(digest, target)), None)


def _refresh_expired(state: "_InMemoryRefreshState", now: datetime) -> bool:
    return state.token_expires_at <= now or state.family_expires_at <= now


class _CooperativeAsyncLock(_ProcessAsyncLock):
    __slots__ = ()

    async def acquire(self) -> None:
        await asyncio.sleep(0)
        await super().acquire()


class _InMemoryStoreBase:
    __slots__ = ("_lock", "_observe")

    def __init__(self, observe: _ObserveFn | None = None) -> None:
        self._lock = _CooperativeAsyncLock()
        self._observe: _ObserveFn = _noop_observe if observe is None else observe


class _ClockedMemoryStore(MemoryStore):
    __slots__ = ("_security_clock",)

    def __init__(self, clock: _ClockFn) -> None:
        super().__init__()
        self._security_clock = clock


@dataclass(frozen=True, slots=True)
class _ConformanceAccountIds:
    account: str = "conformance-account"
    principal: str = "conformance-principal"
    session_other: str = "conformance-session-other"
    session_owner: str = "conformance-session-owner"
    subject: str = "conformance-subject"

    def seeded(self) -> tuple[str, ...]:
        return (self.account, self.principal, self.session_other, self.session_owner, self.subject)

    @classmethod
    def resolve(cls, identifiers: _IdentifierFn | None) -> "_ConformanceAccountIds":
        if identifiers is None:
            return cls()
        return cls(
            account=identifiers("conformance-account", 0),
            principal=identifiers("conformance-principal", 0),
            session_other=identifiers("conformance-session-other", 0),
            session_owner=identifiers("conformance-session-owner", 0),
            subject=identifiers("conformance-subject", 0),
        )


_CONFORMANCE_ACCOUNT_IDS = ("account-1", *_ConformanceAccountIds().seeded())


@dataclass(frozen=True, slots=True)
class OAuthRequestObservation:
    """Secret-free projection of one provider HTTP request."""

    method: str
    url: str
    header_names: frozenset[str]
    form_fields: frozenset[str]


class FakeOAuthHTTPTransport:
    """Queued ``HTTPTransport`` test double for provider conformance tests."""

    __slots__ = ("closed", "requests", "responses")

    def __init__(self, responses: Sequence[HTTPOutcome]) -> None:
        """Initialize with responses consumed in order."""
        self.responses: list[HTTPOutcome] = list(responses)
        self.requests: list[OAuthRequestObservation] = []
        self.closed: bool = False

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        data: Mapping[str, str] | None = None,
        json_body: object | None = None,
        sni_hostname: str | None = None,
        maximum_bytes: int,
    ) -> HTTPOutcome:
        """Record one request without secrets and return the next outcome."""
        del json_body, sni_hostname, maximum_bytes
        self.requests.append(
            OAuthRequestObservation(
                method=method,
                url=url,
                header_names=frozenset(name.lower() for name in headers if name.lower() != "authorization"),
                form_fields=frozenset(data.keys()) if data is not None else frozenset(),
            )
        )
        if not self.responses:
            _fail("Fake OAuth HTTP responses exhausted")
        return self.responses.pop(0)

    async def aclose(self) -> None:
        """Mark the transport as closed."""
        self.closed = True


class FakeOAuthProvider:
    """Deterministic async provider with public lifecycle call history."""

    def __init__(self, *, name: str, tokens: ProviderTokenSet, identity: ProviderIdentity) -> None:
        """Initialize fixed provider results."""
        self.name = name
        self.tokens = tokens
        self.identity = identity
        self.calls: list[str] = []

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Return a deterministic URL."""
        self.calls.append("authorize")
        return f"https://provider.example/authorize?state={start.state.get_secret_value()}"

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Return configured exchange tokens."""
        del code, transaction, now
        self.calls.append("exchange")
        return self.tokens

    async def resolve_identity(
        self, tokens: ProviderTokenSet, *, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderIdentity:
        """Return the configured identity."""
        del tokens, transaction, now
        self.calls.append("identity")
        return self.identity

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Return configured refresh tokens."""
        del refresh_token, current_scopes, now
        self.calls.append("refresh")
        return self.tokens

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Record deterministic revocation."""
        del token, token_type_hint
        self.calls.append("revoke")


class FakeClock:
    """Mutable UTC clock owned by one test."""

    __slots__ = ("_now",)

    def __init__(self, now: datetime) -> None:
        """Initialize at one timezone-aware instant."""
        self._now = aware_utc(now, message="FakeClock requires a timezone-aware datetime")

    def __call__(self) -> datetime:
        """Return the current UTC instant."""
        return self._now

    def advance(self, delta: timedelta) -> datetime:
        """Advance by a positive duration and return the updated UTC datetime."""
        if delta <= timedelta():
            _value_error("FakeClock advance must be positive")
        self._now += delta
        return self._now


@dataclass(frozen=True, slots=True)
class StaticIdentityResolver(Generic[ClaimsT, UserT]):
    """Identity resolver that returns one configured outcome without retaining claims."""

    resolution: IdentityResolution[UserT]

    async def resolve(self, claims: ClaimsT) -> IdentityResolution[UserT]:
        """Return the configured identity-resolution outcome."""
        del claims
        return self.resolution


@dataclass(frozen=True, slots=True)
class StaticAuthorizationResolver(Generic[UserT]):
    """Authorization resolver that returns one configured detached outcome."""

    resolution: AuthorizationResolution

    async def resolve(self, principal: Principal[UserT]) -> AuthorizationResolution:
        """Return the configured authorization-resolution outcome."""
        del principal
        return self.resolution


class InMemoryWebSocketRevocationSource:
    """Deterministic per-binding WebSocket revocation source for tests."""

    __slots__ = ("_events",)

    def __init__(self) -> None:
        """Initialize isolated per-binding revocation events."""
        self._events: dict[WebSocketBinding, asyncio.Event] = {}

    async def wait(self, binding: WebSocketBinding) -> None:
        """Block until the exact binding has been revoked."""
        await self._events.setdefault(binding, asyncio.Event()).wait()

    def revoke(self, binding: WebSocketBinding) -> None:
        """Release waiters for one exact binding."""
        self._events.setdefault(binding, asyncio.Event()).set()


@dataclass(frozen=True, slots=True)
class StaticAuthorizationSnapshotRefresher(Generic[UserT]):
    """WebSocket snapshot refresher that returns one configured immutable snapshot."""

    snapshot: AuthorizationSnapshot

    async def refresh(
        self, *, principal: Principal[UserT], previous: AuthorizationSnapshot, route_name: str
    ) -> AuthorizationSnapshot:
        """Return the configured immutable authorization snapshot."""
        del principal, previous, route_name
        return self.snapshot


@dataclass(frozen=True, slots=True)
class BackendEvent:
    """One secret-free deterministic reference-backend operation."""

    sequence: int
    operation: str
    details: Mapping[str, str]

    def __post_init__(self) -> None:
        """Freeze copied diagnostic details."""
        object.__setattr__(self, "details", FrozenDict(self.details))


@dataclass(slots=True)
class BackendBarrier:
    """Deterministically pause one named backend operation."""

    reached: asyncio.Event = dataclass_field(default_factory=asyncio.Event)
    release: asyncio.Event = dataclass_field(default_factory=asyncio.Event)


class InMemoryAPIKeyStore(_InMemoryStoreBase):
    """Atomic digest-only API-key store for tests and examples."""

    __slots__ = ("_records",)

    def __init__(self, observe: _ObserveFn) -> None:
        """Initialize isolated records and an aggregate diagnostic callback."""
        super().__init__(observe)
        self._records: dict[str, APIKeyState] = {}

    @property
    def records(self) -> tuple[APIKeyState, ...]:
        """Return a stable immutable record snapshot."""
        return tuple(self._records[key_id] for key_id in sorted(self._records))

    async def get(self, key_id: str) -> APIKeyState | None:
        """Return one digest-only record."""
        await self._observe("api_key.get", {"key_id": key_id})
        async with self._lock:
            return self._records.get(key_id)

    async def create(self, record: APIKeyState) -> None:
        """Atomically create one unique digest-only record."""
        await self._observe("api_key.create", {"key_id": record.key_id})
        async with self._lock:
            if record.key_id in self._records:
                _value_error("API-key ID already exists")
            self._records[record.key_id] = record

    async def rotate(
        self, *, current_key_id: str, replacement: APIKeyState, overlap_until: datetime | None, now: datetime
    ) -> None:
        """Atomically replace one current record with one successor."""
        await self._observe(
            "api_key.rotate", {"current_key_id": current_key_id, "replacement_key_id": replacement.key_id}
        )
        async with self._lock:
            current = self._records.get(current_key_id)
            if current is None or current.revoked_at is not None or replacement.key_id in self._records:
                _value_error("API-key rotation conflict")
            bounded_overlap = (
                min(overlap_until, current.expires_at)
                if overlap_until is not None and current.expires_at is not None
                else overlap_until
            )
            self._records[current_key_id] = replace(current, revoked_at=now, overlap_until=bounded_overlap)
            self._records[replacement.key_id] = replacement

    async def revoke(self, *, key_id: str, now: datetime) -> None:
        """Atomically revoke one existing key."""
        await self._observe("api_key.revoke", {"key_id": key_id})
        async with self._lock:
            record = self._records.get(key_id)
            if record is None:
                _value_error("API-key does not exist")
            self._records[key_id] = replace(record, revoked_at=now, overlap_until=None)


@dataclass(slots=True)
class _InMemoryRefreshState:
    token_id: str
    token_digest: bytes
    account_id: str
    family_id: str
    security_epoch: int
    token_expires_at: datetime
    family_expires_at: datetime
    scopes: frozenset[str]
    consumed: bool = False
    revoked: bool = False
    idempotency_digest: bytes | None = None
    sealed_receipt: bytes | None = None
    receipt_expires_at: datetime | None = None
    evidence: AuthenticationEvidence | None = None


class InMemoryAccountStore(_InMemoryStoreBase):
    """Atomic in-memory unified account and security-epoch store."""

    __slots__ = ("_accounts", "_identifier_sequence", "_identifiers")

    def __init__(
        self,
        observe: _ObserveFn | None = None,
        *,
        clock: _ClockFn | None = None,
        identifiers: Callable[[str], str] | None = None,
    ) -> None:
        """Initialize isolated account state with deterministic sources."""
        del clock
        super().__init__(observe)
        self._accounts: dict[str, LocalAccountState[object]] = {}
        self._identifier_sequence = 0
        self._identifiers: Callable[[str], str] = self._next_identifier if identifiers is None else identifiers

    def seed_account(
        self,
        account: LocalAccountState[object] | None = None,
        *,
        account_id: str | None = None,
        normalized_identifier: str | None = None,
        display_name: str | None = None,
        active: bool = True,
        verified: bool = True,
        security_epoch: int = 1,
        user: object | None = None,
    ) -> LocalAccountState[object]:
        """Insert one pre-built or keyword-described account for tests."""
        if account is not None:
            if account_id is not None or normalized_identifier is not None:
                _value_error("Pass either an account state or account_id/normalized_identifier, not both")
            record = account
        else:
            if account_id is None or normalized_identifier is None:
                _value_error("seed_account requires either an account state or account_id and normalized_identifier")
            record = LocalAccountState(
                account_id=account_id,
                normalized_identifier=normalized_identifier,
                display_name=display_name,
                active=active,
                verified=verified,
                security_epoch=security_epoch,
                user=user,
            )
        if record.account_id in self._accounts:
            _value_error("In-memory account identifier collision")
        if self._has_identifier_locked(record.normalized_identifier):
            _value_error("In-memory account identifier already exists")
        self._accounts[record.account_id] = record
        return record

    async def find_for_login(self, normalized_identifier: str) -> LocalAccountState[object] | None:
        """Find one account through its exact normalized identifier."""
        async with self._lock:
            return next(
                (acct for acct in self._accounts.values() if acct.normalized_identifier == normalized_identifier), None
            )

    async def get_by_id(self, account_id: str) -> LocalAccountState[object] | None:
        """Return one account by its stable identifier."""
        async with self._lock:
            return self._accounts.get(account_id)

    async def current_epoch(self, account_id: str) -> int | None:
        """Return the authoritative account security epoch."""
        async with self._lock:
            account = self._accounts.get(account_id)
            return account.security_epoch if account is not None else None

    async def create_account(
        self, command: RegistrationCommand, *, verified: bool, now: datetime, event: SecurityEvent
    ) -> RegistrationOutcome[object]:
        """Atomically create an account when its normalized identifier is unused."""
        del now, event
        await self._observe("accounts.create_account", {"normalized_identifier": command.normalized_identifier})
        async with self._lock:
            if self._has_identifier_locked(command.normalized_identifier):
                return RegistrationOutcome(RegistrationStatus.DUPLICATE)
            account_id = self._identifiers("account")
            if account_id in self._accounts:
                _value_error("In-memory account identifier collision")
            account = LocalAccountState(
                account_id=account_id,
                normalized_identifier=command.normalized_identifier,
                display_name=command.display_name,
                active=True,
                verified=verified,
                security_epoch=1,
                user=object(),
            )
            self._accounts[account_id] = account
            return RegistrationOutcome(RegistrationStatus.CREATED, account)

    async def mark_verified(self, account_id: str, *, now: datetime, event: SecurityEvent) -> VerificationOutcome:
        """Atomically mark an existing account verified."""
        del now, event
        await self._observe("accounts.mark_verified", {"account_id": account_id})
        async with self._lock:
            account = self._accounts.get(account_id)
            if account is None:
                return VerificationOutcome(VerificationStatus.INVALID)
            updated = replace(account, verified=True)
            self._accounts[account_id] = updated
            return VerificationOutcome(VerificationStatus.CONSUMED, updated.account_id, updated.security_epoch)

    async def bump_epoch(self, account_id: str, *, expected_epoch: int, event: SecurityEvent) -> PasswordChangeOutcome:
        """Atomically advance an account epoch when ``expected_epoch`` matches."""
        del event
        await self._observe("accounts.bump_epoch", {"account_id": account_id})
        async with self._lock:
            account = self._accounts.get(account_id)
            if account is None:
                return PasswordChangeOutcome(PasswordChangeStatus.NOT_FOUND)
            if account.security_epoch != expected_epoch:
                return PasswordChangeOutcome(PasswordChangeStatus.CONFLICT)
            if expected_epoch >= _MAXIMUM_SECURITY_EPOCH:
                return PasswordChangeOutcome(PasswordChangeStatus.EPOCH_EXHAUSTED)
            next_epoch = expected_epoch + 1
            self._accounts[account_id] = replace(account, security_epoch=next_epoch)
            return PasswordChangeOutcome(PasswordChangeStatus.CHANGED, next_epoch)

    def _has_identifier_locked(self, normalized_identifier: str) -> bool:
        return any(acct.normalized_identifier == normalized_identifier for acct in self._accounts.values())

    def _next_identifier(self, namespace: str) -> str:
        self._identifier_sequence += 1
        return f"{namespace}-{self._identifier_sequence:04d}"


class InMemoryCredentialStore(_InMemoryStoreBase):
    """Single-map atomic in-memory store for all account credential kinds."""

    __slots__ = ("_by_id", "_by_lookup", "_records")

    def __init__(self, observe: _ObserveFn | None = None) -> None:
        """Initialize one lock-protected credential map and unique secondary indices."""
        super().__init__(observe)
        self._records: dict[_CredentialKey, CredentialState] = {}
        self._by_lookup: dict[_KindKey, _CredentialKey] = {}
        self._by_id: dict[_KindKey, _CredentialKey] = {}

    async def get(self, account_id: str, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        """Load one credential owned by ``account_id``."""
        async with self._lock:
            return self._records.get((account_id, kind, credential_id))

    async def get_by_id(self, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        """Resolve one credential by ``(kind, credential_id)`` without an account ID."""
        async with self._lock:
            if kind in _GLOBALLY_UNIQUE_CREDENTIAL_KINDS:
                key = self._by_id.get((kind, credential_id))
                return self._records.get(key) if key is not None else None
            matches = [rec for (_, rk, rid), rec in self._records.items() if rk == kind and rid == credential_id]
            return matches[0] if len(matches) == 1 else None

    async def get_by_lookup(self, kind: CredentialKind, lookup_key: str) -> CredentialState | None:
        """Resolve one credential by its globally unique ``lookup_key`` within ``kind``."""
        async with self._lock:
            key = self._by_lookup.get((kind, lookup_key))
            return self._records.get(key) if key is not None else None

    async def list_for_account(
        self, account_id: str, *, kind: CredentialKind | None = None
    ) -> tuple[CredentialState, ...]:
        """List credentials owned by ``account_id``, optionally filtered by ``kind``."""
        async with self._lock:
            return tuple(
                rec
                for (rec_acct, rec_kind, _), rec in self._records.items()
                if rec_acct == account_id and (kind is None or rec_kind == kind)
            )

    async def create(
        self,
        record: CredentialState,
        *,
        event: SecurityEvent,
        replace_existing: bool = False,
        additional: Sequence[CredentialState] = (),
        replace_additional: bool = False,
    ) -> bool:
        """Validate all primary and additional records before mutating any state."""
        del event
        await self._observe(
            "credentials.create",
            {"account_id": record.account_id, "kind": record.kind, "credential_id": record.credential_id},
        )
        entries = ((record, replace_existing), *((item, replace_additional) for item in additional))
        async with self._lock:
            replaced_keys = self._validate_create_batch_locked(entries)
            if replaced_keys is None:
                return False
            for replaced_key in replaced_keys:
                self._set_indices_locked(self._records.pop(replaced_key), None)
            for candidate, _ in entries:
                key = (candidate.account_id, candidate.kind, candidate.credential_id)
                self._records[key] = candidate
                self._set_indices_locked(candidate, key)
            return True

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
        """Atomically replace a credential when ``expected_version`` matches."""
        del event
        await self._observe(
            "credentials.compare_and_update", {"account_id": account_id, "kind": kind, "credential_id": credential_id}
        )
        key = (account_id, kind, credential_id)
        async with self._lock:
            existing = self._records.get(key)
            if existing is None or existing.version != expected_version:
                return False
            if (updated.account_id, updated.kind, updated.credential_id) != key:
                _value_error("Updated credential must match target account_id, kind, and credential_id")
            if updated.lookup_key is not None:
                owner = self._by_lookup.get((updated.kind, updated.lookup_key))
                if owner is not None and owner != key:
                    return False
            self._set_indices_locked(existing, None)
            self._records[key] = updated
            self._set_indices_locked(updated, key)
            return True

    async def remove(
        self,
        account_id: str,
        kind: CredentialKind,
        credential_id: str,
        *,
        require_remaining: bool = True,
        event: SecurityEvent,
    ) -> RevokeLoginMethodOutcome:
        """Atomically remove one credential while enforcing cross-kind final-method protection."""
        del event
        await self._observe(
            "credentials.remove", {"account_id": account_id, "kind": kind, "credential_id": credential_id}
        )
        key = (account_id, kind, credential_id)
        async with self._lock:
            existing = self._records.get(key)
            if existing is None:
                return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.NOT_FOUND)
            if require_remaining and not any(
                other_key != key and other.account_id == account_id and other.kind in VIABLE_LOGIN_KINDS
                for other_key, other in self._records.items()
            ):
                return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.FINAL_METHOD)
            del self._records[key]
            self._set_indices_locked(existing, None)
            return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.REVOKED)

    def _validate_create_batch_locked(
        self, entries: tuple[tuple[CredentialState, bool], ...]
    ) -> set[_CredentialKey] | None:
        batch_keys: set[_CredentialKey] = set()
        replaced_keys: set[_CredentialKey] = set()
        for candidate, allow_replace in entries:
            key = (candidate.account_id, candidate.kind, candidate.credential_id)
            if key in batch_keys or (key in self._records and not allow_replace):
                return None
            batch_keys.add(key)
            if key in self._records:
                replaced_keys.add(key)
        batch_lookups: set[_KindKey] = set()
        batch_ids: set[_KindKey] = set()
        for candidate, _ in entries:
            if candidate.lookup_key is not None and not self._claim_unique_locked(
                self._by_lookup, batch_lookups, (candidate.kind, candidate.lookup_key), replaced_keys
            ):
                return None
            if candidate.kind in _GLOBALLY_UNIQUE_CREDENTIAL_KINDS and not self._claim_unique_locked(
                self._by_id, batch_ids, (candidate.kind, candidate.credential_id), replaced_keys
            ):
                return None
        return replaced_keys

    @staticmethod
    def _claim_unique_locked(
        index: dict[_KindKey, _CredentialKey], seen: set[_KindKey], item: _KindKey, replaced: set[_CredentialKey]
    ) -> bool:
        owner = index.get(item)
        if item in seen or (owner is not None and owner not in replaced):
            return False
        seen.add(item)
        return True

    def _set_indices_locked(self, record: CredentialState, key: _CredentialKey | None) -> None:
        targets: list[tuple[dict[_KindKey, _CredentialKey], _KindKey]] = []
        if record.lookup_key is not None:
            targets.append((self._by_lookup, (record.kind, record.lookup_key)))
        if record.kind in _GLOBALLY_UNIQUE_CREDENTIAL_KINDS:
            targets.append((self._by_id, (record.kind, record.credential_id)))
        for index, index_key in targets:
            if key is None:
                index.pop(index_key, None)
            else:
                index[index_key] = key


class InMemorySessionStore(_InMemoryStoreBase):
    """Atomic in-memory unified session store with external OIDC revocation."""

    __slots__ = ("_accounts", "_clock", "_sessions")

    def __init__(
        self,
        observe: _ObserveFn | None = None,
        *,
        clock: _ClockFn | None = None,
        accounts: InMemoryAccountStore | None = None,
    ) -> None:
        """Initialize isolated session storage and optional paired account store."""
        super().__init__(observe)
        self._sessions: dict[str, UserAuthSession] = {}
        self._clock: _ClockFn = (lambda: _DEFAULT_NOW) if clock is None else clock
        self._accounts = accounts

    async def create(self, command: CreateSessionCommand, *, event: SecurityEvent) -> UserAuthSession:
        """Create one session record preserving external OIDC bindings."""
        del event
        await self._observe("sessions.create", {"account_id": command.account_id, "session_id": command.session_id})
        async with self._lock:
            return self._insert_session_locked(command)

    async def get(self, session_id: str) -> UserAuthSession | None:
        """Return one unexpired session record."""
        async with self._lock:
            record = self._sessions.get(session_id)
            return record if record is not None and record.expires_at > self._clock() else None

    async def list_for_account(self, account_id: str) -> tuple[UserAuthSession, ...]:
        """Return the account's unexpired session records."""
        async with self._lock:
            current = self._clock()
            return tuple(
                rec for rec in self._sessions.values() if rec.account_id == account_id and rec.expires_at > current
            )

    async def touch(self, session_id: str, *, now: datetime) -> UserAuthSession | None:
        """Advance one active session's last-seen timestamp."""
        await self._observe("sessions.touch", {"session_id": session_id})
        async with self._lock:
            record = self._sessions.get(session_id)
            if record is None or record.expires_at <= now or record.expires_at <= self._clock():
                return None
            updated = replace(record, last_seen_at=now)
            self._sessions[session_id] = updated
            return updated

    async def revoke_session_for_account(self, account_id: str, session_id: str, *, event: SecurityEvent) -> bool:
        """Revoke one session only when owned by ``account_id``."""
        del event
        await self._observe("sessions.revoke_for_account", {"account_id": account_id, "session_id": session_id})
        async with self._lock:
            record = self._sessions.get(session_id)
            if record is None or record.account_id != account_id:
                return False
            del self._sessions[session_id]
            return True

    async def revoke_sessions_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        """Revoke every session owned by ``account_id``."""
        del event
        await self._observe("sessions.revoke_all", {"account_id": account_id})
        async with self._lock:
            return self._pop_matching_locked(lambda rec: rec.account_id == account_id)

    async def revoke_other_sessions(self, account_id: str, session_id: str, *, event: SecurityEvent) -> int:
        """Revoke every session owned by ``account_id`` except ``session_id``."""
        del event
        await self._observe("sessions.revoke_others", {"account_id": account_id, "session_id": session_id})
        async with self._lock:
            return self._pop_matching_locked(lambda rec: rec.account_id == account_id and rec.session_id != session_id)

    async def rebind(
        self, prior_session_id: str, command: CreateSessionCommand, *, event: SecurityEvent
    ) -> UserAuthSession | None:
        """Atomically replace one existing session with its successor."""
        del event
        await self._observe("sessions.rebind", {"prior_session_id": prior_session_id, "session_id": command.session_id})
        async with self._lock:
            if prior_session_id not in self._sessions:
                return None
            record = self._insert_session_locked(command)
            del self._sessions[prior_session_id]
            return record

    async def revoke_by_external_sid(
        self,
        *,
        provider: str,
        issuer: str,
        subject: str | None = None,
        external_sid: str | None = None,
        event: SecurityEvent,
    ) -> int:
        """Revoke active sessions matching the external OIDC identity or session ID."""
        del event
        await self._observe("sessions.revoke_by_external_sid", {"provider": provider, "issuer": issuer})
        if subject is None and external_sid is None:
            return 0
        async with self._lock:
            return self._pop_matching_locked(
                lambda rec: (
                    rec.external_provider == provider
                    and rec.external_issuer == issuer
                    and (subject is None or rec.external_subject == subject)
                    and (external_sid is None or rec.external_sid == external_sid)
                )
            )

    async def resolve_user_auth_session(
        self, session_id: str, account_id: str, *, now: datetime
    ) -> ResolvedUserAuthSession[object] | None:
        """Resolve one active session and its account together when paired with an account store."""
        if self._accounts is None:
            message = "InMemorySessionStore requires an InMemoryAccountStore for resolve_user_auth_session"
            raise RuntimeError(message)
        async with self._lock:
            record = self._sessions.get(session_id)
            if record is None or record.account_id != account_id or record.expires_at <= now:
                return None
            account = await self._accounts.get_by_id(account_id)
            return ResolvedUserAuthSession(session=record, account=account) if account is not None else None

    def _insert_session_locked(self, command: CreateSessionCommand) -> UserAuthSession:
        if command.session_id in self._sessions:
            _value_error("In-memory session identifier collision")
        record = _conformance_session_record(command)
        self._sessions[record.session_id] = record
        return record

    def _pop_matching_locked(self, predicate: Callable[[UserAuthSession], bool]) -> int:
        now = self._clock()
        matching_ids = tuple(session_id for session_id, rec in self._sessions.items() if predicate(rec))
        return sum(self._sessions.pop(session_id).expires_at > now for session_id in matching_ids)


class InMemoryRefreshStore(_InMemoryStoreBase):
    """Atomic in-memory unified refresh-token family store."""

    __slots__ = ("_accounts", "_tokens")

    def __init__(self, observe: _ObserveFn | None = None, *, accounts: InMemoryAccountStore | None = None) -> None:
        """Initialize isolated refresh-family storage and optional epoch lookup."""
        super().__init__(observe)
        self._tokens: dict[str, _InMemoryRefreshState] = {}
        self._accounts = accounts

    async def create_family(self, command: CreateRefreshFamilyCommand, *, event: SecurityEvent) -> bool:
        """Create one refresh family when identifiers are unused and account epoch matches."""
        del event
        await self._observe(
            "refresh.create_family",
            {"account_id": command.account_id, "family_id": command.family_id, "token_id": command.token_id},
        )
        async with self._lock:
            if not await self._epoch_matches_locked(command.account_id, command.security_epoch):
                return False
            if command.token_id in self._tokens or any(
                state.family_id == command.family_id for state in self._tokens.values()
            ):
                return False
            self._tokens[command.token_id] = self._new_state(command)
            return True

    async def prepare_rotation(
        self, proof: RefreshTokenProof, idempotency_digest: bytes | None, *, now: datetime, event: SecurityEvent
    ) -> RefreshFamilyContext | RefreshReceiptReplay | RefreshPreflightOutcome:
        """Resolve one refresh token, recover an idempotent receipt, or revoke on replay."""
        del event
        await self._observe("refresh.prepare_rotation", {"token_id": proof.token_id})
        async with self._lock:
            state = self._tokens.get(proof.token_id)
            if state is None or not compare_digest(state.token_digest, proof.digest):
                return RefreshPreflightOutcome(RefreshRotationStatus.INVALID)
            if state.revoked:
                return RefreshPreflightOutcome(RefreshRotationStatus.REVOKED, family_revoked=True)
            if state.consumed:
                return self._prepare_consumed_locked(state, idempotency_digest, now=now)
            if _refresh_expired(state, now):
                return RefreshPreflightOutcome(RefreshRotationStatus.EXPIRED)
            if not await self._epoch_matches_locked(state.account_id, state.security_epoch):
                return RefreshPreflightOutcome(RefreshRotationStatus.EPOCH_MISMATCH)
            return self._refresh_context(state)

    async def rotate(
        self, command: RotateRefreshCommand, *, now: datetime, event: SecurityEvent
    ) -> RefreshRotationOutcome:
        """Atomically revalidate and rotate one prepared refresh token."""
        del event
        await self._observe("refresh.rotate", {"family_id": command.family_id, "token_id": command.token_id})
        async with self._lock:
            state = self._tokens.get(command.token_id)
            if not await self._can_rotate_locked(state, command):
                return RefreshRotationOutcome(RefreshRotationStatus.INVALID)
            assert state is not None  # noqa: S101
            if _refresh_expired(state, now):
                return RefreshRotationOutcome(RefreshRotationStatus.EXPIRED)
            state.consumed = True
            state.idempotency_digest = command.idempotency_digest
            state.sealed_receipt = command.sealed_receipt
            state.receipt_expires_at = command.receipt_expires_at
            self._tokens[command.successor_id] = self._new_state(command)
            return RefreshRotationOutcome(RefreshRotationStatus.ROTATED, command.sealed_receipt)

    async def revoke_family(self, family_id: str, *, event: SecurityEvent) -> bool:
        """Revoke every token in one refresh family."""
        del event
        await self._observe("refresh.revoke_family", {"family_id": family_id})
        async with self._lock:
            return self._revoke_family_locked(family_id)

    async def revoke_token(self, token_id: str, token_digest: bytes, *, event: SecurityEvent) -> bool:
        """Revoke the family owning one exact presented token."""
        del event
        await self._observe("refresh.revoke_token", {"token_id": token_id})
        async with self._lock:
            return self._revoke_token_locked(token_id, token_digest)

    async def revoke_token_for_account(
        self, account_id: str, token_id: str, token_digest: bytes, *, event: SecurityEvent
    ) -> bool:
        """Revoke one exact refresh token only when owned by ``account_id``."""
        del event
        await self._observe("refresh.revoke_token_for_account", {"account_id": account_id, "token_id": token_id})
        async with self._lock:
            return self._revoke_token_locked(token_id, token_digest, account_id=account_id)

    async def revoke_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        """Revoke every active refresh family owned by ``account_id``."""
        del event
        await self._observe("refresh.revoke_for_account", {"account_id": account_id})
        async with self._lock:
            family_ids = {state.family_id for state in self._tokens.values() if state.account_id == account_id}
            return sum(1 for family_id in family_ids if self._revoke_family_locked(family_id))

    async def _can_rotate_locked(self, state: _InMemoryRefreshState | None, command: RotateRefreshCommand) -> bool:
        return (
            state is not None
            and not state.consumed
            and not state.revoked
            and compare_digest(state.token_digest, command.token_digest)
            and state.account_id == command.account_id
            and state.family_id == command.family_id
            and state.security_epoch == command.security_epoch
            and await self._epoch_matches_locked(command.account_id, command.security_epoch)
            and command.successor_id not in self._tokens
        )

    def _prepare_consumed_locked(
        self, state: _InMemoryRefreshState, idempotency_digest: bytes | None, *, now: datetime
    ) -> RefreshReceiptReplay | RefreshPreflightOutcome:
        if (
            state.idempotency_digest is not None
            and idempotency_digest is not None
            and compare_digest(state.idempotency_digest, idempotency_digest)
            and state.sealed_receipt is not None
            and (state.receipt_expires_at is None or state.receipt_expires_at > now)
        ):
            return RefreshReceiptReplay(self._refresh_context(state), state.sealed_receipt)
        self._revoke_family_locked(state.family_id)
        return RefreshPreflightOutcome(RefreshRotationStatus.REPLAY_DETECTED, family_revoked=True)

    async def _epoch_matches_locked(self, account_id: str, expected_epoch: int) -> bool:
        return self._accounts is None or await self._accounts.current_epoch(account_id) == expected_epoch

    @staticmethod
    def _new_state(command: CreateRefreshFamilyCommand | RotateRefreshCommand) -> _InMemoryRefreshState:
        if isinstance(command, CreateRefreshFamilyCommand):
            token_id, token_digest, expires_at = command.token_id, command.token_digest, command.token_expires_at
        else:
            token_id, token_digest, expires_at = (
                command.successor_id,
                command.successor_digest,
                command.successor_expires_at,
            )
        return _InMemoryRefreshState(
            token_id=token_id,
            token_digest=token_digest,
            account_id=command.account_id,
            family_id=command.family_id,
            security_epoch=command.security_epoch,
            token_expires_at=expires_at,
            family_expires_at=command.family_expires_at,
            scopes=command.scopes,
            evidence=command.evidence,
        )

    @staticmethod
    def _refresh_context(state: _InMemoryRefreshState) -> RefreshFamilyContext:
        return RefreshFamilyContext(
            account_id=state.account_id,
            family_id=state.family_id,
            security_epoch=state.security_epoch,
            token_expires_at=state.token_expires_at,
            family_expires_at=state.family_expires_at,
            scopes=state.scopes,
            evidence=state.evidence,
        )

    def _revoke_token_locked(self, token_id: str, token_digest: bytes, *, account_id: str | None = None) -> bool:
        state = self._tokens.get(token_id)
        if state is None or (account_id is not None and state.account_id != account_id):
            return False
        return compare_digest(state.token_digest, token_digest) and self._revoke_family_locked(state.family_id)

    def _revoke_family_locked(self, family_id: str) -> bool:
        states = tuple(state for state in self._tokens.values() if state.family_id == family_id)
        if not states or all(state.revoked for state in states):
            return False
        for state in states:
            state.revoked = True
        return True


class InMemoryInvitationStore(_InMemoryStoreBase):
    """Atomic in-memory single-use invitation digest store."""

    __slots__ = ("_consumed", "_invitations")

    def __init__(self, observe: _ObserveFn | None = None) -> None:
        """Initialize isolated invitation digests and consumption state."""
        super().__init__(observe)
        self._invitations: dict[bytes, datetime] = {}
        self._consumed: set[bytes] = set()

    def seed(self, invitation_digest: bytes, *, expires_at: datetime) -> None:
        """Insert one invitation digest with an aware expiration timestamp for tests."""
        if invitation_digest.__class__ is not bytes or not invitation_digest:
            _value_error("Invitation digest must be non-empty bytes")
        self._invitations[invitation_digest] = aware_utc(
            expires_at, message="Invitation expires_at must be timezone-aware"
        )

    async def consume(self, invitation_digest: bytes, *, now: datetime, event: SecurityEvent) -> bool:
        """Atomically consume one unexpired, unconsumed invitation digest."""
        del event
        await self._observe("invitations.consume", {})
        async with self._lock:
            matched = _find_digest(self._invitations, invitation_digest)
            if matched is None or matched in self._consumed or self._invitations[matched] <= now:
                return False
            self._consumed.add(matched)
            return True

    async def release(self, invitation_digest: bytes) -> None:
        """Release a previously consumed invitation digest during rollback."""
        await self._observe("invitations.release", {})
        async with self._lock:
            matched = _find_digest(self._consumed, invitation_digest)
            if matched is not None:
                self._consumed.discard(matched)


class InMemorySecurityBackend:
    """Deterministic aggregate backend intended only for tests and examples."""

    __slots__ = (
        "_barriers",
        "_call_counts",
        "_clock",
        "_entropy",
        "_entropy_offset",
        "_event_sequence",
        "_events",
        "_failpoints",
        "_identifier_sequence",
        "_identifiers",
        "accounts",
        "api_keys",
        "credentials",
        "invitations",
        "password_hash",
        "refresh_tokens",
        "sessions",
        "store",
    )

    def __init__(
        self,
        *,
        clock: _ClockFn | None = None,
        identifiers: _IdentifierFn | None = None,
        entropy: Callable[[int], bytes] | None = None,
        password_hash: str = _DEFAULT_CREDENTIAL_HASH,
    ) -> None:
        """Create isolated deterministic stores and value sources."""
        _require_callable(cast("object", clock), "In-memory backend clock must be callable")
        _require_callable(cast("object", identifiers), "In-memory backend identifier factory must be callable")
        _require_callable(cast("object", entropy), "In-memory backend entropy factory must be callable")
        if not isinstance(cast("object", password_hash), str) or not password_hash.strip():
            _value_error("In-memory backend password hash must be non-empty")
        self._clock: _ClockFn = (lambda: _DEFAULT_NOW) if clock is None else clock
        self._identifiers: _IdentifierFn = self._default_identifier if identifiers is None else identifiers
        self._entropy: Callable[[int], bytes] | None = entropy
        self._entropy_offset = 0
        self._identifier_sequence = 0
        self._event_sequence = 0
        self._call_counts: dict[str, int] = {}
        self._events: list[BackendEvent] = []
        self._barriers: dict[str, BackendBarrier] = {}
        self._failpoints: dict[str, Exception] = {}
        self.password_hash = password_hash
        self.accounts = InMemoryAccountStore(self._observe, clock=self.clock, identifiers=self.next_identifier)
        self.credentials = InMemoryCredentialStore(self._observe)
        self.sessions = InMemorySessionStore(self._observe, clock=self.clock, accounts=self.accounts)
        self.refresh_tokens = InMemoryRefreshStore(self._observe, accounts=self.accounts)
        self.invitations = InMemoryInvitationStore(self._observe)
        self.api_keys = InMemoryAPIKeyStore(self._observe)
        self.store: MemoryStore = _ClockedMemoryStore(self.clock)

    def security_config_kwargs(self) -> dict[str, object]:
        """Return keyword arguments wiring unified stores into ``SecurityConfig``."""
        return {
            "accounts": self.accounts,
            "credentials": self.credentials,
            "sessions": self.sessions,
            "refresh_tokens": self.refresh_tokens,
            "invitations": self.invitations,
            "store": self.store,
        }

    @property
    def call_counts(self) -> Mapping[str, int]:
        """Return an immutable copy of operation counts."""
        return FrozenDict(self._call_counts)

    @property
    def events(self) -> tuple[BackendEvent, ...]:
        """Return the ordered secret-free diagnostic snapshot."""
        return tuple(self._events)

    def clock(self) -> datetime:
        """Return one timezone-aware UTC instant."""
        return aware_utc(self._clock(), message="In-memory backend clock returned a naive datetime")

    def next_identifier(self, namespace: str) -> str:
        """Return the next deterministic identifier in one aggregate sequence."""
        self._identifier_sequence += 1
        value = self._identifiers(namespace, self._identifier_sequence)
        if not isinstance(cast("object", value), str) or not value.strip():
            _value_error("In-memory backend identifier factory returned an invalid value")
        return value

    def entropy(self, length: int) -> bytes:
        """Return exact-length deterministic bytes."""
        if length.__class__ is not int or length < 1:
            _value_error("In-memory backend entropy length must be positive")
        if self._entropy is None:
            start = self._entropy_offset
            value = bytes((start + offset) % 256 for offset in range(length))
            self._entropy_offset += length
        else:
            value = self._entropy(length)
        if value.__class__ is not bytes or len(value) != length:
            _value_error("In-memory backend entropy factory returned an invalid value")
        return value

    def install_barrier(self, operation: str) -> BackendBarrier:
        """Install and return a deterministic operation barrier."""
        barrier = BackendBarrier()
        self._barriers[operation] = barrier
        return barrier

    def set_failpoint(self, operation: str, error: Exception) -> None:
        """Raise one injected error whenever the named operation is reached."""
        if not isinstance(cast("object", error), Exception):
            _type_error("In-memory backend failpoint requires an exception")
        self._failpoints[operation] = error

    def clear_controls(self) -> None:
        """Remove every barrier and failpoint without changing stored state."""
        self._barriers.clear()
        self._failpoints.clear()

    async def _observe(self, operation: str, details: Mapping[str, str]) -> None:
        self._event_sequence += 1
        self._call_counts[operation] = self._call_counts.get(operation, 0) + 1
        self._events.append(BackendEvent(self._event_sequence, operation, details))
        barrier = self._barriers.get(operation)
        if barrier is not None:
            barrier.reached.set()
            await barrier.release.wait()
        error = self._failpoints.get(operation)
        if error is not None:
            raise error

    @staticmethod
    def _default_identifier(namespace: str, sequence: int) -> str:
        return f"{namespace}-{sequence:04d}"


@dataclass(frozen=True, slots=True)
class StoreConformanceFactories:
    """Isolated zero-argument factories for unified security stores."""

    account_store: Callable[[], AccountStore[Any]] | None = None
    credential_store: Callable[[], CredentialStore] | None = None
    session_store: Callable[[], SessionStore[Any]] | None = None
    refresh_store: Callable[[], RefreshStore] | None = None
    invitation_store: Callable[[], InvitationStore] | None = None
    api_key_store: Callable[[], APIKeyStore] | None = None
    secret_protector: Callable[[], SecretProtector] | None = None
    store: Callable[[], Store] | None = None


async def assert_api_key_store_conformance(
    factory: Callable[[], APIKeyStore], *, identifiers: _IdentifierFn | None = None
) -> None:
    """Assert API-key isolation and atomic rotation behavior."""
    store, isolated = _isolated_pair(factory, "APIKeyStore")
    ids = _ConformanceAccountIds.resolve(identifiers)
    current = _conformance_api_key_record("a2tra2tra2tra2tr", subject_id=ids.subject)
    replacements = (
        _conformance_api_key_record("ZmZmZmZmZmZmZmZm", subject_id=ids.subject),
        _conformance_api_key_record("Z2dnZ2dnZ2dnZ2dn", subject_id=ids.subject),
    )
    await store.create(current)
    _check(
        await store.get(current.key_id) == current and await isolated.get(current.key_id) is None,
        "APIKeyStore.create/get isolation invariant: created records must be exact and factory-local",
    )

    async def rotate(replacement: APIKeyState) -> bool:
        try:
            await store.rotate(
                current_key_id=current.key_id,
                replacement=replacement,
                overlap_until=_DEFAULT_NOW + timedelta(seconds=30),
                now=_DEFAULT_NOW,
            )
        except Exception:  # noqa: BLE001
            return False
        return True

    def contender(replacement: APIKeyState) -> Callable[[], Awaitable[bool]]:
        return lambda: rotate(replacement)

    winners = await _single_winner(tuple(contender(replacement) for replacement in replacements))
    _check(
        winners == 1,
        f"APIKeyStore.rotate atomicity invariant: two contenders must produce one atomic winner (observed {winners})",
    )
    persisted = [await store.get(replacement.key_id) for replacement in replacements]
    _check(
        sum(rec is not None for rec in persisted) == 1,
        "APIKeyStore.rotate partial-write invariant: exactly one successor must be persisted",
    )
    current_after = await store.get(current.key_id)
    _check(
        current_after is not None and current_after.revoked_at == _DEFAULT_NOW,
        "APIKeyStore.rotate current-state invariant: the winning transition must revoke the current key",
    )


async def assert_secret_protector_conformance(factory: Callable[[], SecretProtector]) -> None:
    """Assert secret protection preserves all required AEAD properties."""
    protector = factory()
    secret, aad, other_aad = (
        b"conformance-secret",
        b"conformance|account=a|purpose=totp",
        b"conformance|account=b|purpose=totp",
    )
    first, second = (
        await protector.protect(secret, associated_data=aad),
        await protector.protect(secret, associated_data=aad),
    )
    recovered = await protector.unprotect(first, associated_data=aad)
    _check(
        recovered == secret,
        "SecretProtector round-trip invariant: matching associated data must recover the original secret",
    )
    ver = protector.active_key_version
    _check(
        bool(ver) and first.key_version == ver and second.key_version == ver,
        "SecretProtector key-version invariant: envelope version must be the non-empty active key version",
    )
    rejected = False
    try:
        await protector.unprotect(first, associated_data=other_aad)
    except Exception:  # noqa: BLE001
        rejected = True
    _check(rejected, "SecretProtector associated data invariant: altered associated data must fail closed")
    _check(
        first.ciphertext != second.ciphertext,
        "SecretProtector non-determinism invariant: equivalent protections require distinct ciphertext",
    )


class _SecurityStoreView(Protocol):
    async def put(self, namespace: str, key: str, value: bytes, *, ttl: timedelta, overwrite: bool = True) -> bool: ...
    async def get(self, namespace: str, key: str) -> bytes | None: ...
    async def pop(self, namespace: str, key: str) -> bytes | None: ...
    async def increment(self, namespace: str, key: str, *, window_seconds: int, cost: int = 1) -> tuple[int, int]: ...


async def assert_security_store_conformance(factory: Callable[[], Store], *, clock: FakeClock | None = None) -> None:
    """Assert Litestar ``Store`` isolation, overwrite, atomicity, expiry, and counter invariants."""
    raw_first, raw_second = _isolated_pair(factory, "Store")
    store: _SecurityStoreView = (
        resolve_security_store(raw_first) if clock is None else resolve_security_store(raw_first, clock=clock)
    )
    isolated: _SecurityStoreView = (
        resolve_security_store(raw_second) if clock is None else resolve_security_store(raw_second, clock=clock)
    )
    await _assert_store_kv_and_pop(store, isolated)
    if clock is None and callable(getattr(raw_first, "_security_clock", None)):
        count_one, retry_one = await store.increment("rl", "client", window_seconds=_STORE_WINDOW_SECONDS, cost=1)
        count_two, _ = await store.increment("rl", "client", window_seconds=_STORE_WINDOW_SECONDS, cost=2)
        ok = count_one == 1 and count_two == _STORE_EXPECTED_COUNT and 1 <= retry_one <= _STORE_WINDOW_SECONDS
        _check(ok, "Store.increment invariant: counters must accumulate within a window")
        return
    await _assert_store_expiry_and_window(store, clock=clock)


async def _assert_store_kv_and_pop(store: _SecurityStoreView, isolated: _SecurityStoreView) -> None:
    ttl = timedelta(seconds=30)
    ok = await store.put("ns", "key-1", b"first", ttl=ttl, overwrite=True)
    _check(ok, "Store.put invariant: storing a fresh key must return True")
    _check(
        await isolated.get("ns", "key-1") is None, "Store factory isolation invariant: entries must be factory-local"
    )
    rejected = not await store.put("ns", "key-1", b"second", ttl=ttl, overwrite=False)
    _check(rejected, "Store.put overwrite invariant: overwrite=False must reject live entries")
    same = await store.get("ns", "key-1") == b"first" and await store.get("ns", "key-1") == b"first"
    _check(same, "Store.get invariant: get must be non-destructive")
    replaced = await store.put("ns", "key-1", b"updated", ttl=ttl, overwrite=True)
    _check(replaced, "Store.put overwrite invariant: overwrite=True must replace live entries")
    _check(
        await store.get("ns", "key-1") == b"updated", "Store.put overwrite invariant: replaced value must be readable"
    )
    await store.put("ns", "race", b"payload", ttl=ttl, overwrite=True)
    popped = await _run_concurrent((lambda: store.pop("ns", "race"), lambda: store.pop("ns", "race")))
    ok = sorted(item is not None for item in popped) == [False, True] and b"payload" in popped
    _check(ok, "Store.pop atomicity invariant: concurrent pop must have exactly one winner")


async def _assert_store_expiry_and_window(store: _SecurityStoreView, *, clock: FakeClock | None) -> None:
    if clock is not None:
        await store.put("ns", "expiring", b"short", ttl=timedelta(seconds=30), overwrite=True)
        clock.advance(timedelta(seconds=29, microseconds=999_999))
        _check(
            await store.get("ns", "expiring") == b"short", "Store expiry invariant: entry must remain live before TTL"
        )
        clock.advance(timedelta(microseconds=1))
        expired = await store.get("ns", "expiring") is None and await store.pop("ns", "expiring") is None
        _check(expired, "Store expiry invariant: entry must expire at exact TTL boundary")
        reborn = await store.put("ns", "expiring", b"reborn", ttl=timedelta(seconds=30), overwrite=False)
        _check(reborn, "Store.put overwrite invariant: overwrite=False must accept expired keys")
        window = _STORE_WINDOW_SECONDS

        async def advance() -> None:
            clock.advance(timedelta(seconds=window))

    else:
        await store.put("ns", "expiring", b"short", ttl=timedelta(milliseconds=40), overwrite=True)
        _check(
            await store.get("ns", "expiring") == b"short", "Store expiry invariant: entry must remain live before TTL"
        )
        await asyncio.sleep(0.06)
        expired = await store.get("ns", "expiring") is None and await store.pop("ns", "expiring") is None
        _check(expired, "Store expiry invariant: entry must expire after TTL")
        now = datetime.now(timezone.utc)
        if now.microsecond > _STORE_ROLLOVER_SAFE_MICROSECOND:
            await asyncio.sleep((1_050_000 - now.microsecond) / 1_000_000)
        window = 1

        async def advance() -> None:
            await asyncio.sleep((1_050_000 - datetime.now(timezone.utc).microsecond) / 1_000_000)

    count_one, retry_one = await store.increment("rl", "client", window_seconds=window, cost=1)
    count_two, _ = await store.increment("rl", "client", window_seconds=window, cost=2)
    await advance()
    rolled_count, _ = await store.increment("rl", "client", window_seconds=window, cost=1)
    ok = count_one == 1 and count_two == _STORE_EXPECTED_COUNT and 1 <= retry_one <= window and rolled_count == 1
    _check(ok, "Store.increment invariant: counters must accumulate and reset on window rollover")


async def assert_account_store_conformance(
    factory: Callable[[], AccountStore[Any]], *, now: datetime = _DEFAULT_NOW
) -> None:
    """Assert unified account creation, verification, lookup, and epoch-bump invariants."""
    store, isolated = _isolated_pair(factory, "AccountStore")
    created = await store.create_account(
        RegistrationCommand(normalized_identifier="user@example.com", display_name="User"),
        verified=False,
        now=now,
        event=_ev("create-account"),
    )
    if created.status is not RegistrationStatus.CREATED or created.account is None or created.account.verified:
        _fail("AccountStore.create_account invariant: fresh identifier must create an unverified account")
    account = created.account
    local = await isolated.get_by_id(account.account_id) is None
    _check(local, "AccountStore factory isolation invariant: created accounts must be factory-local")
    dup = await store.create_account(
        RegistrationCommand(normalized_identifier="user@example.com"),
        verified=True,
        now=now,
        event=_ev("duplicate-account"),
    )
    _check(
        dup.status is RegistrationStatus.DUPLICATE,
        "AccountStore.create_account uniqueness invariant: duplicate identifier must fail",
    )
    reads_ok = (
        await store.find_for_login("user@example.com") == account
        and await store.get_by_id(account.account_id) == account
        and await store.current_epoch(account.account_id) == account.security_epoch
        and await store.current_epoch("missing-account") is None
    )
    _check(reads_ok, "AccountStore lookup invariant: reads must match created account state")
    await _assert_account_verify_and_bump(store, account, now=now)


async def _assert_account_verify_and_bump(
    store: AccountStore[Any], account: LocalAccountState[Any], *, now: datetime
) -> None:
    missing = await store.mark_verified("missing-account", now=now, event=_ev("verify-missing"))
    _check(
        missing.status is VerificationStatus.INVALID,
        "AccountStore.mark_verified invariant: absent account must return INVALID",
    )
    verified = await store.mark_verified(account.account_id, now=now, event=_ev("verify-account"))
    after = await store.get_by_id(account.account_id)
    ok = (
        verified.status is VerificationStatus.CONSUMED
        and verified.account_id == account.account_id
        and verified.security_epoch == account.security_epoch
        and after is not None
        and after.verified
    )
    _check(ok, "AccountStore.mark_verified invariant: account must transition to verified")
    bump_missing = await store.bump_epoch("missing-account", expected_epoch=1, event=_ev("bump-missing"))
    _check(
        bump_missing.status is PasswordChangeStatus.NOT_FOUND,
        "AccountStore.bump_epoch invariant: absent account must return NOT_FOUND",
    )
    stale = await store.bump_epoch(
        account.account_id, expected_epoch=account.security_epoch + 1, event=_ev("bump-stale")
    )
    _check(
        stale.status is PasswordChangeStatus.CONFLICT,
        "AccountStore.bump_epoch invariant: mismatched epoch must return CONFLICT",
    )

    async def bump_contender() -> PasswordChangeOutcome:
        return await store.bump_epoch(account.account_id, expected_epoch=account.security_epoch, event=_ev("bump-race"))

    outcomes = await _run_concurrent((bump_contender, bump_contender))
    statuses = sorted(outcome.status.value for outcome in outcomes)
    expected = [PasswordChangeStatus.CHANGED.value, PasswordChangeStatus.CONFLICT.value]
    _check(
        statuses == expected, "AccountStore.bump_epoch atomicity invariant: exactly one contender must advance epoch"
    )
    epoch_ok = await store.current_epoch(account.account_id) == account.security_epoch + 1
    _check(epoch_ok, "AccountStore.bump_epoch state invariant: epoch must advance by exactly one")


async def assert_credential_store_conformance(
    factory: Callable[[], CredentialStore],
    *,
    now: datetime = _DEFAULT_NOW,
    account_id: str = "conformance-account",
    other_account_id: str = "conformance-other",
) -> None:
    """Assert unified credential indexing, CAS concurrency, replacement, and final-method invariants."""
    store, isolated = _isolated_pair(factory, "CredentialStore")
    await _assert_credential_create_and_replace(store, isolated, account_id=account_id, now=now)
    await _assert_credential_lookup_and_cas(store, account_id=account_id, other_account_id=other_account_id, now=now)
    await _assert_credential_final_method_removal(store, account_id=account_id)


class _CredBuilder:
    __slots__ = ("_account_id", "_now")

    def __init__(self, account_id: str, now: datetime) -> None:
        self._account_id = account_id
        self._now = now

    def __call__(
        self, kind: CredentialKind, credential_id: str, data: Mapping[str, object], *, lookup_key: str | None = None
    ) -> CredentialState:
        return CredentialState(
            credential_id=credential_id,
            account_id=self._account_id,
            kind=kind,
            data=data,
            created_at=self._now,
            lookup_key=lookup_key,
        )


async def _assert_credential_create_and_replace(
    store: CredentialStore, isolated: CredentialStore, *, account_id: str, now: datetime
) -> None:
    cred = _CredBuilder(account_id, now)
    password = cred("password", "primary", {"hash": _DEFAULT_CREDENTIAL_HASH})
    totp = cred("totp", "totp-1", {"secret": "sealed"})
    recovery = cred("recovery_set", "default", {"digests": ("d1",)})
    replacement = replace(recovery, data={"digests": ("d2",)})
    _check(
        await store.create(password, event=_ev("create-password")),
        "CredentialStore.create invariant: fresh password must commit",
    )
    local = await isolated.get(account_id, "password", "primary") is None
    _check(local, "CredentialStore factory isolation invariant: created credentials must be factory-local")
    ok = await store.create(totp, additional=(recovery,), replace_additional=True, event=_ev("create-totp"))
    _check(ok, "CredentialStore.create invariant: primary TOTP and additional recovery set must commit")
    dup = await store.create(
        totp, replace_existing=False, additional=(replacement,), replace_additional=True, event=_ev("duplicate-totp")
    )
    _check(not dup, "CredentialStore.create invariant: duplicate primary must fail even with replace_additional=True")
    same = await store.get(account_id, "recovery_set", "default") == recovery
    _check(same, "CredentialStore.create atomicity invariant: rejected primary must not replace additional records")
    replaced = await store.create(
        totp, replace_existing=True, additional=(replacement,), replace_additional=True, event=_ev("replace-totp")
    )
    _check(replaced, "CredentialStore.create invariant: replace_existing=True must permit replacement")
    updated = await store.get(account_id, "recovery_set", "default") == replacement
    _check(updated, "CredentialStore.create invariant: replace_additional=True must replace additional records")
    rm_totp = await store.remove(account_id, "totp", "totp-1", event=_ev("remove-totp"))
    _check(
        rm_totp.status is RevokeLoginMethodStatus.REVOKED,
        "CredentialStore.remove invariant: non-viable TOTP must be removable when password exists",
    )
    rm_pwd = await store.remove(account_id, "password", "primary", event=_ev("remove-final-password"))
    _check(
        rm_pwd.status is RevokeLoginMethodStatus.FINAL_METHOD,
        "CredentialStore.remove invariant: removing the sole viable password must return FINAL_METHOD",
    )


async def _assert_credential_lookup_and_cas(
    store: CredentialStore, *, account_id: str, other_account_id: str, now: datetime
) -> None:
    cred = _CredBuilder(account_id, now)
    passkey = cred("passkey", "pk-1", {"public_key": b"k"}, lookup_key="pk-lookup-1")
    oauth = cred("oauth", "oauth-1", {"provider": "oidc"}, lookup_key=f"{_OIDC_ISSUER}|sub-1")
    _check(
        await store.create(passkey, event=_ev("create-passkey")),
        "CredentialStore.create invariant: fresh passkey must commit",
    )
    _check(
        await store.create(oauth, event=_ev("create-oauth")),
        "CredentialStore.create invariant: fresh OAuth credential must commit",
    )
    lookups = (
        await store.get_by_id("oauth", "oauth-1") == oauth
        and await store.get_by_id("passkey", "pk-1") == passkey
        and await store.get_by_id("oauth", "missing") is None
        and await store.get_by_lookup("passkey", "pk-lookup-1") == passkey
    )
    _check(lookups, "CredentialStore lookup invariant: get_by_id and get_by_lookup must resolve stored records")
    dup = await store.create(
        replace(passkey, credential_id="pk-2", account_id=other_account_id), event=_ev("duplicate-lookup")
    )
    _check(not dup, "CredentialStore lookup uniqueness invariant: duplicate lookup_key across accounts must fail")
    contenders = tuple(
        lambda label=label: store.compare_and_update(
            account_id,
            "passkey",
            "pk-1",
            expected_version=0,
            updated=replace(passkey, version=1, display_name=label),
            event=_ev(f"cas-{label.lower()}"),
        )
        for label in ("First", "Second")
    )
    ok = await _single_winner(contenders) == 1
    _check(ok, "CredentialStore.compare_and_update atomicity invariant: exactly one contender must win")


async def _assert_credential_final_method_removal(store: CredentialStore, *, account_id: str) -> None:
    rm_oauth = await store.remove(account_id, "oauth", "oauth-1", event=_ev("remove-oauth"))
    _check(
        rm_oauth.status is RevokeLoginMethodStatus.REVOKED,
        "CredentialStore.remove invariant: removing OAuth with passkey and password remaining must succeed",
    )

    async def remove_contender(kind: CredentialKind, credential_id: str) -> RevokeLoginMethodStatus:
        return (await store.remove(account_id, kind, credential_id, event=_ev(f"remove-{kind}"))).status

    outcomes = await _run_concurrent((
        lambda: remove_contender("password", "primary"),
        lambda: remove_contender("passkey", "pk-1"),
    ))
    expected = [RevokeLoginMethodStatus.FINAL_METHOD.value, RevokeLoginMethodStatus.REVOKED.value]
    _check(
        sorted(s.value for s in outcomes) == expected,
        "CredentialStore.remove final-method concurrency invariant: exactly one viable method must survive",
    )
    remaining = [item for item in await store.list_for_account(account_id) if item.kind in VIABLE_LOGIN_KINDS]
    _check(
        len(remaining) == 1, "CredentialStore.remove final-method state invariant: one viable credential must remain"
    )
    missing = await store.remove(account_id, "passkey", "missing", event=_ev("remove-missing"))
    _check(
        missing.status is RevokeLoginMethodStatus.NOT_FOUND,
        "CredentialStore.remove invariant: absent credential must return NOT_FOUND",
    )
    last = remaining[0]
    rm_last = await store.remove(
        account_id, last.kind, last.credential_id, require_remaining=False, event=_ev("remove-last")
    )
    _check(
        rm_last.status is RevokeLoginMethodStatus.REVOKED,
        "CredentialStore.remove invariant: require_remaining=False must remove the last viable method",
    )


async def assert_session_store_conformance(
    factory: Callable[[], SessionStore[Any]], *, now: datetime = _DEFAULT_NOW, identifiers: _IdentifierFn | None = None
) -> None:
    """Assert unified session storage, lifecycle, ownership, and OIDC revocation invariants."""
    store, isolated = _isolated_pair(factory, "SessionStore")
    ids = _ConformanceAccountIds.resolve(identifiers)
    command = _conformance_session_command(marker=1, account_id=ids.session_owner, now=now)
    created, expected = await store.create(command, event=_ev("create-session")), _conformance_session_record(command)
    ok = created == expected and await store.get(command.session_id) == expected
    _check(ok, "SessionStore.create/get state invariant: created records must be exact")
    local = await isolated.get(command.session_id) is None
    _check(local, "SessionStore factory isolation invariant: created sessions must be factory-local")
    expired = _conformance_session_command(
        marker=2, account_id=command.account_id, now=now, created_at=now - timedelta(minutes=2), expires_at=now
    )
    await store.create(expired, event=_ev("create-expired-session"))
    _check(
        await store.get(expired.session_id) is None,
        "SessionStore.get expiry invariant: expired sessions must not be returned",
    )
    listed = await store.list_for_account(command.account_id) == (expected,)
    _check(listed, "SessionStore.list_for_account invariant: only active owner sessions must be listed")
    touched_at = now + timedelta(seconds=15)
    touched = await store.touch(command.session_id, now=touched_at)
    _check(
        touched is not None and touched.last_seen_at == touched_at,
        "SessionStore.touch invariant: active session last_seen_at must advance",
    )
    no_touch = (
        await store.touch("missing-session", now=touched_at) is None
        and await store.touch(expired.session_id, now=touched_at) is None
    )
    _check(no_touch, "SessionStore.touch invariant: missing and expired sessions must return None")
    current = await _assert_session_rebind_atomicity(store, command, now=now)
    await _assert_session_revocation(store, current, other_account_id=ids.session_other, now=now)
    await _assert_session_external_oidc_revocation(
        factory(), owner_id=ids.session_owner, other_id=ids.session_other, now=now
    )


async def _assert_session_rebind_atomicity(
    store: SessionStore[Any], command: CreateSessionCommand, *, now: datetime
) -> UserAuthSession:
    replacements = tuple(_conformance_session_command(marker=m, account_id=command.account_id, now=now) for m in (3, 4))

    def contender(
        replacement: CreateSessionCommand,
    ) -> Callable[[], Awaitable[tuple[CreateSessionCommand, UserAuthSession | None]]]:
        return lambda: _rebind_pair(store, command.session_id, replacement)

    results = await _run_concurrent(tuple(contender(rep) for rep in replacements))
    winners = [(cmd, rec) for cmd, rec in results if rec is not None]
    _check(len(winners) == 1, "SessionStore.rebind atomicity invariant: two contenders must produce one replacement")
    winner_command, winner_record = winners[0]
    exact = winner_record == _conformance_session_record(winner_command)
    _check(exact, "SessionStore.rebind state invariant: the winning replacement record must be exact")
    successors = [await store.get(rep.session_id) for rep in replacements]
    clean = await store.get(command.session_id) is None and sum(rec is not None for rec in successors) == 1
    _check(
        clean,
        "SessionStore.rebind partial-write invariant: "
        "exactly one replacement must remain and the prior session must be gone",
    )
    return next(rec for rec in successors if rec is not None)


async def _rebind_pair(
    store: SessionStore[Any], prior_session_id: str, replacement: CreateSessionCommand
) -> tuple[CreateSessionCommand, UserAuthSession | None]:
    return (replacement, await store.rebind(prior_session_id, replacement, event=_ev("rebind-session")))


async def _assert_session_revocation(
    store: SessionStore[Any], current: UserAuthSession, *, other_account_id: str, now: datetime
) -> None:
    other = _conformance_session_command(marker=5, account_id=other_account_id, now=now)
    other_record = _conformance_session_record(other)
    await store.create(other, event=_ev("create-other-session"))
    denied = not await store.revoke_session_for_account(
        current.account_id, other.session_id, event=_ev("cross-account-session-revoke")
    )
    _check(
        denied and await store.get(other.session_id) == other_record,
        "SessionStore.revoke_session_for_account ownership invariant: another account's session must remain",
    )
    extra = _conformance_session_command(marker=6, account_id=current.account_id, now=now)
    await store.create(extra, event=_ev("create-extra-session"))
    revoked_others = await store.revoke_other_sessions(
        current.account_id, current.session_id, event=_ev("revoke-other-sessions")
    )
    kept = (
        revoked_others == 1
        and await store.get(current.session_id) == current
        and await store.get(extra.session_id) is None
        and await store.get(other.session_id) == other_record
    )
    _check(kept, "SessionStore.revoke_other_sessions keep-current invariant: retain only the named owner session")
    single = _conformance_session_command(marker=7, account_id=current.account_id, now=now)
    await store.create(single, event=_ev("create-single-session"))
    revoked_one = await store.revoke_session_for_account(
        current.account_id, single.session_id, event=_ev("revoke-own-session")
    )
    _check(revoked_one, "SessionStore.revoke_session_for_account invariant: owner must revoke own session")
    remaining = _conformance_session_command(marker=8, account_id=current.account_id, now=now)
    await store.create(remaining, event=_ev("create-remaining-session"))
    revoked_all = await store.revoke_sessions_for_account(current.account_id, event=_ev("revoke-all-owner-sessions"))
    expected_revoked = 2
    cleared = (
        revoked_all == expected_revoked
        and await store.list_for_account(current.account_id) == ()
        and await store.get(other.session_id) == other_record
    )
    _check(
        cleared, "SessionStore.revoke_sessions_for_account invariant: revoke all owner sessions without touching others"
    )


async def _assert_session_external_oidc_revocation(
    store: SessionStore[Any], *, owner_id: str, other_id: str, now: datetime
) -> None:
    def oidc(marker: int, account_id: str, sub: str, sid: str) -> CreateSessionCommand:
        return replace(
            _conformance_session_command(marker=marker, account_id=account_id, now=now),
            external_provider="oidc",
            external_issuer=_OIDC_ISSUER,
            external_subject=sub,
            external_sid=sid,
        )

    first, second = oidc(11, owner_id, "sub-1", "sid-1"), oidc(12, other_id, "sub-2", "sid-2")
    local = _conformance_session_command(marker=13, account_id=owner_id, now=now)
    for marker, cmd in ((1, first), (2, second), (3, local)):
        await store.create(cmd, event=_ev(f"create-oidc-{marker}"))
    revoked_one = await store.revoke_by_external_sid(
        provider="oidc", issuer=_OIDC_ISSUER, external_sid="sid-1", event=_ev("revoke-sid-1")
    )
    ok = (
        revoked_one == 1
        and await store.get(first.session_id) is None
        and await store.get(second.session_id) is not None
        and await store.get(local.session_id) is not None
    )
    _check(ok, "SessionStore.revoke_by_external_sid invariant: revoke only matching external_sid sessions")
    repeat = await store.revoke_by_external_sid(
        provider="oidc", issuer=_OIDC_ISSUER, external_sid="sid-1", event=_ev("revoke-sid-1-again")
    )
    _check(repeat == 0, "SessionStore.revoke_by_external_sid invariant: repeating revocation must return 0")
    revoked_two = await store.revoke_by_external_sid(
        provider="oidc", issuer=_OIDC_ISSUER, subject="sub-2", event=_ev("revoke-sub-2")
    )
    ok = (
        revoked_two == 1
        and await store.get(second.session_id) is None
        and await store.get(local.session_id) is not None
    )
    _check(ok, "SessionStore.revoke_by_external_sid invariant: revoke matching subject without touching others")


async def assert_refresh_store_conformance(
    factory: Callable[[], RefreshStore],
    *,
    account_id: str = "conformance-account",
    other_account_id: str = "conformance-other",
    security_epoch: int = 1,
    now: datetime = _DEFAULT_NOW,
) -> None:
    """Assert unified refresh-family creation, atomic rotation, replay, and ownership invariants."""
    store, isolated = _isolated_pair(factory, "RefreshStore")
    evidence = AuthenticationEvidence(
        mechanism="local",
        slot="session",
        authenticated_at=now,
        expires_at=now + timedelta(minutes=5),
        methods=frozenset({"password"}),
        traits=frozenset({"session"}),
        amr=("pwd",),
    )
    create = CreateRefreshFamilyCommand(
        token_id=_conformance_identifier("rt_", 21),
        token_digest=bytes((21,)) * 32,
        account_id=account_id,
        family_id=_conformance_identifier("rf_", 21),
        security_epoch=security_epoch,
        created_at=now,
        token_expires_at=now + timedelta(minutes=5),
        family_expires_at=now + timedelta(minutes=10),
        scopes=frozenset({"conformance"}),
        evidence=evidence,
    )
    prepared = await _assert_refresh_create_and_prepare(store, isolated, create, evidence=evidence, now=now)
    await _assert_refresh_rotate_and_replay(store, create, prepared, now=now)
    await _assert_refresh_ownership(store, create, account_id=account_id, other_account_id=other_account_id)


async def _assert_refresh_create_and_prepare(
    store: RefreshStore,
    isolated: RefreshStore,
    create: CreateRefreshFamilyCommand,
    *,
    evidence: AuthenticationEvidence,
    now: datetime,
) -> RefreshFamilyContext:
    _check(
        await store.create_family(create, event=_ev("create-refresh")),
        "RefreshStore.create_family invariant: fresh family must commit",
    )
    _check(
        not await store.create_family(create, event=_ev("duplicate-refresh")),
        "RefreshStore.create_family uniqueness invariant: duplicate family must fail",
    )
    proof = RefreshTokenProof(create.token_id, create.token_digest)
    prepared = await store.prepare_rotation(proof, None, now=now, event=_ev("prepare-refresh"))
    if not isinstance(prepared, RefreshFamilyContext) or prepared.evidence != evidence:
        _fail("RefreshStore.prepare_rotation invariant: active context must preserve scopes and evidence")
    iso = await isolated.prepare_rotation(proof, None, now=now, event=_ev("prepare-isolated-refresh"))
    _check(
        iso.__class__ is RefreshPreflightOutcome,
        "RefreshStore factory isolation invariant: created families must be factory-local",
    )
    return prepared


async def _assert_refresh_rotate_and_replay(
    store: RefreshStore, create: CreateRefreshFamilyCommand, prepared: RefreshFamilyContext, *, now: datetime
) -> None:
    rotations = tuple(_conformance_rotate_command(prepared, create, marker) for marker in (22, 23))

    def contender(
        candidate: RotateRefreshCommand,
    ) -> Callable[[], Awaitable[tuple[RotateRefreshCommand, RefreshRotationOutcome]]]:
        return lambda: _rotate_pair(store, candidate, now=now)

    results = await _run_concurrent(tuple(contender(candidate) for candidate in rotations))
    winners = [(cmd, out) for cmd, out in results if out.status is RefreshRotationStatus.ROTATED]
    _check(
        len(winners) == 1, "RefreshStore.rotate atomicity invariant: concurrent rotation must have exactly one winner"
    )
    winner_cmd, winner_outcome = winners[0]
    proof = RefreshTokenProof(create.token_id, create.token_digest)
    receipt = await store.prepare_rotation(
        proof, winner_cmd.idempotency_digest, now=now, event=_ev("prepare-idempotent")
    )
    ok = isinstance(receipt, RefreshReceiptReplay) and receipt.sealed_receipt == winner_outcome.sealed_receipt
    _check(ok, "RefreshStore.prepare_rotation idempotency invariant: matching key must recover sealed receipt")
    replay = await store.prepare_rotation(proof, None, now=now, event=_ev("prepare-replay"))
    successor = await store.prepare_rotation(
        RefreshTokenProof(winner_cmd.successor_id, winner_cmd.successor_digest),
        None,
        now=now,
        event=_ev("prepare-successor-after-replay"),
    )
    revoked = (
        isinstance(replay, RefreshPreflightOutcome)
        and replay.status is RefreshRotationStatus.REPLAY_DETECTED
        and replay.family_revoked
        and isinstance(successor, RefreshPreflightOutcome)
        and successor.status is RefreshRotationStatus.REVOKED
        and successor.family_revoked
    )
    _check(revoked, "RefreshStore.prepare_rotation replay invariant: consumed reuse must revoke the family")


async def _rotate_pair(
    store: RefreshStore, candidate: RotateRefreshCommand, *, now: datetime
) -> tuple[RotateRefreshCommand, RefreshRotationOutcome]:
    return (candidate, await store.rotate(candidate, now=now, event=_ev("rotate-race")))


async def _assert_refresh_ownership(
    store: RefreshStore, create: CreateRefreshFamilyCommand, *, account_id: str, other_account_id: str
) -> None:
    owned = replace(
        create,
        token_id=_conformance_identifier("rt_", 24),
        token_digest=bytes((24,)) * 32,
        family_id=_conformance_identifier("rf_", 24),
    )
    await store.create_family(owned, event=_ev("create-owned"))
    denied = not await store.revoke_token_for_account(
        other_account_id, owned.token_id, owned.token_digest, event=_ev("revoke-cross-account")
    )
    _check(denied, "RefreshStore.revoke_token_for_account ownership invariant: non-owner must be rejected")
    revoked = await store.revoke_token_for_account(
        account_id, owned.token_id, owned.token_digest, event=_ev("revoke-owner")
    )
    _check(revoked, "RefreshStore.revoke_token_for_account invariant: owner must revoke active family")
    repeat = not await store.revoke_family(owned.family_id, event=_ev("revoke-already-revoked"))
    _check(repeat, "RefreshStore.revoke_family invariant: already-revoked family must return False")


async def assert_invitation_store_conformance(
    factory: Callable[[], InvitationStore],
    *,
    seed: Callable[[InvitationStore, bytes, datetime], Awaitable[None]],
    now: datetime = _DEFAULT_NOW,
) -> None:
    """Assert single-use invitation consumption, expiry, isolation, and rollback release invariants."""
    store, isolated = _isolated_pair(factory, "InvitationStore")
    valid_digest, expired_digest = bytes((31,)) * 32, bytes((32,)) * 32
    await seed(store, valid_digest, now + timedelta(minutes=5))
    await seed(store, expired_digest, now)
    _check(
        not await isolated.consume(valid_digest, now=now, event=_ev("consume-isolated")),
        "InvitationStore factory isolation invariant: seeded invitations must be factory-local",
    )
    _check(
        not await store.consume(expired_digest, now=now, event=_ev("consume-expired")),
        "InvitationStore.consume expiry invariant: expired invitation must return False",
    )
    _check(
        not await store.consume(bytes((33,)) * 32, now=now, event=_ev("consume-missing")),
        "InvitationStore.consume invariant: unknown digest must return False",
    )
    winners = await _single_winner((
        lambda: store.consume(valid_digest, now=now, event=_ev("consume-race-1")),
        lambda: store.consume(valid_digest, now=now, event=_ev("consume-race-2")),
    ))
    _check(winners == 1, "InvitationStore.consume atomicity invariant: concurrent consume must have exactly one winner")
    await store.release(valid_digest)
    _check(
        await store.consume(valid_digest, now=now, event=_ev("consume-after-release")),
        "InvitationStore.release invariant: released invitation must be consumable again",
    )


async def assert_rate_limiter_conformance(
    factory: Callable[[int], RateLimiter], *, limit: int = 5, concurrency: int = 20
) -> None:
    """Assert exact atomic admission for concurrent acquires against one bucket."""
    if cast("object", limit).__class__ is not int or limit < 1:
        _value_error("Rate limiter conformance limit must be a positive integer")
    if cast("object", concurrency).__class__ is not int or concurrency < limit:
        _value_error("Rate limiter conformance concurrency must be an integer at least as large as limit")
    limiter = factory(limit)
    request = RateLimitAttempt(operation="conformance.rate_limit", client_key="conformance-bucket")
    outcomes = await _run_concurrent(tuple(lambda: limiter.acquire(request) for _ in range(concurrency)))
    admitted = sum(outcome.allowed for outcome in outcomes)
    _check(
        admitted == limit,
        "RateLimiter.acquire atomicity invariant: N concurrent acquires against limit k must admit exactly k "
        f"(limit={limit}, concurrency={concurrency}, observed={admitted})",
    )


async def assert_security_backend_conformance(  # noqa: C901
    factories: StoreConformanceFactories,
    *,
    create_account: Callable[[str], Awaitable[None]] | None = None,
    identifiers: _IdentifierFn | None = None,
    seed_invitation: Callable[[InvitationStore, bytes, datetime], Awaitable[None]] | None = None,
) -> None:
    """Run only the unified conformance scenarios whose factories were supplied."""
    ids = _ConformanceAccountIds.resolve(identifiers)
    if create_account is not None:
        for default_account_id in _CONFORMANCE_ACCOUNT_IDS if identifiers is None else ids.seeded():
            await create_account(default_account_id)
    if factories.account_store is not None:
        await assert_account_store_conformance(factories.account_store)
    if factories.credential_store is not None:
        await assert_credential_store_conformance(
            factories.credential_store, account_id=ids.account, other_account_id=ids.session_other
        )
    if factories.session_store is not None:
        await assert_session_store_conformance(factories.session_store, identifiers=identifiers)
    if factories.refresh_store is not None:
        await assert_refresh_store_conformance(
            factories.refresh_store, account_id=ids.account, other_account_id=ids.session_other
        )
    if factories.invitation_store is not None:
        if seed_invitation is None:
            _value_error(
                "assert_security_backend_conformance requires seed_invitation when invitation_store is enabled"
            )
        await assert_invitation_store_conformance(factories.invitation_store, seed=seed_invitation)
    if factories.api_key_store is not None:
        await assert_api_key_store_conformance(factories.api_key_store, identifiers=identifiers)
    if factories.secret_protector is not None:
        await assert_secret_protector_conformance(factories.secret_protector)
    if factories.store is not None:
        await assert_security_store_conformance(factories.store)


def _conformance_api_key_record(key_id: str, *, subject_id: str = "conformance-subject") -> APIKeyState:
    return APIKeyState(key_id=key_id, subject_id=subject_id, digest=b"d" * 32)


def _conformance_session_command(
    *,
    marker: int,
    account_id: str,
    now: datetime = _DEFAULT_NOW,
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> CreateSessionCommand:
    session_created_at = created_at if created_at is not None else now
    return CreateSessionCommand(
        session_id=_conformance_identifier(None, marker),
        binding_id=_conformance_identifier("sb_", marker),
        binding_digest=bytes((marker,)) * 32,
        account_id=account_id,
        security_epoch=1,
        created_at=session_created_at,
        authenticated_at=session_created_at,
        expires_at=expires_at if expires_at is not None else now + timedelta(minutes=5),
        display_metadata={"device": f"conformance-{marker}"},
    )


def _conformance_session_record(command: CreateSessionCommand) -> UserAuthSession:
    return UserAuthSession(
        session_id=command.session_id,
        binding_id=command.binding_id,
        binding_digest=command.binding_digest,
        account_id=command.account_id,
        security_epoch=command.security_epoch,
        created_at=command.created_at,
        authenticated_at=command.authenticated_at,
        last_seen_at=command.created_at,
        expires_at=command.expires_at,
        display_metadata=command.display_metadata,
        external_provider=command.external_provider,
        external_issuer=command.external_issuer,
        external_subject=command.external_subject,
        external_sid=command.external_sid,
    )


def _conformance_rotate_command(
    context: RefreshFamilyContext, command: CreateRefreshFamilyCommand, marker: int
) -> RotateRefreshCommand:
    return RotateRefreshCommand(
        token_id=command.token_id,
        token_digest=command.token_digest,
        account_id=context.account_id,
        family_id=context.family_id,
        security_epoch=context.security_epoch,
        successor_id=_conformance_identifier("rt_", marker),
        successor_digest=bytes((marker,)) * 32,
        successor_expires_at=context.token_expires_at,
        family_expires_at=context.family_expires_at,
        sealed_receipt=bytes((marker,)),
        receipt_expires_at=context.token_expires_at,
        idempotency_digest=bytes((marker,)) * 32,
        scopes=context.scopes,
    )


def _conformance_identifier(prefix: str | None, marker: int) -> str:
    value = encode_base64url(bytes((marker,)) * (16 if prefix is not None else 32))
    return f"{prefix or ''}{value}"


def _ev(operation: str) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"conformance-{operation}", occurred_at=_DEFAULT_NOW, operation=operation, outcome="conformance"
    )


async def _invoke_contender(operation: Callable[[], Awaitable[ResultT]]) -> ResultT:
    return await operation()


async def _run_concurrent(contenders: Sequence[Callable[[], Awaitable[ResultT]]]) -> list[ResultT]:
    tasks = [asyncio.create_task(_invoke_contender(attempt)) for attempt in contenders]
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


async def _single_winner(contenders: Sequence[Callable[[], Awaitable[bool]]]) -> int:
    return sum(outcome is True for outcome in await _run_concurrent(contenders))
