"""Unit tests for the framework-neutral public testing kit."""

import ast
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

import pytest
from anyio import Event, create_task_group, fail_after
from litestar.stores.memory import MemoryStore

import litestar_security.testing as testing_module
from litestar_security import BaseSecurityStore, SecretKey
from litestar_security.accounts import AESGCMSecretProtector, CreateSessionCommand, InvitationStore, SecurityEvent
from litestar_security.providers.api_key import APIKeyState
from litestar_security.testing import (
    FakeClock,
    InMemoryCredentialStore,
    InMemoryInvitationStore,
    InMemorySecurityBackend,
    InMemorySessionStore,
    StoreConformanceFactories,
    _single_winner,
    assert_account_store_conformance,
    assert_api_key_store_conformance,
    assert_credential_store_conformance,
    assert_invitation_store_conformance,
    assert_refresh_store_conformance,
    assert_security_backend_conformance,
    assert_security_store_conformance,
    assert_session_store_conformance,
)

_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)
_CONFORMANCE_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class _YieldingSecurityStore(BaseSecurityStore):
    """Configurable faulty ``BaseSecurityStore`` for conformance self-tests."""

    def __init__(self, fault: str = "non_atomic_pop") -> None:
        self._fault = fault
        self._values: dict[str, bytes] = {}
        self._release = Event()
        self._starters = 0

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del expires_in
        self._values[key] = value.encode("utf-8") if isinstance(value, str) else value

    async def set_if_absent(self, key: str, value: bytes, expires_in: int | timedelta | None = None) -> bool:
        del expires_in
        if self._fault == "ignore_overwrite_false" or key not in self._values:
            self._values[key] = value
            return True
        return False

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del renew_for
        if self._fault == "destructive_get":
            return self._values.pop(key, None)
        return self._values.get(key)

    async def delete(self, key: str) -> None:
        self._values.pop(key, None)

    async def delete_all(self) -> None:
        self._values.clear()

    async def exists(self, key: str) -> bool:
        return key in self._values

    async def expires_in(self, key: str) -> int | None:
        del key
        return None

    async def pop(self, key: str) -> bytes | None:
        if self._fault != "non_atomic_pop" or not key.endswith(":race"):
            return self._values.pop(key, None)
        value = self._values.get(key)
        self._starters += 1
        if self._starters == 2:
            self._release.set()
        await self._release.wait()
        self._values.pop(key, None)
        return value

    async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
        del key, window_seconds, cost
        return 1


@dataclass
class _ControlledStore:
    records: dict[str, APIKeyState]
    persist_successor: bool = True
    revoke_current: bool = True
    rotated: bool = False

    async def get(self, key_id: str) -> APIKeyState | None:
        return self.records.get(key_id)

    async def create(self, record: APIKeyState) -> None:
        self.records[record.key_id] = record

    async def rotate(
        self, *, current_key_id: str, replacement: APIKeyState, overlap_until: datetime | None, now: datetime
    ) -> None:
        if self.rotated:
            raise ValueError
        self.rotated = True
        if self.revoke_current:
            self.records[current_key_id] = replace(
                self.records[current_key_id], revoked_at=now, overlap_until=overlap_until
            )
        if self.persist_successor:
            self.records[replacement.key_id] = replacement

    async def revoke(self, *, key_id: str, now: datetime) -> None:
        self.records[key_id] = replace(self.records[key_id], revoked_at=now)


async def test_single_winner_counts_only_successful_contenders() -> None:
    release = Event()
    started = 0

    def contender(*, outcome: bool) -> Callable[[], Awaitable[bool]]:
        async def attempt() -> bool:
            nonlocal started
            started += 1
            if started == 3:
                release.set()
            await release.wait()
            return outcome

        return attempt

    with fail_after(1):
        assert await _single_winner((contender(outcome=True), contender(outcome=False), contender(outcome=True))) == 2


async def test_api_key_conformance_accepts_the_reference_store_in_isolation() -> None:
    await assert_api_key_store_conformance(lambda: InMemorySecurityBackend(clock=lambda: _NOW).api_keys)


async def test_api_key_conformance_names_a_non_atomic_rotation_invariant() -> None:
    @dataclass
    class BrokenStore:
        records: dict[str, APIKeyState]

        async def get(self, key_id: str) -> APIKeyState | None:
            return self.records.get(key_id)

        async def create(self, record: APIKeyState) -> None:
            self.records[record.key_id] = record

        async def rotate(
            self, *, current_key_id: str, replacement: APIKeyState, overlap_until: datetime | None, now: datetime
        ) -> None:
            del current_key_id, overlap_until, now
            self.records[replacement.key_id] = replacement

        async def revoke(self, *, key_id: str, now: datetime) -> None:
            del now
            self.records.pop(key_id, None)

    with pytest.raises(AssertionError, match=r"APIKeyStore\.rotate.*one atomic winner"):
        await assert_api_key_store_conformance(lambda: BrokenStore({}))


@pytest.mark.parametrize(
    ("fault", "pattern"),
    [
        ("non_atomic_pop", r"Store\.pop atomicity invariant"),
        ("ignore_overwrite_false", r"Store\.put overwrite invariant"),
        ("destructive_get", r"Store\.get invariant"),
        ("broken_increment", r"Store\.increment invariant"),
    ],
)
async def test_security_store_conformance_accepts_reference_and_rejects_faulty_stores(fault: str, pattern: str) -> None:
    clock = FakeClock(_CONFORMANCE_NOW)
    await assert_security_store_conformance(MemoryStore, clock=clock)
    with pytest.raises(AssertionError, match=pattern):
        await assert_security_store_conformance(lambda: _YieldingSecurityStore(fault), clock=clock)


def test_testing_module_exports_are_sorted_and_free_of_http_or_legacy_oauth_stores() -> None:
    assert testing_module.__all__ == tuple(sorted(testing_module.__all__))
    source = Path(testing_module.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "httpx",
        "httpx2",
        "MemoryOAuthAccountStore",
        "MemoryOAuthTransactionStore",
        "InMemoryWebSocketConnectTokenStore",
        "EphemeralStore",
        "assert_ephemeral_store_conformance",
    ):
        assert forbidden not in source
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name not in {"httpx", "httpx2"} for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module not in {"httpx", "httpx2"}


async def test_session_store_revoke_by_external_sid_handles_missing_and_repeated_revocations() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW)
    event = SecurityEvent(event_id="evt-logout", occurred_at=_CONFORMANCE_NOW, operation="logout", outcome="accepted")
    assert (
        await backend.sessions.revoke_by_external_sid(
            provider="provider", issuer="https://issuer.example", external_sid="missing", event=event
        )
        == 0
    )
    command = CreateSessionCommand(
        session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        binding_digest=b"b" * 32,
        account_id="account-1",
        security_epoch=1,
        created_at=_CONFORMANCE_NOW,
        authenticated_at=_CONFORMANCE_NOW,
        expires_at=_CONFORMANCE_NOW + timedelta(minutes=5),
        external_provider="provider",
        external_issuer="https://issuer.example",
        external_subject="subject",
        external_sid="session-1",
    )
    await backend.sessions.create(command, event=event)
    assert (
        await backend.sessions.revoke_by_external_sid(
            provider="provider", issuer="https://issuer.example", external_sid="session-1", event=event
        )
        == 1
    )
    assert (
        await backend.sessions.revoke_by_external_sid(
            provider="provider", issuer="https://issuer.example", external_sid="session-1", event=event
        )
        == 0
    )


async def test_session_store_allows_exactly_one_concurrent_rebind_contender() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW)
    event = SecurityEvent(event_id="evt-rebind", occurred_at=_CONFORMANCE_NOW, operation="rebind", outcome="accepted")
    prior = CreateSessionCommand(
        session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        binding_digest=b"a" * 32,
        account_id="account-1",
        security_epoch=1,
        created_at=_CONFORMANCE_NOW,
        authenticated_at=_CONFORMANCE_NOW,
        expires_at=_CONFORMANCE_NOW + timedelta(minutes=5),
    )
    await backend.sessions.create(prior, event=event)
    outcomes: list[object] = []

    async def rebind(marker: int, session_id: str, binding_id: str) -> None:
        replacement = replace(prior, session_id=session_id, binding_id=binding_id, binding_digest=bytes((marker,)) * 32)
        outcomes.append(await backend.sessions.rebind(prior.session_id, replacement, event=event))

    async with create_task_group() as task_group:
        task_group.start_soon(rebind, 1, "bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4", "sb_bm5ubm5ubm5ubm5ubm5ubg")
        task_group.start_soon(rebind, 2, "ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQ", "sb_ZGRkZGRkZGRkZGRkZGRkZA")

    assert sum(item is not None for item in outcomes) == 1
    assert outcomes.count(None) == 1


async def test_aggregate_conformance_runs_only_supplied_feature_factories(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def record(feature: str) -> Callable[..., Awaitable[None]]:
        async def assert_feature(*_args: object, **_kwargs: object) -> None:
            calls.append(feature)

        return assert_feature

    async def seed_invitation(store: InvitationStore, digest: bytes, expires_at: datetime) -> None:
        assert isinstance(store, InMemoryInvitationStore)
        store.seed(digest, expires_at=expires_at)

    for assertion, feature in (
        ("assert_account_store_conformance", "account_store"),
        ("assert_credential_store_conformance", "credential_store"),
        ("assert_session_store_conformance", "session_store"),
        ("assert_refresh_store_conformance", "refresh_store"),
        ("assert_invitation_store_conformance", "invitation_store"),
        ("assert_api_key_store_conformance", "api_key_store"),
        ("assert_secret_protector_conformance", "secret_protector"),
        ("assert_security_store_conformance", "store"),
    ):
        monkeypatch.setattr(testing_module, assertion, record(feature))

    await assert_security_backend_conformance(
        StoreConformanceFactories(
            account_store=lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).accounts,
            credential_store=InMemoryCredentialStore,
            session_store=lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).sessions,
            refresh_store=lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).refresh_tokens,
            invitation_store=lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).invitations,
            api_key_store=lambda: InMemorySecurityBackend(clock=lambda: _NOW).api_keys,
            secret_protector=lambda: AESGCMSecretProtector(active_key=SecretKey("v1", b"s" * 32)),
            store=MemoryStore,
        ),
        seed_invitation=seed_invitation,
    )

    assert calls == [
        "account_store",
        "credential_store",
        "session_store",
        "refresh_store",
        "invitation_store",
        "api_key_store",
        "secret_protector",
        "store",
    ]


async def test_aggregate_conformance_requires_seed_invitation_when_enabled() -> None:
    with pytest.raises(ValueError, match="seed_invitation"):
        await assert_security_backend_conformance(StoreConformanceFactories(invitation_store=InMemoryInvitationStore))


async def test_reference_stores_cover_unique_successful_conformance_paths() -> None:
    clock = FakeClock(_CONFORMANCE_NOW)

    async def seed_invitation(store: InvitationStore, digest: bytes, expires_at: datetime) -> None:
        assert isinstance(store, InMemoryInvitationStore)
        store.seed(digest, expires_at=expires_at)

    def seeded_refresh_store() -> testing_module.InMemoryRefreshStore:
        backend = InMemorySecurityBackend(clock=clock)
        backend.accounts.seed_account(
            account_id="conformance-account", normalized_identifier="conformance-account@example.com"
        )
        return backend.refresh_tokens

    await assert_security_store_conformance(MemoryStore, clock=clock)
    await assert_account_store_conformance(lambda: InMemorySecurityBackend(clock=clock).accounts, now=_CONFORMANCE_NOW)
    await assert_credential_store_conformance(InMemoryCredentialStore, now=_CONFORMANCE_NOW)
    await assert_session_store_conformance(lambda: InMemorySecurityBackend(clock=clock).sessions, now=_CONFORMANCE_NOW)
    await assert_refresh_store_conformance(seeded_refresh_store, now=_CONFORMANCE_NOW)
    await assert_invitation_store_conformance(
        lambda: InMemorySecurityBackend(clock=clock).invitations, seed=seed_invitation, now=_CONFORMANCE_NOW
    )


async def test_conformance_detects_shared_factory_state() -> None:
    shared = _ControlledStore({})

    with pytest.raises(AssertionError, match="factory invariant"):
        await assert_api_key_store_conformance(lambda: shared)


async def test_conformance_detects_non_isolated_factory_storage() -> None:
    shared_records: dict[str, APIKeyState] = {}

    with pytest.raises(AssertionError, match="create/get isolation invariant"):
        await assert_api_key_store_conformance(lambda: _ControlledStore(shared_records))


@pytest.mark.parametrize(
    ("persist_successor", "revoke_current", "invariant"),
    [(False, True, "partial-write invariant"), (True, False, "current-state invariant")],
)
async def test_conformance_detects_partial_rotation_states(
    persist_successor: bool,  # noqa: FBT001
    revoke_current: bool,  # noqa: FBT001
    invariant: str,
) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_api_key_store_conformance(
            lambda: _ControlledStore({}, persist_successor=persist_successor, revoke_current=revoke_current)
        )


async def test_empty_aggregate_conformance_requires_no_unrelated_store() -> None:
    await assert_security_backend_conformance(StoreConformanceFactories())


async def test_aggregate_backend_conformance_invokes_create_account_hook() -> None:
    seeded: list[str] = []

    async def seed(account_id: str) -> None:
        seeded.append(account_id)

    await assert_security_backend_conformance(StoreConformanceFactories(), create_account=seed)
    assert seeded == [
        "account-1",
        "conformance-account",
        "conformance-principal",
        "conformance-session-other",
        "conformance-session-owner",
        "conformance-subject",
    ]


def _uuid_identifiers() -> tuple[Callable[[str, int], str], set[str]]:
    """Return a UUID identifier factory plus the set of every value it produced."""
    generated: set[str] = set()

    def identifiers(namespace: str, sequence: int) -> str:
        value = str(uuid5(NAMESPACE_URL, f"conformance-{namespace}-{sequence}"))
        generated.add(value)
        return value

    return identifiers, generated


async def test_aggregate_conformance_seeds_factory_derived_account_ids_only() -> None:
    identifiers, generated = _uuid_identifiers()
    seeded: list[str] = []

    async def seed(account_id: str) -> None:
        seeded.append(account_id)

    await assert_security_backend_conformance(StoreConformanceFactories(), create_account=seed, identifiers=identifiers)
    assert seeded, "a supplied identifier factory must still drive account seeding"
    assert set(seeded) == generated, "every seeded account id must come from the supplied factory"
    for account_id in seeded:
        UUID(account_id)


async def test_identifier_factory_drives_session_store_account_references() -> None:
    identifiers, generated = _uuid_identifiers()
    backends: list[InMemorySecurityBackend] = []
    seeded: list[str] = []

    async def seed(account_id: str) -> None:
        seeded.append(account_id)

    def sessions() -> InMemorySessionStore:
        backend = InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW)
        backends.append(backend)
        return backend.sessions

    await assert_security_backend_conformance(
        StoreConformanceFactories(session_store=sessions), create_account=seed, identifiers=identifiers
    )
    observed = {
        session.account_id
        for backend in backends
        for session in backend.sessions._sessions.values()  # noqa: SLF001
    }
    assert observed, "the session-store scenario must have created sessions"
    assert observed <= generated, "every stored session must reference a factory-derived account id"
    assert observed <= set(seeded), "every referenced account id must have been seeded first"


async def test_identifier_factory_drives_the_supported_reference_conformance_run() -> None:
    identifiers, generated = _uuid_identifiers()

    await assert_security_backend_conformance(
        StoreConformanceFactories(
            api_key_store=lambda: InMemorySecurityBackend(clock=lambda: _NOW).api_keys,
            secret_protector=lambda: AESGCMSecretProtector(active_key=SecretKey("v1", b"s" * 32)),
            session_store=lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).sessions,
            store=MemoryStore,
        ),
        identifiers=identifiers,
    )
    assert generated, "the reference run must have consumed the identifier factory"
