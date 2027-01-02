"""Unit tests for the deterministic aggregate security backend."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from anyio import create_task_group
from litestar.stores.base import Store
from litestar.stores.memory import MemoryStore

from litestar_security.accounts import (
    VIABLE_LOGIN_KINDS,
    AccountStore,
    CreateRefreshFamilyCommand,
    CreateSessionCommand,
    CredentialState,
    CredentialStore,
    InvitationStore,
    LocalAccountState,
    PasswordChangeStatus,
    RefreshPreflightOutcome,
    RefreshRotationStatus,
    RefreshStore,
    RefreshTokenProof,
    RegistrationCommand,
    RegistrationStatus,
    RevokeLoginMethodStatus,
    RotateRefreshCommand,
    SecurityEvent,
    SessionStore,
    VerificationStatus,
)
from litestar_security.providers import HTTPOutcome
from litestar_security.providers.api_key import APIKeyState
from litestar_security.testing import (
    FakeClock,
    FakeOAuthHTTPTransport,
    InMemoryInvitationStore,
    InMemorySecurityBackend,
    InMemorySessionStore,
    assert_account_store_conformance,
    assert_credential_store_conformance,
    assert_invitation_store_conformance,
    assert_refresh_store_conformance,
    assert_security_store_conformance,
    assert_session_store_conformance,
)

_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)
_INVITATION_ID = "invitation_aWlpaWlpaWlpaWlpaWlpaQ"
_SECOND_INVITATION_ID = "invitation_ampqampqampqampqampqag"
_REFRESH_ID = "rt_aWlpaWlpaWlpaWlpaWlpaQ"
_REFRESH_SUCCESSOR_ID = "rt_ampqampqampqampqampqag"
_SESSION_ID = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"
_SECOND_SESSION_ID = "bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4"


def _record(key_id: str) -> APIKeyState:
    return APIKeyState(key_id=key_id, subject_id="subject-1", digest=b"d" * 32)


def _event(operation: str = "test") -> SecurityEvent:
    return SecurityEvent(event_id="event-1", occurred_at=_NOW, operation=operation, outcome="accepted")


async def _register(backend: InMemorySecurityBackend, identifier: str = "user@example.com") -> str:
    result = await backend.accounts.create_account(
        RegistrationCommand(normalized_identifier=identifier), verified=True, now=_NOW, event=_event()
    )
    assert result.status is RegistrationStatus.CREATED
    assert result.account is not None
    return result.account.account_id


def _credential(
    account_id: str,
    kind: str,
    credential_id: str,
    *,
    lookup_key: str | None = None,
    data: dict[str, object] | None = None,
) -> CredentialState:
    return CredentialState(
        credential_id=credential_id,
        account_id=account_id,
        kind=kind,  # type: ignore[arg-type]
        data={"value": credential_id} if data is None else data,
        created_at=_NOW,
        lookup_key=lookup_key,
    )


def test_in_memory_backend_defaults_are_deterministic_and_isolated() -> None:
    first = InMemorySecurityBackend()
    second = InMemorySecurityBackend()

    assert first.clock() == second.clock()
    assert first.next_identifier("account") == second.next_identifier("account") == "account-0001"
    assert first.entropy(4) == second.entropy(4) == bytes(range(4))
    assert first.password_hash == second.password_hash
    assert first.api_keys is not second.api_keys
    assert first.credentials is not second.credentials
    assert first.sessions is not second.sessions
    assert first.refresh_tokens is not second.refresh_tokens
    assert first.invitations is not second.invitations
    assert first.store is not second.store


def test_in_memory_backend_exposes_unified_stores_and_config_kwargs() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)

    assert isinstance(backend.accounts, AccountStore)
    assert isinstance(backend.credentials, CredentialStore)
    assert isinstance(backend.sessions, SessionStore)
    assert isinstance(backend.refresh_tokens, RefreshStore)
    assert isinstance(backend.invitations, InvitationStore)
    assert isinstance(backend.store, Store)
    assert isinstance(backend.store, MemoryStore)
    assert backend.security_config_kwargs() == {
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "sessions": backend.sessions,
        "refresh_tokens": backend.refresh_tokens,
        "invitations": backend.invitations,
        "store": backend.store,
    }


async def test_in_memory_account_store_seed_and_lifecycle_outcomes() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    seeded = backend.accounts.seed_account(account_id="acct-seed", normalized_identifier="seed@example.com")
    assert await backend.accounts.find_for_login("seed@example.com") == seeded
    assert await backend.accounts.get_by_id("acct-seed") == seeded
    assert await backend.accounts.current_epoch("acct-seed") == 1
    with pytest.raises(ValueError, match="collision"):
        backend.accounts.seed_account(account_id="acct-seed", normalized_identifier="other@example.com")
    with pytest.raises(ValueError, match="already exists"):
        backend.accounts.seed_account(account_id="acct-other", normalized_identifier="seed@example.com")

    created = await backend.accounts.create_account(
        RegistrationCommand(normalized_identifier="new@example.com", display_name="New"),
        verified=False,
        now=_NOW,
        event=_event(),
    )
    assert created.status is RegistrationStatus.CREATED
    assert created.account is not None
    assert not created.account.verified
    assert (
        await backend.accounts.mark_verified("missing", now=_NOW, event=_event())
    ).status is VerificationStatus.INVALID
    verified = await backend.accounts.mark_verified(created.account.account_id, now=_NOW, event=_event())
    assert verified.status is VerificationStatus.CONSUMED
    assert (
        await backend.accounts.bump_epoch("missing", expected_epoch=1, event=_event())
    ).status is PasswordChangeStatus.NOT_FOUND
    assert (
        await backend.accounts.bump_epoch(created.account.account_id, expected_epoch=9, event=_event())
    ).status is PasswordChangeStatus.CONFLICT
    bumped = await backend.accounts.bump_epoch(created.account.account_id, expected_epoch=1, event=_event())
    assert bumped.status is PasswordChangeStatus.CHANGED
    assert bumped.security_epoch == 2

    fixed_backend = InMemorySecurityBackend(
        clock=lambda: _NOW, identifiers=lambda _namespace, _sequence: "account-fixed"
    )
    fixed_backend.accounts.seed_account(
        LocalAccountState(
            account_id="account-fixed",
            normalized_identifier="first@example.com",
            display_name=None,
            active=True,
            verified=True,
            security_epoch=1,
        )
    )
    with pytest.raises(ValueError, match="account identifier collision"):
        await fixed_backend.accounts.create_account(
            RegistrationCommand(normalized_identifier="second@example.com"), verified=True, now=_NOW, event=_event()
        )


async def test_in_memory_credential_store_final_method_password_and_totp() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    password = _credential(account_id, "password", "primary")
    totp = _credential(account_id, "totp", "totp-1")
    assert await backend.credentials.create(password, event=_event())
    assert await backend.credentials.create(totp, event=_event())

    assert (
        await backend.credentials.remove(account_id, "totp", "totp-1", event=_event())
    ).status is RevokeLoginMethodStatus.REVOKED
    assert (
        await backend.credentials.remove(account_id, "password", "primary", event=_event())
    ).status is RevokeLoginMethodStatus.FINAL_METHOD
    assert await backend.credentials.get(account_id, "password", "primary") == password


async def test_in_memory_credential_store_final_method_passkey_and_oauth() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    passkey = _credential(account_id, "passkey", "pk-1", lookup_key="pk-lookup")
    oauth = _credential(account_id, "oauth", "oauth-1", lookup_key="https://issuer.example|sub-1")
    assert await backend.credentials.create(passkey, event=_event())
    assert await backend.credentials.create(oauth, event=_event())

    assert (
        await backend.credentials.remove(account_id, "oauth", "oauth-1", event=_event())
    ).status is RevokeLoginMethodStatus.REVOKED
    assert (
        await backend.credentials.remove(account_id, "passkey", "pk-1", event=_event())
    ).status is RevokeLoginMethodStatus.FINAL_METHOD
    assert await backend.credentials.get_by_id("oauth", "oauth-1") is None
    assert await backend.credentials.get_by_id("passkey", "pk-1") == passkey


async def test_in_memory_credential_store_concurrent_final_method_removal() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    assert await backend.credentials.create(_credential(account_id, "password", "primary"), event=_event())
    assert await backend.credentials.create(
        _credential(account_id, "passkey", "pk-1", lookup_key="pk-lookup"), event=_event()
    )
    outcomes: list[RevokeLoginMethodStatus] = []

    async def remove(kind: str, credential_id: str) -> None:
        result = await backend.credentials.remove(
            account_id,
            kind,  # type: ignore[arg-type]
            credential_id,
            event=_event(),
        )
        outcomes.append(result.status)

    async with create_task_group() as task_group:
        task_group.start_soon(remove, "password", "primary")
        task_group.start_soon(remove, "passkey", "pk-1")

    assert sorted(status.value for status in outcomes) == [
        RevokeLoginMethodStatus.FINAL_METHOD.value,
        RevokeLoginMethodStatus.REVOKED.value,
    ]
    surviving = [
        item for item in await backend.credentials.list_for_account(account_id) if item.kind in VIABLE_LOGIN_KINDS
    ]
    assert len(surviving) == 1


async def test_in_memory_credential_store_get_by_id_and_replace_additional() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    other_id = await _register(backend, "other@example.com")
    oauth = _credential(account_id, "oauth", "oauth-1", lookup_key="issuer|sub-1")
    passkey = _credential(account_id, "passkey", "pk-1", lookup_key="pk-lookup-1")
    totp = _credential(account_id, "totp", "totp-1")
    recovery = _credential(account_id, "recovery_set", "default", data={"codes": ("c1",)})
    updated_recovery = replace(recovery, data={"codes": ("c2",)})
    password = _credential(account_id, "password", "primary")
    other_password = _credential(other_id, "password", "primary")

    assert await backend.credentials.create(oauth, event=_event())
    assert await backend.credentials.create(passkey, event=_event())
    assert await backend.credentials.create(password, event=_event())
    assert await backend.credentials.get_by_id("oauth", "oauth-1") == oauth
    assert await backend.credentials.get_by_id("passkey", "pk-1") == passkey
    assert await backend.credentials.get_by_id("oauth", "missing") is None
    assert await backend.credentials.get_by_id("password", "primary") == password
    assert await backend.credentials.create(other_password, event=_event())
    assert await backend.credentials.get_by_id("password", "primary") is None

    assert await backend.credentials.create(totp, additional=(recovery,), replace_additional=True, event=_event())
    assert not await backend.credentials.create(
        totp, replace_existing=False, additional=(updated_recovery,), replace_additional=True, event=_event()
    )
    assert await backend.credentials.get(account_id, "recovery_set", "default") == recovery
    assert await backend.credentials.create(
        totp, replace_existing=True, additional=(updated_recovery,), replace_additional=True, event=_event()
    )
    assert await backend.credentials.get(account_id, "recovery_set", "default") == updated_recovery


async def test_in_memory_credential_store_compare_and_update_and_global_indexes() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    other_id = await _register(backend, "other@example.com")
    first = _credential(account_id, "passkey", "pk-1", lookup_key="lookup-a")
    second = _credential(other_id, "passkey", "pk-2", lookup_key="lookup-b")
    assert await backend.credentials.create(first, event=_event())
    assert await backend.credentials.create(second, event=_event())
    assert not await backend.credentials.create(
        _credential(other_id, "passkey", "pk-3", lookup_key="lookup-a"), event=_event()
    )
    assert not await backend.credentials.create(
        _credential(other_id, "passkey", "pk-1", lookup_key="lookup-c"), event=_event()
    )
    assert not await backend.credentials.compare_and_update(
        account_id,
        "passkey",
        "pk-1",
        expected_version=0,
        updated=replace(first, version=1, lookup_key="lookup-b"),
        event=_event(),
    )
    updated = replace(first, version=1, lookup_key="lookup-a2")
    assert await backend.credentials.compare_and_update(
        account_id, "passkey", "pk-1", expected_version=0, updated=updated, event=_event()
    )
    assert await backend.credentials.get_by_lookup("passkey", "lookup-a") is None
    assert await backend.credentials.get_by_lookup("passkey", "lookup-a2") == updated
    with pytest.raises(ValueError, match="target account_id"):
        await backend.credentials.compare_and_update(
            account_id,
            "passkey",
            "pk-1",
            expected_version=1,
            updated=replace(updated, account_id=other_id),
            event=_event(),
        )


async def test_in_memory_session_store_external_sid_revocation_and_resolver() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    first = CreateSessionCommand(
        session_id=_SESSION_ID,
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        binding_digest=b"b" * 32,
        account_id=account_id,
        security_epoch=1,
        created_at=_NOW,
        authenticated_at=_NOW,
        expires_at=_NOW + timedelta(hours=1),
        external_provider="oidc",
        external_issuer="https://issuer.example",
        external_subject="sub-1",
        external_sid="sid-1",
    )
    second = replace(first, session_id=_SECOND_SESSION_ID, external_subject="sub-2", external_sid="sid-2")
    await backend.sessions.create(first, event=_event())
    await backend.sessions.create(second, event=_event())

    resolved = await backend.sessions.resolve_user_auth_session(first.session_id, account_id, now=_NOW)
    assert resolved is not None
    assert resolved.session.external_sid == "sid-1"
    assert resolved.account.account_id == account_id
    assert (
        await backend.sessions.revoke_by_external_sid(provider="oidc", issuer="https://issuer.example", event=_event())
        == 0
    )
    assert (
        await backend.sessions.revoke_by_external_sid(
            provider="oidc", issuer="https://issuer.example", external_sid="sid-1", event=_event()
        )
        == 1
    )
    assert await backend.sessions.get(first.session_id) is None
    assert await backend.sessions.get(second.session_id) is not None

    unpaired = InMemorySessionStore(clock=lambda: _NOW)
    with pytest.raises(RuntimeError, match="InMemoryAccountStore"):
        await unpaired.resolve_user_auth_session(second.session_id, account_id, now=_NOW)


async def test_in_memory_session_store_filters_expired_and_rejects_collisions() -> None:
    current = [_NOW]
    backend = InMemorySecurityBackend(clock=lambda: current[0])
    account_id = await _register(backend)
    existing = CreateSessionCommand(
        session_id=_SESSION_ID,
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        binding_digest=b"b" * 32,
        account_id=account_id,
        security_epoch=1,
        created_at=_NOW,
        authenticated_at=_NOW,
        expires_at=_NOW + timedelta(minutes=1),
    )
    prior = replace(existing, session_id=_SECOND_SESSION_ID)
    await backend.sessions.create(existing, event=_event())
    await backend.sessions.create(prior, event=_event())
    with pytest.raises(ValueError, match="session identifier collision"):
        await backend.sessions.create(existing, event=_event())
    with pytest.raises(ValueError, match="session identifier collision"):
        await backend.sessions.rebind(prior.session_id, existing, event=_event())

    assert await backend.sessions.touch(existing.session_id, now=existing.expires_at) is None
    current[0] = existing.expires_at
    assert await backend.sessions.get(existing.session_id) is None
    assert await backend.sessions.list_for_account(account_id) == ()
    assert await backend.sessions.touch(existing.session_id, now=_NOW) is None


async def test_in_memory_invitation_store_consume_and_release() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    digest = b"i" * 32
    backend.invitations.seed(digest, expires_at=_NOW + timedelta(hours=1))
    assert await backend.invitations.consume(digest, now=_NOW, event=_event())
    assert not await backend.invitations.consume(digest, now=_NOW, event=_event())

    await backend.invitations.release(digest)
    assert await backend.invitations.consume(digest, now=_NOW, event=_event())

    expired_digest = b"e" * 32
    backend.invitations.seed(expired_digest, expires_at=_NOW)
    assert not await backend.invitations.consume(expired_digest, now=_NOW, event=_event())


async def test_in_memory_refresh_store_rotation_replay_and_epoch_checks() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    account_id = await _register(backend)
    create = CreateRefreshFamilyCommand(
        token_id=_REFRESH_ID,
        token_digest=b"d" * 32,
        account_id=account_id,
        family_id="rf_a2tra2tra2tra2tra2traw",
        security_epoch=1,
        created_at=_NOW,
        token_expires_at=_NOW + timedelta(minutes=1),
        family_expires_at=_NOW + timedelta(hours=1),
    )
    rotate = RotateRefreshCommand(
        token_id=create.token_id,
        token_digest=create.token_digest,
        account_id=account_id,
        family_id=create.family_id,
        security_epoch=1,
        successor_id=_REFRESH_SUCCESSOR_ID,
        successor_digest=b"s" * 32,
        successor_expires_at=_NOW + timedelta(minutes=2),
        family_expires_at=create.family_expires_at,
        sealed_receipt=b"receipt",
        receipt_expires_at=_NOW + timedelta(seconds=30),
        idempotency_digest=b"k" * 32,
    )
    assert await backend.refresh_tokens.create_family(create, event=_event())
    assert (
        await backend.refresh_tokens.rotate(rotate, now=_NOW, event=_event())
    ).status is RefreshRotationStatus.ROTATED
    replay = await backend.refresh_tokens.prepare_rotation(
        RefreshTokenProof(create.token_id, create.token_digest), b"x" * 32, now=_NOW, event=_event()
    )
    after_revoke = await backend.refresh_tokens.prepare_rotation(
        RefreshTokenProof(create.token_id, create.token_digest), rotate.idempotency_digest, now=_NOW, event=_event()
    )

    assert isinstance(replay, RefreshPreflightOutcome)
    assert replay.status is RefreshRotationStatus.REPLAY_DETECTED
    assert isinstance(after_revoke, RefreshPreflightOutcome)
    assert after_revoke.status is RefreshRotationStatus.REVOKED

    epoch_backend = InMemorySecurityBackend(clock=lambda: _NOW)
    epoch_account_id = await _register(epoch_backend, "epoch@example.com")
    current = replace(create, account_id=epoch_account_id)
    assert await epoch_backend.refresh_tokens.create_family(current, event=_event())
    assert (
        await epoch_backend.accounts.bump_epoch(epoch_account_id, expected_epoch=1, event=_event())
    ).status is PasswordChangeStatus.CHANGED
    prepared = await epoch_backend.refresh_tokens.prepare_rotation(
        RefreshTokenProof(current.token_id, current.token_digest), None, now=_NOW, event=_event()
    )
    assert isinstance(prepared, RefreshPreflightOutcome)
    assert prepared.status is RefreshRotationStatus.EPOCH_MISMATCH


async def test_unified_store_conformance_suites() -> None:
    clock = FakeClock(_NOW)

    def seeded_refresh_store() -> RefreshStore:
        backend = InMemorySecurityBackend(clock=clock)
        backend.accounts.seed_account(account_id="conformance-account", normalized_identifier="c1@example.com")
        backend.accounts.seed_account(account_id="conformance-other", normalized_identifier="c2@example.com")
        return backend.refresh_tokens

    async def seed_invitation(store: InvitationStore, digest: bytes, expires_at: datetime) -> None:
        assert isinstance(store, InMemoryInvitationStore)
        store.seed(digest, expires_at=expires_at)

    await assert_security_store_conformance(lambda: InMemorySecurityBackend(clock=clock).store, clock=clock)
    await assert_security_store_conformance(lambda: InMemorySecurityBackend(clock=clock).store)
    await assert_security_store_conformance(MemoryStore)
    await assert_account_store_conformance(lambda: InMemorySecurityBackend(clock=clock).accounts, now=_NOW)
    await assert_credential_store_conformance(lambda: InMemorySecurityBackend(clock=clock).credentials, now=_NOW)
    await assert_session_store_conformance(lambda: InMemorySecurityBackend(clock=clock).sessions, now=_NOW)
    await assert_refresh_store_conformance(seeded_refresh_store, now=_NOW)
    await assert_invitation_store_conformance(
        lambda: InMemorySecurityBackend(clock=clock).invitations, seed=seed_invitation, now=_NOW
    )


def test_in_memory_backend_accepts_injected_deterministic_sources() -> None:
    test_hash = "$test$injected"
    backend = InMemorySecurityBackend(
        clock=lambda: _NOW,
        identifiers=lambda namespace, sequence: f"{namespace}:{sequence}",
        entropy=lambda length: b"x" * length,
        password_hash=test_hash,
    )

    assert backend.clock() is _NOW
    assert backend.next_identifier("session") == "session:1"
    assert backend.entropy(3) == b"xxx"
    assert backend.password_hash == test_hash


async def test_in_memory_api_key_store_has_one_atomic_rotation_winner() -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    current = _record("a2tra2tra2tra2tr")
    first = _record("ZmZmZmZmZmZmZmZm")
    second = _record("Z2dnZ2dnZ2dnZ2dn")
    await backend.api_keys.create(current)
    outcomes: list[str] = []

    async def rotate(replacement: APIKeyState) -> None:
        try:
            await backend.api_keys.rotate(
                current_key_id=current.key_id,
                replacement=replacement,
                overlap_until=_NOW + timedelta(seconds=30),
                now=_NOW,
            )
        except ValueError:
            outcomes.append("conflict")
        else:
            outcomes.append("rotated")

    async with create_task_group() as task_group:
        task_group.start_soon(rotate, first)
        task_group.start_soon(rotate, second)

    assert sorted(outcomes) == ["conflict", "rotated"]
    assert backend.call_counts["api_key.rotate"] == 2
    assert all("digest" not in event.details for event in backend.events)


async def test_in_memory_backend_barrier_and_failpoint_are_deterministic() -> None:
    backend = InMemorySecurityBackend()
    barrier = backend.install_barrier("api_key.create")
    record = _record("a2tra2tra2tra2tr")
    completed: list[None] = []

    async def create() -> None:
        await backend.api_keys.create(record)
        completed.append(None)

    async with create_task_group() as task_group:
        task_group.start_soon(create)
        await barrier.reached.wait()
        assert completed == []
        barrier.release.set()

    backend.set_failpoint("api_key.get", RuntimeError("injected failure"))
    with pytest.raises(RuntimeError, match="injected failure"):
        await backend.api_keys.get(record.key_id)

    assert backend.call_counts == {"api_key.create": 1, "api_key.get": 1}
    assert [event.operation for event in backend.events] == ["api_key.create", "api_key.get"]


def test_in_memory_backend_diagnostics_are_immutable_snapshots() -> None:
    backend = InMemorySecurityBackend()
    counts = backend.call_counts
    events = backend.events

    with pytest.raises(TypeError):
        counts["other"] = 1  # type: ignore[index]
    assert events == ()


@pytest.mark.parametrize("kwargs", [{"clock": object()}, {"identifiers": object()}, {"entropy": object()}])
def test_in_memory_backend_rejects_non_callable_sources(kwargs: dict[str, object]) -> None:
    with pytest.raises(TypeError, match="must be callable"):
        InMemorySecurityBackend(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("password_hash", ["", " "])
def test_in_memory_backend_rejects_blank_encoded_hash(password_hash: str) -> None:
    with pytest.raises(ValueError, match="password hash"):
        InMemorySecurityBackend(password_hash=password_hash)
    with pytest.raises(ValueError, match="password hash"):
        InMemorySecurityBackend(password_hash=object())  # type: ignore[arg-type]


def test_in_memory_backend_rejects_invalid_source_results() -> None:
    with pytest.raises(ValueError, match="naive"):
        InMemorySecurityBackend(clock=lambda: datetime(2026, 1, 1)).clock()  # noqa: DTZ001
    with pytest.raises(ValueError, match="identifier factory"):
        InMemorySecurityBackend(identifiers=lambda _namespace, _sequence: "").next_identifier("account")
    with pytest.raises(ValueError, match="identifier factory"):
        InMemorySecurityBackend(identifiers=lambda _namespace, _sequence: 1).next_identifier(  # type: ignore[arg-type, return-value]
            "account"
        )
    with pytest.raises(ValueError, match="length"):
        InMemorySecurityBackend().entropy(0)
    with pytest.raises(ValueError, match="entropy factory"):
        InMemorySecurityBackend(entropy=lambda _length: b"").entropy(4)
    with pytest.raises(ValueError, match="entropy factory"):
        InMemorySecurityBackend(entropy=lambda _length: "bad").entropy(4)  # type: ignore[arg-type, return-value]


async def test_in_memory_api_key_store_covers_duplicates_bounded_overlap_and_revoke() -> None:
    backend = InMemorySecurityBackend()
    current = APIKeyState(
        key_id="a2tra2tra2tra2tr", subject_id="subject-1", digest=b"d" * 32, expires_at=_NOW + timedelta(seconds=10)
    )
    replacement = _record("ZmZmZmZmZmZmZmZm")
    await backend.api_keys.create(current)
    with pytest.raises(ValueError, match="already exists"):
        await backend.api_keys.create(current)

    await backend.api_keys.rotate(
        current_key_id=current.key_id, replacement=replacement, overlap_until=_NOW + timedelta(seconds=30), now=_NOW
    )

    assert {record.key_id for record in backend.api_keys.records} == {current.key_id, replacement.key_id}
    assert (await backend.api_keys.get(current.key_id)).overlap_until == current.expires_at  # type: ignore[union-attr]
    await backend.api_keys.revoke(key_id=replacement.key_id, now=_NOW)
    assert (await backend.api_keys.get(replacement.key_id)).revoked_at == _NOW  # type: ignore[union-attr]
    with pytest.raises(ValueError, match="does not exist"):
        await backend.api_keys.revoke(key_id="Z2dnZ2dnZ2dnZ2dn", now=_NOW)


async def test_in_memory_backend_controls_can_be_cleared() -> None:
    backend = InMemorySecurityBackend()
    backend.install_barrier("unused")
    backend.set_failpoint("api_key.get", RuntimeError("failure"))
    backend.clear_controls()

    assert await backend.api_keys.get("a2tra2tra2tra2tr") is None
    with pytest.raises(TypeError, match="requires an exception"):
        backend.set_failpoint("api_key.get", object())  # type: ignore[arg-type]


async def test_fake_oauth_http_transport_records_redacted_requests_and_exhaustion() -> None:
    transport = FakeOAuthHTTPTransport((HTTPOutcome(status_code=200, body=b"ok"),))
    outcome = await transport.send(
        "POST",
        "https://provider.example/token",
        headers={"Authorization": "Bearer test-token-placeholder", "Content-Type": "application/x-www-form-urlencoded"},
        data={"grant_type": "authorization_code", "code": "test-token-placeholder"},
        maximum_bytes=1024,
    )

    assert outcome.status_code == 200
    assert outcome.body == b"ok"
    assert len(transport.requests) == 1
    assert transport.requests[0].method == "POST"
    assert transport.requests[0].header_names == frozenset({"content-type"})
    assert transport.requests[0].form_fields == frozenset({"grant_type", "code"})
    with pytest.raises(AssertionError, match="exhausted"):
        await transport.send("GET", "https://provider.example/userinfo", headers={}, maximum_bytes=1024)
    await transport.aclose()
    assert transport.closed is True
