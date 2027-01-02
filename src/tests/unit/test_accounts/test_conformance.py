"""Unified store conformance contract tests."""

from datetime import datetime, timedelta, timezone

import pytest
from litestar.stores.memory import MemoryStore

import litestar_security.testing as testing_module
from litestar_security import SecretKey
from litestar_security.accounts import AESGCMSecretProtector, RateLimitPolicy, StoreRateLimiter
from litestar_security.testing import (
    FakeClock,
    InMemoryCredentialStore,
    InMemorySecurityBackend,
    assert_account_store_conformance,
    assert_credential_store_conformance,
    assert_invitation_store_conformance,
    assert_rate_limiter_conformance,
    assert_refresh_store_conformance,
    assert_secret_protector_conformance,
    assert_security_store_conformance,
    assert_session_store_conformance,
)
from tests.fixtures.accounts_conformance import (
    _BrokenAccountStore,
    _BrokenCredentialStore,
    _BrokenInvitationStore,
    _BrokenRefreshStore,
    _BrokenSecurityStore,
    _BrokenSessionStore,
    _FaultRateLimiter,
    _FaultSecretProtector,
    seed_conformance_invitation,
)

_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)
_CONFORMANCE_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


async def test_account_store_conformance_accepts_the_reference_store_in_isolation() -> None:
    await assert_account_store_conformance(lambda: InMemorySecurityBackend(clock=lambda: _NOW).accounts, now=_NOW)


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("duplicate_create", r"AccountStore\.create_account uniqueness invariant"),
        ("verify_accepts_absent", r"AccountStore\.mark_verified invariant"),
        ("verify_drops_write", r"AccountStore\.mark_verified invariant"),
        ("bump_accepts_absent", r"AccountStore\.bump_epoch invariant"),
        ("bump_ignores_epoch", r"AccountStore\.bump_epoch invariant"),
        ("bump_non_atomic", r"AccountStore\.bump_epoch atomicity invariant"),
        ("bump_yield", r"AccountStore\.bump_epoch atomicity invariant"),
        ("bump_skewed_epoch", r"AccountStore\.bump_epoch state invariant"),
    ],
)
async def test_account_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_account_store_conformance(
            lambda: _BrokenAccountStore(InMemorySecurityBackend(clock=lambda: _NOW).accounts, fault=fault), now=_NOW
        )


async def test_account_store_conformance_names_shared_factory_state() -> None:
    shared = InMemorySecurityBackend(clock=lambda: _NOW).accounts

    with pytest.raises(AssertionError, match=r"AccountStore factory invariant"):
        await assert_account_store_conformance(lambda: shared, now=_NOW)
    with pytest.raises(AssertionError, match=r"AccountStore factory isolation invariant"):
        await assert_account_store_conformance(lambda: _BrokenAccountStore(shared), now=_NOW)


async def test_credential_store_conformance_accepts_the_reference_store_in_isolation() -> None:
    await assert_credential_store_conformance(InMemoryCredentialStore, now=_NOW)


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("duplicate_primary_writes_additional", r"CredentialStore\.create atomicity invariant"),
        ("replace_additional_skipped", r"CredentialStore\.create invariant"),
        ("replace_existing_rejected", r"CredentialStore\.create invariant"),
        ("get_by_id_misses", r"CredentialStore lookup invariant"),
        ("duplicate_lookup_accepted", r"CredentialStore lookup uniqueness invariant"),
        ("cas_non_atomic", r"CredentialStore\.compare_and_update atomicity invariant"),
        ("cas_yield", r"CredentialStore\.compare_and_update atomicity invariant"),
        ("drops_final_method", r"CredentialStore\.remove invariant"),
        ("remove_yield", r"CredentialStore\.remove final-method concurrency invariant"),
    ],
)
async def test_credential_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_credential_store_conformance(
            lambda: _BrokenCredentialStore(InMemoryCredentialStore(), fault=fault), now=_NOW
        )


async def test_credential_store_conformance_rejects_shared_factory_state() -> None:
    shared = InMemoryCredentialStore()

    with pytest.raises(AssertionError, match=r"CredentialStore factory invariant"):
        await assert_credential_store_conformance(lambda: shared, now=_NOW)
    with pytest.raises(AssertionError, match=r"CredentialStore factory isolation invariant"):
        await assert_credential_store_conformance(lambda: _BrokenCredentialStore(shared), now=_NOW)


async def test_session_store_conformance_accepts_the_reference_store_in_isolation() -> None:
    await assert_session_store_conformance(
        lambda: InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).sessions, now=_CONFORMANCE_NOW
    )


async def test_session_store_conformance_rejects_shared_factory_state() -> None:
    shared = InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).sessions

    with pytest.raises(AssertionError, match=r"SessionStore factory invariant"):
        await assert_session_store_conformance(lambda: shared, now=_CONFORMANCE_NOW)
    with pytest.raises(AssertionError, match=r"SessionStore factory isolation invariant"):
        await assert_session_store_conformance(lambda: _BrokenSessionStore(shared), now=_CONFORMANCE_NOW)


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("corrupt_created", r"SessionStore\.create/get state invariant"),
        ("returns_expired", r"SessionStore\.get expiry invariant"),
        ("rebind_non_atomic", r"SessionStore\.rebind atomicity invariant"),
        ("rebind_yield", r"SessionStore\.rebind atomicity invariant"),
        ("rebind_corrupt", r"SessionStore\.rebind state invariant"),
        ("rebind_uncommitted", r"SessionStore\.rebind partial-write invariant"),
        ("ignores_ownership", r"SessionStore\.revoke_session_for_account ownership invariant"),
        ("drops_keep_current", r"SessionStore\.revoke_other_sessions keep-current invariant"),
        ("misses_bulk_revocation", r"SessionStore\.revoke_sessions_for_account invariant"),
        ("misses_external_sid", r"SessionStore\.revoke_by_external_sid invariant"),
        ("repeat_revoke_nonzero", r"SessionStore\.revoke_by_external_sid invariant"),
        ("misses_subject", r"SessionStore\.revoke_by_external_sid invariant"),
    ],
)
async def test_session_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_session_store_conformance(
            lambda: _BrokenSessionStore(InMemorySecurityBackend(clock=lambda: _CONFORMANCE_NOW).sessions, fault=fault),
            now=_CONFORMANCE_NOW,
        )


def _seeded_refresh_store() -> testing_module.InMemoryRefreshStore:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    backend.accounts.seed_account(
        account_id="conformance-account", normalized_identifier="conformance-account@example.com"
    )
    return backend.refresh_tokens


async def test_refresh_store_conformance_accepts_the_reference_store_in_isolation() -> None:
    await assert_refresh_store_conformance(_seeded_refresh_store, now=_NOW)


async def test_refresh_store_conformance_rejects_shared_factory_state() -> None:
    shared = _seeded_refresh_store()

    with pytest.raises(AssertionError, match=r"RefreshStore factory invariant"):
        await assert_refresh_store_conformance(lambda: shared, now=_NOW)
    with pytest.raises(AssertionError, match=r"RefreshStore factory isolation invariant"):
        await assert_refresh_store_conformance(lambda: _BrokenRefreshStore(shared), now=_NOW)


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("collision_accepted", r"RefreshStore\.create_family uniqueness invariant"),
        ("rotate_non_atomic", r"RefreshStore\.rotate atomicity invariant"),
        ("misses_idempotency_receipt", r"RefreshStore\.prepare_rotation idempotency invariant"),
        ("misses_replay_revocation", r"RefreshStore\.prepare_rotation replay invariant"),
        ("ignores_ownership", r"RefreshStore\.revoke_token_for_account ownership invariant"),
        ("revoke_family_ignores_state", r"RefreshStore\.revoke_family invariant"),
    ],
)
async def test_refresh_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_refresh_store_conformance(
            lambda: _BrokenRefreshStore(_seeded_refresh_store(), fault=fault), now=_NOW
        )


async def test_invitation_store_conformance_accepts_and_names_broken_invariants() -> None:
    await assert_invitation_store_conformance(
        lambda: InMemorySecurityBackend(clock=lambda: _NOW).invitations, seed=seed_conformance_invitation, now=_NOW
    )
    shared = InMemorySecurityBackend(clock=lambda: _NOW).invitations
    with pytest.raises(AssertionError, match=r"InvitationStore factory invariant"):
        await assert_invitation_store_conformance(lambda: shared, seed=seed_conformance_invitation, now=_NOW)
    with pytest.raises(AssertionError, match=r"InvitationStore factory isolation invariant"):
        await assert_invitation_store_conformance(
            lambda: _BrokenInvitationStore(shared), seed=seed_conformance_invitation, now=_NOW
        )


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("accepts_expired", r"InvitationStore\.consume expiry invariant"),
        ("accepts_unknown", r"InvitationStore\.consume invariant"),
        ("consume_non_atomic", r"InvitationStore\.consume atomicity invariant"),
        ("release_noop", r"InvitationStore\.release invariant"),
    ],
)
async def test_invitation_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_invitation_store_conformance(
            lambda: _BrokenInvitationStore(InMemorySecurityBackend(clock=lambda: _NOW).invitations, fault=fault),
            seed=seed_conformance_invitation,
            now=_NOW,
        )


async def test_security_store_conformance_accepts_the_reference_store() -> None:
    await assert_security_store_conformance(MemoryStore, clock=FakeClock(_CONFORMANCE_NOW))


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("clobbers_set_if_absent", r"Store\.put overwrite invariant"),
        ("destructive_get", r"Store\.get invariant"),
        ("pop_non_atomic", r"Store\.pop atomicity invariant"),
        ("pop_yield", r"Store\.pop atomicity invariant"),
        ("drops_before_ttl", r"Store expiry invariant"),
        ("bad_increment", r"Store\.increment invariant"),
    ],
)
async def test_security_store_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    clock = FakeClock(_CONFORMANCE_NOW)
    with pytest.raises(AssertionError, match=invariant):
        await assert_security_store_conformance(lambda: _BrokenSecurityStore(MemoryStore(), fault=fault), clock=clock)


async def test_rate_limiter_conformance_accepts_the_reference_limiter() -> None:
    await assert_rate_limiter_conformance(
        lambda limit: StoreRateLimiter(
            policies={"conformance.rate_limit": RateLimitPolicy(limit=limit, window=timedelta(minutes=5))},
            store=MemoryStore(),
        )
    )


@pytest.mark.parametrize("fault", ["non_atomic", "under_admit"])
async def test_rate_limiter_conformance_names_exact_admission_invariant(fault: str) -> None:
    with pytest.raises(AssertionError, match=r"RateLimiter\.acquire atomicity invariant: .*admit exactly k"):
        await assert_rate_limiter_conformance(lambda limit: _FaultRateLimiter(limit=limit, fault=fault))


@pytest.mark.parametrize(("limit", "concurrency"), [(0, 20), (5, 0), (5, 4), (True, 20), (5, True)])
async def test_rate_limiter_conformance_rejects_invalid_scenario_bounds(limit: object, concurrency: object) -> None:
    with pytest.raises(ValueError, match="conformance"):
        await assert_rate_limiter_conformance(
            lambda valid_limit: StoreRateLimiter(
                policies={"conformance.rate_limit": RateLimitPolicy(limit=valid_limit, window=timedelta(minutes=5))},
                store=MemoryStore(),
            ),
            limit=limit,  # type: ignore[arg-type]
            concurrency=concurrency,  # type: ignore[arg-type]
        )


async def test_secret_protector_conformance_accepts_the_reference_protector() -> None:
    await assert_secret_protector_conformance(lambda: AESGCMSecretProtector(active_key=SecretKey("v1", b"s" * 32)))


@pytest.mark.parametrize(
    ("fault", "invariant"),
    [
        ("aad_ignored", r"associated data"),
        ("wrong_round_trip", r"SecretProtector round-trip invariant"),
        ("wrong_version", r"SecretProtector key-version invariant"),
        ("deterministic", r"SecretProtector non-determinism invariant"),
    ],
)
async def test_secret_protector_conformance_names_each_broken_invariant(fault: str, invariant: str) -> None:
    with pytest.raises(AssertionError, match=invariant):
        await assert_secret_protector_conformance(lambda: _FaultSecretProtector(fault=fault))
