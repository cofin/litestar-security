"""Unit coverage for bound, single-use step-up grants."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import cast

import pytest
from anyio import create_task_group
from litestar.stores.base import Store
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
import litestar_security.accounts.controllers._mfa as mfa_controllers_module
import litestar_security.testing as testing_module
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers.api_key import APIKeyStore


class _FailingStore(BaseSecurityStore):
    def __init__(self, *, fail_put: bool = False, fail_pop: bool = False, reject_put: bool = False) -> None:
        self._inner = MemoryStore()
        self.fail_put = fail_put
        self.fail_pop = fail_pop
        self.reject_put = reject_put

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        if self.fail_put:
            raise OSError
        await self._inner.set(key, value, expires_in=expires_in)

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        return await self._inner.get(key, renew_for=renew_for)

    async def delete(self, key: str) -> None:
        await self._inner.delete(key)

    async def delete_all(self) -> None:
        await self._inner.delete_all()

    async def exists(self, key: str) -> bool:
        return await self._inner.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self._inner.expires_in(key)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        if self.fail_put:
            raise OSError
        if self.reject_put:
            return False
        return await super().set_if_absent(key, value, expires_in=expires_in)

    async def pop(self, key: str) -> bytes | None:
        if self.fail_pop:
            raise OSError
        return await super().pop(key)


async def test_step_up_grant_is_exactly_bound_expiring_and_single_use() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    store = MemoryStore()
    service = accounts_module.StepUpService(store=store, clock=lambda: now, entropy=lambda _size: b"g" * 32)
    source = AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"}))

    grant = await service.issue(
        principal_id="account-1",
        security_epoch=2,
        purpose="password-change",
        transport_binding=b"session-1",
        evidence=source,
    )

    assert isinstance(grant, accounts_module.StepUpCredential)
    assert "gggg" not in repr(grant)
    assert isinstance(
        await service.consume(
            grant.token,
            principal_id="account-1",
            security_epoch=2,
            purpose="different-action",
            transport_binding=b"session-1",
        ),
        InvalidCredentials,
    )
    replay = await service.consume(
        grant.token,
        principal_id="account-1",
        security_epoch=2,
        purpose="password-change",
        transport_binding=b"session-1",
    )
    assert isinstance(replay, InvalidCredentials)


@pytest.mark.parametrize("changed", ["principal", "epoch", "purpose", "transport", "expiry"])
async def test_step_up_grant_rejects_and_burns_changed_binding(changed: str) -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    current = [now]
    store = MemoryStore()
    service = accounts_module.StepUpService(store=store, clock=lambda: current[0])
    source = AuthenticationEvidence(
        mechanism="passkey",
        slot="mfa",
        authenticated_at=now,
        methods=frozenset({"passkey"}),
        traits=frozenset({"phishing-resistant"}),
    )
    grant = await service.issue(
        principal_id="account-1",
        security_epoch=2,
        purpose="credential-remove",
        transport_binding=b"token-1",
        evidence=source,
    )
    assert isinstance(grant, accounts_module.StepUpCredential)
    if changed == "expiry":
        current[0] = now + timedelta(minutes=6)
    result = await service.consume(
        grant.token,
        principal_id="account-2" if changed == "principal" else "account-1",
        security_epoch=3 if changed == "epoch" else 2,
        purpose="other-purpose" if changed == "purpose" else "credential-remove",
        transport_binding=b"token-2" if changed == "transport" else b"token-1",
    )
    assert isinstance(result, InvalidCredentials)
    current[0] = now
    retry = await service.consume(
        grant.token,
        principal_id="account-1",
        security_epoch=2,
        purpose="credential-remove",
        transport_binding=b"token-1",
    )
    assert isinstance(retry, InvalidCredentials)


@pytest.mark.parametrize("failure", ["put_raises", "put_rejected", "pop_raises", "corrupt_payload"])
async def test_step_up_store_failures_return_unavailable(failure: str) -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    store = _FailingStore(fail_put=failure == "put_raises", reject_put=failure == "put_rejected")
    service = accounts_module.StepUpService(store=store, clock=lambda: now)
    source = AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"}))

    if failure in {"put_raises", "put_rejected"}:
        outcome = await service.issue(
            principal_id="account-1",
            security_epoch=1,
            purpose="settings",
            transport_binding=b"session",
            evidence=source,
        )
        assert isinstance(outcome, VerificationUnavailable)
        return

    grant = await service.issue(
        principal_id="account-1", security_epoch=1, purpose="settings", transport_binding=b"session", evidence=source
    )
    assert isinstance(grant, accounts_module.StepUpCredential)
    if failure == "pop_raises":
        store.fail_pop = True
    else:
        key = sha256(grant.token.encode("ascii")).hexdigest()
        await resolve_security_store(store, clock=lambda: now).put(
            "step_up", key, b"{not-json", ttl=timedelta(minutes=5), overwrite=True
        )

    outcome = await service.consume(
        grant.token, principal_id="account-1", security_epoch=1, purpose="settings", transport_binding=b"session"
    )
    assert isinstance(outcome, VerificationUnavailable)


async def test_step_up_consume_rejects_non_ascii_token_without_throwing() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    service = accounts_module.StepUpService(store=MemoryStore(), clock=lambda: now)
    assert isinstance(
        await service.consume(
            "non-ascii-\u00e9",
            principal_id="account-1",
            security_epoch=1,
            purpose="settings",
            transport_binding=b"session",
        ),
        InvalidCredentials,
    )
    assert isinstance(
        await service.consume(
            cast("str", 123),
            principal_id="account-1",
            security_epoch=1,
            purpose="settings",
            transport_binding=b"session",
        ),
        InvalidCredentials,
    )


def test_public_testing_helpers_are_isolated_structural_conformance_ports() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    clock = testing_module.FakeClock(now)
    backend = testing_module.InMemorySecurityBackend(clock=clock)

    assert isinstance(backend.accounts, accounts_module.AccountStore)
    assert isinstance(backend.credentials, accounts_module.CredentialStore)
    assert isinstance(backend.sessions, accounts_module.SessionStore)
    assert isinstance(backend.refresh_tokens, accounts_module.RefreshStore)
    assert isinstance(backend.invitations, accounts_module.InvitationStore)
    assert isinstance(backend.api_keys, APIKeyStore)
    assert isinstance(backend.store, Store)
    assert clock() == now
    assert clock.advance(timedelta(seconds=1)) == now + timedelta(seconds=1)
    with pytest.raises(ValueError, match="positive"):
        clock.advance(timedelta())


async def test_public_step_up_conformance_store_has_one_atomic_winner() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    store = MemoryStore()
    service = accounts_module.StepUpService(store=store, clock=lambda: now, entropy=lambda _size: b"s" * 32)
    grant = await service.issue(
        principal_id="account-1",
        security_epoch=1,
        purpose="settings",
        transport_binding=b"session",
        evidence=AuthenticationEvidence(
            mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"})
        ),
    )
    assert isinstance(grant, accounts_module.StepUpCredential)
    outcomes: list[object] = []

    async def consume() -> None:
        outcomes.append(
            await service.consume(
                grant.token,
                principal_id="account-1",
                security_epoch=1,
                purpose="settings",
                transport_binding=b"session",
            )
        )

    async with create_task_group() as task_group:
        task_group.start_soon(consume)
        task_group.start_soon(consume)

    assert sum(isinstance(outcome, AuthenticationEvidence) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, InvalidCredentials) for outcome in outcomes) == 1


def test_step_up_purpose_allowlist_covers_every_consumed_purpose_with_strong_factors() -> None:
    purpose_methods = mfa_controllers_module._PURPOSE_METHODS  # noqa: SLF001

    assert set(purpose_methods) == {
        "totp-enroll",
        "totp-remove",
        "recovery-codes",
        "passkey-register",
        "passkey-remove",
        "oauth-link",
        "oauth-unlink",
        "oauth-scope-upgrade",
        "oauth-provider-token-management",
    }
    assert all(methods == frozenset({"password", "passkey"}) for methods in purpose_methods.values())
