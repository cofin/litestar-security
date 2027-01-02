"""Unit tests for registration and verification-token lifecycle services."""

import json
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone

import pytest
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.authentication import VerificationUnavailable
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.accounts import PasswordHasher as _PasswordHasher

_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_PEPPER = b"p" * 32
_EXPECTED_HASH = "hashed:correct horse battery staple"


class _SpySecurityStore(BaseSecurityStore):
    """Delegate to a Litestar MemoryStore while recording calls and injecting faults."""

    def __init__(
        self,
        inner: MemoryStore,
        *,
        fail_put: bool = False,
        fail_get: bool = False,
        fail_pop: bool = False,
        put_result: bool | None = None,
    ) -> None:
        self._inner = inner
        self._fail_put = fail_put
        self._fail_get = fail_get
        self._fail_pop = fail_pop
        self._put_result = put_result
        self.puts: list[tuple[str, str, bytes, timedelta, bool]] = []
        self.gets: list[tuple[str, str]] = []
        self.pops: list[tuple[str, str]] = []

    @staticmethod
    def _split_entry_key(key: str) -> tuple[str, str]:
        _store_name, namespace, entry_key = key.split(":", 2)
        return namespace, entry_key

    @staticmethod
    def _strip_header(raw: bytes) -> bytes:
        return raw[8:]

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        await self._inner.set(key, value, expires_in=expires_in)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        namespace, entry_key = self._split_entry_key(key)
        self.puts.append((namespace, entry_key, self._strip_header(value), expires_in, False))
        if self._fail_put:
            raise RuntimeError
        if self._put_result is not None:
            return self._put_result
        if await self._inner.get(key) is not None:
            return False
        await self._inner.set(key, value, expires_in=expires_in)
        return True

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        namespace, entry_key = self._split_entry_key(key)
        self.gets.append((namespace, entry_key))
        if self._fail_get:
            raise RuntimeError
        return await self._inner.get(key, renew_for=renew_for)

    async def delete(self, key: str) -> None:
        await self._inner.delete(key)

    async def delete_all(self) -> None:
        await self._inner.delete_all()

    async def exists(self, key: str) -> bool:
        return await self._inner.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self._inner.expires_in(key)

    async def pop(self, key: str) -> bytes | None:
        namespace, entry_key = self._split_entry_key(key)
        self.pops.append((namespace, entry_key))
        if self._fail_pop:
            raise RuntimeError
        raw = await self._inner.get(key)
        if raw is None:
            return None
        await self._inner.delete(key)
        return raw


class _SpyInvitationStore:
    def __init__(self, inner: accounts_module.InvitationStore) -> None:
        self._inner = inner
        self.consumed: list[bytes] = []
        self.released: list[bytes] = []

    async def consume(self, invitation_digest: bytes, *, now: datetime, event: accounts_module.SecurityEvent) -> bool:
        self.consumed.append(invitation_digest)
        return await self._inner.consume(invitation_digest, now=now, event=event)

    async def release(self, invitation_digest: bytes) -> None:
        self.released.append(invitation_digest)
        await self._inner.release(invitation_digest)


class _FaultyCredentialStore:
    def __init__(
        self, inner: accounts_module.CredentialStore, *, create_result: bool = True, fail_create: bool = False
    ) -> None:
        self._inner = inner
        self._create_result = create_result
        self._fail_create = fail_create

    async def get(
        self, account_id: str, kind: accounts_module.CredentialKind, credential_id: str
    ) -> accounts_module.CredentialState | None:
        return await self._inner.get(account_id, kind, credential_id)

    async def get_by_id(
        self, kind: accounts_module.CredentialKind, credential_id: str
    ) -> accounts_module.CredentialState | None:
        return await self._inner.get_by_id(kind, credential_id)

    async def get_by_lookup(
        self, kind: accounts_module.CredentialKind, lookup_key: str
    ) -> accounts_module.CredentialState | None:
        return await self._inner.get_by_lookup(kind, lookup_key)

    async def list_for_account(
        self, account_id: str, *, kind: accounts_module.CredentialKind | None = None
    ) -> tuple[accounts_module.CredentialState, ...]:
        return tuple(await self._inner.list_for_account(account_id, kind=kind))

    async def create(
        self,
        record: accounts_module.CredentialState,
        *,
        event: accounts_module.SecurityEvent,
        replace_existing: bool = False,
        additional: tuple[accounts_module.CredentialState, ...] = (),
        replace_additional: bool = False,
    ) -> bool:
        if self._fail_create:
            raise RuntimeError
        if not self._create_result:
            return False
        return await self._inner.create(
            record,
            event=event,
            replace_existing=replace_existing,
            additional=additional,
            replace_additional=replace_additional,
        )

    async def compare_and_update(
        self,
        account_id: str,
        kind: accounts_module.CredentialKind,
        credential_id: str,
        *,
        expected_version: int,
        updated: accounts_module.CredentialState,
        event: accounts_module.SecurityEvent | None = None,
    ) -> bool:
        return await self._inner.compare_and_update(
            account_id, kind, credential_id, expected_version=expected_version, updated=updated, event=event
        )

    async def remove(
        self,
        account_id: str,
        kind: accounts_module.CredentialKind,
        credential_id: str,
        *,
        require_remaining: bool = True,
        event: accounts_module.SecurityEvent,
    ) -> accounts_module.RevokeLoginMethodOutcome:
        return await self._inner.remove(
            account_id, kind, credential_id, require_remaining=require_remaining, event=event
        )


def _backend() -> tuple[InMemorySecurityBackend, accounts_module.PurposeTokenCodec, _SpySecurityStore]:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    codec = accounts_module.PurposeTokenCodec(pepper=_PEPPER)
    spy_store = _SpySecurityStore(backend.store)
    return backend, codec, spy_store


def _invite_token(
    codec: accounts_module.PurposeTokenCodec,
    backend: InMemorySecurityBackend,
    *,
    purpose: accounts_module.TokenPurpose = accounts_module.TokenPurpose.INVITATION,
    expires_at: datetime = _NOW + timedelta(hours=1),
) -> str:
    delivery = codec.issue(
        purpose,
        now=_NOW,
        lifetime=timedelta(hours=1),
        template=f"local.{purpose.value}",
        destination="user@example.com",
    )
    if purpose is accounts_module.TokenPurpose.INVITATION:
        backend.invitations.seed(delivery.issue.digest, expires_at=expires_at)
    return delivery.notification.token


def _unavailable_password_check(_password: str) -> bool:
    raise OSError


def _recorder(
    notifications: list[accounts_module.NotificationCommand], *, fail: bool = False
) -> Callable[[accounts_module.NotificationCommand], Awaitable[None]]:
    async def notify(command: accounts_module.NotificationCommand) -> None:
        notifications.append(command)
        if fail:
            message = "secret-provider-detail"
            raise RuntimeError(message)

    return notify


@pytest.mark.parametrize("require_verification", [True, False])
async def test_public_registration_creates_account_credential_and_optional_verify_token(
    *, require_verification: bool
) -> None:
    backend, codec, spy_store = _backend()
    notifications: list[accounts_module.NotificationCommand] = []
    hasher = _PasswordHasher()
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=hasher,
        registration=accounts_module.RegistrationPolicy.public(require_verification=require_verification),
        on_notify=_recorder(notifications),
        verification_return_url="https://app.example/verified",
        clock=lambda: _NOW,
        event_ids=lambda: "event-1",
    )

    outcome = await service.register(
        " User@EXAMPLE.COM ", "correct horse battery staple", display_name="User", now=_NOW
    )

    assert outcome == accounts_module.LifecycleAccepted()
    assert hasher.hash_calls == ["correct horse battery staple"]
    account = await backend.accounts.find_for_login("user@example.com")
    assert account is not None
    assert account.display_name == "User"
    assert account.verified is (not require_verification)
    credential = await backend.credentials.get(account.account_id, "password", "password")
    assert credential is not None
    assert credential.data["password_hash"] == _EXPECTED_HASH
    assert credential.version == 0
    assert credential.created_at == _NOW
    if require_verification:
        assert len(spy_store.puts) == 1
        namespace, key, payload, ttl, overwrite = spy_store.puts[0]
        assert namespace == "verify"
        assert ttl == timedelta(hours=24)
        assert overwrite is False
        decoded = json.loads(payload)
        assert decoded["account_id"] == account.account_id
        assert decoded["attempts_remaining"] == 5
        assert decoded["expires_at"] == (_NOW + timedelta(hours=24)).isoformat()
        assert len(notifications) == 1
        proof = codec.proof(notifications[0].token, expected_purpose=accounts_module.TokenPurpose.VERIFICATION)
        assert proof is not None
        assert key == proof.token_id
        assert decoded["digest"] == proof.digest.hex()
    else:
        assert spy_store.puts == []
        assert notifications == []


async def test_public_registration_duplicate_does_not_create_credential_or_notify() -> None:
    backend, codec, spy_store = _backend()
    backend.accounts.seed_account(account_id="existing-1", normalized_identifier="user@example.com", verified=True)
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=_PasswordHasher(),
        registration=accounts_module.RegistrationPolicy.public(require_verification=True),
        on_notify=_recorder(notifications),
        clock=lambda: _NOW,
    )

    outcome = await service.register("user@example.com", "correct horse battery staple", now=_NOW)

    assert outcome == accounts_module.LifecycleAccepted()
    assert await backend.credentials.list_for_account("existing-1") == ()
    assert spy_store.puts == []
    assert notifications == []


@pytest.mark.parametrize("case", ["missing", "purpose_swap", "expired", "replayed"])
async def test_invite_only_registration_rejects_invalid_and_replayed_invitations(case: str) -> None:
    backend, codec, spy_store = _backend()
    hasher = _PasswordHasher()
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=hasher,
        registration=accounts_module.RegistrationPolicy.invite_only(),
        invitations=backend.invitations,
        clock=lambda: _NOW,
    )
    if case == "missing":
        invitation: str | None = None
    elif case == "purpose_swap":
        invitation = _invite_token(codec, backend, purpose=accounts_module.TokenPurpose.RECOVERY)
    elif case == "expired":
        invitation = _invite_token(codec, backend, expires_at=_NOW - timedelta(seconds=1))
    else:
        invitation = _invite_token(codec, backend)
        assert isinstance(
            await service.register("first@example.com", "correct horse battery staple", invitation_token=invitation),
            accounts_module.LifecycleAccepted,
        )

    outcome = await service.register(
        "second@example.com", "correct horse battery staple", invitation_token=invitation, now=_NOW
    )

    assert isinstance(outcome, accounts_module.InvalidInvitation)
    assert await backend.accounts.find_for_login("second@example.com") is None
    if case in {"missing", "purpose_swap"}:
        assert hasher.hash_calls == []


async def test_invite_only_duplicate_releases_invitation_for_reuse() -> None:
    backend, codec, spy_store = _backend()
    backend.accounts.seed_account(account_id="existing-1", normalized_identifier="taken@example.com", verified=True)
    spy_invitations = _SpyInvitationStore(backend.invitations)
    notifications: list[accounts_module.NotificationCommand] = []
    invitation = _invite_token(codec, backend)
    proof = codec.proof(invitation, expected_purpose=accounts_module.TokenPurpose.INVITATION)
    assert proof is not None
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=_PasswordHasher(),
        registration=accounts_module.RegistrationPolicy.invite_only(),
        invitations=spy_invitations,
        on_notify=_recorder(notifications),
        clock=lambda: _NOW,
    )

    duplicate_outcome = await service.register(
        "taken@example.com", "correct horse battery staple", invitation_token=invitation, now=_NOW
    )
    assert duplicate_outcome == accounts_module.LifecycleAccepted()
    assert spy_invitations.consumed == [proof.digest]
    assert spy_invitations.released == [proof.digest]
    assert await backend.credentials.list_for_account("existing-1") == ()
    assert spy_store.puts == []
    assert notifications == []

    reuse_outcome = await service.register(
        "new@example.com", "correct horse battery staple", invitation_token=invitation, now=_NOW
    )
    assert reuse_outcome == accounts_module.LifecycleAccepted()
    created = await backend.accounts.find_for_login("new@example.com")
    assert created is not None
    assert await backend.credentials.get(created.account_id, "password", "password") is not None
    assert len(notifications) == 1


@pytest.mark.parametrize("case", ["notify_fail", "store_fail", "store_false"])
async def test_registration_tolerates_verification_delivery_failures(
    case: str, caplog: pytest.LogCaptureFixture
) -> None:
    backend, codec, _ = _backend()
    spy_store = _SpySecurityStore(
        backend.store, fail_put=case == "store_fail", put_result=False if case == "store_false" else None
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=_PasswordHasher(),
        registration=accounts_module.RegistrationPolicy.public(require_verification=True),
        on_notify=_recorder(notifications, fail=case == "notify_fail"),
        clock=lambda: _NOW,
    )

    outcome = await service.register("user@example.com", "correct horse battery staple", now=_NOW)

    assert outcome == accounts_module.LifecycleAccepted()
    assert await backend.accounts.find_for_login("user@example.com") is not None
    if case == "store_false":
        assert notifications == []
    elif case == "notify_fail":
        assert "Lifecycle notification delivery failed" in caplog.text
        assert "secret-provider-detail" not in caplog.text
    else:
        assert "Verification token request failed" in caplog.text


@pytest.mark.parametrize(
    "failure", ["credential_false", "credential_raise", "password", "policy", "identifier", "empty", "event"]
)
async def test_registration_returns_secret_free_failures(failure: str) -> None:
    backend, codec, spy_store = _backend()
    credentials: accounts_module.CredentialStore = (
        _FaultyCredentialStore(
            backend.credentials, create_result=failure != "credential_false", fail_create=failure == "credential_raise"
        )
        if failure in {"credential_false", "credential_raise"}
        else backend.credentials
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=credentials,
        store=spy_store,
        tokens=codec,
        hasher=_PasswordHasher(unavailable=failure == "password"),
        registration=accounts_module.RegistrationPolicy.public(),
        on_notify=_recorder(notifications),
        password_policy=accounts_module.PasswordPolicy(
            compromised=_unavailable_password_check if failure == "policy" else None
        ),
        normalizer=(
            (lambda _value: (_ for _ in ()).throw(ValueError))
            if failure == "identifier"
            else (lambda _value: "")
            if failure == "empty"
            else accounts_module.normalize_identifier
        ),
        event_ids=(lambda: " ") if failure == "event" else (lambda: "event-1"),
        clock=lambda: _NOW,
    )

    outcome = await service.register("user@example.com", "correct horse battery staple", now=_NOW)

    expected_type = accounts_module.LifecycleRejected if failure in {"identifier", "empty"} else VerificationUnavailable
    assert isinstance(outcome, expected_type)
    assert "correct horse battery staple" not in repr(outcome)
    assert spy_store.puts == []
    assert notifications == []


async def test_registration_returns_password_policy_without_hashing_or_storing() -> None:
    backend, codec, spy_store = _backend()
    hasher = _PasswordHasher()
    service = accounts_module.RegistrationService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        store=spy_store,
        tokens=codec,
        hasher=hasher,
        registration=accounts_module.RegistrationPolicy.public(),
        clock=lambda: _NOW,
    )

    outcome = await service.register("user@example.com", "short", now=_NOW)

    assert outcome == accounts_module.PasswordPolicyDecision(
        frozenset({accounts_module.PasswordPolicyViolation.TOO_SHORT})
    )
    assert hasher.hash_calls == []
    assert spy_store.puts == []


@pytest.mark.parametrize(
    ("case", "expects_put", "expects_get"),
    [
        ("absent", False, True),
        ("verified", False, True),
        ("inactive", False, True),
        ("eligible", True, False),
        ("notify_fail", True, False),
        ("store_fail", True, False),
    ],
)
async def test_verification_resend_uses_store_parity_probe_and_swallows_errors(
    case: str, *, expects_put: bool, expects_get: bool, caplog: pytest.LogCaptureFixture
) -> None:
    backend, codec, _ = _backend()
    if case != "absent":
        backend.accounts.seed_account(
            account_id="account-1",
            normalized_identifier="user@example.com",
            active=case != "inactive",
            verified=case == "verified",
        )
    spy_store = _SpySecurityStore(backend.store, fail_put=case == "store_fail")
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts,
        store=spy_store,
        tokens=codec,
        on_notify=_recorder(notifications, fail=case == "notify_fail"),
        return_url="https://app.example/verified",
        clock=lambda: _NOW,
    )

    outcome = await service.resend(" User@EXAMPLE.COM ", now=_NOW)

    assert outcome == accounts_module.LifecycleAccepted()
    assert len(spy_store.puts) == (1 if expects_put else 0)
    assert len(spy_store.gets) == (1 if expects_get else 0)
    if expects_get:
        assert spy_store.gets[0][0] == "verify"
        assert notifications == []
    if case == "eligible":
        assert spy_store.puts[0][0] == "verify"
        assert spy_store.puts[0][4] is False
        assert len(notifications) == 1
        assert "user@example.com" not in repr(notifications[0])
    if case == "notify_fail":
        assert "Lifecycle notification delivery failed" in caplog.text
        assert "secret-provider-detail" not in caplog.text
    if case == "store_fail":
        assert "Verification token request failed" in caplog.text


async def test_verification_consume_decrements_attempts_burns_on_exhaustion_and_verifies_once() -> None:
    backend, codec, spy_store = _backend()
    backend.accounts.seed_account(account_id="account-1", normalized_identifier="user@example.com", verified=False)
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts,
        store=spy_store,
        tokens=codec,
        on_notify=_recorder(notifications),
        maximum_attempts=2,
        clock=lambda: _NOW,
    )
    security_store = resolve_security_store(backend.store, clock=lambda: _NOW)

    await service.resend("user@example.com", now=_NOW)
    valid_token = notifications[0].token
    token_id, _secret = valid_token.split(".", 1)
    wrong_token = f"{token_id}.{'A' * 43}"

    first_wrong = await service.consume(wrong_token, now=_NOW + timedelta(minutes=1))
    assert first_wrong == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)
    remaining_raw = await security_store.get("verify", token_id)
    assert remaining_raw is not None
    assert json.loads(remaining_raw)["attempts_remaining"] == 1

    second_wrong = await service.consume(wrong_token, now=_NOW + timedelta(minutes=2))
    assert second_wrong == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)
    assert await security_store.get("verify", token_id) is None

    burned = await service.consume(valid_token, now=_NOW + timedelta(minutes=3))
    assert burned == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)

    await service.resend("user@example.com", now=_NOW)
    fresh_token = notifications[1].token
    verified = await service.consume(fresh_token, now=_NOW + timedelta(minutes=1))
    assert verified == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.CONSUMED, "account-1", 1)
    account = await backend.accounts.get_by_id("account-1")
    assert account is not None
    assert account.verified is True

    replay = await service.consume(fresh_token, now=_NOW + timedelta(minutes=2))
    assert replay == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)


@pytest.mark.parametrize("case", ["purpose_swap", "expired", "corrupt", "pop_failure"])
async def test_verification_consume_handles_invalid_expired_corrupt_and_store_failures(case: str) -> None:
    backend, codec, _ = _backend()
    backend.accounts.seed_account(account_id="account-1", normalized_identifier="user@example.com", verified=False)
    spy_store = _SpySecurityStore(backend.store, fail_pop=case == "pop_failure")
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.VerificationTokenService(
        accounts=backend.accounts, store=spy_store, tokens=codec, on_notify=_recorder(notifications), clock=lambda: _NOW
    )
    if case == "purpose_swap":
        token = _invite_token(codec, backend, purpose=accounts_module.TokenPurpose.RECOVERY)
        outcome = await service.consume(token, now=_NOW)
        assert outcome == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)
        assert spy_store.pops == []
        return
    await service.resend("user@example.com", now=_NOW)
    token = notifications[0].token
    token_id = token.split(".", 1)[0]
    if case == "corrupt":
        await resolve_security_store(backend.store, clock=lambda: _NOW).put(
            "verify", token_id, b"{bad-json", ttl=timedelta(hours=1), overwrite=True
        )
    consume_now = _NOW + timedelta(hours=25) if case == "expired" else _NOW + timedelta(minutes=1)

    outcome = await service.consume(token, now=consume_now)

    if case == "pop_failure":
        assert isinstance(outcome, VerificationUnavailable)
    else:
        assert outcome == accounts_module.VerificationOutcome(accounts_module.VerificationStatus.INVALID)


@pytest.mark.parametrize(
    ("service_name", "invalid_field"),
    [
        ("registration", "accounts"),
        ("registration", "credentials"),
        ("registration", "store"),
        ("registration", "tokens"),
        ("registration", "hasher"),
        ("registration", "registration"),
        ("registration", "invitations"),
        ("registration", "on_notify"),
        ("registration_invite", "invitations"),
        ("verification", "accounts"),
        ("verification", "store"),
        ("verification", "tokens"),
        ("verification", "on_notify"),
    ],
)
def test_registration_and_verification_reject_invalid_dependencies(service_name: str, invalid_field: str) -> None:
    backend, codec, spy_store = _backend()
    assert isinstance(spy_store, Store)
    if service_name in {"registration", "registration_invite"}:
        policy = (
            accounts_module.RegistrationPolicy.invite_only()
            if service_name == "registration_invite"
            else accounts_module.RegistrationPolicy.public()
        )
        kwargs: dict[str, object] = {
            "accounts": backend.accounts,
            "credentials": backend.credentials,
            "store": spy_store,
            "tokens": codec,
            "hasher": _PasswordHasher(),
            "registration": policy,
        }
        factory: type[object] = accounts_module.RegistrationService
    else:
        kwargs = {"accounts": backend.accounts, "store": spy_store, "tokens": codec}
        factory = accounts_module.VerificationTokenService
    kwargs[invalid_field] = (lambda _notification: None) if invalid_field == "on_notify" else object()
    if service_name == "registration_invite":
        kwargs[invalid_field] = None

    with pytest.raises(ImproperlyConfiguredException):
        factory(**kwargs)
