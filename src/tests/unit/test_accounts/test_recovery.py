"""Unit tests for purpose-bound account lifecycle tokens."""

import json
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone

import pytest
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security._tokens as tokens_module
import litestar_security.accounts as accounts_module
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.accounts._internal import LOOKUP_BYTES, SESSION_ID_BYTES, encode_random
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.accounts import PasswordHasher as _PasswordHasher

_ACCOUNT_NOW = datetime(2026, 7, 27, tzinfo=timezone.utc)
_EXPECTED_HASH = "hashed:correct horse battery staple"
_OLD_HASH = "hashed:old"


def test_registration_policy_requires_an_explicit_mode() -> None:
    assert accounts_module.RegistrationPolicy.disabled() == accounts_module.RegistrationPolicy(
        accounts_module.RegistrationMode.DISABLED
    )
    assert accounts_module.RegistrationPolicy.public(require_verification=False) == accounts_module.RegistrationPolicy(
        accounts_module.RegistrationMode.PUBLIC, require_verification=False
    )
    assert accounts_module.RegistrationPolicy.invite_only() == accounts_module.RegistrationPolicy(
        accounts_module.RegistrationMode.INVITE_ONLY
    )


def _purpose_token_delivery(
    codec: accounts_module.PurposeTokenCodec, purpose: accounts_module.TokenPurpose, lifetime: timedelta
) -> accounts_module.PurposeTokenDelivery:
    return codec.issue(
        purpose, now=_ACCOUNT_NOW, lifetime=lifetime, template=f"local.{purpose.value}", destination="user@example.com"
    )


def test_purpose_token_codec_generates_strict_redacted_and_bindable_material() -> None:
    entropy_values = iter((b"i" * 16, b"s" * 32))
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32, entropy=lambda _length: next(entropy_values))

    issued = _purpose_token_delivery(codec, accounts_module.TokenPurpose.VERIFICATION, timedelta(hours=24))
    token = issued.notification.token
    proof = codec.proof(token, expected_purpose=accounts_module.TokenPurpose.VERIFICATION)

    assert token.startswith("verification_")
    assert len(token.split("_", 1)[1].split(".", 1)[0]) == 22
    assert len(token.rsplit(".", 1)[1]) == 43
    assert proof == accounts_module.PurposeTokenProof(
        token_id=issued.issue.token_id, digest=issued.issue.digest, purpose=accounts_module.TokenPurpose.VERIFICATION
    )
    assert issued.issue.expires_at == _ACCOUNT_NOW + timedelta(hours=24)
    assert issued.issue.maximum_attempts == 5
    bound, notification = issued.bind("account-1")
    assert (bound.account_id, bound.token_id, bound.digest) == ("account-1", issued.issue.token_id, issued.issue.digest)
    assert notification is issued.notification
    assert token not in repr(issued)
    assert issued.issue.digest.hex() not in repr(issued.issue)
    assert "p" * 32 not in repr(codec)


@pytest.mark.parametrize(
    "token",
    [
        None,
        object(),
        "",
        "verification_missing-secret",
        "verification_a.b.c",
        "verification_!!!!!!!!!!!!!!!!!!!!!!.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "verification_AAAAAAAAAAAAAAAAAAAAA=.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "verification_" + "\ud800" * 22 + "." + "A" * 43,
        "unknown_AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ],
)
def test_purpose_token_codec_rejects_malformed_runtime_values(token: object, monkeypatch: pytest.MonkeyPatch) -> None:
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32)
    calls = 0
    original = tokens_module.hmac.digest

    def tracked(key: bytes, message: bytes, digest: str) -> bytes:
        nonlocal calls
        calls += 1
        return original(key, message, digest)

    monkeypatch.setattr(tokens_module.hmac, "digest", tracked)

    assert codec.proof(token, expected_purpose=accounts_module.TokenPurpose.VERIFICATION) is None
    assert calls == 1


def test_purpose_token_codec_never_crosses_namespaces() -> None:
    entropy_values = iter((b"i" * 16, b"s" * 32))
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32, entropy=lambda _length: next(entropy_values))
    issued = _purpose_token_delivery(codec, accounts_module.TokenPurpose.RECOVERY, timedelta(minutes=30))
    token = issued.notification.token

    assert codec.proof(token, expected_purpose=accounts_module.TokenPurpose.VERIFICATION) is None
    assert codec.proof(token, expected_purpose=accounts_module.TokenPurpose.INVITATION) is None
    assert codec.proof(token, expected_purpose=accounts_module.TokenPurpose.RECOVERY) is not None


@pytest.mark.parametrize("kwargs", [{"pepper": b"short"}, {"pepper": "p" * 32}, {"pepper": b"p" * 32, "entropy": None}])
def test_purpose_token_codec_rejects_invalid_configuration(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Purpose token"):
        accounts_module.PurposeTokenCodec(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "entropy", [lambda _length: b"short", lambda _length: "not-bytes", lambda _length: (_ for _ in ()).throw(OSError)]
)
def test_purpose_token_codec_rejects_invalid_entropy(entropy: object) -> None:
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32, entropy=entropy)  # type: ignore[arg-type]

    with pytest.raises(accounts_module.PurposeTokenGenerationError):
        _purpose_token_delivery(codec, accounts_module.TokenPurpose.VERIFICATION, timedelta(hours=24))


@pytest.mark.parametrize(
    ("purpose", "lifetime", "attempts"),
    [
        ("verification", timedelta(hours=1), 5),
        (accounts_module.TokenPurpose.VERIFICATION, timedelta(0), 5),
        (accounts_module.TokenPurpose.VERIFICATION, timedelta(hours=1), 0),
        (accounts_module.TokenPurpose.VERIFICATION, timedelta(hours=1), True),
    ],
)
def test_purpose_token_codec_rejects_invalid_issue_arguments(
    purpose: object, lifetime: timedelta, attempts: object
) -> None:
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32)

    with pytest.raises(ValueError, match="Purpose token"):
        codec.issue(  # type: ignore[arg-type]
            purpose,
            now=_ACCOUNT_NOW,
            lifetime=lifetime,
            template="local.verify",
            destination="user@example.com",
            maximum_attempts=attempts,
        )
    with pytest.raises(ValueError, match="Expected purpose"):
        codec.proof("invalid", expected_purpose="verification")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"token_id": "invalid"},
        {"token_id": object()},
        {"digest": b"short"},
        {"purpose": "verification"},
        {"maximum_attempts": 0},
        {"maximum_attempts": True},
        {"expires_at": datetime(2026, 7, 27)},  # noqa: DTZ001
    ],
)
def test_pending_token_issue_rejects_invalid_storage_shapes(kwargs: dict[str, object]) -> None:
    values = {
        "token_id": "verification_aWlpaWlpaWlpaWlpaWlpaQ",
        "digest": b"d" * 32,
        "purpose": accounts_module.TokenPurpose.VERIFICATION,
        "expires_at": _ACCOUNT_NOW + timedelta(hours=1),
        "maximum_attempts": 5,
        **kwargs,
    }

    with pytest.raises(ValueError, match="purpose token"):
        accounts_module.PendingTokenIssue(**values)  # type: ignore[arg-type]


def test_bound_token_and_proof_reject_invalid_identifiers_or_digests() -> None:
    pending = accounts_module.PendingTokenIssue(
        token_id="verification_aWlpaWlpaWlpaWlpaWlpaQ",  # noqa: S106
        digest=b"d" * 32,
        purpose=accounts_module.TokenPurpose.VERIFICATION,
        expires_at=_ACCOUNT_NOW + timedelta(hours=1),
        maximum_attempts=5,
    )

    with pytest.raises(ValueError, match="account binding"):
        pending.bind(" ")
    with pytest.raises(ValueError, match="proof"):
        accounts_module.PurposeTokenProof(
            token_id=pending.token_id, digest=b"short", purpose=accounts_module.TokenPurpose.VERIFICATION
        )

    recovery = accounts_module.PendingTokenIssue(
        token_id="recovery_aWlpaWlpaWlpaWlpaWlpaQ",  # noqa: S106
        digest=b"d" * 32,
        purpose=accounts_module.TokenPurpose.RECOVERY,
        expires_at=_ACCOUNT_NOW + timedelta(hours=1),
        maximum_attempts=5,
    )
    with pytest.raises(ValueError, match="issuance epoch"):
        recovery.bind("account-1")
    assert recovery.bind("account-1", security_epoch=1).issued_security_epoch == 1
    with pytest.raises(ValueError, match="issuance epoch"):
        pending.bind("account-1", security_epoch=1)


def test_purpose_token_delivery_is_codec_created_digest_bound_and_redacted() -> None:
    entropy_values = iter((b"i" * 16, b"s" * 32))
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32, entropy=lambda _length: next(entropy_values))
    plan = codec.issue(
        accounts_module.TokenPurpose.VERIFICATION,
        now=_ACCOUNT_NOW,
        lifetime=timedelta(hours=24),
        template="local.verify",
        destination="user@example.com",
        return_url="https://app.example/verified",
    )
    proof = codec.proof(plan.notification.token, expected_purpose=accounts_module.TokenPurpose.VERIFICATION)

    assert plan.issue.purpose is accounts_module.TokenPurpose.VERIFICATION
    assert proof == accounts_module.PurposeTokenProof(
        plan.issue.token_id, plan.issue.digest, accounts_module.TokenPurpose.VERIFICATION
    )
    assert plan.notification.token not in repr(plan.notification)
    assert "user@example.com" not in repr(plan.notification)
    assert plan.notification.token not in repr(plan)


def test_purpose_token_delivery_cannot_be_publicly_constructed_with_mismatched_material() -> None:
    with pytest.raises(TypeError, match="PurposeTokenCodec"):
        accounts_module.PurposeTokenDelivery()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"template": "", "destination": "user", "token": "token"},
        {"template": "verify", "destination": "", "token": "token"},
        {"template": "verify", "destination": "user", "token": ""},
        {
            "template": "verify",
            "destination": "user",
            "token": "token",
            "expires_at": datetime(2026, 7, 27),  # noqa: DTZ001
        },
        {
            "template": "verify",
            "destination": "user",
            "token": "token",
            "return_url": "https://user:secret@app.example/callback",
        },
        {
            "template": "verify",
            "destination": "user",
            "token": "token",
            "return_url": "https://app.example/callback#token",
        },
        {"template": "verify", "destination": "user", "token": "token", "return_url": object()},
    ],
)
def test_notification_command_rejects_incomplete_or_unsafe_values(kwargs: dict[str, object]) -> None:
    values = {"expires_at": _ACCOUNT_NOW + timedelta(hours=1), **kwargs}

    with pytest.raises(ValueError, match="Notification"):
        accounts_module.NotificationCommand(**values)  # type: ignore[arg-type]


_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)


def test_notification_destination_rejects_control_characters() -> None:
    with pytest.raises(ValueError, match="destination"):
        accounts_module.NotificationCommand(
            template="local.recovery",
            destination="victim@example.com\r\nBcc: attacker@example.com",
            token="opaque-token",  # noqa: S106
            expires_at=_JWT_NOW + timedelta(minutes=30),
        )


class _OrderedSecurityStore(BaseSecurityStore):
    def __init__(self, inner: MemoryStore, order: list[str], *, fail_put: bool = False, fail_pop: bool = False) -> None:
        self._inner = inner
        self._order = order
        self._fail_put = fail_put
        self._fail_pop = fail_pop
        self.puts: list[tuple[str, str, bytes, timedelta, bool]] = []
        self.gets: list[tuple[str, str]] = []
        self.pops: list[tuple[str, str]] = []

    @staticmethod
    def _split_entry_key(key: str) -> tuple[str, str]:
        _store_name, namespace, entry_key = key.split(":", 2)
        return namespace, entry_key

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        await self._inner.set(key, value, expires_in=expires_in)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        namespace, entry_key = self._split_entry_key(key)
        self._order.append("store.put")
        self.puts.append((namespace, entry_key, value[8:], expires_in, False))
        if self._fail_put:
            raise RuntimeError
        if await self._inner.get(key) is not None:
            return False
        await self._inner.set(key, value, expires_in=expires_in)
        return True

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        namespace, entry_key = self._split_entry_key(key)
        self._order.append("store.get")
        self.gets.append((namespace, entry_key))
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
        self._order.append("store.pop")
        self.pops.append((namespace, entry_key))
        if self._fail_pop:
            raise RuntimeError
        raw = await self._inner.get(key)
        if raw is None:
            return None
        await self._inner.delete(key)
        return raw


class _OrderedAccountStore:
    def __init__(
        self,
        inner: accounts_module.AccountStore[object],
        order: list[str],
        *,
        bump_override: accounts_module.PasswordChangeOutcome | None = None,
    ) -> None:
        self._inner = inner
        self._order = order
        self._bump_override = bump_override

    async def find_for_login(self, normalized_identifier: str) -> accounts_module.LocalAccountState[object] | None:
        return await self._inner.find_for_login(normalized_identifier)

    async def get_by_id(self, account_id: str) -> accounts_module.LocalAccountState[object] | None:
        return await self._inner.get_by_id(account_id)

    async def current_epoch(self, account_id: str) -> int | None:
        return await self._inner.current_epoch(account_id)

    async def create_account(
        self,
        command: accounts_module.RegistrationCommand,
        *,
        verified: bool,
        now: datetime,
        event: accounts_module.SecurityEvent,
    ) -> accounts_module.RegistrationOutcome[object]:
        return await self._inner.create_account(command, verified=verified, now=now, event=event)

    async def mark_verified(
        self, account_id: str, *, now: datetime, event: accounts_module.SecurityEvent
    ) -> accounts_module.VerificationOutcome:
        return await self._inner.mark_verified(account_id, now=now, event=event)

    async def bump_epoch(
        self, account_id: str, *, expected_epoch: int, event: accounts_module.SecurityEvent
    ) -> accounts_module.PasswordChangeOutcome:
        self._order.append("accounts.bump_epoch")
        if self._bump_override is not None:
            return self._bump_override
        return await self._inner.bump_epoch(account_id, expected_epoch=expected_epoch, event=event)


class _OrderedCredentialStore:
    def __init__(
        self,
        inner: accounts_module.CredentialStore,
        order: list[str],
        *,
        create_result: bool = True,
        fail_create: bool = False,
    ) -> None:
        self._inner = inner
        self._order = order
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
        self._order.append("credentials.create")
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


class _SpySessionStore:
    def __init__(self, inner: accounts_module.SessionStore[object], order: list[str]) -> None:
        self._inner = inner
        self._order = order
        self.revoked_all: list[str] = []
        self.revoked_others: list[tuple[str, str]] = []
        self.rebound: list[tuple[str, accounts_module.CreateSessionCommand]] = []

    async def create(
        self, command: accounts_module.CreateSessionCommand, *, event: accounts_module.SecurityEvent
    ) -> accounts_module.UserAuthSession:
        return await self._inner.create(command, event=event)

    async def get(self, session_id: str) -> accounts_module.UserAuthSession | None:
        return await self._inner.get(session_id)

    async def touch(self, session_id: str, *, now: datetime) -> accounts_module.UserAuthSession | None:
        return await self._inner.touch(session_id, now=now)

    async def list_for_account(self, account_id: str) -> tuple[accounts_module.UserAuthSession, ...]:
        return tuple(await self._inner.list_for_account(account_id))

    async def revoke_session_for_account(
        self, account_id: str, session_id: str, *, event: accounts_module.SecurityEvent
    ) -> bool:
        return await self._inner.revoke_session_for_account(account_id, session_id, event=event)

    async def revoke_sessions_for_account(self, account_id: str, *, event: accounts_module.SecurityEvent) -> int:
        self._order.append("sessions.revoke_all")
        self.revoked_all.append(account_id)
        return await self._inner.revoke_sessions_for_account(account_id, event=event)

    async def revoke_other_sessions(
        self, account_id: str, session_id: str, *, event: accounts_module.SecurityEvent
    ) -> int:
        self._order.append("sessions.revoke_others")
        self.revoked_others.append((account_id, session_id))
        return await self._inner.revoke_other_sessions(account_id, session_id, event=event)

    async def rebind(
        self,
        prior_session_id: str,
        command: accounts_module.CreateSessionCommand,
        *,
        event: accounts_module.SecurityEvent,
    ) -> accounts_module.UserAuthSession | None:
        self._order.append("sessions.rebind")
        self.rebound.append((prior_session_id, command))
        return await self._inner.rebind(prior_session_id, command, event=event)

    async def revoke_by_external_sid(
        self,
        *,
        provider: str,
        issuer: str,
        subject: str | None = None,
        external_sid: str | None = None,
        event: accounts_module.SecurityEvent,
    ) -> int:
        return await self._inner.revoke_by_external_sid(
            provider=provider, issuer=issuer, subject=subject, external_sid=external_sid, event=event
        )


class _SpyRefreshStore:
    def __init__(self, inner: accounts_module.RefreshStore, order: list[str], *, fail_revoke: bool = False) -> None:
        self._inner = inner
        self._order = order
        self._fail_revoke = fail_revoke
        self.revoked: list[str] = []

    async def create_family(
        self, command: accounts_module.CreateRefreshFamilyCommand, *, event: accounts_module.SecurityEvent
    ) -> bool:
        return await self._inner.create_family(command, event=event)

    async def prepare_rotation(
        self,
        proof: accounts_module.RefreshTokenProof,
        idempotency_digest: bytes | None,
        *,
        now: datetime,
        event: accounts_module.SecurityEvent,
    ) -> (
        accounts_module.RefreshFamilyContext
        | accounts_module.RefreshReceiptReplay
        | accounts_module.RefreshPreflightOutcome
    ):
        return await self._inner.prepare_rotation(proof, idempotency_digest, now=now, event=event)

    async def rotate(
        self, command: accounts_module.RotateRefreshCommand, *, now: datetime, event: accounts_module.SecurityEvent
    ) -> accounts_module.RefreshRotationOutcome:
        return await self._inner.rotate(command, now=now, event=event)

    async def revoke_family(self, family_id: str, *, event: accounts_module.SecurityEvent) -> bool:
        return await self._inner.revoke_family(family_id, event=event)

    async def revoke_token(self, token_id: str, token_digest: bytes, *, event: accounts_module.SecurityEvent) -> bool:
        return await self._inner.revoke_token(token_id, token_digest, event=event)

    async def revoke_token_for_account(
        self, account_id: str, token_id: str, token_digest: bytes, *, event: accounts_module.SecurityEvent
    ) -> bool:
        return await self._inner.revoke_token_for_account(account_id, token_id, token_digest, event=event)

    async def revoke_for_account(self, account_id: str, *, event: accounts_module.SecurityEvent) -> int:
        self._order.append("refresh.revoke_all")
        self.revoked.append(account_id)
        if self._fail_revoke:
            raise RuntimeError
        return await self._inner.revoke_for_account(account_id, event=event)


def _lifecycle_token(
    codec: accounts_module.PurposeTokenCodec, purpose: accounts_module.TokenPurpose, lifetime: timedelta
) -> accounts_module.PurposeTokenDelivery:
    return codec.issue(
        purpose, now=_JWT_NOW, lifetime=lifetime, template=f"local.{purpose.value}", destination="user@example.com"
    )


def _unavailable_password_check(_password: str) -> bool:
    raise OSError


def _notify_recorder(
    notifications: list[accounts_module.NotificationCommand], *, fail: bool = False
) -> Callable[[accounts_module.NotificationCommand], Awaitable[None]]:
    async def notify(command: accounts_module.NotificationCommand) -> None:
        notifications.append(command)
        if fail:
            message = "secret-provider-detail"
            raise RuntimeError(message)

    return notify


def _session_id(label: str) -> str:
    raw = label.encode("ascii").ljust(SESSION_ID_BYTES, b"x")[:SESSION_ID_BYTES]
    return encode_random(raw)


def _seed_session_command(
    session_id: str, *, account_id: str = "account-1", epoch: int = 1
) -> accounts_module.CreateSessionCommand:
    valid_session_id = _session_id(session_id)
    binding_raw = session_id.encode("ascii").ljust(LOOKUP_BYTES, b"b")[:LOOKUP_BYTES]
    return accounts_module.CreateSessionCommand(
        session_id=valid_session_id,
        binding_id=f"sb_{encode_random(binding_raw)}",
        binding_digest=b"b" * 32,
        account_id=account_id,
        security_epoch=epoch,
        created_at=_JWT_NOW,
        authenticated_at=_JWT_NOW,
        expires_at=_JWT_NOW + timedelta(hours=1),
    )


def _recovery_fixture(
    *,
    account_present: bool = True,
    active: bool = True,
    credential_create_result: bool = True,
    fail_credential_create: bool = False,
    fail_store_put: bool = False,
    fail_store_pop: bool = False,
    fail_refresh_revoke: bool = False,
    bump_override: accounts_module.PasswordChangeOutcome | None = None,
) -> tuple[
    InMemorySecurityBackend,
    accounts_module.PurposeTokenCodec,
    _OrderedSecurityStore,
    _OrderedAccountStore,
    _OrderedCredentialStore,
    _SpySessionStore,
    _SpyRefreshStore,
    list[str],
]:
    order: list[str] = []
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    if account_present:
        backend.accounts.seed_account(
            account_id="account-1",
            normalized_identifier="user@example.com",
            active=active,
            verified=True,
            security_epoch=1,
        )
    codec = accounts_module.PurposeTokenCodec(pepper=b"p" * 32)
    store = _OrderedSecurityStore(backend.store, order, fail_put=fail_store_put, fail_pop=fail_store_pop)
    accounts = _OrderedAccountStore(backend.accounts, order, bump_override=bump_override)
    credentials = _OrderedCredentialStore(
        backend.credentials, order, create_result=credential_create_result, fail_create=fail_credential_create
    )
    sessions = _SpySessionStore(backend.sessions, order)
    refresh = _SpyRefreshStore(backend.refresh_tokens, order, fail_revoke=fail_refresh_revoke)
    return backend, codec, store, accounts, credentials, sessions, refresh, order


def _event() -> accounts_module.SecurityEvent:
    return accounts_module.SecurityEvent(event_id="seed-1", occurred_at=_JWT_NOW, operation="seed", outcome="created")


@pytest.mark.parametrize(
    ("case", "expects_put", "expects_get"),
    [
        ("absent", False, True),
        ("inactive", False, True),
        ("active", True, False),
        ("notify_fail", True, False),
        ("store_fail", True, False),
    ],
)
async def test_recovery_request_uses_store_parity_probe_and_swallows_errors(
    case: str, *, expects_put: bool, expects_get: bool, caplog: pytest.LogCaptureFixture
) -> None:
    _backend, codec, store, accounts, credentials, sessions, refresh, _order = _recovery_fixture(
        account_present=case != "absent", active=case != "inactive", fail_store_put=case == "store_fail"
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications, fail=case == "notify_fail"),
        sessions=sessions,
        refresh_tokens=refresh,
        return_url="https://app.example/reset",
        clock=lambda: _JWT_NOW,
    )

    outcome = await service.request(" User@EXAMPLE.COM ", now=_JWT_NOW)

    assert outcome == accounts_module.LifecycleAccepted()
    assert len(store.puts) == (1 if expects_put else 0)
    assert len(store.gets) == (1 if expects_get else 0)
    if expects_get:
        assert store.gets[0][0] == "recovery"
        assert notifications == []
    if case == "active":
        namespace, key, payload, ttl, overwrite = store.puts[0]
        assert (namespace, ttl, overwrite) == ("recovery", timedelta(minutes=30), False)
        decoded = json.loads(payload)
        assert decoded["issued_security_epoch"] == 1
        assert decoded["account_id"] == "account-1"
        assert len(notifications) == 1
        proof = codec.proof(notifications[0].token, expected_purpose=accounts_module.TokenPurpose.RECOVERY)
        assert proof is not None
        assert key == proof.token_id
    if case == "notify_fail":
        assert "Lifecycle notification delivery failed" in caplog.text
        assert "secret-provider-detail" not in caplog.text
    if case == "store_fail":
        assert "Recovery token request failed" in caplog.text


async def test_recovery_request_with_control_character_destination_stays_generic_and_does_not_emit() -> None:
    _backend, codec, store, accounts, credentials, _sessions, _refresh, _order = _recovery_fixture()
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        clock=lambda: _JWT_NOW,
    )

    outcome = await service.request("victim@example.com\r\nBcc: attacker@example.com", now=_JWT_NOW)

    assert outcome == accounts_module.LifecycleAccepted()
    assert store.puts == []
    assert notifications == []


async def test_recovery_reset_pops_before_bump_epoch_updates_password_and_revokes_transports() -> None:
    backend, codec, store, accounts, credentials, sessions, refresh, order = _recovery_fixture()
    await backend.sessions.create(_seed_session_command("session-1"), event=_event())
    await backend.credentials.create(
        accounts_module.CredentialState(
            credential_id="password",
            account_id="account-1",
            kind="password",
            data={"password_hash": "hashed:old"},
            created_at=_JWT_NOW,
        ),
        event=_event(),
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    await service.request("user@example.com", now=_JWT_NOW)
    order.clear()

    outcome = await service.reset(
        notifications[0].token, "correct horse battery staple", now=_JWT_NOW + timedelta(minutes=1)
    )

    assert outcome == accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.RESET, "account-1", 2)
    assert order == [
        "store.pop",
        "accounts.bump_epoch",
        "credentials.create",
        "sessions.revoke_all",
        "refresh.revoke_all",
    ]
    updated = await backend.credentials.get("account-1", "password", "password")
    assert updated is not None
    assert updated.data["password_hash"] == _EXPECTED_HASH
    assert await backend.sessions.get(_session_id("session-1")) is None
    assert sessions.revoked_all == ["account-1"]
    assert refresh.revoked == ["account-1"]


async def test_recovery_reset_rejects_stale_epoch_without_overwriting_password_or_revoking() -> None:
    backend, codec, store, accounts, credentials, sessions, refresh, _order = _recovery_fixture()
    await backend.credentials.create(
        accounts_module.CredentialState(
            credential_id="password",
            account_id="account-1",
            kind="password",
            data={"password_hash": "hashed:old"},
            created_at=_JWT_NOW,
        ),
        event=_event(),
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    await service.request("user@example.com", now=_JWT_NOW)
    await backend.accounts.bump_epoch("account-1", expected_epoch=1, event=_event())

    outcome = await service.reset(
        notifications[0].token, "correct horse battery staple", now=_JWT_NOW + timedelta(minutes=1)
    )

    assert outcome == accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.CONFLICT)
    stored = await backend.credentials.get("account-1", "password", "password")
    assert stored is not None
    assert stored.data["password_hash"] == _OLD_HASH
    assert sessions.revoked_all == []
    assert refresh.revoked == []


@pytest.mark.parametrize(
    ("bump_status", "expected_status"),
    [
        (accounts_module.PasswordChangeStatus.EPOCH_EXHAUSTED, accounts_module.PasswordResetStatus.EPOCH_EXHAUSTED),
        (accounts_module.PasswordChangeStatus.NOT_FOUND, accounts_module.PasswordResetStatus.INVALID),
    ],
)
async def test_recovery_reset_maps_epoch_exhausted_and_not_found_without_credential_write(
    bump_status: accounts_module.PasswordChangeStatus, expected_status: accounts_module.PasswordResetStatus
) -> None:
    _backend, codec, store, accounts, credentials, sessions, refresh, order = _recovery_fixture(
        bump_override=accounts_module.PasswordChangeOutcome(bump_status)
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    await service.request("user@example.com", now=_JWT_NOW)
    order.clear()

    outcome = await service.reset(
        notifications[0].token, "correct horse battery staple", now=_JWT_NOW + timedelta(minutes=1)
    )

    assert outcome == accounts_module.PasswordResetOutcome(expected_status)
    assert order == ["store.pop", "accounts.bump_epoch"]
    assert sessions.revoked_all == []
    assert refresh.revoked == []


@pytest.mark.parametrize("failure", ["credential_false", "credential_raise"])
async def test_recovery_reset_returns_unavailable_and_still_revokes_when_credential_write_fails(
    failure: str, caplog: pytest.LogCaptureFixture
) -> None:
    backend, codec, store, accounts, credentials, sessions, refresh, _order = _recovery_fixture(
        credential_create_result=failure != "credential_false", fail_credential_create=failure == "credential_raise"
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    await service.request("user@example.com", now=_JWT_NOW)

    outcome = await service.reset(
        notifications[0].token, "correct horse battery staple", now=_JWT_NOW + timedelta(minutes=1)
    )

    assert isinstance(outcome, VerificationUnavailable)
    assert await backend.accounts.current_epoch("account-1") == 2
    assert sessions.revoked_all == ["account-1"]
    assert refresh.revoked == ["account-1"]
    if failure == "credential_raise":
        assert "Recovery password credential update failed" in caplog.text


async def test_recovery_reset_decrements_attempts_and_burns_on_exhaustion() -> None:
    backend, codec, store, accounts, credentials, _sessions, _refresh, _order = _recovery_fixture()
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        maximum_attempts=2,
        clock=lambda: _JWT_NOW,
    )
    security_store = resolve_security_store(backend.store, clock=lambda: _JWT_NOW)
    await service.request("user@example.com", now=_JWT_NOW)
    valid_token = notifications[0].token
    token_id = valid_token.split(".", 1)[0]
    wrong_token = f"{token_id}.{'A' * 43}"

    assert await service.reset(wrong_token, "correct horse battery staple", now=_JWT_NOW) == (
        accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.INVALID)
    )
    remaining_raw = await security_store.get("recovery", token_id)
    assert remaining_raw is not None
    assert json.loads(remaining_raw)["attempts_remaining"] == 1
    assert await service.reset(wrong_token, "correct horse battery staple", now=_JWT_NOW) == (
        accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.INVALID)
    )
    assert await security_store.get("recovery", token_id) is None
    assert await service.reset(valid_token, "correct horse battery staple", now=_JWT_NOW) == (
        accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.INVALID)
    )


async def test_recovery_reset_logs_refresh_cleanup_failure_without_failing_reset(
    caplog: pytest.LogCaptureFixture,
) -> None:
    _backend, codec, store, accounts, credentials, sessions, refresh, _order = _recovery_fixture(
        fail_refresh_revoke=True
    )
    notifications: list[accounts_module.NotificationCommand] = []
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        on_notify=_notify_recorder(notifications),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    await service.request("user@example.com", now=_JWT_NOW)

    outcome = await service.reset(
        notifications[0].token, "correct horse battery staple", now=_JWT_NOW + timedelta(minutes=1)
    )

    assert outcome == accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.RESET, "account-1", 2)
    assert "Password refresh cleanup failed" in caplog.text


@pytest.mark.parametrize("case", ["purpose_swap", "policy", "policy_failure", "pop_failure"])
async def test_recovery_reset_rejects_invalid_inputs_before_epoch_bump(case: str) -> None:
    _backend, codec, store, accounts, credentials, _sessions, _refresh, order = _recovery_fixture(
        fail_store_pop=case == "pop_failure"
    )
    purpose = (
        accounts_module.TokenPurpose.VERIFICATION if case == "purpose_swap" else accounts_module.TokenPurpose.RECOVERY
    )
    issued = _lifecycle_token(codec, purpose, timedelta(minutes=30))
    service = accounts_module.RecoveryTokenService(
        accounts=accounts,
        credentials=credentials,
        store=store,
        tokens=codec,
        hasher=_PasswordHasher(),
        password_policy=accounts_module.PasswordPolicy(
            compromised=_unavailable_password_check if case == "policy_failure" else None
        ),
        clock=lambda: _JWT_NOW,
    )
    password = "short" if case == "policy" else "correct horse battery staple"

    outcome = await service.reset(issued.notification.token, password, now=_JWT_NOW)

    assert "accounts.bump_epoch" not in order
    if case == "purpose_swap":
        assert outcome == accounts_module.PasswordResetOutcome(accounts_module.PasswordResetStatus.INVALID)
    elif case == "policy":
        assert outcome == accounts_module.PasswordPolicyDecision(
            frozenset({accounts_module.PasswordPolicyViolation.TOO_SHORT})
        )
    else:
        assert isinstance(outcome, VerificationUnavailable)


async def test_password_change_bumps_epoch_updates_credential_and_rebinds_session() -> None:
    backend, _codec, _ephemeral, accounts, credentials, sessions, refresh, order = _recovery_fixture()
    await backend.sessions.create(_seed_session_command("session-old"), event=_event())
    await backend.sessions.create(_seed_session_command("session-other"), event=_event())
    replacement = _seed_session_command("session-new", epoch=1)
    proof = accounts_module.PasswordReauthenticationProof(
        account_id="account-1",
        security_epoch=1,
        authenticated_at=_JWT_NOW - timedelta(minutes=1),
        expires_at=_JWT_NOW + timedelta(minutes=4),
    )
    service = accounts_module.PasswordChangeService(
        accounts=accounts,
        credentials=credentials,
        hasher=_PasswordHasher(),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )

    outcome = await service.change(
        "account-1",
        "correct horse battery staple",
        proof=proof,
        current_session_id=_session_id("session-old"),
        replacement_session=replacement,
        now=_JWT_NOW,
    )

    assert outcome == accounts_module.PasswordChangeOutcome(accounts_module.PasswordChangeStatus.CHANGED, 2)
    assert order == [
        "accounts.bump_epoch",
        "credentials.create",
        "refresh.revoke_all",
        "sessions.revoke_others",
        "sessions.rebind",
    ]
    stored = await backend.credentials.get("account-1", "password", "password")
    assert stored is not None
    assert stored.data["password_hash"] == _EXPECTED_HASH
    assert await backend.sessions.get(_session_id("session-old")) is None
    assert await backend.sessions.get(_session_id("session-other")) is None
    rebound = await backend.sessions.get(_session_id("session-new"))
    assert rebound is not None
    assert rebound.security_epoch == 2


@pytest.mark.parametrize("mode", ["change", "force_reset"])
@pytest.mark.parametrize("failure", ["credential_false", "credential_raise"])
async def test_password_change_and_force_reset_skip_rebind_when_credential_write_fails(mode: str, failure: str) -> None:
    backend, _codec, _ephemeral, accounts, credentials, sessions, refresh, order = _recovery_fixture(
        credential_create_result=failure != "credential_false", fail_credential_create=failure == "credential_raise"
    )
    await backend.sessions.create(_seed_session_command("session-old"), event=_event())
    service = accounts_module.PasswordChangeService(
        accounts=accounts,
        credentials=credentials,
        hasher=_PasswordHasher(),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )
    if mode == "change":
        proof = accounts_module.PasswordReauthenticationProof(
            account_id="account-1",
            security_epoch=1,
            authenticated_at=_JWT_NOW - timedelta(minutes=1),
            expires_at=_JWT_NOW + timedelta(minutes=4),
        )
        outcome = await service.change(
            "account-1",
            "correct horse battery staple",
            proof=proof,
            current_session_id=_session_id("session-old"),
            replacement_session=_seed_session_command("session-new"),
            now=_JWT_NOW,
        )
    else:
        outcome = await service.force_reset("account-1", "correct horse battery staple", expected_epoch=1, now=_JWT_NOW)

    assert isinstance(outcome, VerificationUnavailable)
    assert order == ["accounts.bump_epoch", "credentials.create"]
    assert sessions.rebound == []
    assert sessions.revoked_all == []
    assert refresh.revoked == []


async def test_password_change_compromise_and_force_reset_revoke_all_transports() -> None:
    backend, _codec, _ephemeral, accounts, credentials, sessions, refresh, _order = _recovery_fixture()
    await backend.sessions.create(_seed_session_command("session-1"), event=_event())
    service = accounts_module.PasswordChangeService(
        accounts=accounts,
        credentials=credentials,
        hasher=_PasswordHasher(),
        sessions=sessions,
        refresh_tokens=refresh,
        clock=lambda: _JWT_NOW,
    )

    outcome = await service.force_reset("account-1", "correct horse battery staple", expected_epoch=1, now=_JWT_NOW)

    assert outcome == accounts_module.PasswordChangeOutcome(accounts_module.PasswordChangeStatus.CHANGED, 2)
    assert sessions.revoked_all == ["account-1"]
    assert refresh.revoked == ["account-1"]
    assert await backend.sessions.get(_session_id("session-1")) is None

    bad_proof = accounts_module.PasswordReauthenticationProof(
        account_id="other-account",
        security_epoch=2,
        authenticated_at=_JWT_NOW - timedelta(minutes=1),
        expires_at=_JWT_NOW + timedelta(minutes=4),
    )
    assert isinstance(
        await service.change("account-1", "another valid password", proof=bad_proof, now=_JWT_NOW), InvalidCredentials
    )


@pytest.mark.parametrize(
    ("service_name", "invalid_field"),
    [
        ("recovery", "accounts"),
        ("recovery", "credentials"),
        ("recovery", "store"),
        ("recovery", "tokens"),
        ("recovery", "hasher"),
        ("recovery", "on_notify"),
        ("recovery", "password_policy"),
        ("recovery", "sessions"),
        ("recovery", "refresh_tokens"),
        ("password_change", "accounts"),
        ("password_change", "credentials"),
        ("password_change", "hasher"),
        ("password_change", "password_policy"),
        ("password_change", "sessions"),
        ("password_change", "refresh_tokens"),
    ],
)
def test_recovery_and_password_change_reject_invalid_dependencies(service_name: str, invalid_field: str) -> None:
    _backend, codec, store, accounts, credentials, sessions, refresh, _order = _recovery_fixture()
    if service_name == "recovery":
        kwargs: dict[str, object] = {
            "accounts": accounts,
            "credentials": credentials,
            "store": store,
            "tokens": codec,
            "hasher": _PasswordHasher(),
            "sessions": sessions,
            "refresh_tokens": refresh,
        }
        factory: type[object] = accounts_module.RecoveryTokenService
    else:
        kwargs = {
            "accounts": accounts,
            "credentials": credentials,
            "hasher": _PasswordHasher(),
            "sessions": sessions,
            "refresh_tokens": refresh,
        }
        factory = accounts_module.PasswordChangeService
    kwargs[invalid_field] = (lambda _notification: None) if invalid_field == "on_notify" else object()

    with pytest.raises(ImproperlyConfiguredException):
        factory(**kwargs)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("lifetime", timedelta(0)),
        ("attempts", 0),
        ("attempts", True),
        ("return_url", "javascript:alert(1)"),
        ("clock", None),
        ("normalizer", None),
        ("event_ids", None),
    ],
)
def test_recovery_service_rejects_invalid_shared_configuration(field: str, value: object) -> None:
    _backend, codec, store, accounts, credentials, _sessions, _refresh, _order = _recovery_fixture()
    values: dict[str, object] = {
        "accounts": accounts,
        "credentials": credentials,
        "store": store,
        "tokens": codec,
        "hasher": _PasswordHasher(),
    }
    values["maximum_attempts" if field == "attempts" else field] = value

    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.RecoveryTokenService(**values)
