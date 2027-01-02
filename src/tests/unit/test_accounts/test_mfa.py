"""Unit coverage for TOTP and recovery-code MFA behavior."""

import base64
import sys
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import msgspec
import pyotp
import pytest
from anyio import create_task_group
from cryptography.exceptions import InvalidTag
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
import litestar_security.accounts._mfa as mfa_module
import litestar_security.accounts._mfa_login as mfa_login_module
import litestar_security.testing as testing_module
from litestar_security._crypto import AESGCMSecretProtector as CryptoAESGCMSecretProtector
from litestar_security._crypto import ProtectedSecret as CryptoProtectedSecret
from litestar_security._crypto import SecretKey as CryptoSecretKey
from litestar_security._crypto import SecretProtector as CryptoSecretProtector
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.config import MFAConfig, PasskeyConfig
from litestar_security.context import AuthenticationEvidence
from tests.fixtures.accounts import MFAProtector, SecurityEvents, WebAuthnVerifier, WrongVersionMFAProtector

_MFA_ENCODED_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
_MFA_VECTOR_NOW = datetime.fromtimestamp(59, tz=timezone.utc)


class _ScriptedCredentialStore(testing_module.InMemoryCredentialStore):
    def __init__(self, *, fail: bool = False, reject_create: bool = False, reject_update: bool = False) -> None:
        super().__init__()
        self.fail = fail
        self.reject_create = reject_create
        self.reject_update = reject_update
        self.events: list[accounts_module.SecurityEvent] = []

    async def get(
        self, account_id: str, kind: accounts_module.CredentialKind, credential_id: str
    ) -> accounts_module.CredentialState | None:
        if self.fail:
            raise OSError
        return await super().get(account_id, kind, credential_id)

    async def list_for_account(
        self, account_id: str, *, kind: accounts_module.CredentialKind | None = None
    ) -> tuple[accounts_module.CredentialState, ...]:
        if self.fail:
            raise OSError
        return await super().list_for_account(account_id, kind=kind)

    async def create(
        self,
        record: accounts_module.CredentialState,
        *,
        event: accounts_module.SecurityEvent,
        replace_existing: bool = False,
        additional: tuple[accounts_module.CredentialState, ...] = (),  # type: ignore[override]
        replace_additional: bool = False,
    ) -> bool:
        if self.fail:
            raise OSError
        if self.reject_create:
            return False
        self.events.append(event)
        return await super().create(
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
        if self.fail:
            raise OSError
        if self.reject_update:
            return False
        if event is not None:
            self.events.append(event)
        return await super().compare_and_update(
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
        if self.fail:
            raise OSError
        self.events.append(event)
        return await super().remove(account_id, kind, credential_id, require_remaining=require_remaining, event=event)


class _ScriptedSecurityStore(BaseSecurityStore):
    def __init__(self, *, fail: bool = False, reject_put: bool = False) -> None:
        self._inner = MemoryStore()
        self.fail = fail
        self.reject_put = reject_put
        self.force_empty_pop = False

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        if self.fail:
            raise OSError
        await self._inner.set(key, value, expires_in=expires_in)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        if self.fail:
            raise OSError
        if self.reject_put:
            return False
        return await super().set_if_absent(key, value, expires_in=expires_in)

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        if self.fail:
            raise OSError
        return await self._inner.get(key, renew_for=renew_for)

    async def delete(self, key: str) -> None:
        if self.fail:
            raise OSError
        await self._inner.delete(key)

    async def delete_all(self) -> None:
        await self._inner.delete_all()

    async def exists(self, key: str) -> bool:
        return await self._inner.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self._inner.expires_in(key)

    async def pop(self, key: str) -> bytes | None:
        if self.fail:
            raise OSError
        if self.force_empty_pop:
            return None
        return await super().pop(key)


def _build_mfa_service(
    credentials: testing_module.InMemoryCredentialStore | None = None,
    store: _ScriptedSecurityStore | MemoryStore | None = None,
    protector: MFAProtector | None = None,
    *,
    policy: accounts_module.TOTPPolicy | None = None,
    now: datetime | None = None,
    encoded_seed: str = _MFA_ENCODED_SEED,
    identifiers: Callable[[], str] | None = None,
) -> accounts_module.MFAService:
    resolved_now = _MFA_VECTOR_NOW if now is None else now
    id_iter = iter(("enrollment-1", "method-1"))
    return accounts_module.MFAService(
        credentials=_ScriptedCredentialStore() if credentials is None else credentials,
        store=_ScriptedSecurityStore() if store is None else store,
        secret_protector=MFAProtector() if protector is None else protector,
        policy=accounts_module.TOTPPolicy() if policy is None else policy,
        clock=lambda: resolved_now,
        secret_generator=lambda: encoded_seed,
        identifiers=id_iter.__next__ if identifiers is None else identifiers,
    )


@pytest.mark.parametrize(
    ("algorithm", "secret", "code"),
    [
        ("SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "94287082"),
        ("SHA256", base64.b32encode(b"12345678901234567890123456789012").decode(), "46119246"),
        (
            "SHA512",
            base64.b32encode(b"1234567890123456789012345678901234567890123456789012345678901234").decode(),
            "90693936",
        ),
    ],
)
async def test_totp_enrollment_uses_rfc_vectors_and_persists_only_protected_secret(
    algorithm: str, secret: str, code: str
) -> None:
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    protector = MFAProtector()
    service = _build_mfa_service(
        credentials,
        store,
        protector,
        policy=accounts_module.TOTPPolicy(digits=8, algorithm=cast("Any", algorithm), allowed_drift_steps=0),
        encoded_seed=secret,
    )
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    assert "secret=" in enrollment.provisioning_uri
    assert secret not in repr(enrollment)
    security_store = resolve_security_store(store, clock=lambda: _MFA_VECTOR_NOW)
    pending_raw = await security_store.get("totp_enroll", enrollment.enrollment_id)
    assert pending_raw is not None
    assert secret.encode() not in pending_raw
    activated = await service.activate_totp("account-1", enrollment.enrollment_id, code)
    assert isinstance(activated, accounts_module.TOTPMethod)
    assert activated.last_accepted_counter == 1
    assert await security_store.get("totp_enroll", enrollment.enrollment_id) is None
    stored = await credentials.get("account-1", "totp", activated.method_id)
    assert stored is not None
    assert secret not in repr(dict(stored.data))
    assert all(value in protector.associated_data[0] for value in (b"account-1", b"method-1", b"totp", b"test-key"))


async def test_totp_enrollment_retries_on_wrong_code_and_allows_one_concurrent_activation() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    service = _build_mfa_service(
        credentials, store, MFAProtector(), now=now, identifiers=iter(("e1", "m1", "e2", "m2")).__next__
    )
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)

    assert isinstance(await service.activate_totp("account-1", enrollment.enrollment_id, "000000"), InvalidCredentials)
    security_store = resolve_security_store(store, clock=lambda: now)
    assert await security_store.get("totp_enroll", enrollment.enrollment_id) is not None

    valid_code = pyotp.TOTP(_MFA_ENCODED_SEED, interval=30).at(now)
    outcomes: list[object] = []

    async def activate() -> None:
        outcomes.append(await service.activate_totp("account-1", enrollment.enrollment_id, valid_code))

    async with create_task_group() as task_group:
        task_group.start_soon(activate)
        task_group.start_soon(activate)

    assert sum(isinstance(outcome, accounts_module.TOTPMethod) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, InvalidCredentials) for outcome in outcomes) == 1

    raced_enrollment = await service.begin_totp_enrollment("account-1", label="race@example.com")
    assert isinstance(raced_enrollment, accounts_module.TOTPProvisioningGrant)

    store.force_empty_pop = True
    assert isinstance(
        await service.activate_totp("account-1", raced_enrollment.enrollment_id, valid_code), InvalidCredentials
    )


async def test_totp_second_method_replaces_existing_recovery_set_and_rejects_duplicate_id() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    identifiers = iter(("enroll-1", "method-1", "enroll-2", "method-2", "enroll-dup", "method-1"))
    service = _build_mfa_service(credentials, store, MFAProtector(), now=now, identifiers=identifiers.__next__)
    service.recovery_peppers = (accounts_module.RecoveryCodePepper("v1", b"p" * 32),)
    service.recovery_code_count = 1
    entropy = iter((b"\x01" * 16, b"\x02" * 16, b"\x03" * 16))
    service.recovery_entropy = lambda _length: next(entropy)
    code = pyotp.TOTP(_MFA_ENCODED_SEED, interval=30).at(now)

    first_enroll = await service.begin_totp_enrollment("account-1", label="one@example.com")
    assert isinstance(first_enroll, accounts_module.TOTPProvisioningGrant)
    first_grant = await service.activate_totp_with_recovery_codes("account-1", first_enroll.enrollment_id, code)
    assert isinstance(first_grant, accounts_module.RecoveryCodeGrant)

    second_enroll = await service.begin_totp_enrollment("account-1", label="two@example.com")
    assert isinstance(second_enroll, accounts_module.TOTPProvisioningGrant)
    second_grant = await service.activate_totp_with_recovery_codes("account-1", second_enroll.enrollment_id, code)
    assert isinstance(second_grant, accounts_module.RecoveryCodeGrant)
    assert len(await credentials.list_for_account("account-1", kind="totp")) == 2
    assert isinstance(await service.consume_recovery_code("account-1", first_grant.codes[0]), InvalidCredentials)
    assert isinstance(await service.consume_recovery_code("account-1", second_grant.codes[0]), AuthenticationEvidence)

    dup_enroll = await service.begin_totp_enrollment("account-1", label="dup@example.com")
    assert isinstance(dup_enroll, accounts_module.TOTPProvisioningGrant)
    dup_outcome = await service.activate_totp_with_recovery_codes("account-1", dup_enroll.enrollment_id, code)
    assert isinstance(dup_outcome, InvalidCredentials)


async def test_totp_enrollment_passes_keyword_only_arguments_to_provisioning_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TOTP enrollment remains compatible with pyotp >= 2.11 keyword-only provisioning_uri."""
    received: list[tuple[str | None, str | None]] = []

    class _KeywordOnlyTOTP:
        def __init__(self, secret: str, **_kwargs: object) -> None:
            self.secret = secret

        def provisioning_uri(self, *, name: str | None = None, issuer_name: str | None = None) -> str:
            received.append((name, issuer_name))
            return f"otpauth://totp/{issuer_name}:{name}?secret={self.secret}&issuer={issuer_name}"

    monkeypatch.setattr(pyotp, "TOTP", _KeywordOnlyTOTP)
    service = _build_mfa_service()
    service.issuer = "Example App"

    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")

    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    assert received == [("person@example.com", "Example App")]
    assert enrollment.provisioning_uri == (
        f"otpauth://totp/Example App:person@example.com?secret={_MFA_ENCODED_SEED}&issuer=Example App"
    )


async def test_totp_counter_advance_allows_one_concurrent_use_and_rejects_replay() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    protector = MFAProtector()
    service = _build_mfa_service(credentials, store, protector, now=now)
    events = SecurityEvents()
    service.events = events
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(now)
    assert isinstance(
        await service.activate_totp("account-1", enrollment.enrollment_id, code), accounts_module.TOTPMethod
    )
    next_time = now + timedelta(seconds=30)
    next_code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(next_time)
    service.clock = lambda: next_time
    outcomes: list[object] = []

    async def verify() -> None:
        outcomes.append(await service.verify_totp("account-1", "method-1", next_code))

    async with create_task_group() as task_group:
        task_group.start_soon(verify)
        task_group.start_soon(verify)
    assert sum(isinstance(outcome, AuthenticationEvidence) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, InvalidCredentials) for outcome in outcomes) == 1
    assert isinstance(await service.verify_totp("account-1", "method-1", next_code), InvalidCredentials)


@pytest.mark.parametrize(
    ("policy_kwargs", "match"),
    [
        ({"digits": 7}, "digits"),
        ({"period_seconds": 0}, "period"),
        ({"algorithm": "MD5"}, "algorithm"),
        ({"allowed_drift_steps": -1}, "drift"),
        ({"enrollment_ttl": timedelta()}, "lifetime"),
    ],
)
def test_totp_policy_rejects_unsupported_or_unbounded_profiles(policy_kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.TOTPPolicy(**policy_kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("failure", ["protect", "store", "reject_put", "unprotect"])
async def test_totp_protector_and_store_failures_are_sanitized(failure: str) -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore(fail=failure == "store", reject_put=failure == "reject_put")
    protector = MFAProtector(fail=failure == "protect")
    service = _build_mfa_service(credentials, store, protector, now=now)
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    if failure in {"protect", "store", "reject_put"}:
        assert isinstance(enrollment, VerificationUnavailable)
        return
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    protector.fail = True
    code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(now)
    assert isinstance(await service.activate_totp("account-1", enrollment.enrollment_id, code), VerificationUnavailable)


async def test_recovery_codes_are_reveal_once_digest_only_and_atomically_consumed() -> None:
    credentials = _ScriptedCredentialStore()
    service = _build_mfa_service(credentials)
    service.recovery_peppers = (accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32),)
    entropy_counter = iter(range(1, 11))
    service.recovery_entropy = lambda length: next(entropy_counter).to_bytes(length, "big")
    issued = await service.generate_recovery_codes("account-1")
    assert isinstance(issued, accounts_module.RecoveryCodeGrant)
    assert len(issued.codes) == len(set(issued.codes)) == 10
    stored = await credentials.get("account-1", "recovery_set", "recovery_set")
    assert stored is not None
    assert issued.codes[0] not in repr(dict(stored.data))
    outcomes: list[object] = []

    async def consume() -> None:
        outcomes.append(await service.consume_recovery_code("account-1", issued.codes[0]))

    async with create_task_group() as task_group:
        task_group.start_soon(consume)
        task_group.start_soon(consume)
    assert sum(isinstance(outcome, AuthenticationEvidence) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, InvalidCredentials) for outcome in outcomes) == 1
    assert isinstance(await service.consume_recovery_code("account-1", issued.codes[0]), InvalidCredentials)


def test_recovery_code_digest_is_bound_to_its_account() -> None:
    pepper = accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32)
    code = "rc_v1_00000000000000000000000000000001"
    first = mfa_module.MFAService._recovery_digest(pepper, "account-1", code)  # noqa: SLF001
    second = mfa_module.MFAService._recovery_digest(pepper, "account-2", code)  # noqa: SLF001
    assert first != second


@pytest.mark.parametrize(
    ("case", "expected_type"),
    [
        ("unconfigured", VerificationUnavailable),
        ("duplicate_entropy", VerificationUnavailable),
        ("store_replace", VerificationUnavailable),
        ("store_reject", VerificationUnavailable),
        ("malformed", InvalidCredentials),
        ("unknown_version", InvalidCredentials),
        ("absent_set", InvalidCredentials),
        ("store_consume", VerificationUnavailable),
    ],
)
async def test_recovery_failures_are_generic_and_never_leak_codes(case: str, expected_type: type[object]) -> None:
    credentials = _ScriptedCredentialStore()
    service = _build_mfa_service(credentials)
    pepper = accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32)
    if case != "unconfigured":
        service.recovery_peppers = (pepper,)
    service.recovery_code_count = 1
    service.recovery_entropy = lambda length: b"\x01" * length
    if case == "duplicate_entropy":
        service.recovery_code_count = 2
    if case == "store_replace":
        credentials.fail = True
    if case == "store_reject":
        credentials.reject_create = True
    if case in {"unconfigured", "duplicate_entropy", "store_replace", "store_reject"}:
        outcome = await service.generate_recovery_codes("account-1")
    elif case == "absent_set":
        outcome = await service.consume_recovery_code("account-1", f"rc_v1_{'01' * 16}")
    else:
        issued = await service.generate_recovery_codes("account-1")
        assert isinstance(issued, accounts_module.RecoveryCodeGrant)
        code = (
            "malformed"
            if case == "malformed"
            else issued.codes[0].replace("rc_v1_", "rc_old_")
            if case == "unknown_version"
            else issued.codes[0]
        )
        if case == "store_consume":
            credentials.fail = True
        outcome = await service.consume_recovery_code("account-1", code)

    assert isinstance(outcome, expected_type)
    assert "01010101" not in repr(outcome)


def test_mfa_value_and_service_configuration_rejects_invalid_contracts() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    protected = accounts_module.ProtectedSecret(b"cipher", "v1")
    with pytest.raises(ValueError, match="Protected secret"):
        accounts_module.ProtectedSecret(b"", "v1")
    with pytest.raises(ValueError, match="Pending TOTP"):
        accounts_module.PendingTOTPEnrollment(
            enrollment_id=" ",
            method_id="m1",
            account_id="a1",
            protected_secret=protected,
            policy=accounts_module.TOTPPolicy(),
            created_at=now,
            expires_at=now + timedelta(minutes=1),
        )
    with pytest.raises(ValueError, match="TOTP method"):
        accounts_module.TOTPMethod(
            method_id="m1",
            account_id="a1",
            protected_secret=protected,
            policy=accounts_module.TOTPPolicy(),
            last_accepted_counter=-1,
            created_at=now,
        )
    with pytest.raises(ValueError, match="Recovery-code digest"):
        accounts_module.RecoveryCodeDigest("a1", "v1", b"short")
    with pytest.raises(ValueError, match="Step-up record"):
        accounts_module.StepUpGrantState(
            grant_digest=b"short",
            transport_digest=b"t" * 32,
            principal_id="a1",
            security_epoch=1,
            purpose="settings",
            methods=frozenset(),
            traits=frozenset(),
            authenticated_at=now,
            expires_at=now + timedelta(minutes=1),
        )
    with pytest.raises(ValueError, match="MFA login challenge"):
        accounts_module.MFALoginChallenge(
            challenge_digest=bytearray(b"d" * 32),
            account_id="a1",
            security_epoch=1,
            client_key=None,
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
        )
    with pytest.raises(ValueError, match="MFA login challenge"):
        accounts_module.MFALoginChallenge(
            challenge_digest=b"d" * 32,
            account_id="a1",
            security_epoch=1,
            client_key=None,
            issued_at=now,
            expires_at=now + timedelta(minutes=11),
        )
    assert mfa_module.ProtectedSecret is CryptoProtectedSecret
    assert mfa_module.SecretProtector is CryptoSecretProtector
    assert mfa_module.AESGCMSecretProtector is CryptoAESGCMSecretProtector
    assert mfa_module.SecretProtectorKey is CryptoSecretKey
    with pytest.raises(ImproperlyConfiguredException, match="CredentialStore"):
        accounts_module.MFAService(cast("Any", object()), MemoryStore(), MFAProtector())
    with pytest.raises(ImproperlyConfiguredException, match="Litestar Store"):
        accounts_module.MFAService(_ScriptedCredentialStore(), cast("Any", object()), MFAProtector())
    with pytest.raises(ImproperlyConfiguredException, match="protector"):
        accounts_module.MFAService(_ScriptedCredentialStore(), MemoryStore(), cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="issuer"):
        accounts_module.MFAService(_ScriptedCredentialStore(), MemoryStore(), MFAProtector(), issuer=" ")
    with pytest.raises(ImproperlyConfiguredException, match="Litestar Store"):
        accounts_module.StepUpService(cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="lifetime"):
        accounts_module.StepUpService(MemoryStore(), ttl=timedelta())
    valid_service = _build_mfa_service()
    assert not hasattr(valid_service, "login_methods")
    assert not hasattr(valid_service, "ephemeral")


@pytest.mark.parametrize(("key_version", "key"), [("", b"m" * 32), ("v1", b"m" * 31), ("v1", bytearray(b"m" * 32))])
def test_mfa_secret_protector_key_rejects_invalid_key_material(key_version: str, key: object) -> None:
    """MFA secret encryption only accepts exact versioned AES-256 keys."""
    with pytest.raises(ImproperlyConfiguredException, match="32-byte key"):
        accounts_module.SecretProtectorKey(key_version, key)  # type: ignore[arg-type]


async def test_recovery_regeneration_invalidates_old_codes_and_pepper_versions_are_explicit() -> None:
    entropy_values = iter((b"\x01" * 16, b"\x02" * 16, b"\x03" * 16))
    credentials = _ScriptedCredentialStore()
    service = _build_mfa_service(credentials)
    v1 = accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32)
    v2 = accounts_module.RecoveryCodePepper(key_version="v2", key=b"q" * 32)
    service.recovery_peppers = (v1,)
    service.recovery_code_count = 1
    service.recovery_entropy = lambda _length: next(entropy_values)
    first = await service.generate_recovery_codes("account-1")
    assert isinstance(first, accounts_module.RecoveryCodeGrant)
    service.recovery_peppers = (v2, v1)
    assert isinstance(await service.consume_recovery_code("account-1", first.codes[0]), AuthenticationEvidence)
    service.recovery_peppers = (v1,)
    stale = await service.generate_recovery_codes("account-1")
    assert isinstance(stale, accounts_module.RecoveryCodeGrant)
    service.recovery_peppers = (v2, v1)
    second = await service.generate_recovery_codes("account-1")
    assert isinstance(second, accounts_module.RecoveryCodeGrant)
    assert second.codes[0].startswith("rc_v2_")
    assert isinstance(await service.consume_recovery_code("account-1", stale.codes[0]), InvalidCredentials)


async def test_mfa_and_step_up_defensive_failures_are_sanitized() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)

    service = _build_mfa_service(protector=WrongVersionMFAProtector(), now=now)
    assert isinstance(
        await service.begin_totp_enrollment("account-1", label="person@example.com"), VerificationUnavailable
    )
    failing_creds = _ScriptedCredentialStore(fail=True)
    service = _build_mfa_service(credentials=failing_creds, now=now)
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    assert isinstance(await service.activate_totp("account-1", enrollment.enrollment_id, "000000"), InvalidCredentials)
    assert isinstance(await service.remove_totp_method("account-1", "method-1"), VerificationUnavailable)
    assert isinstance(await service.consume_recovery_code("account-1", 1), InvalidCredentials)  # type: ignore[arg-type]
    assert isinstance(
        await service.begin_totp_enrollment("bad\x00account", label="person@example.com"), VerificationUnavailable
    )
    service.secret_generator = cast("Any", lambda: b"bytes")
    assert isinstance(
        await service.begin_totp_enrollment("account-1", label="person@example.com"), VerificationUnavailable
    )
    service.secret_generator = lambda: "SHORT"
    assert isinstance(
        await service.begin_totp_enrollment("account-1", label="person@example.com"), VerificationUnavailable
    )

    step_up = accounts_module.StepUpService(
        MemoryStore(), clock=lambda: now, entropy=cast("Any", lambda _size: b"short")
    )
    evidence = AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"}))
    assert isinstance(
        await step_up.issue(
            principal_id="account-1",
            security_epoch=1,
            purpose="settings",
            transport_binding=b"session",
            evidence=evidence,
        ),
        VerificationUnavailable,
    )
    assert isinstance(
        await step_up.issue(
            principal_id=" ", security_epoch=1, purpose="settings", transport_binding=b"session", evidence=evidence
        ),
        InvalidCredentials,
    )
    assert isinstance(
        await step_up.consume(
            " ", principal_id="account-1", security_epoch=1, purpose="settings", transport_binding=b"session"
        ),
        InvalidCredentials,
    )


async def test_mfa_operational_and_format_failure_branches_are_sanitized() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    protector = MFAProtector()
    service = _build_mfa_service(credentials, store, protector, now=now)
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").at(now)
    method = await service.activate_totp("account-1", enrollment.enrollment_id, code)
    assert isinstance(method, accounts_module.TOTPMethod)
    next_time = now + timedelta(seconds=30)
    next_code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").at(next_time)
    service.clock = lambda: next_time
    credentials.fail = True
    assert isinstance(await service.verify_totp("account-1", method.method_id, next_code), VerificationUnavailable)
    assert isinstance(await service.remove_totp_method("account-1", method.method_id), VerificationUnavailable)

    failing_step_store = _ScriptedSecurityStore()
    step_up = accounts_module.StepUpService(failing_step_store, clock=lambda: now)
    failing_step_store.fail = True
    assert isinstance(
        await step_up.consume(
            "token", principal_id="account-1", security_epoch=1, purpose="settings", transport_binding=b"session"
        ),
        VerificationUnavailable,
    )

    invalid = _build_mfa_service(now=now)
    invalid.recovery_peppers = (accounts_module.RecoveryCodePepper("v1", b"p" * 32),)
    invalid.recovery_entropy = cast("Any", lambda _size: b"short")
    assert isinstance(await invalid.generate_recovery_codes("account-1"), VerificationUnavailable)


@pytest.mark.parametrize(
    "invalid_secret",
    [1, "!!!!", "GEZA", base64.b32encode(b"x").decode()],
    ids=["non-string", "non-base32", "non-canonical-padding", "too-short"],
)
async def test_mfa_begin_totp_enrollment_sanitizes_invalid_generated_secrets(invalid_secret: object) -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    service = _build_mfa_service(now=now)
    service.secret_generator = cast("Any", lambda: invalid_secret)

    assert isinstance(
        await service.begin_totp_enrollment("account-1", label="person@example.com"), VerificationUnavailable
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"key_version": " ", "key": b"p" * 32},
        {"key_version": "bad_version", "key": b"p" * 32},
        {"key_version": "v1", "key": b"short"},
    ],
)
def test_recovery_pepper_rejects_ambiguous_or_short_keys(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Recovery-code pepper"):
        accounts_module.RecoveryCodePepper(**kwargs)  # type: ignore[arg-type]


async def test_mfa_atomic_rejection_and_step_up_storage_failure_are_sanitized() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    store = _ScriptedSecurityStore()
    service = _build_mfa_service(
        credentials, store, MFAProtector(), now=now, identifiers=iter(("e1", "m1", "e2", "m2")).__next__
    )
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    activation_code = pyotp.TOTP(_MFA_ENCODED_SEED).at(now)
    method = await service.activate_totp("account-1", enrollment.enrollment_id, activation_code)
    assert isinstance(method, accounts_module.TOTPMethod)
    next_time = now + timedelta(seconds=30)
    service.clock = lambda: next_time
    credentials.reject_update = True
    assert isinstance(
        await service.verify_totp("account-1", method.method_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(next_time)),
        InvalidCredentials,
    )
    assert isinstance(
        await service.verify_totp("account-1", method.method_id, "１２３４５６"),  # noqa: RUF001
        InvalidCredentials,
    )
    assert isinstance(await service.verify_totp("account-1", method.method_id, "ABCDEF"), InvalidCredentials)

    invalid_context = _build_mfa_service(now=now)
    invalid_context.identifiers = iter(("enrollment", "bad\x00method")).__next__
    assert isinstance(
        await invalid_context.begin_totp_enrollment("account-1", label="person@example.com"), VerificationUnavailable
    )

    step_up = accounts_module.StepUpService(_ScriptedSecurityStore(fail=True), clock=lambda: now)
    evidence = AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=now, methods=frozenset({"totp"}))
    assert isinstance(
        await step_up.issue(
            principal_id="account-1",
            security_epoch=1,
            purpose="settings",
            transport_binding=b"session",
            evidence=evidence,
        ),
        VerificationUnavailable,
    )

    atomic_creds = _ScriptedCredentialStore()
    atomic_store = _ScriptedSecurityStore()
    atomic = _build_mfa_service(atomic_creds, atomic_store, MFAProtector(), now=now)
    atomic.recovery_peppers = (accounts_module.RecoveryCodePepper("v1", b"p" * 32),)
    atomic.recovery_code_count = 1
    atomic.recovery_entropy = lambda length: b"r" * length
    pending = await atomic.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(pending, accounts_module.TOTPProvisioningGrant)
    assert isinstance(
        await atomic.activate_totp_with_recovery_codes("account-1", pending.enrollment_id, "000000"), InvalidCredentials
    )
    atomic_store.fail = True
    assert isinstance(
        await atomic.activate_totp_with_recovery_codes(
            "account-1", pending.enrollment_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(now)
        ),
        VerificationUnavailable,
    )
    atomic_store.fail = False
    activated = await atomic.activate_totp_with_recovery_codes(
        "account-1", pending.enrollment_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(now)
    )
    assert isinstance(activated, accounts_module.RecoveryCodeGrant)
    assert await atomic_creds.list_for_account("account-1", kind="totp")
    assert await atomic_creds.get("account-1", "recovery_set", "recovery_set") is not None
    assert isinstance(
        await atomic.activate_totp_with_recovery_codes(
            "account-1", pending.enrollment_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(now)
        ),
        InvalidCredentials,
    )

    rejecting_creds = _ScriptedCredentialStore(reject_create=True)
    rejecting = _build_mfa_service(rejecting_creds, _ScriptedSecurityStore(), MFAProtector(), now=now)
    rejecting.recovery_peppers = atomic.recovery_peppers
    rejecting.recovery_code_count = 1
    rejected_pending = await rejecting.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(rejected_pending, accounts_module.TOTPProvisioningGrant)
    assert isinstance(
        await rejecting.activate_totp_with_recovery_codes(
            "account-1", rejected_pending.enrollment_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(now)
        ),
        InvalidCredentials,
    )

    single_creds = _ScriptedCredentialStore(reject_create=True)
    single = _build_mfa_service(single_creds, _ScriptedSecurityStore(), MFAProtector(), now=now)
    single_pending = await single.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(single_pending, accounts_module.TOTPProvisioningGrant)
    assert isinstance(
        await single.activate_totp("account-1", single_pending.enrollment_id, pyotp.TOTP(_MFA_ENCODED_SEED).at(now)),
        InvalidCredentials,
    )


_TEST_LOGIN_INPUT = "test-password-placeholder"
_TEST_CURRENT_INPUT = "test-current-placeholder"
_TEST_OPAQUE_INPUT = "test-token-placeholder"
_TEST_INVITE = "test-invite-placeholder"
_TEST_CHALLENGE = "test-challenge-placeholder"
_TEST_CODE = "test-code-placeholder"
_TEST_GRANT = "test-grant-placeholder"
_TEST_URI = "otpauth://test-secret-placeholder"
_TEST_RECOVERY = "test-recovery-placeholder"
_TEST_RESPONSE = "test-response-placeholder"
_TEST_BINDING = "test-binding-placeholder"


@pytest.mark.parametrize(
    ("value", "secrets"),
    [
        (
            accounts_module.LocalCredentials(identifier="person@example.com", password=_TEST_LOGIN_INPUT),
            (_TEST_LOGIN_INPUT,),
        ),
        (
            accounts_module.LocalMFAChallenge(
                challenge=_TEST_CHALLENGE,
                account_id="account-1",
                expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
                methods=("totp",),
            ),
            (_TEST_CHALLENGE,),
        ),
        (
            accounts_module.LocalMFACompletion(
                challenge=_TEST_CHALLENGE, account_id="account-1", method="totp", code=_TEST_CODE
            ),
            (_TEST_CHALLENGE, _TEST_CODE),
        ),
        (
            accounts_module.LocalRegistration(identifier="person@example.com", password=_TEST_LOGIN_INPUT),
            (_TEST_LOGIN_INPUT,),
        ),
        (
            accounts_module.LocalInvitationRegistration(
                identifier="person@example.com", password=_TEST_LOGIN_INPUT, invitation_token=_TEST_INVITE
            ),
            (_TEST_LOGIN_INPUT, _TEST_INVITE),
        ),
        (accounts_module.LocalToken(token=_TEST_OPAQUE_INPUT), (_TEST_OPAQUE_INPUT,)),
        (
            accounts_module.LocalPasswordReset(token=_TEST_OPAQUE_INPUT, password=_TEST_LOGIN_INPUT),
            (_TEST_OPAQUE_INPUT, _TEST_LOGIN_INPUT),
        ),
        (
            accounts_module.LocalPasswordChange(current_password=_TEST_CURRENT_INPUT, password=_TEST_LOGIN_INPUT),
            (_TEST_CURRENT_INPUT, _TEST_LOGIN_INPUT),
        ),
        (accounts_module.TOTPEnrollment(label="User", step_up_grant=_TEST_GRANT), (_TEST_GRANT,)),
        (
            accounts_module.TOTPProvisioning(
                enrollment_id="e1",
                method_id="m1",
                provisioning_uri=_TEST_URI,
                expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc),
            ),
            (_TEST_URI,),
        ),
        (accounts_module.TOTPVerification(enrollment_id="e1", code=_TEST_CODE), (_TEST_CODE,)),
        (accounts_module.StepUpAuthorization(step_up_grant=_TEST_GRANT), (_TEST_GRANT,)),
        (accounts_module.StepUpVerification(method="totp", credential=_TEST_CODE), (_TEST_CODE,)),
        (
            accounts_module.StepUpGrant(
                grant=_TEST_GRANT, purpose="settings", expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc)
            ),
            (_TEST_GRANT,),
        ),
        (
            accounts_module.StepUpCredential(
                token=_TEST_GRANT, purpose="settings", expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc)
            ),
            (_TEST_GRANT,),
        ),
        (accounts_module.RecoveryCodes(codes=(_TEST_RECOVERY,)), (_TEST_RECOVERY,)),
        (
            accounts_module.PasskeyVerification(account_id="account-1", response=_TEST_RESPONSE, binding=_TEST_BINDING),
            (_TEST_RESPONSE, _TEST_BINDING),
        ),
        (
            accounts_module.PasskeyRegistrationStart(user_name="person@example.com", step_up_grant=_TEST_GRANT),
            (_TEST_GRANT,),
        ),
        (
            accounts_module.PasskeyOptions(
                options=_TEST_CHALLENGE, expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc), binding=_TEST_BINDING
            ),
            (_TEST_CHALLENGE, _TEST_BINDING),
        ),
    ],
)
def test_mfa_route_dto_representations_redact_secret_material(value: object, secrets: tuple[str, ...]) -> None:
    rendered = repr(value)

    assert "<redacted>" in rendered
    assert all(secret not in rendered for secret in secrets)


def test_passkey_wire_schemas_render_absent_binding_as_none() -> None:
    verification = accounts_module.PasskeyVerification(account_id="account-1", response=_TEST_RESPONSE)
    options = accounts_module.PasskeyOptions(
        options=_TEST_CHALLENGE, expires_at=datetime(2026, 7, 27, tzinfo=timezone.utc)
    )

    assert "binding=None" in repr(verification)
    assert "response=<redacted>" in repr(verification)
    assert "binding=None" in repr(options)
    assert "options=<redacted>" in repr(options)


@pytest.mark.parametrize(
    ("schema_cls", "kwargs", "payload", "removed_field"),
    [
        (
            accounts_module.StepUpVerification,
            {"method": "totp", "credential": "test-token-placeholder", "method_id": "m1"},
            b'{"method":"totp","credential":"test-token-placeholder","method_id":"m1"}',
            "method_id",
        ),
        (
            accounts_module.PasskeyVerification,
            {"account_id": "account-1", "response": "{}", "transport": "session"},
            b'{"account_id":"account-1","response":"{}","transport":"session"}',
            "transport",
        ),
    ],
    ids=["step-up-method-id", "passkey-transport"],
)
def test_removed_mfa_wire_fields_are_rejected(
    schema_cls: type[msgspec.Struct], kwargs: dict[str, object], payload: bytes, removed_field: str
) -> None:
    assert removed_field not in schema_cls.__struct_fields__
    with pytest.raises(TypeError, match=removed_field):
        schema_cls(**kwargs)
    with pytest.raises(msgspec.ValidationError, match=removed_field):
        msgspec.json.decode(payload, type=schema_cls)


async def test_recovery_audit_failure_cannot_reverse_settled_generation_or_consumption() -> None:
    service = _build_mfa_service()
    service.events = SecurityEvents(fail=True)
    service.recovery_peppers = (accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32),)
    service.recovery_code_count = 1
    service.recovery_entropy = lambda length: b"\x01" * length

    issued = await service.generate_recovery_codes("account-1")

    assert isinstance(issued, accounts_module.RecoveryCodeGrant)
    assert isinstance(await service.consume_recovery_code("account-1", issued.codes[0]), AuthenticationEvidence)


async def test_totp_drift_account_and_expiry_failures_are_generic() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    service = _build_mfa_service(now=now)
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(now)

    assert isinstance(await service.activate_totp("account-2", enrollment.enrollment_id, code), InvalidCredentials)
    service.clock = lambda: enrollment.expires_at
    assert isinstance(await service.activate_totp("account-1", enrollment.enrollment_id, code), InvalidCredentials)

    service = _build_mfa_service(now=now)
    enrollment = await service.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    future_code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(now + timedelta(seconds=30))
    activated = await service.activate_totp("account-1", enrollment.enrollment_id, future_code)
    assert isinstance(activated, accounts_module.TOTPMethod)
    service.clock = lambda: now + timedelta(seconds=60)
    too_far_code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", interval=30).at(now + timedelta(seconds=120))
    assert isinstance(await service.verify_totp("account-1", activated.method_id, too_far_code), InvalidCredentials)
    assert isinstance(await service.verify_totp("account-2", activated.method_id, future_code), InvalidCredentials)


@pytest.mark.parametrize("account_id", ["", " ", "account\x00id"])
def test_recovery_code_digest_rejects_invalid_account_binding(account_id: str) -> None:
    """Recovery-code HMACs never accept blank or NUL-delimited account bindings."""
    pepper = accounts_module.RecoveryCodePepper(key_version="v1", key=b"p" * 32)

    with pytest.raises(ValueError):  # noqa: PT011
        mfa_module.MFAService._recovery_digest(  # noqa: SLF001
            pepper, account_id, "rc_v1_00000000000000000000000000000001"
        )


@pytest.mark.parametrize(
    ("has_password", "expected"),
    [
        (True, accounts_module.RevokeLoginMethodStatus.REVOKED),
        (False, accounts_module.RevokeLoginMethodStatus.FINAL_METHOD),
    ],
)
async def test_totp_removal_delegates_atomic_final_method_safety_and_redacts_events(
    *, has_password: bool, expected: accounts_module.RevokeLoginMethodStatus
) -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    credentials = _ScriptedCredentialStore()
    seed_event = accounts_module.SecurityEvent(event_id="ev-seed", occurred_at=now, operation="seed", outcome="created")
    assert await credentials.create(
        accounts_module.CredentialState(
            credential_id="method-1", account_id="account-1", kind="totp", data={}, created_at=now
        ),
        event=seed_event,
    )
    if has_password:
        assert await credentials.create(
            accounts_module.CredentialState(
                credential_id="password-1", account_id="account-1", kind="password", data={}, created_at=now
            ),
            event=seed_event,
        )
    service = _build_mfa_service(credentials=credentials, now=now)

    outcome = await service.remove_totp_method("account-1", "method-1")

    assert isinstance(outcome, accounts_module.RevokeLoginMethodOutcome)
    assert outcome.status is expected
    assert credentials.events[-1].operation == "local.mfa.totp.remove"
    assert "secret" not in repr(credentials.events[-1]).lower()


async def test_public_conformance_helpers_execute_factor_atomicity_matrix() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    clock = testing_module.FakeClock(now)
    credentials = testing_module.InMemoryCredentialStore()
    store = MemoryStore()
    protector = MFAProtector()
    recovery_values = iter(range(10))
    mfa = accounts_module.MFAService(
        credentials=credentials,
        store=store,
        secret_protector=protector,
        clock=clock,
        secret_generator=lambda: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        identifiers=iter(("enrollment-1", "method-1")).__next__,
        recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"p" * 32),),
        recovery_entropy=lambda _size: next(recovery_values).to_bytes(16, "big"),
    )
    enrollment = await mfa.begin_totp_enrollment("account-1", label="person@example.com")
    assert isinstance(enrollment, accounts_module.TOTPProvisioningGrant)
    code = pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").at(now)
    method = await mfa.activate_totp("account-1", enrollment.enrollment_id, code)
    assert isinstance(method, accounts_module.TOTPMethod)
    assert await credentials.get("other", "totp", method.method_id) is None
    assert isinstance(await mfa.verify_totp("account-1", method.method_id, code), InvalidCredentials)
    recovery = await mfa.generate_recovery_codes("account-1")
    assert isinstance(recovery, accounts_module.RecoveryCodeGrant)
    assert isinstance(await mfa.consume_recovery_code("account-1", recovery.codes[0]), AuthenticationEvidence)
    assert isinstance(await mfa.consume_recovery_code("account-1", recovery.codes[0]), InvalidCredentials)

    verifier = WebAuthnVerifier()
    passkeys = accounts_module.PasskeyService(
        credentials=credentials,
        store=store,
        verifier=verifier,
        rp_id="example.com",
        rp_name="Example",
        origins=("https://example.com",),
        clock=clock,
        challenge_entropy=lambda size: b"c" * size,
    )
    options = await passkeys.begin_registration("account-1", user_name="person@example.com", binding=b"session")
    assert isinstance(options, accounts_module.WebAuthnOptions)
    credential = await passkeys.verify_registration("account-1", binding=b"session", response="{}")
    assert isinstance(credential, accounts_module.PasskeyCredential)
    assert len(await credentials.list_for_account("account-1", kind="passkey")) == 1
    assert isinstance(
        await passkeys.verify_registration("account-1", binding=b"session", response="{}"), InvalidCredentials
    )


async def test_aesgcm_mfa_secret_protector_rejects_invalid_configuration_entropy_and_envelopes() -> None:
    """MFA AES-GCM protection rejects malformed material before decrypting it."""
    mfa_key = accounts_module.SecretProtectorKey("v1", b"m" * 32)
    mfa_protector = accounts_module.AESGCMSecretProtector(active_key=mfa_key)
    protected_mfa_secret = await mfa_protector.protect(b"secret", associated_data=b"bound")

    assert mfa_protector.active_key_version == "v1"
    assert await mfa_protector.unprotect(protected_mfa_secret, associated_data=b"bound") == b"secret"
    with pytest.raises(InvalidTag):
        await mfa_protector.unprotect(protected_mfa_secret, associated_data=b"other-binding")

    with pytest.raises(ImproperlyConfiguredException, match="unique SecretKey"):
        accounts_module.AESGCMSecretProtector(active_key=mfa_key, retained_keys=(mfa_key,))
    protector = accounts_module.AESGCMSecretProtector(active_key=mfa_key, entropy=lambda _size: b"short")
    with pytest.raises(ValueError, match="entropy"):
        await protector.protect(b"secret", associated_data=b"bound")


@pytest.mark.parametrize(
    "protected",
    [
        accounts_module.ProtectedSecret(ciphertext=b"x" * 12, key_version="unknown"),
        accounts_module.ProtectedSecret(ciphertext=b"x" * 12, key_version="v1"),
    ],
    ids=["unknown-key-version", "nonce-only-ciphertext"],
)
async def test_aesgcm_mfa_secret_protector_rejects_invalid_envelopes(
    protected: accounts_module.ProtectedSecret,
) -> None:
    protector = accounts_module.AESGCMSecretProtector(active_key=accounts_module.SecretProtectorKey("v1", b"m" * 32))

    with pytest.raises(ValueError, match="envelope"):
        await protector.unprotect(protected, associated_data=b"bound")


def test_mfa_and_passkey_feature_configs_build_services_and_validate_route_controls() -> None:
    credentials = testing_module.InMemoryCredentialStore()
    store = MemoryStore()
    events = SecurityEvents()
    policy = accounts_module.TOTPPolicy(algorithm="SHA256")
    pepper = accounts_module.RecoveryCodePepper("v1", b"p" * 32)
    mfa = MFAConfig(
        credentials=credentials,
        store=store,
        secret_protector=MFAProtector(),
        policy=policy,
        recovery_peppers=(pepper,),
        events=events,
        route_prefix="/security/",
        register_routes=False,
    )
    assert mfa.policy is policy
    assert mfa.recovery_peppers == (pepper,)
    assert mfa.events is events
    assert mfa.route_prefix == "/security"

    passkeys = PasskeyConfig(
        rp_id="example.com",
        origins=("https://example.com",),
        credentials=credentials,
        store=store,
        events=events,
        register_routes=False,
        discoverable_authentication=False,
    )
    assert passkeys.discoverable_authentication is False
    assert passkeys.events is events

    unbound = MFAConfig(credentials=credentials, store=store, secret_protector=MFAProtector())
    assert unbound.recovery_peppers == ()


@pytest.mark.parametrize(
    "config",
    [
        lambda: MFAConfig(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            secret_protector=MFAProtector(),
            recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"p" * 32),),
            route_prefix="relative",
        ),
        lambda: MFAConfig(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            secret_protector=MFAProtector(),
            recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"p" * 32),),
            route_prefix=cast("Any", 1),
        ),
        lambda: MFAConfig(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            secret_protector=MFAProtector(),
            recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"p" * 32),),
            register_routes=cast("Any", 1),
        ),
        lambda: PasskeyConfig(
            "example.com",
            ("https://example.com",),
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            register_routes=cast("Any", 1),
        ),
    ],
    ids=["mfa-relative-prefix", "mfa-non-str-prefix", "mfa-non-bool-register", "passkey-non-bool-register"],
)
def test_mfa_and_passkey_feature_configs_reject_invalid_route_controls(config: Callable[[], object]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        config()


@pytest.mark.parametrize("bad_value", [123, "not-a-timestamp"], ids=["non-str", "invalid-iso"])
def test_mfa_payload_decoders_reject_invalid_values(bad_value: object) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        mfa_module._decode_iso_datetime(bad_value)  # noqa: SLF001


@pytest.mark.parametrize("bad_set", ["not-a-list", [1]], ids=["non-list", "non-str-element"])
def test_mfa_str_frozenset_decoder_rejects_invalid_lists(bad_set: object) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        mfa_module._decode_str_frozenset(bad_set)  # noqa: SLF001


def test_mfa_totp_policy_and_record_decoders_reject_corrupt_payloads() -> None:
    now = datetime(2026, 7, 27, 12, tzinfo=timezone.utc)
    with pytest.raises(TypeError, match="mapping"):
        mfa_module._decode_totp_policy("bad")  # noqa: SLF001
    with pytest.raises(ValueError, match="policy payload"):
        mfa_module._decode_totp_policy({"digits": 7})  # noqa: SLF001
    with pytest.raises(ValueError, match="enrollment payload"):
        mfa_module._decode_pending_enrollment("e1", b'{"method_id":1}')  # noqa: SLF001
    with pytest.raises(ValueError, match="TOTP credential"):
        mfa_module._decode_totp_method(  # noqa: SLF001
            accounts_module.CredentialState(
                credential_id="m1", account_id="a1", kind="password", data={}, created_at=now
            )
        )
    with pytest.raises(ValueError, match="TOTP credential"):
        mfa_module._decode_totp_method(  # noqa: SLF001
            accounts_module.CredentialState(credential_id="m1", account_id="a1", kind="totp", data={}, created_at=now)
        )
    with pytest.raises(ValueError, match="Step-up grant payload"):
        mfa_module._decode_step_up_grant(b'{"principal_id":1}', grant_digest=b"g" * 32)  # noqa: SLF001
    with pytest.raises(ValueError, match="sequence"):
        mfa_module._parse_recovery_entries("bad")  # noqa: SLF001
    with pytest.raises(TypeError, match="mapping"):
        mfa_module._parse_recovery_entries(["bad"])  # noqa: SLF001
    with pytest.raises(ValueError, match="entry is invalid"):
        mfa_module._parse_recovery_entries([{"pepper_version": 1}])  # noqa: SLF001
    with pytest.raises(ValueError, match="SHA-256"):
        mfa_module._parse_recovery_entries([{"pepper_version": "v1", "digest": "aa"}])  # noqa: SLF001


async def test_mfa_services_require_mfa_extra_when_pyotp_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "pyotp", None)

    expected = r"pip install litestar-security\[mfa\]"
    with pytest.raises(ImportError, match=expected) as first_error:
        mfa_module.MFAService(
            credentials=_ScriptedCredentialStore(), store=MemoryStore(), secret_protector=MFAProtector()
        )
    assert type(first_error.value).__name__ == "MissingDependencyError"
    with pytest.raises(ImportError, match=expected) as second_error:
        mfa_login_module.MFALoginService(store=cast("Any", object()), mfa=cast("Any", object()), pepper=b"p" * 32)
    assert type(second_error.value).__name__ == "MissingDependencyError"

    mfa_key = accounts_module.SecretProtectorKey(key_version="v1", key=b"k" * 32)
    protector = accounts_module.AESGCMSecretProtector(active_key=mfa_key)
    protected = await protector.protect(b"secret", associated_data=b"bound")
    assert await protector.unprotect(protected, associated_data=b"bound") == b"secret"
    step_up = accounts_module.StepUpService(MemoryStore())
    assert step_up.store is not None
