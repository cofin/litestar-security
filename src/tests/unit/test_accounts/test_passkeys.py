"""Unit coverage for passkey registration and authentication ceremonies."""

import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
from typing import Any, cast

import pytest
import webauthn
import webauthn.helpers as webauthn_helpers
from anyio import create_task_group
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore
from webauthn.helpers.structs import AttestationFormat, CredentialDeviceType

import litestar_security.accounts as accounts_module
import litestar_security.accounts._passkeys as passkeys_module
import litestar_security.testing as testing_module
from litestar_security._internal import encode_base64url
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from tests.fixtures.accounts import (
    ChainAttestationVerifier,
    InvalidAttestationVerifier,
    MismatchedAttestation,
    MutableAccountLookup,
    RecordingTokenIssuer,
    SecurityEvents,
    SlowWebAuthnVerifier,
    StaticSessionIssuer,
    TrustedAttestation,
    UnanchoredAttestation,
    WebAuthnVerifier,
    stored_passkey,
)

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)


class _SpySecurityStore(BaseSecurityStore):
    def __init__(self) -> None:
        self.inner = MemoryStore()
        self.fail_put = False
        self.fail_pop = False
        self.put_result: bool | None = None
        self.last_key: tuple[str, str] | None = None
        self.popped_keys: list[tuple[str, str]] = []

    @staticmethod
    def _split_entry_key(key: str) -> tuple[str, str]:
        _store_name, namespace, entry_key = key.split(":", 2)
        return namespace, entry_key

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        if self.fail_put:
            raise OSError
        await self.inner.set(key, value, expires_in=expires_in)

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        if self.fail_put:
            raise OSError
        self.last_key = self._split_entry_key(key)
        if self.put_result is not None:
            return self.put_result
        if await self.inner.get(key) is not None:
            return False
        await self.inner.set(key, value, expires_in=expires_in)
        return True

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        return await self.inner.get(key, renew_for=renew_for)

    async def delete(self, key: str) -> None:
        await self.inner.delete(key)

    async def delete_all(self) -> None:
        await self.inner.delete_all()

    async def exists(self, key: str) -> bool:
        return await self.inner.exists(key)

    async def expires_in(self, key: str) -> int | None:
        return await self.inner.expires_in(key)

    async def pop(self, key: str) -> bytes | None:
        self.popped_keys.append(self._split_entry_key(key))
        if self.fail_pop:
            raise OSError
        raw = await self.inner.get(key)
        if raw is None:
            return None
        await self.inner.delete(key)
        return raw


class _SpyCredentialStore:
    def __init__(self, inner: testing_module.InMemoryCredentialStore | None = None) -> None:
        self.inner = inner or testing_module.InMemoryCredentialStore()
        self.fail_all = False
        self.fail_remove = False
        self.conflict_update = False

    async def get(
        self, account_id: str, kind: accounts_module.CredentialKind, credential_id: str
    ) -> accounts_module.CredentialState | None:
        if self.fail_all:
            raise OSError
        return await self.inner.get(account_id, kind, credential_id)

    async def get_by_id(
        self, kind: accounts_module.CredentialKind, credential_id: str
    ) -> accounts_module.CredentialState | None:
        if self.fail_all:
            raise OSError
        return await self.inner.get_by_id(kind, credential_id)

    async def get_by_lookup(
        self, kind: accounts_module.CredentialKind, lookup_key: str
    ) -> accounts_module.CredentialState | None:
        if self.fail_all:
            raise OSError
        return await self.inner.get_by_lookup(kind, lookup_key)

    async def list_for_account(
        self, account_id: str, *, kind: accounts_module.CredentialKind | None = None
    ) -> Sequence[accounts_module.CredentialState]:
        if self.fail_all:
            raise OSError
        return await self.inner.list_for_account(account_id, kind=kind)

    async def create(
        self,
        record: accounts_module.CredentialState,
        *,
        event: accounts_module.SecurityEvent,
        replace_existing: bool = False,
        additional: Sequence[accounts_module.CredentialState] = (),
        replace_additional: bool = False,
    ) -> bool:
        if self.fail_all:
            raise OSError
        return await self.inner.create(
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
        if self.fail_all:
            raise OSError
        if self.conflict_update:
            return False
        return await self.inner.compare_and_update(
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
        if self.fail_all or self.fail_remove:
            raise OSError
        return await self.inner.remove(
            account_id, kind, credential_id, require_remaining=require_remaining, event=event
        )


def _passkey_record(credential: accounts_module.PasskeyCredential) -> accounts_module.CredentialState:
    cred_id_b64 = encode_base64url(credential.credential_id)
    return accounts_module.CredentialState(
        credential_id=cred_id_b64,
        account_id=credential.account_id,
        kind="passkey",
        lookup_key=f"passkey:{cred_id_b64}",
        display_name=credential.display_name,
        data={
            "public_key": encode_base64url(credential.public_key),
            "sign_count": credential.sign_count,
            "backup_eligible": credential.backup_eligible,
            "backup_state": credential.backup_state,
            "user_verified": credential.user_verified,
            "aaguid": credential.aaguid,
            "attestation_format": credential.attestation_format,
            "suspect": credential.suspect,
            "hardware_backed": credential.hardware_backed,
            "last_used_at": credential.last_used_at.isoformat() if credential.last_used_at is not None else None,
        },
        version=credential.version,
        created_at=credential.created_at,
    )


async def _seed_passkey(
    credentials: testing_module.InMemoryCredentialStore | _SpyCredentialStore,
    credential: accounts_module.PasskeyCredential,
) -> accounts_module.CredentialState:
    record = _passkey_record(credential)
    event = accounts_module.SecurityEvent("seed-event", credential.created_at, "seed", "created", credential.account_id)
    assert await credentials.create(record, event=event)
    return record


def _build_passkey_service(
    *,
    store: MemoryStore | _SpySecurityStore | None = None,
    credentials: testing_module.InMemoryCredentialStore | _SpyCredentialStore | None = None,
    verifier: WebAuthnVerifier | None = None,
    now: datetime = _JWT_NOW,
    attestation_trust: object | None = None,
    worker_timeout: float = 10.0,
) -> accounts_module.PasskeyService:
    return accounts_module.PasskeyService(
        credentials=credentials if credentials is not None else testing_module.InMemoryCredentialStore(),
        store=store if store is not None else MemoryStore(),
        verifier=verifier or WebAuthnVerifier(),
        rp_id="example.com",
        rp_name="Example",
        origins=("https://example.com",),
        user_verification=accounts_module.UserVerification.REQUIRED,
        clock=lambda: now,
        challenge_entropy=lambda length: b"c" * length,
        attestation_trust=cast("Any", attestation_trust),
        worker_timeout=worker_timeout,
    )


async def test_passkey_registration_is_bound_one_time_and_stores_only_verified_project_types() -> None:
    store = _SpySecurityStore()
    credentials = testing_module.InMemoryCredentialStore()
    service = _build_passkey_service(store=store, credentials=credentials)
    binding = b"session-binding"
    options = await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(options, accounts_module.WebAuthnOptions)
    assert store.last_key == ("webauthn", sha256(b"c" * 32).hexdigest())
    credential = await service.verify_registration("account-1", binding=binding, response='{"id":"credential"}')
    assert isinstance(credential, accounts_module.PasskeyCredential)
    assert credential.account_id == "account-1"
    assert credential.user_verified
    assert b"public-key" not in repr(credential).encode()
    cred_id_b64 = encode_base64url(credential.credential_id)
    stored = await credentials.get_by_lookup("passkey", f"passkey:{cred_id_b64}")
    assert stored is not None
    assert stored.account_id == "account-1"
    assert stored.version == 0
    assert stored.data["suspect"] is False
    assert stored.data["last_used_at"] is None
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response='{"id":"credential"}'),
        InvalidCredentials,
    )


@pytest.mark.parametrize(
    "case",
    [
        "binding",
        "account",
        "expired",
        "wrong_type",
        "origin",
        "rp_id",
        "user_presence",
        "user_verification",
        "signature",
        "algorithm",
        "store",
    ],
)
async def test_passkey_registration_rejects_unbound_invalid_or_unavailable_ceremonies(case: str) -> None:
    store = _SpySecurityStore()
    credentials = _SpyCredentialStore()
    verifier = WebAuthnVerifier(failure=case if case not in {"binding", "account", "expired", "store"} else None)
    service = _build_passkey_service(store=store, credentials=credentials, verifier=verifier)
    binding = b"session-binding"
    options = await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(options, accounts_module.WebAuthnOptions)
    if case == "expired":
        service.clock = lambda: options.expires_at
    if case == "store":
        credentials.fail_all = True
    outcome = await service.verify_registration(
        "account-2" if case == "account" else "account-1",
        binding=b"wrong" if case == "binding" else binding,
        response='{"id":"credential"}',
    )
    assert isinstance(outcome, VerificationUnavailable if case == "store" else InvalidCredentials)


@pytest.mark.parametrize(
    "case", ["wrong_binding", "wrong_purpose", "wrong_account", "wrong_rp_id", "expired", "corrupt_json", "bad_fields"]
)
async def test_webauthn_challenge_pops_and_burns_on_mismatch_or_expiry(case: str) -> None:
    store = _SpySecurityStore()
    security_store = resolve_security_store(store, clock=lambda: _JWT_NOW)
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(store=store, credentials=credentials)
    binding = b"session-binding"
    challenge_key = sha256(b"c" * 32).hexdigest()
    if case in {"corrupt_json", "bad_fields"}:
        payload = b"{bad" if case == "corrupt_json" else json.dumps({"binding_digest": 123}).encode("utf-8")
        assert await security_store.put("webauthn", challenge_key, payload, ttl=timedelta(minutes=5))
        outcome = await service.verify_authentication("account-1", binding=binding, response="{}")
    elif case == "wrong_purpose":
        assert isinstance(
            await service.begin_registration("account-1", user_name="person@example.com", binding=binding),
            accounts_module.WebAuthnOptions,
        )
        outcome = await service.verify_authentication("account-1", binding=binding, response="{}")
    else:
        options = await service.begin_authentication("account-1", binding=binding)
        assert isinstance(options, accounts_module.WebAuthnOptions)
        if case == "wrong_rp_id":
            raw = await security_store.get("webauthn", challenge_key)
            assert raw is not None
            doc = json.loads(raw)
            doc["rp_id"] = "other.example"
            await security_store.put(
                "webauthn", challenge_key, json.dumps(doc).encode("utf-8"), ttl=timedelta(minutes=5)
            )
        if case == "expired":
            service.clock = lambda: options.expires_at
        outcome = await service.verify_authentication(
            "account-2" if case == "wrong_account" else "account-1",
            binding=b"wrong" if case == "wrong_binding" else binding,
            response="{}",
        )
    assert isinstance(outcome, InvalidCredentials)
    assert ("webauthn", challenge_key) in store.popped_keys
    assert await security_store.get("webauthn", challenge_key) is None
    service.clock = lambda: _JWT_NOW
    assert isinstance(
        await service.verify_authentication("account-1", binding=binding, response="{}"), InvalidCredentials
    )


async def test_webauthn_concurrent_verification_yields_single_winner() -> None:
    store = MemoryStore()
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(store=store, credentials=credentials)
    binding = b"session-binding"
    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)
    outcomes: list[object] = []

    async def attempt() -> None:
        outcomes.append(await service.authenticate("account-1", binding=binding, response="{}"))

    async with create_task_group() as task_group:
        task_group.start_soon(attempt)
        task_group.start_soon(attempt)

    assert sum(isinstance(item, accounts_module.VerifiedPasskeyAuthentication) for item in outcomes) == 1
    assert sum(isinstance(item, InvalidCredentials) for item in outcomes) == 1


async def test_passkey_registration_rejects_duplicate_lookup_key_across_accounts() -> None:
    store = MemoryStore()
    credentials = testing_module.InMemoryCredentialStore()
    service = _build_passkey_service(store=store, credentials=credentials)
    binding = b"session-binding"
    assert isinstance(
        await service.begin_registration("account-1", user_name="one@example.com", binding=binding),
        accounts_module.WebAuthnOptions,
    )
    first = await service.verify_registration("account-1", binding=binding, response='{"id":"credential"}')
    assert isinstance(first, accounts_module.PasskeyCredential)

    assert isinstance(
        await service.begin_registration("account-2", user_name="two@example.com", binding=binding),
        accounts_module.WebAuthnOptions,
    )
    second = await service.verify_registration("account-2", binding=binding, response='{"id":"credential"}')
    assert isinstance(second, InvalidCredentials)
    stored = await credentials.get_by_lookup("passkey", f"passkey:{encode_base64url(first.credential_id)}")
    assert stored is not None
    assert stored.account_id == "account-1"


def test_py_webauthn_adapter_builds_exact_options() -> None:
    verifier = accounts_module.PyWebAuthnVerifier()
    registration = verifier.registration_options(
        challenge=b"c" * 32,
        rp_id="example.com",
        rp_name="Example",
        account_id="account-1",
        user_name="person@example.com",
        timeout_ms=300_000,
        user_verification="required",
        algorithms=(-8, -7, -257),
    )
    authentication = verifier.authentication_options(
        challenge=b"c" * 32, rp_id="example.com", timeout_ms=300_000, user_verification="required"
    )
    assert json.loads(registration)["rp"]["id"] == "example.com"
    assert json.loads(registration)["attestation"] == "none"
    assert json.loads(registration)["authenticatorSelection"]["residentKey"] == "preferred"
    assert json.loads(authentication)["userVerification"] == "required"


@pytest.mark.parametrize(
    "operation",
    [
        lambda verifier: verifier.registration_challenge("{}"),
        lambda verifier: verifier.authentication_challenge("{}"),
        lambda verifier: verifier.credential_id("{}"),
    ],
    ids=["registration-challenge", "authentication-challenge", "credential-id"],
)
def test_py_webauthn_adapter_sanitizes_malformed_json(
    operation: Callable[[accounts_module.PyWebAuthnVerifier], object],
) -> None:
    verifier = accounts_module.PyWebAuthnVerifier()

    with pytest.raises(accounts_module.WebAuthnVerificationError):
        operation(verifier)


async def test_passkey_authentication_verifies_owner_and_emits_normalized_assurance() -> None:
    credentials = testing_module.InMemoryCredentialStore()
    verifier = WebAuthnVerifier()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(credentials=credentials, verifier=verifier)
    binding = b"session-binding"
    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)
    evidence = await service.verify_authentication("account-1", binding=binding, response='{"id":"credential"}')
    assert isinstance(evidence, AuthenticationEvidence)
    assert evidence.methods == frozenset({"passkey"})
    assert evidence.traits == frozenset({"phishing-resistant", "user-verified"})


async def test_usernameless_passkey_authentication_resolves_credential_owner_and_emits_audit_event() -> None:
    store = MemoryStore()
    security_store = resolve_security_store(store, clock=lambda: _JWT_NOW)
    credentials = testing_module.InMemoryCredentialStore()
    verifier = WebAuthnVerifier()
    events = SecurityEvents()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(store=store, credentials=credentials, verifier=verifier)
    service.events = events
    binding = b"discoverable-binding"

    options = await service.begin_authentication(binding=binding)
    assert isinstance(options, accounts_module.WebAuthnOptions)
    raw_challenge = await security_store.get("webauthn", sha256(b"c" * 32).hexdigest())
    assert raw_challenge is not None
    assert json.loads(raw_challenge)["account_id"] is None

    verified = await service.authenticate(binding=binding, response='{"id":"credential"}')
    assert isinstance(verified, accounts_module.VerifiedPasskeyAuthentication)
    assert verified.account_id == "account-1"
    assert verified.evidence.methods == frozenset({"passkey"})
    assert verified.evidence.traits == frozenset({"phishing-resistant", "user-verified"})
    assert [(event.operation, event.outcome, event.account_id) for event in events.events] == [
        ("local.passkey.assert", "verified", "account-1")
    ]
    assert isinstance(await service.authenticate(binding=binding, response='{"id":"credential"}'), InvalidCredentials)

    verifier.sign_count = 2
    assert isinstance(await service.begin_authentication(None, binding=binding), accounts_module.WebAuthnOptions)
    unattributed = await service.verify_authentication(
        cast("Any", None), binding=binding, response='{"id":"credential"}'
    )
    assert isinstance(unattributed, InvalidCredentials)
    assert await security_store.get("webauthn", sha256(b"c" * 32).hexdigest()) is not None


async def test_passkey_authentication_enforces_strict_bound_and_unbound_ceremony_symmetry() -> None:
    binding = b"symmetry-binding"
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(credentials=credentials)

    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)
    assert isinstance(await service.authenticate(None, binding=binding, response="{}"), InvalidCredentials)

    assert isinstance(await service.begin_authentication(None, binding=binding), accounts_module.WebAuthnOptions)
    assert isinstance(await service.authenticate("account-1", binding=binding, response="{}"), InvalidCredentials)

    assert isinstance(await service.begin_authentication("account-2", binding=binding), accounts_module.WebAuthnOptions)
    assert isinstance(await service.authenticate("account-2", binding=binding, response="{}"), InvalidCredentials)


async def test_disabled_discoverable_authentication_refuses_unbound_ceremonies_only() -> None:
    binding = b"disabled-binding"
    store = MemoryStore()
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(store=store, credentials=credentials)

    assert isinstance(await service.begin_authentication(binding=binding), accounts_module.WebAuthnOptions)
    service.discoverable_authentication = False
    assert isinstance(await service.authenticate(binding=binding, response="{}"), InvalidCredentials)
    assert isinstance(await service.begin_authentication(binding=binding), InvalidCredentials)
    challenge_key = sha256(b"c" * 32).hexdigest()
    assert await resolve_security_store(store, clock=lambda: _JWT_NOW).get("webauthn", challenge_key) is None

    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)
    assert isinstance(
        await service.authenticate("account-1", binding=binding, response="{}"),
        accounts_module.VerifiedPasskeyAuthentication,
    )


async def test_usernameless_passkey_clone_risk_audits_resolved_account_id() -> None:
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey(sign_count=2))
    events = SecurityEvents()
    service = _build_passkey_service(credentials=credentials, verifier=WebAuthnVerifier(sign_count=1))
    service.events = events
    binding = b"clone-binding"

    assert isinstance(await service.begin_authentication(None, binding=binding), accounts_module.WebAuthnOptions)
    assert isinstance(await service.authenticate(None, binding=binding, response="{}"), InvalidCredentials)
    assert [(event.operation, event.outcome, event.account_id) for event in events.events] == [
        ("local.passkey.assert", "clone_risk", "account-1")
    ]


@pytest.mark.parametrize(
    ("stored_count", "new_count", "policy", "expected_type", "suspect"),
    [
        (0, 0, accounts_module.CloneRiskPolicy.REJECT, AuthenticationEvidence, False),
        (0, 1, accounts_module.CloneRiskPolicy.REJECT, AuthenticationEvidence, False),
        (1, 2, accounts_module.CloneRiskPolicy.REJECT, AuthenticationEvidence, False),
        (1, 1, accounts_module.CloneRiskPolicy.REJECT, InvalidCredentials, True),
        (2, 1, accounts_module.CloneRiskPolicy.REJECT, InvalidCredentials, True),
        (100, 0, accounts_module.CloneRiskPolicy.REJECT, InvalidCredentials, True),
        (2, 1, accounts_module.CloneRiskPolicy.AUDIT_ONLY, AuthenticationEvidence, True),
    ],
)
async def test_passkey_counter_policy_persists_clone_risk_before_assurance(
    stored_count: int,
    new_count: int,
    policy: accounts_module.CloneRiskPolicy,
    expected_type: type[object],
    suspect: bool,  # noqa: FBT001
) -> None:
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey(sign_count=stored_count))
    verifier = WebAuthnVerifier(sign_count=new_count)
    service = _build_passkey_service(credentials=credentials, verifier=verifier)
    service.clone_risk_policy = policy
    binding = b"session-binding"
    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)
    outcome = await service.verify_authentication("account-1", binding=binding, response='{"id":"credential"}')
    assert isinstance(outcome, expected_type)
    stored = await credentials.get("account-1", "passkey", encode_base64url(b"credential-1"))
    assert stored is not None
    assert stored.data["suspect"] is suspect
    assert stored.data["sign_count"] == max(stored_count, new_count)
    assert stored.data["last_used_at"] == _JWT_NOW.isoformat()
    assert stored.version == 1
    assert verifier.current_sign_counts == [stored_count]


async def test_passkey_listing_rename_and_removal_are_safe_and_final_method_guarded() -> None:
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(credentials=credentials)
    summaries = await service.list_credentials("account-1")
    renamed = await service.rename_credential("account-1", b"credential-1", "Work key")
    final_removal = await service.remove_credential("account-1", b"credential-1")
    assert not isinstance(summaries, VerificationUnavailable)
    assert len(summaries) == 1
    assert not hasattr(summaries[0], "public_key")
    assert isinstance(renamed, accounts_module.PasskeyMetadata)
    assert renamed.display_name == "Work key"
    assert isinstance(final_removal, accounts_module.RevokeLoginMethodOutcome)
    assert final_removal.status is accounts_module.RevokeLoginMethodStatus.FINAL_METHOD

    password_record = accounts_module.CredentialState(
        credential_id="password",
        account_id="account-1",
        kind="password",
        data={"password_hash": "hash"},
        created_at=_JWT_NOW,
    )
    assert await credentials.create(
        password_record, event=accounts_module.SecurityEvent("seed-pw", _JWT_NOW, "seed", "created", "account-1")
    )
    allowed_removal = await service.remove_credential("account-1", b"credential-1")
    assert isinstance(allowed_removal, accounts_module.RevokeLoginMethodOutcome)
    assert allowed_removal.status is accounts_module.RevokeLoginMethodStatus.REVOKED


async def test_passkey_defensive_registration_authentication_and_audit_outcomes() -> None:  # noqa: PLR0915
    binding = b"session-binding"
    assert not passkeys_module.PasskeyService._valid_attestation_roots({"none": (b"root",)})  # noqa: SLF001
    service = _build_passkey_service(verifier=InvalidAttestationVerifier())
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )
    service = _build_passkey_service(verifier=WebAuthnVerifier(backup_state=True))
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )
    service = _build_passkey_service(verifier=InvalidAttestationVerifier(), attestation_trust=UnanchoredAttestation())
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )
    service = _build_passkey_service(verifier=InvalidAttestationVerifier(), attestation_trust=TrustedAttestation())
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )
    service = _build_passkey_service(verifier=ChainAttestationVerifier(), attestation_trust=MismatchedAttestation())
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )

    trusted_store = testing_module.InMemoryCredentialStore()
    trusted_events = SecurityEvents()
    service = _build_passkey_service(
        credentials=trusted_store,
        verifier=ChainAttestationVerifier(sign_count=1),
        attestation_trust=TrustedAttestation(),
    )
    service.events = trusted_events
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    trusted = await service.verify_registration("account-1", binding=binding, response="{}")
    assert isinstance(trusted, accounts_module.PasskeyCredential)
    assert trusted.hardware_backed
    stored_trusted = await trusted_store.get("account-1", "passkey", encode_base64url(trusted.credential_id))
    assert stored_trusted is not None
    assert stored_trusted.data["hardware_backed"] is True
    cast("ChainAttestationVerifier", service.verifier).sign_count = 2
    await service.begin_authentication("account-1", binding=binding)
    trusted_evidence = await service.verify_authentication("account-1", binding=binding, response="{}")
    assert isinstance(trusted_evidence, AuthenticationEvidence)
    assert "hardware-backed" in trusted_evidence.traits
    assert [(event.operation, event.outcome) for event in trusted_events.events] == [
        ("local.passkey.registration.verify", "created"),
        ("local.passkey.assert", "verified"),
    ]

    credentials = _SpyCredentialStore()
    await _seed_passkey(credentials, stored_passkey())
    service = _build_passkey_service(credentials=credentials)
    await service.begin_registration("account-1", user_name="person@example.com", binding=binding)
    assert isinstance(
        await service.verify_registration("account-1", binding=binding, response="{}"), InvalidCredentials
    )

    service = _build_passkey_service(credentials=credentials)
    await service.begin_authentication("account-1", binding=binding)
    assert isinstance(await service.verify_authentication("other", binding=binding, response="{}"), InvalidCredentials)

    service = _build_passkey_service(credentials=credentials, verifier=WebAuthnVerifier(failure="authentication"))
    await service.begin_authentication("account-1", binding=binding)
    assert isinstance(
        await service.verify_authentication("account-1", binding=binding, response="{}"), InvalidCredentials
    )

    store = _SpySecurityStore()
    service = _build_passkey_service(store=store, credentials=credentials)
    await service.begin_authentication("account-1", binding=binding)
    store.fail_pop = True
    assert isinstance(
        await service.verify_authentication("account-1", binding=binding, response="{}"), VerificationUnavailable
    )

    service = _build_passkey_service(
        credentials=credentials, verifier=WebAuthnVerifier(user_verified=False, sign_count=2)
    )
    await service.begin_authentication("account-1", binding=binding)
    evidence = await service.verify_authentication("account-1", binding=binding, response="{}")
    assert isinstance(evidence, AuthenticationEvidence)
    assert "user-verified" not in evidence.traits

    credentials.fail_remove = True
    assert isinstance(await service.remove_credential("account-1", b"credential-1"), VerificationUnavailable)
    credentials.fail_remove = False
    await service.begin_authentication("account-1", binding=binding)
    cast("WebAuthnVerifier", service.verifier).sign_count = 1
    service.clone_risk_policy = accounts_module.CloneRiskPolicy.AUDIT_ONLY
    service.events = SecurityEvents(fail=True)
    assert isinstance(
        await service.verify_authentication("account-1", binding=binding, response="{}"), AuthenticationEvidence
    )


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"origins": ("http://example.com",)}, "HTTPS"),
        ({"origins": ("https://other.example",)}, "HTTPS"),
        ({"algorithms": (-999,)}, "algorithm"),
        ({"challenge_ttl": timedelta()}, "expiry"),
    ],
)
def test_passkey_service_rejects_insecure_or_unsupported_configuration(kwargs: dict[str, object], match: str) -> None:
    config: dict[str, object] = {
        "credentials": testing_module.InMemoryCredentialStore(),
        "store": MemoryStore(),
        "rp_id": "example.com",
        "rp_name": "Example",
        "origins": ("https://example.com",),
    }
    config.update(kwargs)
    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.PasskeyService(**config)  # type: ignore[arg-type]


def test_pywebauthn_adapter_projects_pinned_dependency_results(monkeypatch: pytest.MonkeyPatch) -> None:
    client_data = b'{"type":"webauthn.get"}'
    credential = SimpleNamespace(
        raw_id=b"credential", response=SimpleNamespace(client_data_json=client_data, attestation_object=b"attestation")
    )
    verified = SimpleNamespace(
        credential_id=b"credential",
        credential_public_key=b"public-key",
        sign_count=1,
        new_sign_count=2,
        credential_device_type=CredentialDeviceType.SINGLE_DEVICE,
        credential_backed_up=False,
        user_verified=True,
        aaguid="00000000-0000-0000-0000-000000000000",
        fmt=AttestationFormat.PACKED,
    )
    monkeypatch.setattr(webauthn, "generate_registration_options", lambda **_kwargs: object())
    monkeypatch.setattr(webauthn, "generate_authentication_options", lambda **_kwargs: object())
    monkeypatch.setattr(webauthn, "options_to_json", lambda _options: "{}")
    monkeypatch.setattr(webauthn_helpers, "parse_registration_credential_json", lambda _response: credential)
    monkeypatch.setattr(
        webauthn_helpers,
        "parse_attestation_object",
        lambda _value: SimpleNamespace(att_stmt=SimpleNamespace(x5c=[b"leaf-certificate"])),
    )
    monkeypatch.setattr(webauthn_helpers, "parse_authentication_credential_json", lambda _response: credential)
    monkeypatch.setattr(
        webauthn_helpers, "parse_client_data_json", lambda _value: SimpleNamespace(challenge=b"challenge")
    )
    registration_kwargs: dict[str, object] = {}

    def verify_registration_response(**kwargs: object) -> object:
        registration_kwargs.update(kwargs)
        return verified

    monkeypatch.setattr(webauthn, "verify_registration_response", verify_registration_response)
    monkeypatch.setattr(webauthn, "verify_authentication_response", lambda **_kwargs: verified)
    adapter = accounts_module.PyWebAuthnVerifier()
    options_kwargs = {
        "challenge": b"challenge",
        "rp_id": "example.com",
        "rp_name": "Example",
        "account_id": "account-1",
        "user_name": "person@example.com",
        "timeout_ms": 300_000,
        "user_verification": "required",
        "algorithms": (-7,),
    }

    assert adapter.registration_options(**options_kwargs) == "{}"
    assert adapter.authentication_options(**options_kwargs) == "{}"
    assert adapter.registration_challenge("{}") == b"challenge"
    assert adapter.authentication_challenge("{}") == b"challenge"
    assert adapter.credential_id("{}") == b"credential"
    registration = adapter.verify_registration(
        response="{}",
        challenge=b"challenge",
        rp_id="example.com",
        origins=("https://example.com",),
        require_user_verification=True,
        algorithms=(-7,),
        root_certificates={"packed": (b"trusted-root",)},
    )
    authentication = adapter.verify_authentication(
        response="{}",
        challenge=b"challenge",
        rp_id="example.com",
        origins=("https://example.com",),
        public_key=b"public-key",
        current_sign_count=1,
        require_user_verification=True,
    )
    assert registration.credential_id == b"credential"
    assert registration.attestation_chain_verified
    assert registration_kwargs["pem_root_certs_bytes_by_fmt"] == {AttestationFormat.PACKED: [b"trusted-root"]}
    verified.fmt = AttestationFormat.APPLE
    unproven_builtin_root = adapter.verify_registration(
        response="{}",
        challenge=b"challenge",
        rp_id="example.com",
        origins=("https://example.com",),
        require_user_verification=True,
        algorithms=(-7,),
        root_certificates={"apple": (b"application-root",)},
    )
    assert not unproven_builtin_root.attestation_chain_verified
    assert authentication.sign_count == 2

    monkeypatch.setattr(webauthn, "options_to_json", lambda _options: 1 / 0)
    with pytest.raises(accounts_module.WebAuthnVerificationError):
        adapter.registration_options(**options_kwargs)
    with pytest.raises(accounts_module.WebAuthnVerificationError):
        adapter.authentication_options(**options_kwargs)
    monkeypatch.setattr(webauthn, "verify_registration_response", lambda **_kwargs: 1 / 0)
    monkeypatch.setattr(webauthn, "verify_authentication_response", lambda **_kwargs: 1 / 0)
    with pytest.raises(accounts_module.WebAuthnVerificationError):
        adapter.verify_registration(
            response="{}",
            challenge=b"challenge",
            rp_id="example.com",
            origins=("https://example.com",),
            require_user_verification=True,
            algorithms=(-7,),
        )
    with pytest.raises(accounts_module.WebAuthnVerificationError):
        adapter.verify_authentication(
            response="{}",
            challenge=b"challenge",
            rp_id="example.com",
            origins=("https://example.com",),
            public_key=b"public-key",
            require_user_verification=True,
        )


async def test_passkey_service_defensive_store_and_ceremony_outcomes_are_sanitized() -> None:
    credentials = _SpyCredentialStore()
    service = _build_passkey_service(credentials=credentials)
    missing_removal = await service.remove_credential("account-1", b"credential")
    assert isinstance(missing_removal, accounts_module.RevokeLoginMethodOutcome)
    assert missing_removal.status is accounts_module.RevokeLoginMethodStatus.NOT_FOUND
    assert await service.rename_credential("account-1", b"credential", " ") is None
    assert await service.rename_credential("account-1", b"credential", "Laptop") is None
    credentials.fail_all = True
    assert isinstance(await service.list_credentials("account-1"), VerificationUnavailable)
    assert isinstance(await service.rename_credential("account-1", b"credential", "Laptop"), VerificationUnavailable)
    credentials.fail_all = False
    service.challenge_entropy = cast("Any", lambda _size: b"short")
    assert isinstance(await service.begin_authentication("account-1", binding=b"session"), VerificationUnavailable)
    service.challenge_entropy = lambda size: b"c" * size
    assert isinstance(await service.begin_authentication("account-1", binding=b""), VerificationUnavailable)

    rejected_put = _SpySecurityStore()
    rejected_put.put_result = False
    put_service = _build_passkey_service(store=rejected_put)
    assert isinstance(await put_service.begin_authentication("account-1", binding=b"session"), VerificationUnavailable)

    conflict_store = _SpyCredentialStore()
    await _seed_passkey(conflict_store, stored_passkey())
    conflict_store.conflict_update = True
    conflict_service = _build_passkey_service(credentials=conflict_store)
    options = await conflict_service.begin_authentication("account-1", binding=b"session")
    assert isinstance(options, accounts_module.WebAuthnOptions)
    assert isinstance(
        await conflict_service.verify_authentication("account-1", binding=b"session", response="{}"), InvalidCredentials
    )
    assert await conflict_service.rename_credential("account-1", b"credential-1", "Renamed") is None


async def test_passkey_worker_timeout_cancels_the_request_boundary() -> None:
    service = _build_passkey_service(verifier=SlowWebAuthnVerifier(), worker_timeout=0.001)
    assert isinstance(await service.begin_authentication("account-1", binding=b"binding"), VerificationUnavailable)


async def test_local_auth_verified_login_selects_only_configured_transport() -> None:
    assert not hasattr(accounts_module.LocalAuthService, "passkey_login")
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=1,
    )

    accounts = MutableAccountLookup(account)
    session = StaticSessionIssuer(
        accounts_module.SessionAuthentication(
            session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
            binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
            account_id="account-1",
            security_epoch=1,
            authenticated_at=_JWT_NOW,
            expires_at=_JWT_NOW + timedelta(hours=1),
        )
    )
    tokens = RecordingTokenIssuer(object())
    evidence = AuthenticationEvidence(
        mechanism="passkey",
        slot="mfa",
        authenticated_at=_JWT_NOW,
        methods=frozenset({"passkey"}),
        traits=frozenset({"phishing-resistant"}),
    )

    def services(
        *, session_auth: object | None, refresh_tokens: object | None
    ) -> accounts_module.LocalAuthService[Any]:
        return accounts_module.LocalAuthService(
            accounts=cast("Any", accounts),
            credentials=cast("Any", object()),
            password_login=cast("Any", object()),
            password_reauthentication=cast("Any", object()),
            password_change=cast("Any", object()),
            verification=cast("Any", object()),
            recovery=cast("Any", object()),
            session_auth=cast("Any", session_auth),
            refresh_tokens=cast("Any", refresh_tokens),
        )

    result = await services(session_auth=session, refresh_tokens=None).verified_login(
        cast("Any", object()), "account-1", transport=None, evidence=evidence
    )
    assert isinstance(result, accounts_module.LocalAccount)
    assert (
        await services(session_auth=None, refresh_tokens=tokens).verified_login(
            cast("Any", object()), "account-1", transport=None, evidence=evidence
        )
        is tokens.result
    )
    assert tokens.evidence is evidence
    assert isinstance(
        await services(session_auth=session, refresh_tokens=tokens).verified_login(
            cast("Any", object()), "account-1", transport=None, evidence=evidence
        ),
        InvalidCredentials,
    )
    assert isinstance(
        await services(session_auth=None, refresh_tokens=None).verified_login(
            cast("Any", object()), "account-1", transport="session", evidence=evidence
        ),
        InvalidCredentials,
    )
    assert isinstance(
        await services(session_auth=None, refresh_tokens=None).verified_login(
            cast("Any", object()), "account-1", transport="tokens", evidence=evidence
        ),
        InvalidCredentials,
    )
    original_session_result = session.result
    session.result = VerificationUnavailable()
    assert isinstance(
        await services(session_auth=session, refresh_tokens=None).verified_login(
            cast("Any", object()), "account-1", transport="session", evidence=evidence
        ),
        VerificationUnavailable,
    )
    session.result = original_session_result
    accounts.value = None
    assert isinstance(
        await services(session_auth=session, refresh_tokens=None).verified_login(
            cast("Any", object()), "account-1", transport="session", evidence=evidence
        ),
        InvalidCredentials,
    )
    accounts.value = OSError()
    assert isinstance(
        await services(session_auth=session, refresh_tokens=None).verified_login(
            cast("Any", object()), "account-1", transport="session", evidence=evidence
        ),
        VerificationUnavailable,
    )


def test_passkey_values_and_dependency_configuration_reject_invalid_shapes() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="challenge"):
        accounts_module.WebAuthnChallenge(
            challenge_digest=b"short",
            binding_digest=b"b" * 32,
            purpose="registration",
            account_id="account-1",
            rp_id="example.com",
            origins=("https://example.com",),
            user_verification=accounts_module.UserVerification.REQUIRED,
            algorithms=(-7,),
            expires_at=now,
        )
    with pytest.raises(ValueError, match="challenge"):
        accounts_module.WebAuthnChallenge(
            challenge_digest=b"c" * 32,
            binding_digest=b"b" * 32,
            purpose="registration",
            account_id=None,
            rp_id="example.com",
            origins=("https://example.com",),
            user_verification=accounts_module.UserVerification.REQUIRED,
            algorithms=(-7,),
            expires_at=now,
        )
    with pytest.raises(ValueError, match="challenge"):
        accounts_module.WebAuthnChallenge(
            challenge_digest=b"c" * 32,
            binding_digest=b"b" * 32,
            purpose="authentication",
            account_id="   ",
            rp_id="example.com",
            origins=("https://example.com",),
            user_verification=accounts_module.UserVerification.REQUIRED,
            algorithms=(-7,),
            expires_at=now,
        )
    discoverable_challenge = accounts_module.WebAuthnChallenge(
        challenge_digest=b"c" * 32,
        binding_digest=b"b" * 32,
        purpose="authentication",
        account_id=None,
        rp_id="example.com",
        origins=("https://example.com",),
        user_verification=accounts_module.UserVerification.REQUIRED,
        algorithms=(-7,),
        expires_at=now,
    )
    assert discoverable_challenge.account_id is None
    with pytest.raises(ValueError, match="Passkey credential"):
        replace(stored_passkey(), backup_state=True)
    localhost = accounts_module.PasskeyService(
        credentials=testing_module.InMemoryCredentialStore(),
        store=MemoryStore(),
        verifier=WebAuthnVerifier(),
        rp_id="localhost",
        rp_name="Example",
        origins=("http://localhost:8000",),
        allow_insecure_localhost=True,
    )
    assert localhost.allow_insecure_localhost is True


@pytest.mark.parametrize(
    ("replacement", "match"),
    [
        ({"credentials": object()}, "CredentialStore"),
        ({"store": object()}, "Litestar Store"),
        ({"verifier": object()}, "verifier"),
        ({"worker_limiter": object()}, "limiter"),
        ({"worker_timeout": 0}, "configuration"),
        ({"discoverable_authentication": 1}, "configuration"),
        ({"attestation_trust": object()}, "attestation"),
        ({"origins": ("https://user@example.com",)}, "HTTPS"),
        ({"origins": ("https://example.com/path",)}, "HTTPS"),
        ({"origins": ("https://example.com:bad",)}, "HTTPS"),
    ],
    ids=[
        "credentials",
        "store",
        "verifier",
        "worker-limiter",
        "worker-timeout",
        "discoverable-flag",
        "attestation-trust",
        "origin-userinfo",
        "origin-path",
        "origin-bad-port",
    ],
)
def test_passkey_service_rejects_invalid_configuration_shapes(replacement: dict[str, object], match: str) -> None:
    config: dict[str, object] = {
        "credentials": testing_module.InMemoryCredentialStore(),
        "store": MemoryStore(),
        "verifier": WebAuthnVerifier(),
        "rp_id": "example.com",
        "rp_name": "Example",
        "origins": ("https://example.com",),
        **replacement,
    }

    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.PasskeyService(**config)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("stored_be", "stored_bs", "new_be", "new_bs", "expected_type"),
    [
        (False, False, False, False, AuthenticationEvidence),
        (True, False, True, True, AuthenticationEvidence),
        (True, True, True, False, AuthenticationEvidence),
        (True, False, False, False, InvalidCredentials),
        (False, False, False, True, InvalidCredentials),
    ],
)
async def test_passkey_backup_eligibility_is_immutable_and_state_may_transition(
    stored_be: bool,  # noqa: FBT001
    stored_bs: bool,  # noqa: FBT001
    new_be: bool,  # noqa: FBT001
    new_bs: bool,  # noqa: FBT001
    expected_type: type[object],
) -> None:
    credentials = testing_module.InMemoryCredentialStore()
    await _seed_passkey(credentials, stored_passkey(backup_eligible=stored_be, backup_state=stored_bs))
    verifier = WebAuthnVerifier(backup_eligible=new_be, backup_state=new_bs)
    service = _build_passkey_service(credentials=credentials, verifier=verifier)
    binding = b"session-binding"
    assert isinstance(await service.begin_authentication("account-1", binding=binding), accounts_module.WebAuthnOptions)

    outcome = await service.verify_authentication("account-1", binding=binding, response='{"id":"credential"}')

    assert isinstance(outcome, expected_type)


async def test_fake_clock_requires_timezone_aware_datetime() -> None:
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="timezone-aware"):
        testing_module.FakeClock(now.replace(tzinfo=None))


async def test_pywebauthn_verifier_requires_passkeys_extra_while_custom_verifier_runs_without_webauthn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "webauthn", None)
    monkeypatch.setitem(sys.modules, "webauthn.helpers", None)
    monkeypatch.setitem(sys.modules, "webauthn.helpers.structs", None)

    expected = r"pip install litestar-security\[passkeys\]"
    with pytest.raises(ImportError, match=expected) as first_error:
        passkeys_module.PyWebAuthnVerifier()
    assert type(first_error.value).__name__ == "MissingDependencyError"
    with pytest.raises(ImportError, match=expected) as second_error:
        passkeys_module.PasskeyService(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            rp_id="example.com",
            rp_name="Example",
            origins=("https://example.com",),
        )
    assert type(second_error.value).__name__ == "MissingDependencyError"

    service = _build_passkey_service()
    options = await service.begin_registration("account-1", user_name="person@example.com", binding=b"binding")
    assert isinstance(options, accounts_module.WebAuthnOptions)
