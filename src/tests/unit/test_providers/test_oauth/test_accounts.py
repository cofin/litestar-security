import asyncio
import json
import logging
from base64 import urlsafe_b64decode
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import cast

import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._crypto import ProtectedSecret, SecretKeyRing
from litestar_security.accounts import CredentialStore, RevokeLoginMethodStatus
from litestar_security.accounts._records import CredentialKind, CredentialState, SecurityEvent
from litestar_security.providers import HTTPOutcome, HTTPTransport
from litestar_security.providers import oauth as oauth_module
from litestar_security.providers.oauth import (
    AccountLinkError,
    InvalidProviderGrantError,
    LinkedProviderAccount,
    OAuthAccountError,
    OAuthAccountService,
    OAuthLinkProof,
    OAuthOperation,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderGrant,
    ProviderIdentity,
    ProviderTokenReference,
    ProviderTokenSet,
    SecretStr,
    UnlinkOutcome,
    UnlinkStatus,
    decode_provider_tokens,
    encode_provider_tokens,
)
from litestar_security.providers.oauth._accounts import OAuthLinkHook
from litestar_security.testing import (
    FakeOAuthHTTPTransport,
    FakeOAuthProvider,
    InMemoryAccountStore,
    InMemoryCredentialStore,
)

NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)
MASTER_SECRET_V1 = b"m" * 32
MASTER_SECRET_V2 = b"n" * 32
TEST_ACCESS_VALUE = "test-token-placeholder-access"
TEST_REFRESH_VALUE = "test-token-placeholder-refresh"


def _make_keyring(*, active_version: str = "v1", retained: dict[str, bytes] | None = None) -> SecretKeyRing:
    secret = MASTER_SECRET_V1 if active_version == "v1" else MASTER_SECRET_V2
    return SecretKeyRing.from_secret(secret, version=active_version, retained=retained)


def _decode_envelope(envelope: object) -> ProtectedSecret:
    assert isinstance(envelope, dict)
    mapping = cast("dict[str, object]", envelope)
    encoded = mapping["ciphertext"]
    key_version = mapping["key_version"]
    assert isinstance(encoded, str)
    assert isinstance(key_version, str)
    padded = f"{encoded}{'=' * (-len(encoded) % 4)}"
    return ProtectedSecret(ciphertext=urlsafe_b64decode(padded.encode("ascii")), key_version=key_version)


def _make_service(
    *,
    accounts: InMemoryAccountStore | None = None,
    credentials: InMemoryCredentialStore | None = None,
    keyring: SecretKeyRing | None = None,
    provision_unknown: bool = False,
    on_oauth_link: OAuthLinkHook | None = None,
) -> tuple[OAuthAccountService, InMemoryAccountStore, InMemoryCredentialStore, SecretKeyRing]:
    resolved_accounts = InMemoryAccountStore() if accounts is None else accounts
    resolved_credentials = InMemoryCredentialStore() if credentials is None else credentials
    resolved_keyring = _make_keyring() if keyring is None else keyring
    service = OAuthAccountService(
        resolved_accounts,
        resolved_credentials,
        protector=resolved_keyring.aead("oauth-tokens"),
        provision_unknown=provision_unknown,
        on_oauth_link=on_oauth_link,
    )
    return service, resolved_accounts, resolved_credentials, resolved_keyring


def _seed_other_credential(
    kind: CredentialKind, account_id: str = "account-1", credential_id: str = "other-cred-1"
) -> tuple[CredentialState, SecurityEvent]:
    record = CredentialState(
        credential_id=credential_id,
        account_id=account_id,
        kind=kind,
        data={"marker": "present"},
        version=0,
        created_at=NOW,
    )
    event = SecurityEvent(
        event_id="evt-seed", occurred_at=NOW, operation="seed", outcome="created", account_id=account_id, mechanism=kind
    )
    return record, event


class _SyncCallableHook:
    def __call__(self, account_id: str, linked: LinkedProviderAccount) -> None:
        del account_id, linked


def _sync_hook(account_id: str, linked: LinkedProviderAccount) -> None:
    del account_id, linked


class _AsyncCallableHook:
    def __init__(self) -> None:
        self.calls: list[tuple[str, LinkedProviderAccount]] = []

    async def __call__(self, account_id: str, linked: LinkedProviderAccount) -> None:
        self.calls.append((account_id, linked))


def identity(
    *,
    provider: str = "example",
    subject: str = "subject",
    email: str | None = "user@example.com",
    email_verified: bool = True,
) -> ProviderIdentity:
    return ProviderIdentity(
        provider=provider,
        issuer="https://issuer.example",
        subject=subject,
        display_name="User",
        email=email,
        email_verified=email_verified,
        raw_claims={"sub": subject},
    )


def grant(*scopes: str) -> ProviderGrant:
    return ProviderGrant(scopes=frozenset(scopes or {"profile"}), expires_at=NOW + timedelta(hours=1))


def tokens(
    *, access: str = "access", refresh: str | None = "refresh", expires_at: datetime | None = NOW + timedelta(hours=1)
) -> ProviderTokenSet:
    return ProviderTokenSet(
        access_token=SecretStr(access),
        token_type="Bearer",  # noqa: S106
        scopes=frozenset({"profile"}),
        expires_at=expires_at,
        refresh_token=SecretStr(refresh) if refresh is not None else None,
    )


def proof(purpose: str, **overrides: object) -> OAuthLinkProof:
    values: dict[str, object] = {
        "account_id": "account-1",
        "purpose": purpose,
        "security_epoch": 2,
        "transaction_account_id": "account-1",
        "transaction_security_epoch": 2,
        "consumed": True,
    }
    values.update(overrides)
    return OAuthLinkProof(**values)  # type: ignore[arg-type]


def transaction() -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=b"s" * 32,
        binding_digest=b"b" * 32,
        operation=OAuthOperation.LOGIN,
        provider="example",
        expected_issuer="https://issuer.example",
        redirect_uri="https://app.example/callback",
        return_to="/",
        requested_scopes=frozenset({"profile"}),
        pkce_verifier=SecretStr("v" * 43),
        nonce=None,
        expires_at=NOW + timedelta(minutes=10),
    )


def test_oauth_account_lifecycle_public_contracts_import() -> None:
    assert CredentialStore.__name__ == "CredentialStore"
    assert OAuthAccountService.__name__ == "OAuthAccountService"
    assert OAuthLinkHook is not None
    assert OAuthLinkProof.__name__ == "OAuthLinkProof"
    assert LinkedProviderAccount.__name__ == "LinkedProviderAccount"
    assert UnlinkOutcome.__name__ == "UnlinkOutcome"
    assert ProviderTokenReference.__name__ == "ProviderTokenReference"
    assert InMemoryCredentialStore.__name__ == "InMemoryCredentialStore"
    assert not hasattr(OAuthAccountService, "missing_scopes")
    with pytest.raises(AttributeError, match="has no attribute"):
        getattr(oauth_module, "missing")  # noqa: B009


@pytest.mark.parametrize(
    "factory",
    [
        lambda: LinkedProviderAccount("", "account", "provider", "issuer", "subject", grant(), NOW),
        lambda: UnlinkOutcome(UnlinkStatus.UNLINKED),
        lambda: ProviderTokenReference("", 0, frozenset(), NOW),
    ],
)
def test_oauth_account_value_objects_reject_invalid_direct_construction(factory: Callable[[], object]) -> None:
    with pytest.raises(ValueError, match="invalid"):
        factory()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"accounts": object(), "credentials": InMemoryCredentialStore()},
        {"accounts": InMemoryAccountStore(), "credentials": object()},
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "protector": object()},
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "provision_unknown": 1},
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "on_oauth_link": _sync_hook},
        {
            "accounts": InMemoryAccountStore(),
            "credentials": InMemoryCredentialStore(),
            "on_oauth_link": _SyncCallableHook(),
        },
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "on_oauth_link": object()},
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "identifiers": "bad"},
        {"accounts": InMemoryAccountStore(), "credentials": InMemoryCredentialStore(), "event_ids": "bad"},
    ],
)
def test_account_service_rejects_invalid_ports(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="account service configuration"):
        OAuthAccountService(**kwargs)  # type: ignore[arg-type]


async def test_account_service_accepts_async_callable_object_hook() -> None:
    hook = _AsyncCallableHook()
    service, _accounts, _credentials, _keyring = _make_service(on_oauth_link=hook)
    linked = await service.link(proof("oauth-link"), identity(), grant(), tokens(), retain_tokens=False, now=NOW)
    assert hook.calls == [("account-1", linked)]


async def test_exact_lookup_cross_account_link_and_atomic_final_unlink() -> None:
    store = InMemoryCredentialStore()
    event = SecurityEvent(event_id="evt-oauth", occurred_at=NOW, operation="oauth.link", outcome="created")
    lookup_key = "oauth:example\x00https://issuer.example\x00subject"
    record = CredentialState(
        credential_id="oauth-1",
        account_id="account-1",
        kind="oauth",
        lookup_key=lookup_key,
        data={"provider": "example", "issuer": "https://issuer.example", "subject": "subject", "scopes": ["profile"]},
        version=0,
        created_at=NOW,
    )
    assert await store.create(record, event=event)
    assert await store.get_by_lookup("oauth", lookup_key) == record
    assert not await store.create(replace(record, credential_id="oauth-2", account_id="account-2"), event=event)
    updated = replace(record, data={**record.data, "scopes": ["email"]})
    assert await store.create(updated, event=event, replace_existing=True)
    stored = await store.get("account-1", "oauth", "oauth-1")
    assert stored is not None
    assert stored.data["scopes"] == ["email"]
    assert (
        await store.remove("account-2", "oauth", "oauth-1", require_remaining=True, event=event)
    ).status is RevokeLoginMethodStatus.NOT_FOUND
    assert (
        await store.remove("account-1", "oauth", "oauth-1", require_remaining=True, event=event)
    ).status is RevokeLoginMethodStatus.FINAL_METHOD
    assert await store.get_by_lookup("oauth", lookup_key) == stored

    other_record, other_event = _seed_other_credential("password", account_id="account-1")
    assert await store.create(other_record, event=other_event)
    assert (
        await store.remove("account-1", "oauth", "oauth-1", require_remaining=True, event=event)
    ).status is RevokeLoginMethodStatus.REVOKED
    assert await store.get_by_lookup("oauth", lookup_key) is None


async def test_simultaneous_oauth_unlink_has_one_atomic_winner() -> None:
    store = InMemoryCredentialStore()
    event = SecurityEvent(event_id="evt-oauth", occurred_at=NOW, operation="oauth.link", outcome="created")
    other_record, other_event = _seed_other_credential("password", account_id="account-1")
    assert await store.create(other_record, event=other_event)
    record = CredentialState(
        credential_id="oauth-1",
        account_id="account-1",
        kind="oauth",
        lookup_key="oauth:example\x00https://issuer.example\x00subject",
        data={"provider": "example", "issuer": "https://issuer.example", "subject": "subject", "scopes": ["profile"]},
        version=0,
        created_at=NOW,
    )
    assert await store.create(record, event=event)

    results = await asyncio.gather(
        store.remove("account-1", "oauth", "oauth-1", require_remaining=True, event=event),
        store.remove("account-1", "oauth", "oauth-1", require_remaining=True, event=event),
    )

    assert {result.status for result in results} == {RevokeLoginMethodStatus.REVOKED, RevokeLoginMethodStatus.NOT_FOUND}


async def test_credential_store_rejects_duplicate_primary_and_lookup_keys() -> None:
    store = InMemoryCredentialStore()
    event = SecurityEvent(event_id="evt-oauth", occurred_at=NOW, operation="oauth.link", outcome="created")
    first = CredentialState(
        credential_id="oauth-1",
        account_id="account-1",
        kind="oauth",
        lookup_key="oauth:example\x00https://issuer.example\x00one",
        data={"provider": "example"},
        version=0,
        created_at=NOW,
    )
    assert await store.create(first, event=event)
    assert not await store.create(first, event=event)
    assert not await store.create(replace(first, credential_id="oauth-2", account_id="account-2"), event=event)


async def test_unknown_login_requires_explicit_provision_and_updates_existing() -> None:
    denied, accounts, credentials, _keyring = _make_service(provision_unknown=False)
    with pytest.raises(OAuthAccountError):
        await denied.login(identity(), grant(), tokens(), now=NOW)
    assert await accounts.find_for_login("user@example.com") is None

    no_vault = OAuthAccountService(accounts, credentials, provision_unknown=True)
    with pytest.raises(OAuthAccountError) as vault_error:
        await no_vault.login(identity(), grant(), tokens(), retain_tokens=True, now=NOW)
    assert vault_error.value.code == "oauth_vault_unavailable"
    assert await accounts.find_for_login("user@example.com") is None

    service, _, _, _ = _make_service(accounts=accounts, credentials=credentials, provision_unknown=True)
    created = await service.login(
        identity(),
        grant("profile"),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )
    assert created.provisioned is True
    assert await accounts.find_for_login("user@example.com") is not None

    returning = await service.login(
        identity(),
        grant("profile", "email"),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=False,
        now=NOW + timedelta(minutes=1),
    )
    assert returning.provisioned is False
    assert returning.linked.provider_account_id == created.linked.provider_account_id
    assert returning.linked.grant.scopes == frozenset({"profile", "email"})
    assert await service.get_tokens(created.linked.provider_account_id, now=NOW) is None


@pytest.mark.parametrize(
    ("oauth_email", "existing_identifier", "expected_identifier"),
    [
        (None, None, "oauth:example:subject-synth"),
        ("existing@example.com", "existing@example.com", "oauth:example:subject-synth"),
        ("Fresh@Example.COM ", None, "fresh@example.com"),
    ],
    ids=["missing-email", "duplicate-email", "normalized-email"],
)
async def test_login_provisions_synthetic_identifier_when_email_missing_or_duplicate(
    oauth_email: str | None, existing_identifier: str | None, expected_identifier: str
) -> None:
    service, accounts, _credentials, _keyring = _make_service(provision_unknown=True)
    if existing_identifier is not None:
        accounts.seed_account(account_id="local-existing", normalized_identifier=existing_identifier)

    outcome = await service.login(identity(subject="subject-synth", email=oauth_email), grant(), tokens(), now=NOW)
    assert outcome.provisioned is True
    stored_account = await accounts.get_by_id(outcome.linked.account_id)
    assert stored_account is not None
    assert stored_account.normalized_identifier == expected_identifier
    if existing_identifier is not None:
        assert outcome.linked.account_id != "local-existing"


async def test_concurrent_unknown_login_raises_account_link_error_for_loser() -> None:
    service, _accounts, credentials, _keyring = _make_service(provision_unknown=True)

    results = await asyncio.gather(
        service.login(identity(), grant(), tokens(), now=NOW),
        service.login(identity(), grant(), tokens(), now=NOW),
        return_exceptions=True,
    )

    successes = [item for item in results if not isinstance(item, BaseException)]
    failures = [item for item in results if isinstance(item, BaseException)]
    assert len(successes) == 1
    assert successes[0].provisioned is True
    assert len(failures) == 1
    assert isinstance(failures[0], AccountLinkError)
    records = await credentials.list_for_account(successes[0].linked.account_id, kind="oauth")
    assert len(records) == 1


async def test_link_cross_account_duplicate_and_hook_lifecycle(caplog: pytest.LogCaptureFixture) -> None:
    observed: list[tuple[str, str, CredentialState | None]] = []
    credentials = InMemoryCredentialStore()

    async def recording_hook(account_id: str, linked: LinkedProviderAccount) -> None:
        persisted = await credentials.get_by_id("oauth", linked.provider_account_id)
        observed.append((account_id, linked.provider_account_id, persisted))

    service, _accounts, _, keyring = _make_service(credentials=credentials, on_oauth_link=recording_hook)
    linked = await service.link(
        proof("oauth-link", account_id="account-1", transaction_account_id="account-1"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )
    assert len(observed) == 1
    assert observed[0][0] == "account-1"
    assert observed[0][1] == linked.provider_account_id
    assert observed[0][2] is not None
    serialized = json.dumps(dict(observed[0][2].data))
    assert TEST_ACCESS_VALUE not in serialized
    assert TEST_REFRESH_VALUE not in serialized

    token_entry = observed[0][2].data["tokens"]
    assert isinstance(token_entry, dict)
    token_map = cast("dict[str, object]", token_entry)
    protected = _decode_envelope(token_map["envelope"])
    aad = f"oauth-tokens-v1\0{linked.provider_account_id}\0example\0https://issuer.example\0{protected.key_version}".encode()
    decrypted = await keyring.aead("oauth-tokens").unprotect(protected, associated_data=aad)
    assert decode_provider_tokens(decrypted).access_token.get_secret_value() == TEST_ACCESS_VALUE

    with pytest.raises(AccountLinkError):
        await service.link(
            proof("oauth-link", account_id="account-2", transaction_account_id="account-2"),
            identity(),
            grant(),
            tokens(),
            now=NOW,
        )

    with pytest.raises(AccountLinkError):
        await service.link(
            proof("oauth-link", account_id="account-1", transaction_account_id="account-1"),
            identity(subject="second-subject"),
            grant(),
            tokens(),
            now=NOW,
        )

    async def failing_hook(account_id: str, linked_account: LinkedProviderAccount) -> None:
        del account_id, linked_account
        msg = f"boom-{TEST_ACCESS_VALUE}"
        raise RuntimeError(msg)

    failing_service, _, _, _ = _make_service(credentials=credentials, keyring=keyring, on_oauth_link=failing_hook)
    with caplog.at_level(logging.ERROR):
        relinked = await failing_service.link(
            proof("oauth-link", account_id="account-1", transaction_account_id="account-1"),
            identity(),
            grant("email"),
            tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
            retain_tokens=True,
            now=NOW + timedelta(minutes=1),
        )
    assert relinked.grant.scopes == frozenset({"email"})
    assert await failing_service.resolve_provider_account("account-1", "example") == relinked
    assert TEST_ACCESS_VALUE not in caplog.text
    assert "boom-" not in caplog.text


@pytest.mark.parametrize(
    "other_kind", [None, "password", "passkey"], ids=["sole-oauth", "with-password", "with-passkey"]
)
async def test_unlink_enforces_cross_kind_final_method_protection(other_kind: CredentialKind | None) -> None:
    service, _accounts, credentials, _keyring = _make_service()
    linked = await service.link(proof("oauth-link"), identity(), grant(), tokens(), retain_tokens=False, now=NOW)
    if other_kind is not None:
        record, event = _seed_other_credential(other_kind, account_id="account-1")
        assert await credentials.create(record, event=event)

    assert (
        await service.unlink(proof("oauth-unlink"), "other-provider", linked.provider_account_id, now=NOW)
    ).status is UnlinkStatus.NOT_FOUND
    assert (
        await service.unlink(
            proof("oauth-unlink", account_id="account-2", transaction_account_id="account-2"),
            "example",
            linked.provider_account_id,
            now=NOW,
        )
    ).status is UnlinkStatus.NOT_FOUND

    outcome = await service.unlink(proof("oauth-unlink"), "example", linked.provider_account_id, now=NOW)
    if other_kind is None:
        assert outcome == UnlinkOutcome(UnlinkStatus.FINAL_METHOD)
        assert await service.resolve_provider_account("account-1", "example") == linked
    else:
        assert outcome == UnlinkOutcome(UnlinkStatus.UNLINKED, linked.provider_account_id)
        assert await service.resolve_provider_account("account-1", "example") is None


async def test_simultaneous_service_unlink_has_one_atomic_winner() -> None:
    service, _accounts, credentials, _keyring = _make_service()
    linked = await service.link(proof("oauth-link"), identity(), grant(), tokens(), retain_tokens=False, now=NOW)
    record, event = _seed_other_credential("password", account_id="account-1")
    assert await credentials.create(record, event=event)

    results = await asyncio.gather(
        service.unlink(proof("oauth-unlink"), "example", linked.provider_account_id, now=NOW),
        service.unlink(proof("oauth-unlink"), "example", linked.provider_account_id, now=NOW),
    )
    assert {result.status for result in results} == {UnlinkStatus.UNLINKED, UnlinkStatus.NOT_FOUND}


async def test_resolve_provider_account_rejects_invalid_or_ambiguous_records() -> None:
    service, _accounts, credentials, _keyring = _make_service()
    assert await service.resolve_provider_account("account-1", "example") is None

    with pytest.raises(OAuthAccountError):
        await service.resolve_provider_account("", "example")

    for index in ("1", "2"):
        record = CredentialState(
            credential_id=f"oauth-{index}",
            account_id="account-1",
            kind="oauth",
            data={
                "provider": "example",
                "issuer": "https://issuer.example",
                "subject": f"sub-{index}",
                "scopes": ["profile"],
                "grant_expires_at": None,
            },
            version=0,
            created_at=NOW,
            lookup_key=f"oauth:example\x00https://issuer.example\x00sub-{index}",
        )
        event = SecurityEvent(event_id=f"evt-{index}", occurred_at=NOW, operation="seed", outcome="created")
        assert await credentials.create(record, event=event)

    with pytest.raises(OAuthAccountError):
        await service.resolve_provider_account("account-1", "example")


async def test_aggregate_link_scope_upgrade_and_unlink_apply_token_policy() -> None:
    service, _accounts, _credentials, _keyring = _make_service()
    linked = await service.link(
        proof("oauth-link"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )
    assert await service.get_tokens(linked.provider_account_id, now=NOW) is not None

    upgraded = await service.apply_scope_upgrade(
        proof("oauth-scope-upgrade"),
        linked.provider_account_id,
        identity(),
        grant("email"),
        tokens(access="test-token-placeholder-upgraded", expires_at=None),
        required_scopes=frozenset({"email"}),
        retain_tokens=True,
        now=NOW,
    )
    stored = await service.get_tokens(linked.provider_account_id, now=NOW)
    assert upgraded.grant.scopes == frozenset({"email"})
    assert stored is not None
    assert stored.tokens.access_token.get_secret_value() == "test-token-placeholder-upgraded"
    assert stored.tokens.expires_at is None
    assert stored.reference.expires_at is None

    discarded = await service.login(identity(), grant(), tokens(), retain_tokens=False, now=NOW)
    assert discarded.linked.provider_account_id == upgraded.provider_account_id
    assert await service.get_tokens(linked.provider_account_id, now=NOW) is None


async def test_get_tokens_supports_keyring_rotation_and_rejects_tampered_envelope() -> None:
    service_v1, accounts, credentials, _ = _make_service(keyring=_make_keyring(active_version="v1"))
    linked = await service_v1.link(
        proof("oauth-link"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )

    rotated_ring = _make_keyring(active_version="v2", retained={"v1": MASTER_SECRET_V1})
    service_v2, _, _, _ = _make_service(accounts=accounts, credentials=credentials, keyring=rotated_ring)
    loaded = await service_v2.get_tokens(linked.provider_account_id, now=NOW)
    assert loaded is not None
    assert loaded.tokens.access_token.get_secret_value() == TEST_ACCESS_VALUE

    await service_v2.refresh(linked.provider_account_id, RefreshProvider(), now=NOW)
    rec = await credentials.get_by_id("oauth", linked.provider_account_id)
    assert rec is not None
    token_entry = rec.data["tokens"]
    assert isinstance(token_entry, dict)
    token_map = cast("dict[str, object]", token_entry)
    envelope = token_map["envelope"]
    assert isinstance(envelope, dict)
    envelope_map = cast("dict[str, object]", envelope)
    assert envelope_map["key_version"] == "v2"

    tampered_data = dict(rec.data)
    tampered_entry = dict(token_map)
    tampered_envelope = dict(envelope_map)
    tampered_envelope["key_version"] = "v1"
    tampered_entry["envelope"] = tampered_envelope
    tampered_data["tokens"] = tampered_entry
    assert await credentials.compare_and_update(
        rec.account_id,
        "oauth",
        rec.credential_id,
        expected_version=rec.version,
        updated=replace(rec, data=tampered_data, version=rec.version + 1),
    )
    with pytest.raises(OAuthAccountError) as captured:
        await service_v2.get_tokens(linked.provider_account_id, now=NOW)
    assert captured.value.code == "oauth_vault_unavailable"


@pytest.mark.parametrize(
    "invalid_proof",
    [
        proof("oauth-link", consumed=False),
        proof("oauth-link", transaction_account_id="other"),
        proof("oauth-link", transaction_security_epoch=1),
        proof("oauth-unlink"),
    ],
)
async def test_link_rejects_stale_or_wrong_step_up(invalid_proof: OAuthLinkProof) -> None:
    service, _accounts, _credentials, _keyring = _make_service()

    with pytest.raises(OAuthAccountError):
        await service.link(invalid_proof, identity(), grant(), tokens(), now=NOW)


@pytest.mark.parametrize("expires_at", [NOW + timedelta(hours=1), None], ids=["expiring", "non-expiring"])
def test_provider_token_codec_round_trips(expires_at: datetime | None) -> None:
    original = replace(tokens(expires_at=expires_at), id_token=SecretStr("id"))

    decoded = decode_provider_tokens(encode_provider_tokens(original))

    assert decoded.access_token.get_secret_value() == "access"
    assert decoded.refresh_token is not None
    assert decoded.refresh_token.get_secret_value() == "refresh"
    assert decoded.id_token is not None
    assert decoded.id_token.get_secret_value() == "id"
    assert (decoded.token_type, decoded.scopes, decoded.expires_at) == (
        original.token_type,
        original.scopes,
        expires_at,
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"[]",
        b'{"access_token":"a","token_type":"Bearer","scopes":["profile"]}',
        b'{"access_token":"a","token_type":"Bearer","scopes":"profile","expires_at":null}',
        b'{"access_token":"a","access_token":"b","token_type":"Bearer","scopes":[],"expires_at":null}',
        b'{"access_token":"a","token_type":"Bearer","scopes":[],"expires_at":"2026-07-28T00:00:00"}',
        b"[" * 100_000,
    ],
    ids=["empty", "not-object", "missing-expiry-key", "scope-type", "duplicate-key", "naive-expiry", "deep-nesting"],
)
def test_provider_token_codec_rejects_malformed_payloads(payload: bytes) -> None:
    with pytest.raises(ValueError, match="payload"):
        decode_provider_tokens(payload)


class RefreshProvider:
    name = "example"

    def __init__(self, *, invalid: bool = False, revoke_failures: frozenset[str] = frozenset()) -> None:
        self.calls = 0
        self.invalid = invalid
        self.revocations: list[str | None] = []
        self.revoke_failures = revoke_failures

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        del start
        return "https://issuer.example/authorize"

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        del code, transaction, now
        return tokens()

    async def resolve_identity(
        self, tokens: ProviderTokenSet, *, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderIdentity:
        del tokens, transaction, now
        return identity()

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        del refresh_token, current_scopes, now
        self.calls += 1
        await asyncio.sleep(0)
        if self.invalid:
            raise InvalidProviderGrantError
        return tokens(access=f"rotated-{self.calls}")

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        del token
        self.revocations.append(token_type_hint)
        if token_type_hint in self.revoke_failures:
            raise RuntimeError


async def test_refresh_is_single_flight_and_invalid_grant_deletes_vault() -> None:
    service, _accounts, _credentials, _keyring = _make_service()
    linked = await service.link(
        proof("oauth-link"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )
    provider = RefreshProvider()

    first, second = await asyncio.gather(
        service.refresh(linked.provider_account_id, provider, now=NOW),
        service.refresh(linked.provider_account_id, provider, now=NOW),
    )

    assert first.access_token.get_secret_value() == "rotated-1"
    assert second.access_token.get_secret_value() == "rotated-1"
    assert provider.calls == 1
    assert not service._refresh_locks  # noqa: SLF001

    invalid = RefreshProvider(invalid=True)
    with pytest.raises(OAuthAccountError) as captured:
        await service.refresh(linked.provider_account_id, invalid, now=NOW)
    assert captured.value.code == "oauth_reauthorization_required"
    assert await service.get_tokens(linked.provider_account_id, now=NOW) is None


async def test_refresh_without_retention_or_refresh_token_and_revoke_cleanup() -> None:
    provider = RefreshProvider()
    without_vault = OAuthAccountService(InMemoryAccountStore(), InMemoryCredentialStore())
    with pytest.raises(OAuthAccountError) as captured:
        await without_vault.refresh("provider-account", provider, now=NOW)
    assert captured.value.code == "oauth_reauthorization_required"
    await without_vault.revoke("provider-account", provider, now=NOW)

    service, _accounts, _credentials, _keyring = _make_service()
    linked = await service.link(
        proof("oauth-link"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=None),
        retain_tokens=True,
        now=NOW,
    )
    with pytest.raises(OAuthAccountError) as captured:
        await service.refresh(linked.provider_account_id, provider, now=NOW)
    assert captured.value.code == "oauth_reauthorization_required"
    await service.revoke(linked.provider_account_id, provider, now=NOW)
    assert provider.revocations == ["access_token"]

    await service.apply_scope_upgrade(
        proof("oauth-scope-upgrade"),
        linked.provider_account_id,
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        required_scopes=frozenset(),
        retain_tokens=True,
        now=NOW,
    )
    await service.revoke(linked.provider_account_id, provider, now=NOW)
    assert provider.revocations == ["access_token", "refresh_token", "access_token"]
    assert await service.get_tokens(linked.provider_account_id, now=NOW) is None
    await service.revoke(linked.provider_account_id, provider, now=NOW)


async def test_revoke_attempts_every_token_and_stages_encrypted_retry_before_local_delete() -> None:
    service, _accounts, credentials, keyring = _make_service()
    linked = await service.link(
        proof("oauth-link"),
        identity(),
        grant(),
        tokens(access=TEST_ACCESS_VALUE, refresh=TEST_REFRESH_VALUE),
        retain_tokens=True,
        now=NOW,
    )
    provider = RefreshProvider(revoke_failures=frozenset({"refresh_token", "access_token"}))

    with pytest.raises(OAuthAccountError) as captured:
        await service.revoke(linked.provider_account_id, provider, now=NOW)

    assert captured.value.code == "oauth_revocation_pending"
    assert provider.revocations == ["refresh_token", "access_token"]
    assert await service.get_tokens(linked.provider_account_id, now=NOW) is None

    rec = await credentials.get_by_id("oauth", linked.provider_account_id)
    assert rec is not None
    serialized = json.dumps(dict(rec.data))
    assert TEST_ACCESS_VALUE not in serialized
    assert TEST_REFRESH_VALUE not in serialized
    retry = rec.data["revocation_retry"]
    assert isinstance(retry, dict)
    retry_map = cast("dict[str, object]", retry)
    assert retry_map["failed_token_types"] == ["access_token", "refresh_token"]
    assert retry_map["occurred_at"] == NOW.isoformat()
    protected = _decode_envelope(retry_map["envelope"])
    aad = f"oauth-revocation-retry-v1\0{linked.provider_account_id}\0{protected.key_version}".encode()
    recovered = decode_provider_tokens(await keyring.aead("oauth-tokens").unprotect(protected, associated_data=aad))
    assert recovered.access_token.get_secret_value() == TEST_ACCESS_VALUE
    assert recovered.refresh_token is not None
    assert recovered.refresh_token.get_secret_value() == TEST_REFRESH_VALUE


async def test_public_oauth_conformance_fakes_record_calls_and_http() -> None:
    fake = FakeOAuthProvider(name="example", tokens=tokens(), identity=identity())
    tx = transaction()
    start = OAuthTransactionStart(
        state=SecretStr("state"),
        browser_binding=SecretStr("binding"),
        pkce_challenge="challenge",
        nonce=None,
        transaction=tx,
    )

    assert "state=state" in fake.build_authorization_url(start)
    assert await fake.exchange_code(code=SecretStr("code"), transaction=tx, now=NOW) == tokens()
    assert await fake.resolve_identity(tokens(), transaction=tx, now=NOW) == identity()
    assert await fake.refresh(SecretStr("refresh"), now=NOW) == tokens()
    await fake.revoke(SecretStr("access"), token_type_hint=None)
    assert fake.calls == ["authorize", "exchange", "identity", "refresh", "revoke"]

    transport = FakeOAuthHTTPTransport([HTTPOutcome(status_code=200, body=b"ok")])
    assert isinstance(transport, HTTPTransport)
    assert transport.closed is False
    outcome = await transport.send(
        "POST",
        "https://provider.example/user",
        headers={"Authorization": "Bearer access", "Content-Type": "application/x-www-form-urlencoded"},
        data={"grant_type": "authorization_code", "code": "secret"},
        maximum_bytes=1024,
    )
    assert outcome.body == b"ok"
    assert transport.requests[0].method == "POST"
    assert transport.requests[0].url == "https://provider.example/user"
    assert "authorization" not in transport.requests[0].header_names
    assert "content-type" in transport.requests[0].header_names
    assert transport.requests[0].form_fields == frozenset({"grant_type", "code"})
    assert "access" not in repr(transport.requests[0])
    assert "secret" not in repr(transport.requests[0])

    with pytest.raises(AssertionError, match="responses exhausted"):
        await transport.send("GET", "https://provider.example/user", headers={}, maximum_bytes=1024)
    await transport.aclose()
    assert transport.closed is True
