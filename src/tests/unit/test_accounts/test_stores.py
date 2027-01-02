"""Unit tests for durable account store protocols, callback checks, and PurposeTokenCodec."""

import hashlib
import hmac
import inspect
from datetime import datetime, timedelta, timezone

import pytest

import litestar_security.accounts._purpose_tokens as purpose_tokens_module
import litestar_security.accounts._records as records_module
import litestar_security.accounts._stores as stores_module
from litestar_security.accounts._records import TokenPurpose
from litestar_security.authentication import InvalidCredentials

_NOW = datetime(2026, 7, 27, tzinfo=timezone.utc)
_PEPPER = b"p" * 32

_ACCOUNT_STORE_METHODS = frozenset({
    "bump_epoch",
    "create_account",
    "current_epoch",
    "find_for_login",
    "get_by_id",
    "mark_verified",
})
_CREDENTIAL_STORE_METHODS = frozenset({
    "compare_and_update",
    "create",
    "get",
    "get_by_id",
    "get_by_lookup",
    "list_for_account",
    "remove",
})
_INVITATION_STORE_METHODS = frozenset({"consume", "release"})


def _structural_store(*method_names: str) -> object:
    def method(*_args: object, **_kwargs: object) -> None:
        return None

    return type("StructuralStore", (), dict.fromkeys(method_names, method))()


@pytest.mark.parametrize(
    ("protocol", "methods"),
    [
        (stores_module.AccountStore, _ACCOUNT_STORE_METHODS),
        (stores_module.CredentialStore, _CREDENTIAL_STORE_METHODS),
        (stores_module.InvitationStore, _INVITATION_STORE_METHODS),
    ],
    ids=["account-store", "credential-store", "invitation-store"],
)
def test_durable_store_protocols_are_runtime_structural(protocol: type[object], methods: frozenset[str]) -> None:
    implementation = _structural_store(*methods)

    assert isinstance(implementation, protocol)
    assert protocol not in type(implementation).__mro__
    for omitted in methods:
        incomplete = _structural_store(*(methods - {omitted}))
        assert not isinstance(incomplete, protocol), f"expected missing {omitted!r} to fail {protocol.__name__}"


def test_credential_store_signatures_expose_get_by_id_and_replace_additional() -> None:
    create_params = inspect.signature(stores_module.CredentialStore.create).parameters
    assert create_params["replace_existing"].default is False
    assert create_params["replace_existing"].kind is inspect.Parameter.KEYWORD_ONLY
    assert create_params["additional"].default == ()
    assert create_params["replace_additional"].default is False
    assert create_params["replace_additional"].kind is inspect.Parameter.KEYWORD_ONLY

    get_by_id_params = list(inspect.signature(stores_module.CredentialStore.get_by_id).parameters)
    assert get_by_id_params == ["self", "kind", "credential_id"]

    remove_params = inspect.signature(stores_module.CredentialStore.remove).parameters
    assert remove_params["require_remaining"].default is True
    assert remove_params["require_remaining"].kind is inspect.Parameter.KEYWORD_ONLY


async def test_account_store_structurally_satisfies_security_epoch_validator() -> None:
    class _FakeAccountStore:
        async def find_for_login(self, normalized_identifier: str) -> records_module.LocalAccountState[object] | None:
            del normalized_identifier
            return None

        async def get_by_id(self, account_id: str) -> records_module.LocalAccountState[object] | None:
            del account_id
            return None

        async def current_epoch(self, account_id: str) -> int | None:
            return 3 if account_id == "account-1" else None

        async def create_account(
            self,
            command: purpose_tokens_module.RegistrationCommand,
            *,
            verified: bool,
            now: datetime,
            event: records_module.SecurityEvent,
        ) -> records_module.RegistrationOutcome[object]:
            del command, verified, now, event
            return records_module.RegistrationOutcome(records_module.RegistrationStatus.DUPLICATE)

        async def mark_verified(
            self, account_id: str, *, now: datetime, event: records_module.SecurityEvent
        ) -> records_module.VerificationOutcome:
            del account_id, now, event
            return records_module.VerificationOutcome(records_module.VerificationStatus.INVALID)

        async def bump_epoch(
            self, account_id: str, *, expected_epoch: int, event: records_module.SecurityEvent
        ) -> records_module.PasswordChangeOutcome:
            del account_id, expected_epoch, event
            return records_module.PasswordChangeOutcome(records_module.PasswordChangeStatus.NOT_FOUND)

    store = _FakeAccountStore()
    assert isinstance(store, stores_module.AccountStore)

    validator = stores_module.SecurityEpochValidator(store)
    assert await validator.validate("account-1", 3) is None
    assert isinstance(await validator.validate("account-1", 2), InvalidCredentials)
    assert isinstance(await validator.validate("missing", 3), InvalidCredentials)


async def _async_callback(command: purpose_tokens_module.NotificationCommand) -> None:
    del command


def _sync_callback(command: purpose_tokens_module.NotificationCommand) -> None:
    del command


class _AsyncCallableObject:
    async def __call__(self, command: purpose_tokens_module.NotificationCommand) -> None:
        del command


class _SyncCallableObject:
    def __call__(self, command: purpose_tokens_module.NotificationCommand) -> None:
        del command


class _NonCallableWithAsyncAttr:
    def __init__(self) -> None:
        self.__call__ = _async_callback


def _sync_lambda_callback(command: object) -> None:
    del command


def _short_entropy(_length: int) -> bytes:
    return b"short"


def _non_bytes_entropy(_length: int) -> str:
    return "not-bytes"


def _failing_entropy(_length: int) -> bytes:
    msg = "entropy failed"
    raise OSError(msg)


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        (_async_callback, True),
        (_AsyncCallableObject(), True),
        (_sync_callback, False),
        (_SyncCallableObject(), False),
        (_sync_lambda_callback, False),
        (_NonCallableWithAsyncAttr(), False),
        (None, False),
        ("test-token-placeholder", False),
        (42, False),
    ],
    ids=[
        "async-def",
        "async-callable-object",
        "sync-def",
        "sync-callable-object",
        "sync-lambda",
        "non-callable-with-async-attr",
        "none",
        "string",
        "int",
    ],
)
def test_is_async_callback(candidate: object, *, expected: bool) -> None:
    assert stores_module.is_async_callback(candidate) is expected


@pytest.mark.parametrize("purpose", list(TokenPurpose), ids=[purpose.value for purpose in TokenPurpose])
def test_purpose_token_codec_round_trips_and_uses_domain_separated_digest(purpose: TokenPurpose) -> None:
    lookup = b"i" * 16
    secret = b"s" * 32
    entropy_values = iter((lookup, secret))
    codec = purpose_tokens_module.PurposeTokenCodec(pepper=_PEPPER, entropy=lambda _length: next(entropy_values))

    delivery = codec.issue(
        purpose,
        now=_NOW,
        lifetime=timedelta(hours=1),
        template=f"local.{purpose.value}",
        destination="user@example.com",
    )
    proof = codec.proof(delivery.notification.token, expected_purpose=purpose)

    assert proof == purpose_tokens_module.PurposeTokenProof(
        token_id=delivery.issue.token_id, digest=delivery.issue.digest, purpose=purpose
    )
    expected_domain = f"litestar-security:purpose-token:{purpose.value}:v1\x00".encode("ascii")
    expected_digest = hmac.digest(
        _PEPPER, expected_domain + delivery.issue.token_id.encode("ascii") + b"\x00" + secret, hashlib.sha256
    )
    assert delivery.issue.digest == expected_digest
    assert "0.14.0" in (purpose_tokens_module.PurposeTokenCodec.__doc__ or "")


@pytest.mark.parametrize("issued_purpose", list(TokenPurpose), ids=[p.value for p in TokenPurpose])
def test_purpose_token_codec_rejects_cross_purpose_tokens(issued_purpose: TokenPurpose) -> None:
    entropy_values = iter((b"a" * 16, b"b" * 32))
    codec = purpose_tokens_module.PurposeTokenCodec(pepper=_PEPPER, entropy=lambda _length: next(entropy_values))
    delivery = codec.issue(
        issued_purpose, now=_NOW, lifetime=timedelta(minutes=30), template="local.test", destination="user@example.com"
    )

    for candidate_purpose in TokenPurpose:
        result = codec.proof(delivery.notification.token, expected_purpose=candidate_purpose)
        if candidate_purpose is issued_purpose:
            assert result is not None
        else:
            assert result is None


@pytest.mark.parametrize(
    "token",
    [
        None,
        object(),
        "",
        "test-token-placeholder",
        "verification_missing-secret",
        "verification_a.b.c",
        "verification_!!!!!!!!!!!!!!!!!!!!!!.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "verification_AAAAAAAAAAAAAAAAAAAAA=.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "verification_" + "\ud800" * 22 + "." + "A" * 43,
        "unknown_AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ],
)
def test_purpose_token_codec_performs_single_constant_work_digest_on_malformed_tokens(
    token: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    codec = purpose_tokens_module.PurposeTokenCodec(pepper=_PEPPER)
    calls = 0
    original = hmac.digest

    def tracked(key: bytes, message: bytes, digest: str) -> bytes:
        nonlocal calls
        calls += 1
        return original(key, message, digest)

    monkeypatch.setattr(hmac, "digest", tracked)

    assert codec.proof(token, expected_purpose=TokenPurpose.VERIFICATION) is None
    assert calls == 1


@pytest.mark.parametrize(
    "entropy", [_short_entropy, _non_bytes_entropy, _failing_entropy], ids=["short-bytes", "non-bytes", "os-error"]
)
def test_purpose_token_codec_maps_entropy_failures_to_generation_error(entropy: object) -> None:
    codec = purpose_tokens_module.PurposeTokenCodec(pepper=_PEPPER, entropy=entropy)  # type: ignore[arg-type]

    with pytest.raises(purpose_tokens_module.PurposeTokenGenerationError):
        codec.issue(
            TokenPurpose.INVITATION,
            now=_NOW,
            lifetime=timedelta(days=1),
            template="local.invite",
            destination="user@example.com",
        )
