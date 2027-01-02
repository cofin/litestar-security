"""Unit coverage for pre-authentication MFA challenges."""

import hmac
from collections.abc import Callable
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
from typing import Any, cast

import pyotp
import pytest
from anyio import create_task_group
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
import litestar_security.accounts._mfa as mfa_module
import litestar_security.accounts._mfa_login as mfa_login_module
import litestar_security.accounts._rate_limits as rate_limits_module
import litestar_security.testing as testing_module
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.accounts._internal import encode_random
from litestar_security.accounts._mfa_login import MFARequired
from litestar_security.accounts._operations import LOGIN_MFA
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from tests.fixtures.accounts import MFAProtector

_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_MFA_ENCODED_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _build_mfa(
    *,
    credentials: testing_module.InMemoryCredentialStore | None = None,
    store: MemoryStore | None = None,
    protector: MFAProtector | None = None,
    clock: Callable[[], datetime] | None = None,
    secret_generator: Callable[[], str] | None = None,
    identifiers: Callable[[], str] | None = None,
) -> accounts_module.MFAService:
    resolved_clock = (lambda: _NOW) if clock is None else clock
    identifier_values = iter(("enrollment-1", "method-1"))
    return accounts_module.MFAService(
        credentials=testing_module.InMemoryCredentialStore() if credentials is None else credentials,
        store=MemoryStore() if store is None else store,
        secret_protector=MFAProtector() if protector is None else protector,
        clock=resolved_clock,
        secret_generator=(lambda: _MFA_ENCODED_SEED) if secret_generator is None else secret_generator,
        identifiers=identifier_values.__next__ if identifiers is None else identifiers,
    )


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


class _FailingCredentialStore(testing_module.InMemoryCredentialStore):
    def __init__(self, *, fail_list: bool = False) -> None:
        super().__init__()
        self.fail_list = fail_list
        self.list_calls: list[tuple[str, str | None]] = []

    async def list_for_account(
        self, account_id: str, *, kind: accounts_module.CredentialKind | None = None
    ) -> tuple[accounts_module.CredentialState, ...]:
        self.list_calls.append((account_id, kind))
        if self.fail_list:
            raise OSError
        return await super().list_for_account(account_id, kind=kind)


class _MFALoginVerificationDouble(mfa_module.MFAService):
    def __init__(self, *, fail: bool = False) -> None:
        super().__init__(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            secret_protector=MFAProtector(),
            clock=lambda: _NOW,
        )
        self.calls: list[tuple[str, str, str | None, str]] = []
        self.fail = fail

    async def verify_totp(
        self, account_id: str, method_id: str, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        self.calls.append(("totp", account_id, method_id, code))
        if self.fail:
            raise OSError
        return AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=_NOW, methods=frozenset({"totp"}))

    async def consume_recovery_code(
        self, account_id: str, code: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        self.calls.append(("recovery-code", account_id, None, code))
        if self.fail:
            raise OSError
        return AuthenticationEvidence(
            mechanism="recovery-code", slot="mfa", authenticated_at=_NOW, methods=frozenset({"recovery-code"})
        )


class _ScriptedTOTPDouble(mfa_module.MFAService):
    def __init__(self, *, accepted_code: str, now: datetime) -> None:
        super().__init__(
            credentials=testing_module.InMemoryCredentialStore(),
            store=MemoryStore(),
            secret_protector=MFAProtector(),
            clock=lambda: now,
        )
        self.accepted_code = accepted_code
        self.now = now
        self.codes: list[str] = []

    async def verify_totp(
        self, _account_id: str, _method_id: str, code: str
    ) -> AuthenticationEvidence | InvalidCredentials:
        self.codes.append(code)
        if code != self.accepted_code:
            return InvalidCredentials()
        return AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=self.now)


def test_mfa_login_outcome_is_secret_safe_and_rate_limited() -> None:
    outcome = MFARequired(
        challenge="reveal-once-challenge",
        account_id="account-1",
        expires_at=_NOW + timedelta(minutes=5),
        methods=frozenset({"totp", "recovery-code"}),
    )
    assert outcome.code == "mfa_required"
    assert outcome.account_id == "account-1"
    assert "reveal-once-challenge" not in repr(outcome)
    with pytest.raises(FrozenInstanceError):
        outcome.challenge = "replacement"  # type: ignore[misc]
    assert rate_limits_module.DEFAULT_RATE_LIMIT_POLICIES[LOGIN_MFA] == rate_limits_module.RateLimitPolicy(
        limit=10, window=timedelta(minutes=5)
    )


@pytest.mark.parametrize(
    ("lifetime", "valid"),
    [
        (timedelta(microseconds=1), True),
        (timedelta(minutes=10), True),
        (timedelta(), False),
        (timedelta(minutes=10, microseconds=1), False),
    ],
)
def test_mfa_login_challenge_enforces_exact_positive_ten_minute_lifetime(lifetime: timedelta, *, valid: bool) -> None:
    values = {
        "challenge_digest": b"d" * 32,
        "account_id": "account-1",
        "security_epoch": 0,
        "client_key": "client",
        "issued_at": _NOW,
        "expires_at": _NOW + lifetime,
    }
    if valid:
        assert accounts_module.MFALoginChallenge(**values).expires_at == _NOW + lifetime
    else:
        with pytest.raises(ValueError, match="lifetime bindings"):
            accounts_module.MFALoginChallenge(**values)


async def test_mfa_login_issue_derives_a_domain_separated_digest_and_consumes_once() -> None:
    secrets = accounts_module.LocalAuthSecrets.session(purpose_token_pepper=b"p" * 32)
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store,
        mfa=_build_mfa(),
        pepper=secrets.mfa_login_pepper,
        clock=lambda: _NOW,
        entropy=lambda size: b"x" * size,
    )
    issued = await service.issue(
        accounts_module.LocalAccountState(
            account_id="account-1",
            normalized_identifier="person@example.com",
            display_name="Person",
            active=True,
            verified=True,
            security_epoch=0,
            user={"id": "account-1"},
        ),
        client_key="127.0.0.1",
    )
    assert isinstance(issued, MFARequired)
    expected_digest = hmac.digest(secrets.mfa_login_pepper, issued.challenge.encode("ascii"), "sha256")
    assert await resolve_security_store(store, clock=lambda: _NOW).get("mfa_login", expected_digest.hex()) is not None
    assert isinstance(
        await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key="127.0.0.1"),
        accounts_module.MFALoginChallenge,
    )
    assert (
        await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key="127.0.0.1")
        == InvalidCredentials()
    )


async def test_mfa_login_concurrent_consume_allows_one_winner() -> None:
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store, mfa=_build_mfa(), pepper=b"p" * 32, clock=lambda: _NOW, entropy=lambda size: b"z" * size
    )
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    issued = await service.issue(account, client_key="client")
    assert isinstance(issued, MFARequired)
    outcomes: list[object] = []

    async def consume() -> None:
        outcomes.append(
            await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key="client")
        )

    async with create_task_group() as task_group:
        task_group.start_soon(consume)
        task_group.start_soon(consume)

    assert sum(isinstance(outcome, accounts_module.MFALoginChallenge) for outcome in outcomes) == 1
    assert sum(outcome == InvalidCredentials() for outcome in outcomes) == 1


async def test_mfa_login_store_burns_expired_and_missing_challenges() -> None:
    current = [_NOW]
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store,
        mfa=_build_mfa(clock=lambda: current[0]),
        pepper=b"p" * 32,
        clock=lambda: current[0],
        entropy=lambda size: b"e" * size,
    )
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    issued = await service.issue(account, client_key=None)
    assert isinstance(issued, MFARequired)
    current[0] = _NOW + timedelta(minutes=6)
    assert (
        await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key=None)
        == InvalidCredentials()
    )
    assert (
        await service.consume("missing-challenge", account_id="account-1", security_epoch=0, client_key=None)
        == InvalidCredentials()
    )
    expected_digest = hmac.digest(b"p" * 32, issued.challenge.encode("ascii"), "sha256")
    assert await resolve_security_store(store, clock=lambda: _NOW).get("mfa_login", expected_digest.hex()) is None


@pytest.mark.parametrize(
    ("method", "method_id", "expected_call"),
    [
        ("totp", "method-1", ("totp", "account-1", "method-1", "123456")),
        ("recovery-code", None, ("recovery-code", "account-1", None, "123456")),
    ],
)
async def test_mfa_login_verifies_only_the_selected_factor(
    method: str, method_id: str | None, expected_call: tuple[str, str, str | None, str]
) -> None:
    mfa = _MFALoginVerificationDouble()
    service = mfa_login_module.MFALoginService(store=MemoryStore(), mfa=mfa, pepper=b"p" * 32)
    record = accounts_module.MFALoginChallenge(
        challenge_digest=b"d" * 32,
        account_id="account-1",
        security_epoch=0,
        client_key=None,
        issued_at=_NOW,
        expires_at=_NOW + timedelta(minutes=5),
    )
    assert isinstance(
        await service.verify(record, method=method, method_id=method_id, code="123456"), AuthenticationEvidence
    )
    assert mfa.calls == [expected_call]
    assert await service.verify(record, method="unknown", method_id=None, code="123456") == InvalidCredentials()
    assert await service.verify(record, method="totp", method_id=None, code="123456") == InvalidCredentials()
    assert mfa.calls == [expected_call]
    unavailable = replace(service, mfa=_MFALoginVerificationDouble(fail=True))
    assert (
        await unavailable.verify(record, method=method, method_id=method_id, code="123456") == VerificationUnavailable()
    )


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"store": object()}, "store"),
        ({"mfa": object()}, "MFA capability"),
        ({"pepper": b"short"}, "pepper"),
        ({"methods": frozenset()}, "methods"),
        ({"ttl": timedelta()}, "lifetime"),
        ({"clock": object()}, "callable"),
        ({"credentials": object()}, "credentials"),
    ],
)
def test_mfa_login_service_rejects_incomplete_or_unbounded_dependencies(kwargs: dict[str, object], match: str) -> None:
    values: dict[str, object] = {"store": MemoryStore(), "mfa": _build_mfa(), "pepper": b"p" * 32}
    values.update(kwargs)
    with pytest.raises(ImproperlyConfiguredException, match=match):
        mfa_login_module.MFALoginService(**values)  # type: ignore[arg-type]


async def test_mfa_login_service_fail_closes_invalid_inputs_and_collaborators() -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    service = mfa_login_module.MFALoginService(
        store=MemoryStore(), mfa=_build_mfa(), pepper=b"p" * 32, clock=lambda: _NOW, entropy=lambda _size: b"short"
    )
    assert await service.issue(account, client_key="client") == VerificationUnavailable()
    assert await service.issue(replace(account, account_id="\ud800"), client_key="client") == VerificationUnavailable()
    failing = replace(service, store=_FailingStore(fail_put=True, fail_pop=True), entropy=lambda size: b"x" * size)
    assert await failing.issue(account, client_key=None) == VerificationUnavailable()
    assert (
        await failing.consume("challenge", account_id="account-1", security_epoch=0, client_key=None)
        == VerificationUnavailable()
    )
    rejecting = replace(service, store=_FailingStore(reject_put=True), entropy=lambda size: b"x" * size)
    assert await rejecting.issue(account, client_key=None) == VerificationUnavailable()
    corrupt_store = MemoryStore()
    corrupt_security_store = resolve_security_store(corrupt_store, clock=lambda: _NOW)
    corrupt_digest = hmac.new(b"p" * 32, b"challenge", sha256).digest().hex()
    for bad_payload in (b"{bad-json", b'{"account_id":1}'):
        await corrupt_security_store.put(
            "mfa_login", corrupt_digest, bad_payload, ttl=timedelta(minutes=5), overwrite=True
        )
        corrupt_service = replace(service, store=corrupt_store, entropy=lambda size: b"x" * size)
        assert (
            await corrupt_service.consume("challenge", account_id="account-1", security_epoch=0, client_key=None)
            == VerificationUnavailable()
        )


async def test_local_auth_mfa_completion_gates_issuance_and_reuses_one_client_key() -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=2,
    )
    challenge = accounts_module.MFALoginChallenge(
        challenge_digest=b"d" * 32,
        account_id=account.account_id,
        security_epoch=account.security_epoch,
        client_key="client",
        issued_at=_NOW,
        expires_at=_NOW + timedelta(minutes=5),
    )
    calls: list[str] = []

    async def get_by_id(_account_id: str) -> object:
        calls.append("account")
        return account

    async def check(*_args: object, **_kwargs: object) -> None:
        calls.append("limit")

    async def consume(*_args: object, **_kwargs: object) -> object:
        calls.append("consume")
        return challenge

    async def verify(*_args: object, **_kwargs: object) -> object:
        calls.append("verify")
        return AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=_NOW, methods=frozenset({"totp"}))

    async def establish(
        _request: object, _account: object, *, evidence: AuthenticationEvidence, **_kwargs: object
    ) -> accounts_module.SessionAuthentication:
        calls.append("establish")
        assert evidence.methods == frozenset({"password", "totp"})
        assert evidence.amr == ("pwd", "otp")
        return accounts_module.SessionAuthentication(
            session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
            binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
            account_id=account.account_id,
            security_epoch=account.security_epoch,
            authenticated_at=_NOW,
            expires_at=_NOW + timedelta(hours=1),
        )

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=get_by_id)),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        session_auth=cast("Any", SimpleNamespace(establish=establish)),
        rate_limits=cast("Any", SimpleNamespace(check=check)),
        mfa_login=cast("Any", SimpleNamespace(consume=consume, verify=verify)),
        client_key=lambda _request: "client",
    )

    outcome = await service.complete_mfa_login(
        cast("Any", object()),
        "challenge",
        account_id=account.account_id,
        method="totp",
        method_id="method-1",
        code="123456",
        transport="session",
    )

    assert isinstance(outcome, accounts_module.LocalAccount)
    assert calls == ["limit", "account", "consume", "verify", "account", "establish"]

    unavailable = replace(service, rate_limits=None)
    assert isinstance(
        await unavailable.complete_mfa_login(
            cast("Any", object()),
            "challenge",
            account_id=account.account_id,
            method="totp",
            method_id="method-1",
            code="123456",
            transport="session",
        ),
        VerificationUnavailable,
    )


@pytest.mark.parametrize("failure", ["limit", "account", "consume", "verify"])
async def test_local_auth_mfa_completion_fail_closes_collaborator_failures(failure: str) -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    challenge = accounts_module.MFALoginChallenge(
        challenge_digest=b"d" * 32,
        account_id=account.account_id,
        security_epoch=account.security_epoch,
        client_key="client",
        issued_at=_NOW,
        expires_at=_NOW + timedelta(minutes=5),
    )

    async def boundary(name: str, result: object = None) -> object:
        if failure == name:
            raise OSError
        return result

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=lambda _account_id: boundary("account", account))),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        rate_limits=cast("Any", SimpleNamespace(check=lambda *_args, **_kwargs: boundary("limit"))),
        mfa_login=cast(
            "Any",
            SimpleNamespace(
                consume=lambda *_args, **_kwargs: boundary("consume", challenge),
                verify=lambda *_args, **_kwargs: boundary("verify", InvalidCredentials()),
            ),
        ),
        client_key=lambda _request: "client",
    )

    assert isinstance(
        await service.complete_mfa_login(
            cast("Any", object()),
            "challenge",
            account_id=account.account_id,
            method="totp",
            method_id="method-1",
            code="123456",
        ),
        VerificationUnavailable,
    )


def test_local_mfa_wire_representations_redact_challenge_and_factor_proof() -> None:
    required = accounts_module.LocalMFAChallenge(
        challenge="challenge-secret",
        account_id="account-1",
        expires_at=_NOW,
        methods=("totp",),
        totp_method_ids=("totp-1",),
    )
    completion = accounts_module.LocalMFACompletion(
        challenge="challenge-secret", account_id="account-1", method="totp", code="factor-secret"
    )
    assert "challenge-secret" not in repr(required)
    assert "totp_method_ids=('totp-1',)" in repr(required)
    assert "challenge-secret" not in repr(completion)
    assert "factor-secret" not in repr(completion)


@pytest.mark.parametrize("changed", ["account", "epoch", "client_key", "expired"])
async def test_mfa_login_burns_challenge_on_binding_mismatch_or_expiry(changed: str) -> None:
    current = [_NOW]
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store,
        mfa=_build_mfa(clock=lambda: current[0]),
        pepper=b"p" * 32,
        clock=lambda: current[0],
        entropy=lambda size: b"x" * size,
    )
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=2,
    )
    issued = await service.issue(account, client_key="client")
    assert isinstance(issued, MFARequired)
    if changed == "expired":
        current[0] = _NOW + timedelta(minutes=6)
    assert (
        await service.consume(
            issued.challenge,
            account_id="account-2" if changed == "account" else "account-1",
            security_epoch=3 if changed == "epoch" else 2,
            client_key="other-client" if changed == "client_key" else "client",
        )
        == InvalidCredentials()
    )
    current[0] = _NOW
    assert (
        await service.consume(issued.challenge, account_id="account-1", security_epoch=2, client_key="client")
        == InvalidCredentials()
    )


async def test_mfa_login_rejects_malformed_challenges_and_burns_client_key_mismatches() -> None:
    """Malformed input does not reach the store, while a binding mismatch burns it."""
    now = _NOW
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store, mfa=_build_mfa(), pepper=b"p" * 32, clock=lambda: now, entropy=lambda size: b"x" * size
    )
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    assert (
        await service.consume("not-ascii-\u00e9", account_id="account-1", security_epoch=0, client_key="client")
        == InvalidCredentials()
    )
    issued = await service.issue(account, client_key="client")
    assert isinstance(issued, MFARequired)
    assert (
        await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key="other-client")
        == InvalidCredentials()
    )
    assert (
        await service.consume(issued.challenge, account_id="account-1", security_epoch=0, client_key="client")
        == InvalidCredentials()
    )
    unicode_issued = await service.issue(account, client_key="client")
    assert isinstance(unicode_issued, MFARequired)
    assert (
        await service.consume(
            unicode_issued.challenge, account_id="account-1", security_epoch=0, client_key="bad-\ud800"
        )
        == InvalidCredentials()
    )
    assert (
        await service.consume(unicode_issued.challenge, account_id="account-1", security_epoch=0, client_key="client")
        == InvalidCredentials()
    )


@pytest.mark.parametrize(
    ("limited", "account", "expected"),
    [
        (accounts_module.RateLimited(retry_after=3), object(), accounts_module.RateLimited(retry_after=3)),
        (None, None, InvalidCredentials()),
        (
            None,
            accounts_module.LocalAccountState(
                account_id="account-1",
                normalized_identifier="person@example.com",
                display_name="Person",
                active=False,
                verified=True,
                security_epoch=0,
            ),
            InvalidCredentials(),
        ),
    ],
)
async def test_local_auth_mfa_completion_stops_before_challenge_for_limited_or_inactive_accounts(
    limited: object, account: object, expected: object
) -> None:
    async def get_by_id(_account_id: str) -> object:
        return account

    async def check(*_args: object, **_kwargs: object) -> object:
        return limited

    async def consume(*_args: object, **_kwargs: object) -> object:
        pytest.fail("a rate limit or invalid account must not consume the challenge")

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=get_by_id)),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        rate_limits=cast("Any", SimpleNamespace(check=check)),
        mfa_login=cast("Any", SimpleNamespace(consume=consume)),
    )
    assert (
        await service.complete_mfa_login(
            cast("Any", object()),
            "challenge",
            account_id="account-1",
            method="totp",
            method_id="method-1",
            code="123456",
        )
        == expected
    )


async def test_mfa_login_helper_boundaries_fail_closed_without_secret_processing() -> None:
    service = mfa_login_module.MFALoginService(store=MemoryStore(), mfa=_build_mfa(), pepper=b"p" * 32)
    assert (
        await service.issue(cast("Any", SimpleNamespace(account_id="\ud800", security_epoch=0)), client_key=None)
        == VerificationUnavailable()
    )
    assert (
        await service.issue(cast("Any", SimpleNamespace(account_id="account-1", security_epoch=0)), client_key="\ud800")
        == VerificationUnavailable()
    )
    assert mfa_login_module.MFALoginService._strict_ascii_context("\ud800") is False  # noqa: SLF001
    assert mfa_login_module.MFALoginService._valid_methods({"totp"}) is False  # noqa: SLF001
    assert mfa_login_module.MFALoginService._client_keys_match(None, "client") is False  # noqa: SLF001
    assert mfa_login_module.MFALoginService._client_keys_match("client", 1) is False  # noqa: SLF001
    assert mfa_login_module.MFALoginService._client_keys_match("\ud800", "\ud800") is False  # noqa: SLF001

    record = accounts_module.MFALoginChallenge(b"d" * 32, "account-1", 0, None, _NOW, _NOW + timedelta(minutes=5))
    object.__setattr__(service, "methods", frozenset({"unimplemented"}))
    assert await service.verify(record, method="unimplemented", method_id=None, code="123456") == InvalidCredentials()


async def test_local_auth_mfa_completion_rejects_an_epoch_advance_before_issuance() -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=2,
    )
    challenge = accounts_module.MFALoginChallenge(
        b"d" * 32, account.account_id, 2, None, _NOW, _NOW + timedelta(minutes=5)
    )
    reads = 0
    issued = False

    async def get_by_id(_account_id: str) -> object:
        nonlocal reads
        reads += 1
        return account if reads == 1 else replace(account, security_epoch=3)

    async def check(*_args: object, **_kwargs: object) -> None:
        pass

    async def consume(*_args: object, **_kwargs: object) -> object:
        return challenge

    async def verify(*_args: object, **_kwargs: object) -> object:
        return AuthenticationEvidence(mechanism="totp", slot="mfa", authenticated_at=_NOW)

    async def establish(*_args: object, **_kwargs: object) -> object:
        nonlocal issued
        issued = True
        return object()

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=get_by_id)),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        session_auth=cast("Any", SimpleNamespace(establish=establish)),
        rate_limits=cast("Any", SimpleNamespace(check=check)),
        mfa_login=cast("Any", SimpleNamespace(consume=consume, verify=verify)),
    )
    outcome = await service.complete_mfa_login(
        cast("Any", object()),
        "challenge",
        account_id=account.account_id,
        method="totp",
        code="123456",
        transport="session",
    )
    assert isinstance(outcome, InvalidCredentials)
    assert not issued


async def test_local_auth_mfa_completion_burns_a_wrong_factor_before_a_retry() -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    factors = _ScriptedTOTPDouble(accepted_code="correct", now=_NOW)
    mfa_login = mfa_login_module.MFALoginService(
        store=MemoryStore(), mfa=factors, pepper=b"p" * 32, clock=lambda: _NOW, entropy=lambda _size: b"x" * 32
    )

    async def get_by_id(_account_id: str) -> object:
        return account

    async def check(*_args: object, **_kwargs: object) -> None:
        pass

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=get_by_id)),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        rate_limits=cast("Any", SimpleNamespace(check=check)),
        mfa_login=mfa_login,
        client_key=lambda _request: "client",
    )
    issued = await mfa_login.issue(account, client_key="client")
    assert isinstance(issued, MFARequired)
    for code in ("wrong", "correct"):
        assert isinstance(
            await service.complete_mfa_login(
                cast("Any", object()),
                issued.challenge,
                account_id=account.account_id,
                method="totp",
                method_id="method-1",
                code=code,
            ),
            InvalidCredentials,
        )
    assert factors.codes == ["wrong"]


class _StrSubclass(str):
    __slots__ = ()


def _seed_event() -> accounts_module.SecurityEvent:
    return accounts_module.SecurityEvent(event_id="ev-seed", occurred_at=_NOW, operation="seed", outcome="created")


async def test_mfa_login_issue_populates_sorted_totp_method_ids_and_fails_closed_before_put() -> None:
    account = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Person",
        active=True,
        verified=True,
        security_epoch=0,
    )
    credentials = _FailingCredentialStore()
    for cred_id, kind in (("password-1", "password"), ("totp-b", "totp"), ("passkey-1", "passkey"), ("totp-a", "totp")):
        assert await credentials.create(
            accounts_module.CredentialState(
                credential_id=cred_id,
                account_id="account-1",
                kind=cast("accounts_module.CredentialKind", kind),
                data={},
                created_at=_NOW,
            ),
            event=_seed_event(),
        )
    store = MemoryStore()
    service = mfa_login_module.MFALoginService(
        store=store,
        mfa=_build_mfa(credentials=credentials),
        pepper=b"p" * 32,
        clock=lambda: _NOW,
        entropy=lambda size: b"x" * size,
    )
    issued = await service.issue(account, client_key="127.0.0.1")
    assert isinstance(issued, MFARequired)
    assert issued.totp_method_ids == ("totp-a", "totp-b")
    assert credentials.list_calls == [("account-1", "totp")]

    recovery_only = replace(service, methods=frozenset({"recovery-code"}), entropy=lambda size: b"w" * size)
    recovery_issued = await recovery_only.issue(account, client_key="127.0.0.1")
    assert isinstance(recovery_issued, MFARequired)
    assert recovery_issued.totp_method_ids == ()
    assert credentials.list_calls == [("account-1", "totp")]

    failing_store = MemoryStore()
    failing_credentials = _FailingCredentialStore(fail_list=True)
    failing_service = mfa_login_module.MFALoginService(
        store=failing_store,
        mfa=_build_mfa(),
        pepper=b"p" * 32,
        clock=lambda: _NOW,
        entropy=lambda size: b"y" * size,
        credentials=failing_credentials,
    )
    assert await failing_service.issue(account, client_key="127.0.0.1") == VerificationUnavailable()
    expected_digest = hmac.digest(b"p" * 32, encode_random(b"y" * 32).encode("ascii"), "sha256")
    assert (
        await resolve_security_store(failing_store, clock=lambda: _NOW).get("mfa_login", expected_digest.hex()) is None
    )


async def test_mfa_login_verify_totp_without_method_id_resolves_enrolled_factors() -> None:
    seed_a = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    seed_b = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"
    seeds = iter((seed_a, seed_b))
    identifiers = iter(("enroll-a", "totp-a", "enroll-b", "totp-b"))
    current_time = [_NOW]
    credentials = _FailingCredentialStore()
    protector = MFAProtector()
    mfa = _build_mfa(
        credentials=credentials,
        protector=protector,
        clock=lambda: current_time[0],
        secret_generator=lambda: next(seeds),
        identifiers=lambda: next(identifiers),
    )
    grant_a = await mfa.begin_totp_enrollment("account-1", label="alice@example.com")
    assert isinstance(grant_a, accounts_module.TOTPProvisioningGrant)
    activated_a = await mfa.activate_totp("account-1", grant_a.enrollment_id, pyotp.TOTP(seed_a).at(current_time[0]))
    assert isinstance(activated_a, accounts_module.TOTPMethod)

    grant_b = await mfa.begin_totp_enrollment("account-1", label="alice@example.com")
    assert isinstance(grant_b, accounts_module.TOTPProvisioningGrant)
    activated_b = await mfa.activate_totp("account-1", grant_b.enrollment_id, pyotp.TOTP(seed_b).at(current_time[0]))
    assert isinstance(activated_b, accounts_module.TOTPMethod)

    assert await credentials.create(
        accounts_module.CredentialState(
            credential_id="password-1", account_id="account-1", kind="password", data={}, created_at=_NOW
        ),
        event=_seed_event(),
    )
    service = mfa_login_module.MFALoginService(
        store=MemoryStore(), mfa=mfa, pepper=b"p" * 32, clock=lambda: current_time[0]
    )
    record = accounts_module.MFALoginChallenge(
        challenge_digest=b"d" * 32,
        account_id="account-1",
        security_epoch=0,
        client_key=None,
        issued_at=_NOW,
        expires_at=_NOW + timedelta(minutes=5),
    )

    current_time[0] = _NOW + timedelta(seconds=60)
    code_a = pyotp.TOTP(seed_a).at(current_time[0])
    code_b = pyotp.TOTP(seed_b).at(current_time[0])

    evidence_b = await service.verify(record, method="totp", method_id=None, code=code_b)
    assert isinstance(evidence_b, AuthenticationEvidence)
    assert await service.verify(record, method="totp", method_id=None, code=code_b) == InvalidCredentials()

    evidence_a = await service.verify(record, method="totp", method_id=None, code=code_a)
    assert isinstance(evidence_a, AuthenticationEvidence)

    assert await service.verify(record, method="totp", method_id=None, code="000000") == InvalidCredentials()
    assert await service.verify(record, method="totp", method_id=cast("Any", 123), code=code_a) == InvalidCredentials()
    assert (
        await service.verify(record, method="totp", method_id=_StrSubclass("totp-a"), code=code_a)
        == InvalidCredentials()
    )

    current_time[0] = _NOW + timedelta(seconds=120)
    next_code_a = pyotp.TOTP(seed_a).at(current_time[0])
    next_code_b = pyotp.TOTP(seed_b).at(current_time[0])
    assert await service.verify(record, method="totp", method_id="totp-a", code=next_code_b) == InvalidCredentials()
    assert isinstance(
        await service.verify(record, method="totp", method_id="totp-a", code=next_code_a), AuthenticationEvidence
    )

    del protector.plaintexts[activated_a.protected_secret.ciphertext]
    assert await service.verify(record, method="totp", method_id=None, code="000000") == VerificationUnavailable()
    assert isinstance(
        await service.verify(record, method="totp", method_id=None, code=next_code_b), AuthenticationEvidence
    )

    credentials.fail_list = True
    assert await service.verify(record, method="totp", method_id=None, code=next_code_b) == VerificationUnavailable()

    empty_mfa = _build_mfa()
    empty_service = mfa_login_module.MFALoginService(
        store=MemoryStore(), mfa=empty_mfa, pepper=b"p" * 32, clock=lambda: current_time[0]
    )
    assert await empty_service.verify(record, method="totp", method_id=None, code=next_code_b) == InvalidCredentials()


async def test_mfa_service_verify_any_totp_handles_defaults_and_store_failures() -> None:
    mfa_without_methods = _build_mfa()
    assert await mfa_without_methods.verify_any_totp("account-1", "123456") == InvalidCredentials()
    assert (
        await mfa_without_methods.verify_any_totp("account-1", "123456", method_ids=(cast("Any", 42),))
        == InvalidCredentials()
    )

    failing_credentials = _FailingCredentialStore(fail_list=True)
    mfa_failing_methods = _build_mfa(credentials=failing_credentials)
    assert await mfa_failing_methods.verify_any_totp("account-1", "123456") == VerificationUnavailable()

    credentials = _FailingCredentialStore()
    assert await credentials.create(
        accounts_module.CredentialState(
            credential_id="totp-a", account_id="account-1", kind="totp", data={}, created_at=_NOW
        ),
        event=_seed_event(),
    )
    mfa_corrupt_record = _build_mfa(credentials=credentials)
    assert await mfa_corrupt_record.verify_any_totp("account-1", "123456") == VerificationUnavailable()
