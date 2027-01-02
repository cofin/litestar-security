"""Unit tests for native session authentication, binding configuration, and session contracts."""

import hmac
from collections.abc import Callable  # noqa: TC003
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast

import pytest
from litestar.connection import ASGIConnection
from litestar.exceptions import ImproperlyConfiguredException
from litestar.types import Empty

import litestar_security.accounts as accounts_module
import litestar_security.accounts._sessions as sessions_module
from litestar_security.authentication import (
    Authenticated,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
)
from litestar_security.context import AuthenticationEvidence, NullSessionHandle, Principal, SecurityContext
from litestar_security.guards import requires_assurance
from tests.fixtures.accounts import (
    _copy_native_session,
    _native_session_connection,
    _NativeSessionStore,
    _queued_binding_token,
    _SessionEntropy,
)

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_ACCOUNT_NOW = datetime(2026, 7, 27, tzinfo=timezone.utc)


_SESSION_ID = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"
_BINDING_ID = "sb_aWlpaWlpaWlpaWlpaWlpaQ"


def test_native_session_legacy_v1_decode_does_not_synthesize_password_assurance() -> None:
    authentication = sessions_module._decode_session_authentication(  # noqa: SLF001
        {
            "version": 1,
            "session_id": "bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4",
            "binding_id": "sb_aWlpaWlpaWlpaWlpaWlpaQ",
            "account_id": "account-1",
            "security_epoch": 1,
            "authenticated_at": _JWT_NOW.isoformat(),
            "expires_at": (_JWT_NOW + timedelta(hours=1)).isoformat(),
        }
    )

    assert authentication is not None
    assert authentication.methods == frozenset()
    assert authentication.amr == ()
    assert authentication.traits == frozenset({"session"})
    evidence = AuthenticationEvidence(
        mechanism="session",
        slot="session",
        authenticated_at=authentication.authenticated_at,
        expires_at=authentication.expires_at,
        methods=authentication.methods,
        traits=authentication.traits,
        amr=authentication.amr,
    )
    decision = requires_assurance(methods={"password"}, clock=lambda: _JWT_NOW).decide(
        cast(
            "Any",
            SimpleNamespace(
                user=Principal(id=authentication.account_id),
                auth=SecurityContext(session=NullSessionHandle(), evidence=(evidence,)),
            ),
        )
    )
    assert not decision.granted
    assert decision.code == "missing_assurance"


def test_native_session_payload_preserves_independent_assurance_expiry() -> None:
    """Session serialization retains a step-up expiry shorter than the session lifetime."""
    assurance_expires_at = _JWT_NOW + timedelta(minutes=5)
    authentication = accounts_module.SessionAuthentication(
        session_id="bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4",
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        account_id="account-1",
        security_epoch=1,
        authenticated_at=_JWT_NOW,
        expires_at=_JWT_NOW + timedelta(hours=1),
        assurance_expires_at=assurance_expires_at,
        methods=frozenset({"totp"}),
    )

    payload = sessions_module.NativeSessionAuth._encode_authentication(authentication)  # noqa: SLF001
    restored = sessions_module._decode_session_authentication(payload)  # noqa: SLF001

    assert restored is not None
    assert restored.assurance_expires_at == assurance_expires_at


async def test_native_session_remains_authenticated_after_step_up_assurance_expires() -> None:
    """A short step-up expiry does not shorten the underlying native session."""
    store = _NativeSessionStore()
    current = [_JWT_NOW]
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: current[0],
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    evidence = AuthenticationEvidence(
        mechanism="totp",
        slot="mfa",
        authenticated_at=_JWT_NOW,
        expires_at=_JWT_NOW + timedelta(minutes=5),
        methods=frozenset({"totp"}),
    )
    established = await auth.establish(
        connection, cast("accounts_module.LocalAccountState[object]", store.account), evidence=evidence
    )
    assert isinstance(established, accounts_module.SessionAuthentication)
    token = _queued_binding_token(connection)
    current[0] += timedelta(minutes=6)
    authenticated_connection = _native_session_connection(session, binding_token=token)
    extraction = auth.extract(authenticated_connection)
    assert isinstance(extraction, PresentedCredential)

    outcome = await auth.authenticate(extraction.value, authenticated_connection)

    assert isinstance(outcome, Authenticated)
    authenticated_connection.scope["user"] = Principal(id="account-1")
    authenticated_connection.scope["auth"] = SecurityContext(session=NullSessionHandle(), evidence=(outcome.evidence,))
    decision = requires_assurance(methods={"totp"}, clock=lambda: current[0]).decide(authenticated_connection)
    assert decision.code == "missing_assurance"


async def test_native_session_establish_authenticate_touch_and_rebind_are_fixation_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _NativeSessionStore()
    current = [_JWT_NOW]
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32, preserve_session_keys=("cart",)),
        clock=lambda: current[0],
        entropy=_SessionEntropy(),
        event_ids=lambda: "event-1",
    )
    session: dict[str, object] = {"cart": "anonymous", "discard": "value"}
    connection = _native_session_connection(session)

    authentication = await auth.establish(
        connection,
        cast("accounts_module.LocalAccountState[object]", store.account),
        display_metadata={"device": "browser"},
    )

    assert isinstance(authentication, accounts_module.SessionAuthentication)
    assert session == {
        "cart": "anonymous",
        "_litestar_security": {
            "version": 3,
            "session_id": authentication.session_id,
            "binding_id": authentication.binding_id,
            "account_id": "account-1",
            "security_epoch": 1,
            "authenticated_at": _JWT_NOW.isoformat(),
            "expires_at": (_JWT_NOW + timedelta(days=14)).isoformat(),
            "assurance_expires_at": None,
            "methods": ["password"],
            "traits": ["session"],
            "amr": ["pwd"],
        },
    }

    with pytest.raises(ValueError, match="assurance"):
        replace(authentication, methods=cast("Any", {1}))
    token = _queued_binding_token(connection)
    assert token.startswith(f"{authentication.binding_id}.")
    assert token not in repr(store.commands)
    assert "binding_digest" not in repr(store.commands[0])

    comparisons: list[tuple[bytes | str, bytes | str]] = []

    def monitored_compare_digest(left: bytes | str, right: bytes | str) -> bool:
        comparisons.append((left, right))
        return hmac.compare_digest(left, right)

    monkeypatch.setattr(sessions_module, "compare_digest", monitored_compare_digest)
    authenticated_connection = _native_session_connection(session, binding_token=token)
    extraction = auth.extract(authenticated_connection)
    assert isinstance(extraction, PresentedCredential)
    outcome = await auth.authenticate(extraction.value, authenticated_connection)
    assert isinstance(outcome, Authenticated)
    assert outcome.evidence.mechanism == "session"
    assert outcome.evidence.traits == frozenset({"session"})
    assert comparisons == [
        (authentication.binding_id.encode(), store.records[authentication.session_id].binding_id.encode()),
        (extraction.value.binding.digest, store.records[authentication.session_id].binding_digest),
    ]
    principal = await auth.resolve(outcome.claims)
    assert (principal.id, principal.display_name, principal.user) == ("account-1", "User", store.account.user)
    assert store.touches == []

    current[0] += timedelta(minutes=5)
    assert isinstance(await auth.authenticate(extraction.value, authenticated_connection), Authenticated)
    assert store.touches == [(authentication.session_id, current[0])]

    old_session = _copy_native_session(session)
    old_token = token
    replacement = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(replacement, accounts_module.SessionAuthentication)
    assert replacement.session_id != authentication.session_id
    assert store.rebinds[0][0] == authentication.session_id
    replacement_token = _queued_binding_token(connection)
    assert replacement_token != old_token

    replay_connection = _native_session_connection(old_session, binding_token=old_token)
    replay = auth.extract(replay_connection)
    assert isinstance(replay, PresentedCredential)
    assert isinstance(await auth.authenticate(replay.value, replay_connection), InvalidCredentials)
    assert "_litestar_security" not in old_session
    replacement_connection = _native_session_connection(session, binding_token=replacement_token)
    replacement_extraction = auth.extract(replacement_connection)
    assert isinstance(replacement_extraction, PresentedCredential)
    assert isinstance(await auth.authenticate(replacement_extraction.value, replacement_connection), Authenticated)


async def test_native_session_binds_evidence_authentication_time_to_durable_record() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    establishing_connection = _native_session_connection(session)
    evidence_authenticated_at = _JWT_NOW - timedelta(minutes=5)
    established = await auth.establish(
        establishing_connection,
        cast("accounts_module.LocalAccountState[object]", store.account),
        evidence=AuthenticationEvidence(
            mechanism="local",
            slot="password",
            authenticated_at=evidence_authenticated_at,
            expires_at=_JWT_NOW + timedelta(hours=1),
            methods=frozenset({"password"}),
            traits=frozenset(),
            amr=("pwd",),
        ),
    )

    assert isinstance(established, accounts_module.SessionAuthentication)
    assert established.authenticated_at == evidence_authenticated_at
    assert store.records[established.session_id].created_at == _JWT_NOW
    token = _queued_binding_token(establishing_connection)
    connection = _native_session_connection(session, binding_token=token)
    extraction = auth.extract(connection)
    assert isinstance(extraction, PresentedCredential)
    assert isinstance(await auth.authenticate(extraction.value, connection), Authenticated)

    payload = cast("dict[str, object]", session["_litestar_security"])
    payload["authenticated_at"] = (_JWT_NOW - timedelta(minutes=4)).isoformat()
    tampered_connection = _native_session_connection(session, binding_token=token)
    tampered_extraction = auth.extract(tampered_connection)
    assert isinstance(tampered_extraction, PresentedCredential)
    assert isinstance(await auth.authenticate(tampered_extraction.value, tampered_connection), InvalidCredentials)
    assert "_litestar_security" not in session


@pytest.mark.parametrize(
    ("session_value", "binding_token", "outcome_type", "cleared"),
    [
        ({}, None, NoCredentials, False),
        ({"_litestar_security": {"version": 2}}, None, InvalidCredentials, True),
        ({}, "malformed", InvalidCredentials, True),
        ({"_litestar_security": "malformed"}, "malformed", InvalidCredentials, True),
    ],
)
def test_native_session_extraction_is_strict_and_cleans_only_presented_invalid_http_state(
    session_value: dict[str, object], binding_token: str | None, outcome_type: type[object], *, cleared: bool
) -> None:
    auth = accounts_module.NativeSessionAuth(
        accounts=_NativeSessionStore(), binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32)
    )
    connection = _native_session_connection(session_value, binding_token=binding_token)

    outcome = auth.extract(connection)

    assert isinstance(outcome, outcome_type)
    assert ("_litestar_security_response_headers" in connection.scope.get("state", {})) is cleared
    assert "_litestar_security_response_headers" not in connection.scope
    if cleared:
        assert "_litestar_security" not in session_value


@pytest.mark.parametrize("failure", ["get", "account", "epoch"])
async def test_native_session_transient_verification_failures_preserve_retryable_state(failure: str) -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    establishing_connection = _native_session_connection(session)
    assert isinstance(
        await auth.establish(establishing_connection, cast("accounts_module.LocalAccountState[object]", store.account)),
        accounts_module.SessionAuthentication,
    )
    connection = _native_session_connection(session, binding_token=_queued_binding_token(establishing_connection))
    extraction = auth.extract(connection)
    assert isinstance(extraction, PresentedCredential)
    store.failures.add(failure)

    outcome = await auth.authenticate(extraction.value, connection)

    assert isinstance(outcome, VerificationUnavailable)
    assert "_litestar_security" in session
    assert "_litestar_security_response_headers" not in connection.scope.get("state", {})


@pytest.mark.parametrize(
    "invalid_state", ["missing", "disabled", "unverified", "epoch", "binding", "authenticated_at", "expired"]
)
async def test_native_session_current_state_mismatch_is_invalid_and_cleared(invalid_state: str) -> None:
    store = _NativeSessionStore()
    current = [_JWT_NOW]
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: current[0],
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    establishing_connection = _native_session_connection(session)
    established = await auth.establish(
        establishing_connection, cast("accounts_module.LocalAccountState[object]", store.account)
    )
    assert isinstance(established, accounts_module.SessionAuthentication)
    if invalid_state == "missing":
        store.records.clear()
    elif invalid_state in {"disabled", "unverified"}:
        store.account = accounts_module.LocalAccountState(
            account_id="account-1",
            normalized_identifier="user@example.com",
            display_name="User",
            active=invalid_state != "disabled",
            verified=invalid_state != "unverified",
            security_epoch=1,
        )
    elif invalid_state == "epoch":
        store.epoch = 2
    elif invalid_state == "binding":
        record = store.records[established.session_id]
        store.records[established.session_id] = accounts_module.UserAuthSession(
            session_id=record.session_id,
            binding_id=record.binding_id,
            binding_digest=b"x" * 32,
            account_id=record.account_id,
            security_epoch=record.security_epoch,
            created_at=record.created_at,
            authenticated_at=record.authenticated_at,
            last_seen_at=record.last_seen_at,
            expires_at=record.expires_at,
        )
    elif invalid_state == "authenticated_at":
        payload = cast("dict[str, object]", session["_litestar_security"])
        payload["authenticated_at"] = (_JWT_NOW + timedelta(seconds=1)).isoformat()
    else:
        current[0] = established.expires_at
    connection = _native_session_connection(session, binding_token=_queued_binding_token(establishing_connection))
    extraction = auth.extract(connection)
    assert isinstance(extraction, PresentedCredential)

    outcome = await auth.authenticate(extraction.value, connection)

    assert isinstance(outcome, InvalidCredentials)
    assert "_litestar_security" not in session
    assert _queued_binding_token(connection) == ""


async def test_native_session_logout_and_account_qualified_revoke_are_explicit_and_idempotent() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
        event_ids=lambda: "event-1",
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    other = _NativeSessionStore.record(
        accounts_module.CreateSessionCommand(
            session_id="bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4",
            binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
            binding_digest=b"b" * 32,
            account_id="account-1",
            security_epoch=1,
            created_at=_JWT_NOW,
            authenticated_at=_JWT_NOW,
            expires_at=_JWT_NOW + timedelta(hours=1),
        )
    )
    store.records[other.session_id] = other

    assert await auth.revoke_session(connection, "account-1", other.session_id, now=_JWT_NOW)
    assert "_litestar_security" in session
    assert not await auth.revoke_session(connection, "account-2", current.session_id, now=_JWT_NOW)
    assert await auth.logout(connection, now=_JWT_NOW)
    assert "_litestar_security" not in session
    assert not await auth.logout(connection, now=_JWT_NOW)
    assert store.revocations == [
        ("account-1", other.session_id),
        ("account-2", current.session_id),
        ("account-1", current.session_id),
    ]


async def test_native_session_password_rebind_plan_activates_only_the_committed_record() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    assert auth.current_authentication(connection) == current

    plan = auth.prepare_password_rebind(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(plan, accounts_module.SessionRebindPlan)
    assert plan.binding_token not in repr(plan)
    replacement = replace(plan.command, security_epoch=2)
    event = accounts_module.SecurityEvent(
        event_id="event",
        occurred_at=_JWT_NOW,
        operation="local.password.session_rebind",
        outcome="rebound",
        account_id="account-1",
    )
    assert await store.rebind(plan.prior_session_id, replacement, event=event)

    assert await auth.activate_password_rebind(connection, plan, 2)
    activated = auth.current_authentication(connection)
    assert activated is not None
    assert (activated.session_id, activated.security_epoch) == (replacement.session_id, 2)
    assert _queued_binding_token(connection) == plan.binding_token

    with pytest.raises(ValueError, match="Session rebind plan"):
        replace(plan, prior_session_id=plan.command.session_id)

    empty_connection = _native_session_connection({})
    assert isinstance(
        auth.prepare_password_rebind(
            empty_connection, cast("accounts_module.LocalAccountState[object]", store.account)
        ),
        VerificationUnavailable,
    )
    assert isinstance(
        replace(auth, entropy=lambda _size: b"").prepare_password_rebind(
            connection, cast("accounts_module.LocalAccountState[object]", store.account)
        ),
        VerificationUnavailable,
    )

    assert not await auth.activate_password_rebind(connection, cast("Any", object()), 2)
    assert auth.current_authentication(connection) is None

    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    failed_plan = auth.prepare_password_rebind(
        connection, cast("accounts_module.LocalAccountState[object]", store.account)
    )
    assert isinstance(failed_plan, accounts_module.SessionRebindPlan)

    async def failing_get(_session_id: str) -> accounts_module.UserAuthSession | None:
        raise OSError

    original_get = store.get
    store.get = failing_get  # type: ignore[method-assign]
    assert not await auth.activate_password_rebind(connection, failed_plan, 2)
    store.get = original_get  # type: ignore[method-assign]

    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    missing_plan = auth.prepare_password_rebind(
        connection, cast("accounts_module.LocalAccountState[object]", store.account)
    )
    assert isinstance(missing_plan, accounts_module.SessionRebindPlan)
    assert not await auth.activate_password_rebind(connection, missing_plan, 2)

    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    mismatch_plan = auth.prepare_password_rebind(
        connection, cast("accounts_module.LocalAccountState[object]", store.account)
    )
    assert isinstance(mismatch_plan, accounts_module.SessionRebindPlan)
    store.records[mismatch_plan.command.session_id] = _NativeSessionStore.record(
        replace(mismatch_plan.command, security_epoch=3)
    )
    assert not await auth.activate_password_rebind(connection, mismatch_plan, 2)


async def test_native_session_lists_safe_summaries_and_websocket_lifecycle_is_read_only() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    summaries = await auth.list_sessions("account-1", current_session_id=current.session_id)
    assert len(summaries) == 1
    assert summaries[0].current
    assert not hasattr(summaries[0], "binding_id")
    assert not hasattr(summaries[0], "binding_digest")
    assert await auth.list_sessions(" ") == ()

    websocket_session = _copy_native_session(session)
    websocket = _native_session_connection(
        websocket_session, binding_token=_queued_binding_token(connection), scope_type="websocket"
    )
    extraction = auth.extract(websocket)
    assert isinstance(extraction, PresentedCredential)
    assert isinstance(await auth.authenticate(extraction.value, websocket), Authenticated)
    assert isinstance(
        await auth.establish(websocket, cast("accounts_module.LocalAccountState[object]", store.account)),
        VerificationUnavailable,
    )
    assert isinstance(await auth.logout(websocket), VerificationUnavailable)
    assert isinstance(await auth.revoke_session(websocket, "account-1", current.session_id), VerificationUnavailable)
    assert websocket_session == session
    assert "_litestar_security_response_headers" not in websocket.scope.get("state", {})

    invalid_websocket_session = _copy_native_session(session)
    invalid_websocket = _native_session_connection(
        invalid_websocket_session,
        binding_token="malformed",  # noqa: S106
        scope_type="websocket",
    )
    assert isinstance(auth.extract(invalid_websocket), InvalidCredentials)
    assert invalid_websocket_session == session
    assert "_litestar_security_response_headers" not in invalid_websocket.scope.get("state", {})


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("accounts", object(), "AccountStore"),
        ("binding", object(), "SessionBindingConfig"),
        ("clock", None, "hooks"),
        ("entropy", None, "hooks"),
        ("event_ids", None, "hooks"),
    ],
)
def test_native_session_auth_rejects_invalid_runtime_dependencies(field: str, value: object, match: str) -> None:
    values: dict[str, object] = {
        "accounts": _NativeSessionStore(),
        "binding": accounts_module.SessionBindingConfig(pepper=b"p" * 32),
    }
    values[field] = value

    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.NativeSessionAuth(**values)  # type: ignore[arg-type]


async def test_native_session_rejects_wrong_credential_and_ignores_touch_failure() -> None:
    store = _NativeSessionStore()
    current = [_JWT_NOW]
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: current[0],
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    establishing_connection = _native_session_connection(session)
    established = await auth.establish(
        establishing_connection, cast("accounts_module.LocalAccountState[object]", store.account)
    )
    assert isinstance(established, accounts_module.SessionAuthentication)
    wrong_connection = _native_session_connection(_copy_native_session(session))

    assert isinstance(await auth.authenticate(cast("Any", object()), wrong_connection), InvalidCredentials)
    assert "_litestar_security" not in wrong_connection.scope["session"]

    connection = _native_session_connection(session, binding_token=_queued_binding_token(establishing_connection))
    extraction = auth.extract(connection)
    assert isinstance(extraction, PresentedCredential)
    current[0] += timedelta(minutes=5)
    store.failures.add("touch")

    assert isinstance(await auth.authenticate(extraction.value, connection), Authenticated)


@pytest.mark.parametrize(
    "case",
    ["invalid_account", "create_failure", "record_mismatch", "lookup_entropy", "secret_entropy", "event_id", "clock"],
)
async def test_native_session_establishment_fails_closed_without_revealing_a_cookie(case: str) -> None:  # noqa: C901
    def valid_event_id() -> str:
        return "event-1"

    def valid_clock() -> datetime:
        return _JWT_NOW

    def short_entropy(length: int) -> bytes:
        return b"x" * (length - 1)

    secret_values = iter((b"i" * 16, b"short"))

    def invalid_secret_entropy(_length: int) -> bytes:
        return next(secret_values)

    def invalid_event_id() -> str:
        return " "

    def naive_clock() -> datetime:
        return _JWT_NOW.replace(tzinfo=None)

    store = _NativeSessionStore()
    entropy: Callable[[int], bytes] = _SessionEntropy()
    event_ids: Callable[[], str] = valid_event_id
    clock: Callable[[], datetime] = valid_clock
    account = store.account
    if case == "invalid_account":
        account = accounts_module.LocalAccountState(
            "account-1", "user@example.com", None, active=False, verified=True, security_epoch=1
        )
    elif case == "create_failure":
        store.failures.add("create")
    elif case == "record_mismatch":
        store.mismatch_create = True
    elif case == "lookup_entropy":
        entropy = short_entropy
    elif case == "secret_entropy":
        entropy = invalid_secret_entropy
    elif case == "event_id":
        event_ids = invalid_event_id
    elif case == "clock":
        clock = naive_clock
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=clock,
        entropy=entropy,
        event_ids=event_ids,
    )
    session: dict[str, object] = {"anonymous": "value"}
    connection = _native_session_connection(session)

    outcome = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", account))

    assert isinstance(outcome, VerificationUnavailable)
    assert session == {"anonymous": "value"}
    assert "_litestar_security_response_headers" not in connection.scope.get("state", {})


@pytest.mark.parametrize("mutation", ["separator", "binding", "secret", "version", "boolean_version", "timestamp"])
async def test_native_session_rejects_canonical_length_malformed_binding_and_payload(mutation: str) -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    establishing_connection = _native_session_connection(session)
    assert isinstance(
        await auth.establish(establishing_connection, cast("accounts_module.LocalAccountState[object]", store.account)),
        accounts_module.SessionAuthentication,
    )
    token = _queued_binding_token(establishing_connection)
    if mutation == "separator":
        token = token.replace(".", "x", 1)
    elif mutation == "binding":
        token = f"xx_{token[3:]}"
    elif mutation == "secret":
        token = f"{token[:-1]}!"
    else:
        payload = cast("dict[str, object]", session["_litestar_security"])
        if mutation in {"version", "boolean_version"}:
            payload["version"] = True if mutation == "boolean_version" else 4
        else:
            payload["authenticated_at"] = "not-a-timestamp"
    connection = _native_session_connection(session, binding_token=token)

    outcome = auth.extract(connection)

    assert isinstance(outcome, InvalidCredentials)
    assert "_litestar_security" not in session


async def test_native_session_logout_and_revoke_report_store_failure_after_local_cleanup() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    store.failures.add("revoke")

    assert isinstance(await auth.revoke_session(connection, "account-1", current.session_id), VerificationUnavailable)
    assert "_litestar_security" in session
    assert not await auth.revoke_session(connection, " ", current.session_id)
    assert not await auth.revoke_session(connection, "account-1", "invalid")
    assert isinstance(await auth.logout(connection), VerificationUnavailable)
    assert "_litestar_security" not in session


async def test_native_session_current_revoke_clears_browser_state_and_list_filters_store_leaks() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    leaked = accounts_module.UserAuthSession(
        session_id="bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4",
        binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
        binding_digest=b"b" * 32,
        account_id="account-2",
        security_epoch=1,
        created_at=_JWT_NOW,
        authenticated_at=_JWT_NOW,
        last_seen_at=_JWT_NOW,
        expires_at=_JWT_NOW + timedelta(hours=1),
    )
    store.records[leaked.session_id] = leaked

    summaries = await auth.list_sessions("account-1", current_session_id=current.session_id)
    assert tuple(summary.session_id for summary in summaries) == (current.session_id,)
    assert await auth.revoke_session(connection, "account-1", current.session_id)
    assert "_litestar_security" not in session

    replacement = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(replacement, accounts_module.SessionAuthentication)
    store.records.clear()
    assert not await auth.revoke_session(connection, "account-1", replacement.session_id)
    assert "_litestar_security" not in session


def test_native_session_http_cleanup_without_mutable_native_session_only_expires_binding() -> None:
    auth = accounts_module.NativeSessionAuth(
        accounts=_NativeSessionStore(), binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32)
    )
    connection = _native_session_connection({}, binding_token="malformed")  # noqa: S106
    connection.scope["session"] = object()

    outcome = auth.extract(connection)

    assert isinstance(outcome, InvalidCredentials)
    assert _queued_binding_token(connection) == ""


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"pepper": b"short"}, "at least 32 bytes"),
        ({"pepper": bytearray(b"p" * 32)}, "at least 32 bytes"),
        ({"pepper": b"p" * 32, "cookie_name": ""}, "cookie-safe"),
        ({"pepper": b"p" * 32, "cookie_name": " binding"}, "cookie-safe"),
        ({"pepper": b"p" * 32, "cookie_name": "bind;ing"}, "cookie-safe"),
        ({"pepper": b"p" * 32, "secure": 1}, "Secure setting"),
        ({"pepper": b"p" * 32, "same_site": "bogus"}, "SameSite"),
        ({"pepper": b"p" * 32, "allow_insecure": 1}, "opt-in must be boolean"),
        ({"pepper": b"p" * 32, "allow_insecure": True}, "requires an insecure cookie"),
        ({"pepper": b"p" * 32, "secure": False}, "development opt-in"),
        ({"pepper": b"p" * 32, "secure": False, "allow_insecure": True}, "__Host-"),
        (
            {
                "pepper": b"p" * 32,
                "cookie_name": "binding",
                "secure": False,
                "allow_insecure": True,
                "same_site": "none",
            },
            "SameSite=None",
        ),
        ({"pepper": b"p" * 32, "path": "/nested"}, "__Host-"),
        ({"pepper": b"p" * 32, "cookie_name": "binding", "path": "relative"}, "absolute printable"),
        ({"pepper": b"p" * 32, "cookie_name": "binding", "path": "/bad path"}, "absolute printable"),
        ({"pepper": b"p" * 32, "cookie_name": "binding", "domain": " "}, "domain"),
        ({"pepper": b"p" * 32, "cookie_name": "binding", "domain": "bad domain"}, "domain"),
        ({"pepper": b"p" * 32, "max_age": 0}, "positive integer"),
        ({"pepper": b"p" * 32, "max_age": True}, "positive integer"),
        ({"pepper": b"p" * 32, "touch_interval": timedelta(0)}, "touch interval"),
        ({"pepper": b"p" * 32, "touch_interval": object()}, "touch interval"),
        ({"pepper": b"p" * 32, "max_age": 1, "touch_interval": timedelta(seconds=2)}, "touch interval"),
        ({"pepper": b"p" * 32, "preserve_session_keys": ["cart"]}, "immutable tuple"),
        ({"pepper": b"p" * 32, "preserve_session_keys": ("cart", "cart")}, "unique"),
        ({"pepper": b"p" * 32, "preserve_session_keys": ("_litestar_security",)}, "unique"),
        ({"pepper": b"p" * 32, "preserve_session_keys": (" ",)}, "unique"),
    ],
)
def test_session_binding_config_rejects_unsafe_boundaries(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.SessionBindingConfig(**kwargs)  # type: ignore[arg-type]


def test_session_binding_config_supports_explicit_insecure_development() -> None:
    config = accounts_module.SessionBindingConfig(
        pepper=b"p" * 32,
        cookie_name="litestar-security-binding",
        secure=False,
        allow_insecure=True,
        preserve_session_keys=("cart",),
    )

    assert not config.secure
    assert config.allow_insecure
    assert config.preserve_session_keys == ("cart",)


@pytest.mark.parametrize(
    ("contract", "overrides", "match"),
    [
        ("authentication", {"authenticated_at": _ACCOUNT_NOW.replace(tzinfo=None)}, "timezone-aware"),
        ("authentication", {"session_id": object()}, "payload"),
        ("authentication", {"session_id": "invalid"}, "payload"),
        ("authentication", {"binding_id": "invalid"}, "payload"),
        ("authentication", {"account_id": " "}, "payload"),
        ("authentication", {"expires_at": _ACCOUNT_NOW}, "payload"),
        ("proof", {"binding_id": "invalid"}, "proof"),
        ("proof", {"digest": bytearray(b"d" * 32)}, "proof"),
        ("proof", {"digest": b"short"}, "proof"),
        ("record", {"created_at": _ACCOUNT_NOW.replace(tzinfo=None)}, "timezone-aware"),
        ("record", {"session_id": "invalid"}, "record is invalid"),
        ("record", {"binding_id": "invalid"}, "record is invalid"),
        ("record", {"binding_digest": bytearray(b"d" * 32)}, "record is invalid"),
        ("record", {"binding_digest": b"short"}, "record is invalid"),
        ("record", {"account_id": " "}, "record is invalid"),
        ("record", {"last_seen_at": _ACCOUNT_NOW + timedelta(hours=1)}, "record is invalid"),
        ("record", {"display_metadata": {" ": "browser"}}, "display metadata"),
        ("record", {"display_metadata": {str(index): "x" for index in range(33)}}, "display metadata"),
        ("record", {"display_metadata": {"device": "x" * 251}}, "display metadata"),
        ("record", {"display_metadata": {str(index): "x" * 200 for index in range(21)}}, "display metadata"),
        ("create", {"created_at": _ACCOUNT_NOW.replace(tzinfo=None)}, "timezone-aware"),
        ("create", {"session_id": "invalid"}, "creation command"),
        ("create", {"binding_id": "invalid"}, "creation command"),
        ("create", {"binding_digest": bytearray(b"d" * 32)}, "creation command"),
        ("create", {"binding_digest": b"short"}, "creation command"),
        ("create", {"account_id": " "}, "creation command"),
        ("create", {"expires_at": _ACCOUNT_NOW}, "creation command"),
        ("summary", {"created_at": _ACCOUNT_NOW.replace(tzinfo=None)}, "timezone-aware"),
        ("summary", {"session_id": "invalid"}, "summary is invalid"),
        ("summary", {"current": 1}, "summary is invalid"),
        ("summary", {"last_seen_at": _ACCOUNT_NOW + timedelta(hours=1)}, "summary is invalid"),
        ("summary", {"display_metadata": {"device": " "}}, "display metadata"),
    ],
)
def test_native_session_contracts_reject_malformed_state(
    contract: str, overrides: dict[str, object], match: str
) -> None:
    common: dict[str, object] = {
        "session_id": _SESSION_ID,
        "binding_id": _BINDING_ID,
        "binding_digest": b"d" * 32,
        "account_id": "account-1",
        "security_epoch": 1,
        "created_at": _ACCOUNT_NOW,
        "last_seen_at": _ACCOUNT_NOW,
        "authenticated_at": _ACCOUNT_NOW,
        "expires_at": _ACCOUNT_NOW + timedelta(hours=1),
        "current": True,
        "digest": b"d" * 32,
    }
    fields_by_contract = {
        "authentication": (
            "session_id",
            "binding_id",
            "account_id",
            "security_epoch",
            "authenticated_at",
            "expires_at",
        ),
        "proof": ("binding_id", "digest"),
        "record": (
            "session_id",
            "binding_id",
            "binding_digest",
            "account_id",
            "security_epoch",
            "created_at",
            "authenticated_at",
            "last_seen_at",
            "expires_at",
            "display_metadata",
        ),
        "create": (
            "session_id",
            "binding_id",
            "binding_digest",
            "account_id",
            "security_epoch",
            "created_at",
            "authenticated_at",
            "expires_at",
            "display_metadata",
        ),
        "summary": ("session_id", "current", "created_at", "last_seen_at", "expires_at", "display_metadata"),
    }
    factories = {
        "authentication": accounts_module.SessionAuthentication,
        "proof": accounts_module.SessionBindingProof,
        "record": accounts_module.UserAuthSession,
        "create": accounts_module.CreateSessionCommand,
        "summary": accounts_module.SessionSummary,
    }
    common.update(overrides)
    values = {name: common[name] for name in fields_by_contract[contract] if name in common}

    with pytest.raises(ValueError, match=match):
        factories[contract](**values)  # type: ignore[operator]


def _encoded_session_authentication(
    *, session_id: str = _SESSION_ID, binding_id: str = _BINDING_ID
) -> dict[str, object]:
    return sessions_module.NativeSessionAuth._encode_authentication(  # noqa: SLF001
        accounts_module.SessionAuthentication(
            session_id=session_id,
            binding_id=binding_id,
            account_id="account-1",
            security_epoch=1,
            authenticated_at=_JWT_NOW,
            expires_at=_JWT_NOW + timedelta(hours=1),
        )
    )


def _transport_connection(
    *,
    headers: dict[str, str] | None = None,
    session: object = None,
    include_session: bool = False,
    session_id: str | None = None,
) -> ASGIConnection[Any, Any, Any, Any]:
    encoded_headers = [(name.lower().encode("ascii"), value.encode("utf-8")) for name, value in (headers or {}).items()]
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"spec_version": "2.0", "version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/auth/step-up/totp-enroll",
        "raw_path": b"/auth/step-up/totp-enroll",
        "query_string": b"",
        "root_path": "",
        "headers": encoded_headers,
        "client": ("test", 50000),
        "server": ("testserver", 443),
    }
    if include_session:
        scope["session"] = session
    if session_id is not None:

        class _SessionIdConnection(ASGIConnection[Any, Any, Any, Any]):
            def get_session_id(self) -> str | None:
                return session_id

        return _SessionIdConnection(cast("Any", scope))
    return ASGIConnection[Any, Any, Any, Any](cast("Any", scope))


def _cyclic_session_payload() -> dict[str, object]:
    nested: list[object] = []
    nested.append(nested)
    return {"cycle": nested}


@pytest.mark.parametrize(
    ("headers", "session", "include_session", "session_id", "expected"),
    [
        (
            {"authorization": "Bearer token-1", "cookie": "session=ciphertext"},
            {"_litestar_security": _encoded_session_authentication()},
            True,
            "server-sid-1",
            b"Bearer token-1",
        ),
        (
            {"cookie": "session=ciphertext-a; csrftoken=one"},
            {"_litestar_security": _encoded_session_authentication(), "flash": "first"},
            True,
            "server-sid-1",
            f"session\x00{_SESSION_ID}\x00{_BINDING_ID}".encode(),
        ),
        (
            {"cookie": "session=ciphertext-b; csrftoken=two"},
            {"_litestar_security": _encoded_session_authentication(), "flash": "second"},
            True,
            None,
            f"session\x00{_SESSION_ID}\x00{_BINDING_ID}".encode(),
        ),
        (
            {"cookie": "session=sid-cookie"},
            {"user_id": "account-1", "counter": 1},
            True,
            "server-sid-1",
            b"session-id\x00server-sid-1",
        ),
        (
            {"cookie": "session=ciphertext-1"},
            {"b": 2, "a": "account-1"},
            True,
            None,
            b'session-payload\x00{"a":"account-1","b":2}',
        ),
        (
            {"cookie": "session=ciphertext-2"},
            {"a": "account-1", "b": 2},
            True,
            None,
            b'session-payload\x00{"a":"account-1","b":2}',
        ),
        ({"cookie": "custom=raw-cookie"}, {"unserializable": object()}, True, None, b"custom=raw-cookie"),
        ({"cookie": "custom=cyclic-cookie"}, _cyclic_session_payload(), True, None, b"custom=cyclic-cookie"),
        ({"cookie": "custom=surrogate-cookie"}, {"bad": "\ud800"}, True, None, b"custom=surrogate-cookie"),
        ({"cookie": "custom=cleared-cookie"}, Empty, True, "generated-for-cleared-session", b"custom=cleared-cookie"),
        ({"cookie": "custom=raw-cookie"}, {}, True, "generated-for-empty-session", b"custom=raw-cookie"),
        ({}, {}, True, "generated-for-empty-session", b""),
        ({}, Empty, True, "generated-for-cleared-session", b""),
        ({}, None, False, None, b""),
    ],
    ids=[
        "authorization-precedence",
        "native-session-ignores-cookie-and-server-sid",
        "native-session-stable-across-reencryption-and-extra-keys",
        "server-side-session-id-on-non-empty-session",
        "decrypted-session-payload-first-order",
        "decrypted-session-payload-sorted-order",
        "unserializable-session-falls-back-to-cookie",
        "cyclic-session-encode-error-falls-back-to-cookie",
        "surrogate-session-encode-error-falls-back-to-cookie",
        "empty-sentinel-session-falls-back-to-cookie",
        "empty-session-falls-back-to-cookie",
        "empty-session-ignores-generated-server-sid",
        "empty-sentinel-session-fails-closed-without-cookie",
        "absent-transport-fails-closed",
    ],
)
def test_request_transport_binding_resolution_order(
    headers: dict[str, str], session: object, session_id: str | None, expected: bytes, *, include_session: bool
) -> None:
    connection = _transport_connection(
        headers=headers, session=session, include_session=include_session, session_id=session_id
    )

    assert sessions_module.request_transport_binding(connection) == expected


async def test_native_session_activate_password_rebind_clears_unpreserved_keys() -> None:
    store = _NativeSessionStore()
    auth = accounts_module.NativeSessionAuth(
        accounts=store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32, preserve_session_keys=("locale",)),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    session: dict[str, object] = {"locale": "en-US", "stale_csrf_or_cart": "stale"}
    connection = _native_session_connection(session)
    current = await auth.establish(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(current, accounts_module.SessionAuthentication)
    session["locale"] = "fr-FR"
    session["stale_csrf_or_cart"] = "pre-rebind"

    plan = auth.prepare_password_rebind(connection, cast("accounts_module.LocalAccountState[object]", store.account))
    assert isinstance(plan, accounts_module.SessionRebindPlan)
    replacement = replace(plan.command, security_epoch=2)
    event = accounts_module.SecurityEvent(
        event_id="event",
        occurred_at=_JWT_NOW,
        operation="local.password.session_rebind",
        outcome="rebound",
        account_id="account-1",
    )
    assert await store.rebind(plan.prior_session_id, replacement, event=event)

    assert await auth.activate_password_rebind(connection, plan, 2)
    assert session["locale"] == "fr-FR"
    assert "stale_csrf_or_cart" not in session
    payload = cast("dict[str, object]", session["_litestar_security"])
    assert payload["session_id"] == replacement.session_id
    assert payload["security_epoch"] == 2
    assert _queued_binding_token(connection) == plan.binding_token


@pytest.mark.parametrize("contract", ["record", "create"])
@pytest.mark.parametrize(
    ("external_fields", "valid"),
    [
        (
            {
                "external_provider": "oidc-main",
                "external_issuer": "https://issuer.example.com",
                "external_subject": "sub-123",
                "external_sid": "sid-456",
            },
            True,
        ),
        ({"external_provider": "oidc-main", "external_issuer": "https://issuer.example.com"}, True),
        ({"external_provider": "oidc-main"}, True),
        ({"external_issuer": "https://issuer.example.com"}, True),
        ({"external_sid": "sid-456"}, False),
        ({"external_subject": "sub-123"}, False),
        ({"external_provider": "oidc-main", "external_sid": "sid-456"}, False),
        ({"external_issuer": "https://issuer.example.com", "external_sid": "sid-456"}, False),
        ({"external_provider": "oidc-main", "external_subject": "sub-123"}, False),
        ({"external_provider": " ", "external_issuer": "https://issuer.example.com", "external_sid": "sid-456"}, False),
        ({"external_provider": "oidc-main", "external_issuer": "", "external_sid": "sid-456"}, False),
        (
            {"external_provider": "oidc-main", "external_issuer": "https://issuer.example.com", "external_sid": " "},
            False,
        ),
        (
            {
                "external_provider": "oidc-main",
                "external_issuer": "https://issuer.example.com",
                "external_subject": "\t",
            },
            False,
        ),
    ],
)
def test_session_external_oidc_binding_invariants(
    contract: str, external_fields: dict[str, str], *, valid: bool
) -> None:
    kwargs: dict[str, object] = {
        "session_id": _SESSION_ID,
        "binding_id": _BINDING_ID,
        "binding_digest": b"d" * 32,
        "account_id": "account-1",
        "security_epoch": 1,
        "created_at": _ACCOUNT_NOW,
        "authenticated_at": _ACCOUNT_NOW,
        "expires_at": _ACCOUNT_NOW + timedelta(hours=1),
        **external_fields,
    }
    if contract == "record":
        kwargs["last_seen_at"] = _ACCOUNT_NOW
        factory: type[object] = accounts_module.UserAuthSession
    else:
        factory = accounts_module.CreateSessionCommand

    if valid:
        record = factory(**kwargs)
        for key, expected in external_fields.items():
            assert getattr(record, key) == expected
    else:
        with pytest.raises(ValueError, match="external"):
            factory(**kwargs)


class _AccountOnlyPort:
    def __init__(self, base_store: _NativeSessionStore) -> None:
        self._base_store = base_store

    async def find_for_login(self, normalized_identifier: str) -> accounts_module.LocalAccountState[object] | None:
        return await self._base_store.find_for_login(normalized_identifier)

    async def get_by_id(self, account_id: str) -> accounts_module.LocalAccountState[object] | None:
        return await self._base_store.get_by_id(account_id)

    async def current_epoch(self, account_id: str) -> int | None:
        return await self._base_store.current_epoch(account_id)

    async def create_account(
        self,
        command: accounts_module.RegistrationCommand,
        *,
        verified: bool,
        now: datetime,
        event: accounts_module.SecurityEvent,
    ) -> accounts_module.RegistrationOutcome[object]:
        return await self._base_store.create_account(command, verified=verified, now=now, event=event)

    async def mark_verified(
        self, account_id: str, *, now: datetime, event: accounts_module.SecurityEvent
    ) -> accounts_module.VerificationOutcome:
        return await self._base_store.mark_verified(account_id, now=now, event=event)

    async def bump_epoch(
        self, account_id: str, *, expected_epoch: int, event: accounts_module.SecurityEvent
    ) -> accounts_module.PasswordChangeOutcome:
        return await self._base_store.bump_epoch(account_id, expected_epoch=expected_epoch, event=event)


class _SplitSessionStorePort:
    def __init__(self, base_store: _NativeSessionStore) -> None:
        self._base_store = base_store
        self.resolve_calls: list[tuple[str, str, datetime]] = []
        self.external_revocations: list[tuple[str, str, str | None, str | None]] = []

    async def create(
        self, command: accounts_module.CreateSessionCommand, *, event: accounts_module.SecurityEvent
    ) -> accounts_module.UserAuthSession:
        del event
        self._base_store.commands.append(command)
        record = accounts_module.UserAuthSession(
            session_id=command.session_id,
            binding_id=command.binding_id,
            binding_digest=command.binding_digest,
            account_id=command.account_id,
            security_epoch=command.security_epoch,
            created_at=command.created_at,
            authenticated_at=command.authenticated_at,
            last_seen_at=command.created_at,
            expires_at=command.expires_at,
            display_metadata=command.display_metadata,
            external_provider=command.external_provider,
            external_issuer=command.external_issuer,
            external_subject=command.external_subject,
            external_sid=command.external_sid,
        )
        self._base_store.records[record.session_id] = record
        return record

    async def get(self, session_id: str) -> accounts_module.UserAuthSession | None:
        return await self._base_store.get(session_id)

    async def list_for_account(self, account_id: str) -> list[accounts_module.UserAuthSession]:
        return await self._base_store.list_for_account(account_id)

    async def touch(self, session_id: str, *, now: datetime) -> accounts_module.UserAuthSession | None:
        return await self._base_store.touch(session_id, now=now)

    async def revoke_session_for_account(
        self, account_id: str, session_id: str, *, event: accounts_module.SecurityEvent
    ) -> bool:
        return await self._base_store.revoke_session_for_account(account_id, session_id, event=event)

    async def revoke_sessions_for_account(self, account_id: str, *, event: accounts_module.SecurityEvent) -> int:
        return await self._base_store.revoke_sessions_for_account(account_id, event=event)

    async def revoke_other_sessions(
        self, account_id: str, session_id: str, *, event: accounts_module.SecurityEvent
    ) -> int:
        return await self._base_store.revoke_other_sessions(account_id, session_id, event=event)

    async def rebind(
        self,
        prior_session_id: str,
        command: accounts_module.CreateSessionCommand,
        *,
        event: accounts_module.SecurityEvent,
    ) -> accounts_module.UserAuthSession | None:
        return await self._base_store.rebind(prior_session_id, command, event=event)

    async def revoke_by_external_sid(
        self,
        *,
        provider: str,
        issuer: str,
        subject: str | None = None,
        external_sid: str | None = None,
        event: accounts_module.SecurityEvent,
    ) -> int:
        del event
        self.external_revocations.append((provider, issuer, subject, external_sid))
        return 0

    async def resolve_user_auth_session(
        self, session_id: str, account_id: str, *, now: datetime
    ) -> accounts_module.ResolvedUserAuthSession[object] | None:
        self.resolve_calls.append((session_id, account_id, now))
        record = self._base_store.records.get(session_id)
        account = self._base_store.account
        if record is None or account is None or account.account_id != account_id:
            return None
        return accounts_module.ResolvedUserAuthSession(session=record, account=account)


async def test_native_session_auth_split_stores_and_oidc_forwarding() -> None:
    base_store = _NativeSessionStore()
    account_store = _AccountOnlyPort(base_store)
    session_store = _SplitSessionStorePort(base_store)
    assert isinstance(base_store, sessions_module.SessionStore)
    assert isinstance(session_store, sessions_module.SessionStore)

    with pytest.raises(ImproperlyConfiguredException, match="SessionStore"):
        accounts_module.NativeSessionAuth(
            accounts=cast("Any", account_store), binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32)
        )
    with pytest.raises(ImproperlyConfiguredException, match="SessionStore"):
        accounts_module.NativeSessionAuth(
            accounts=cast("Any", account_store),
            sessions=cast("Any", object()),
            binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        )

    auth = accounts_module.NativeSessionAuth(
        accounts=cast("Any", account_store),
        sessions=session_store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    browser_session: dict[str, object] = {}
    connection = _native_session_connection(browser_session)
    established = await auth.establish(
        connection,
        cast("accounts_module.LocalAccountState[object]", base_store.account),
        external_provider="oidc-main",
        external_issuer="https://issuer.example.com",
        external_subject="sub-123",
        external_sid="sid-456",
    )
    assert isinstance(established, accounts_module.SessionAuthentication)
    stored_record = base_store.records[established.session_id]
    assert stored_record.external_provider == "oidc-main"
    assert stored_record.external_issuer == "https://issuer.example.com"
    assert stored_record.external_subject == "sub-123"
    assert stored_record.external_sid == "sid-456"

    authenticated_connection = _native_session_connection(
        browser_session, binding_token=_queued_binding_token(connection)
    )
    extraction = auth.extract(authenticated_connection)
    assert isinstance(extraction, PresentedCredential)
    outcome = await auth.authenticate(extraction.value, authenticated_connection)
    assert isinstance(outcome, Authenticated)

    bad_connection = _native_session_connection({})
    assert isinstance(
        await auth.establish(
            bad_connection,
            cast("accounts_module.LocalAccountState[object]", base_store.account),
            external_sid="sid-without-provider",
        ),
        VerificationUnavailable,
    )

    mismatched_connection = _native_session_connection({})
    mismatch_auth = accounts_module.NativeSessionAuth(
        accounts=base_store,
        binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
        clock=lambda: _JWT_NOW,
        entropy=_SessionEntropy(),
    )
    assert isinstance(
        await mismatch_auth.establish(
            mismatched_connection,
            cast("accounts_module.LocalAccountState[object]", base_store.account),
            external_provider="oidc-main",
            external_issuer="https://issuer.example.com",
            external_sid="sid-dropped-by-store",
        ),
        VerificationUnavailable,
    )


def test_request_transport_binding_rotates_with_native_session_rebind_and_separates_domains() -> None:
    other_session_id = "bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm4"
    other_binding_id = "sb_YmJiYmJiYmJiYmJiYmJiYg"
    native = sessions_module.request_transport_binding(
        _transport_connection(
            headers={"cookie": "session=same"},
            session={"_litestar_security": _encoded_session_authentication()},
            include_session=True,
        )
    )
    rotated_session = sessions_module.request_transport_binding(
        _transport_connection(
            headers={"cookie": "session=same"},
            session={"_litestar_security": _encoded_session_authentication(session_id=other_session_id)},
            include_session=True,
        )
    )
    rotated_binding = sessions_module.request_transport_binding(
        _transport_connection(
            headers={"cookie": "session=same"},
            session={"_litestar_security": _encoded_session_authentication(binding_id=other_binding_id)},
            include_session=True,
        )
    )
    server_sid = sessions_module.request_transport_binding(
        _transport_connection(
            headers={"cookie": "session=same"},
            session={"user_id": "account-1"},
            include_session=True,
            session_id=f"{_SESSION_ID}:{_BINDING_ID}",
        )
    )
    session_payload = sessions_module.request_transport_binding(
        _transport_connection(
            headers={"cookie": "session=same"}, session={"user_id": "account-1"}, include_session=True
        )
    )
    raw_cookie = sessions_module.request_transport_binding(_transport_connection(headers={"cookie": "session=same"}))
    authorization = sessions_module.request_transport_binding(
        _transport_connection(headers={"authorization": "session=same"})
    )

    distinct_bindings = {native, rotated_session, rotated_binding, server_sid, session_payload, raw_cookie}
    assert len(distinct_bindings) == 6
    assert authorization == raw_cookie
    assert authorization not in {native, rotated_session, rotated_binding, server_sid, session_payload}
