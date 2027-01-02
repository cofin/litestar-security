"""HTTP integration coverage for generated MFA, passkey, and step-up controllers."""

from collections.abc import Callable
from datetime import datetime, timezone
from secrets import token_hex
from types import SimpleNamespace
from typing import Any, cast, get_type_hints

import httpx
import pytest
from litestar import Litestar, Request, Response, post
from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.exceptions import ImproperlyConfiguredException
from litestar.middleware.session.client_side import CookieBackendConfig
from litestar.middleware.session.server_side import ServerSideSessionConfig
from litestar.openapi.config import OpenAPIConfig
from litestar.openapi.spec import SecurityScheme
from litestar.params import JSONBody
from litestar.plugins.problem_details import ProblemDetailsConfig, ProblemDetailsPlugin
from litestar.stores.memory import MemoryStore
from litestar.testing import TestClient

from litestar_security import SecurityConfig, SecurityPlugin, accounts
from litestar_security.accounts import controllers as account_controllers
from litestar_security.accounts.controllers import _local as local_controllers
from litestar_security.accounts.controllers import _mfa as mfa_controllers
from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    CredentialExtraction,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
    public,
)
from litestar_security.context import AuthenticationEvidence, Principal
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.accounts import AsyncOutcome
from tests.fixtures.auth_stubs import generate_csrf_token, iter_router_handlers

_ISSUED_AT = datetime(2026, 7, 27, tzinfo=timezone.utc)
_EXPIRES_AT = datetime(2026, 7, 27, 0, 5, tzinfo=timezone.utc)
_TEST_ACCESS_TOKEN = "e30.e30.YQ"  # noqa: S105
_TEST_REFRESH_TOKEN = "rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"  # noqa: S105


def test_route_builder_requires_and_selects_enabled_features() -> None:
    """Verify build_mfa_routes enforces factor presence, cache headers, and transport route selection."""
    with pytest.raises(ValueError, match="At least one"):
        accounts.build_mfa_routes(step_up=cast("Any", object()), epochs=cast("Any", object()))

    mfa_router = accounts.build_mfa_routes(
        step_up=cast("Any", object()), epochs=cast("Any", object()), mfa=cast("Any", object())
    )
    passkey_token_router = accounts.build_mfa_routes(
        step_up=cast("Any", object()), epochs=cast("Any", object()), passkeys=cast("Any", object()), token_capable=True
    )
    passkey_session_router = accounts.build_mfa_routes(
        step_up=cast("Any", object()),
        epochs=cast("Any", object()),
        passkeys=cast("Any", object()),
        session_capable=True,
    )
    hybrid_router = accounts.build_mfa_routes(
        step_up=cast("Any", object()),
        epochs=cast("Any", object()),
        passkeys=cast("Any", object()),
        session_capable=True,
        token_capable=True,
    )

    assert mfa_router.path == passkey_token_router.path == passkey_session_router.path == hybrid_router.path == "/auth"
    assert mfa_router.cache_control is not None
    assert mfa_router.cache_control.no_store is True
    assert {(header.name, header.value) for header in mfa_router.response_headers} == {("Pragma", "no-cache")}
    assert (
        len(iter_router_handlers(hybrid_router))
        > len(iter_router_handlers(passkey_token_router))
        > len(iter_router_handlers(mfa_router))
    )
    assert "/auth/passkeys/authentication/verify" in _router_paths(passkey_session_router)
    assert {
        "/auth/passkeys/authentication/session/verify",
        "/auth/passkeys/authentication/tokens/verify",
    } <= _router_paths(hybrid_router)


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/auth/step-up/totp-enroll", {"method": "password", "credential": "pw"}),
        ("POST", "/auth/mfa/totp/enroll", {"label": "User", "step_up_grant": "grant"}),
        ("GET", "/auth/passkeys", None),
    ],
    ids=["step-up", "totp-enroll", "passkeys-list"],
)
def test_protected_mfa_and_passkey_routes_require_authentication(
    method: str, path: str, payload: dict[str, str] | None
) -> None:
    """Verify anonymous and malformed-header requests are rejected with HTTP 401."""
    app, _ = _mfa_http_app(_MFAHarness())

    with TestClient(app) as client:
        anonymous = client.request(method, path, json=payload)
        malformed = client.request(method, path, headers={"x-auth": "invalid"}, json=payload)

    assert anonymous.status_code == 401
    assert malformed.status_code == 401


@pytest.mark.parametrize(
    "purpose",
    [
        "totp-enroll",
        "totp-remove",
        "recovery-codes",
        "passkey-register",
        "passkey-remove",
        "oauth-link",
        "oauth-unlink",
        "oauth-scope-upgrade",
        "oauth-provider-token-management",
    ],
)
def test_step_up_purposes_accept_strong_factors(purpose: str) -> None:
    """Verify all allowlisted purposes issue grants for password and passkey factors."""
    harness = _MFAHarness()
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        password_resp = client.post(
            f"/auth/step-up/{purpose}", headers=headers, json={"method": "password", "credential": "pw"}
        )
        passkey_resp = client.post(
            f"/auth/step-up/{purpose}", headers=headers, json={"method": "passkey", "credential": "{}"}
        )

    assert password_resp.status_code == 200
    assert password_resp.headers["cache-control"] == "no-store"
    assert password_resp.headers["pragma"] == "no-cache"
    assert password_resp.json()["grant"] == "step-up-grant"
    assert password_resp.json()["purpose"] == purpose
    assert passkey_resp.status_code == 200
    assert passkey_resp.json()["purpose"] == purpose


@pytest.mark.parametrize(
    ("purpose", "factor_method", "include_passkeys", "include_local_auth"),
    [
        ("settings", "password", True, True),
        ("oauth-unknown", "password", True, True),
        ("totp-enroll", "totp", True, True),
        ("passkey-remove", "recovery-code", True, True),
        ("recovery-codes", "unsupported", True, True),
        ("totp-enroll", "password", True, False),
        ("totp-enroll", "passkey", False, True),
    ],
    ids=[
        "unlisted-purpose",
        "unlisted-oauth-purpose",
        "weak-totp",
        "weak-recovery-code",
        "unknown-method",
        "missing-local-auth",
        "missing-passkeys",
    ],
)
def test_step_up_purposes_are_deny_by_default_and_require_configured_strong_factors(
    purpose: str, factor_method: str, *, include_passkeys: bool, include_local_auth: bool
) -> None:
    """Verify unlisted purposes, weak methods, and disabled factor services return sanitized 401 responses."""
    harness = _MFAHarness(enable_passkeys=include_passkeys, enable_local_auth=include_local_auth)
    app, _ = _mfa_http_app(harness)

    with TestClient(app) as client:
        response = client.post(
            f"/auth/step-up/{purpose}",
            headers={"x-auth": "valid", "authorization": "Bearer transport"},
            json={"method": factor_method, "credential": "proof"},
        )

    assert response.status_code == 401
    assert response.json() == {"status_code": 401, "detail": "Authentication required."}


@pytest.mark.parametrize(
    ("factor_method", "expected_operation", "key_mode", "expected_key"),
    [
        ("password", "local.password.verify", "named", "edge-client"),
        ("passkey", "local.passkey.assert", "none", None),
        ("password", "local.password.verify", "error", None),
    ],
    ids=["named-client-key", "no-client-key", "raising-client-key-fallback"],
)
def test_rate_limit_records_client_key_and_degrades_on_callback_failure(
    factor_method: str, expected_operation: str, key_mode: str, expected_key: str | None
) -> None:
    """Verify rate_limits records client_key and degrades raising client_key callbacks to None."""
    rate_limits = _RecordingRateLimits(outcome=None)
    callback = _client_key_callback(key_mode)
    app, _ = _mfa_http_app(_MFAHarness(), rate_limits=rate_limits, client_key=callback)

    with TestClient(app) as client:
        allowed = client.post(
            "/auth/step-up/totp-enroll",
            headers={"x-auth": "valid", "authorization": "Bearer transport"},
            json={"method": factor_method, "credential": "{}"},
        )
        rate_limits.outcome = accounts.RateLimited(3)
        limited_with_hint = client.post(
            "/auth/step-up/totp-enroll",
            headers={"x-auth": "valid", "authorization": "Bearer transport"},
            json={"method": factor_method, "credential": "{}"},
        )
        rate_limits.outcome = accounts.RateLimited()
        limited_without_hint = client.post(
            "/auth/step-up/totp-enroll",
            headers={"x-auth": "valid", "authorization": "Bearer transport"},
            json={"method": factor_method, "credential": "{}"},
        )

    assert allowed.status_code == 200
    assert limited_with_hint.status_code == 429
    assert limited_with_hint.json() == {"status_code": 429, "detail": "Too many requests."}
    assert limited_with_hint.headers["retry-after"] == "3"
    assert limited_without_hint.status_code == 429
    assert limited_without_hint.headers.get("retry-after") is None
    assert rate_limits.calls == [(expected_operation, expected_key, "account-1")] * 3


@pytest.mark.parametrize(
    ("method", "path", "payload", "authenticated"),
    [
        ("POST", "/auth/mfa/totp/enroll", {"label": "User", "step_up_grant": "grant"}, True),
        ("POST", "/auth/mfa/totp/verify", {"enrollment_id": "e1", "code": "123456"}, True),
        ("POST", "/auth/mfa/totp/m1/remove", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/mfa/recovery-codes", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/registration/options", {"user_name": "User", "step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/registration/verify", {"account_id": "account-1", "response": "{}"}, True),
        ("POST", "/auth/passkeys/authentication/options", {"account_id": "account-1"}, False),
        ("POST", "/auth/passkeys/Y3JlZGVudGlhbA/remove", {"step_up_grant": "grant"}, True),
        ("POST", "/auth/passkeys/authentication/verify", {"account_id": "account-1", "response": "{}"}, False),
    ],
)
def test_rate_limit_outcomes_apply_across_all_mfa_and_passkey_mutations(
    method: str, path: str, payload: dict[str, str], *, authenticated: bool
) -> None:
    """Verify every rate-limited MFA and passkey route maps RateLimited and VerificationUnavailable cleanly."""
    rate_limits = _RecordingRateLimits(outcome=accounts.RateLimited(5))
    app, _ = _mfa_http_app(_MFAHarness(), rate_limits=rate_limits, token_capable=True)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"} if authenticated else {}

    with TestClient(app) as client:
        limited = client.request(method, path, headers=headers, json=payload)
        rate_limits.outcome = VerificationUnavailable()
        unavailable = client.request(method, path, headers=headers, json=payload)

    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "5"
    assert unavailable.status_code == 503
    assert unavailable.json() == {"status_code": 503, "detail": "Authentication service is unavailable."}


@pytest.mark.parametrize(
    ("extra_headers", "expected_binding"),
    [
        ({"authorization": "Bearer transport", "cookie": "session=ignored"}, b"Bearer transport"),
        ({"cookie": "session=value"}, b"session=value"),
        ({}, b""),
    ],
    ids=["authorization-precedence", "cookie-fallback", "empty-binding"],
)
def test_transport_binding_extraction_precedence_over_http(
    extra_headers: dict[str, str], expected_binding: bytes
) -> None:
    """Verify Authorization takes precedence over Cookie and absent transport yields empty bytes."""
    harness = _MFAHarness()
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", **extra_headers}

    with TestClient(app) as client:
        issued = client.post(
            "/auth/step-up/passkey-register", headers=headers, json={"method": "passkey", "credential": "{}"}
        )
        options = client.post(
            "/auth/passkeys/registration/options",
            headers=headers,
            json={"user_name": "User", "step_up_grant": "step-up-grant"},
        )
        verified = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "account-1", "response": "{}"}
        )

    assert issued.status_code == 200
    assert options.status_code == 200
    assert verified.status_code == 201
    assert harness.bindings == [
        ("passkeys.authenticate", expected_binding),
        ("step_up.issue", expected_binding),
        ("step_up.consume", expected_binding),
        ("passkeys.begin_registration", expected_binding),
        ("passkeys.verify_registration", expected_binding),
    ]


def test_empty_transport_binding_rejected_by_step_up_service_returns_unauthorized() -> None:
    """Verify routes fail closed with 401 when step_up rejects an empty transport binding."""
    harness = _MFAHarness()
    harness.reject_empty_binding = True
    app, _ = _mfa_http_app(harness)

    with TestClient(app) as client:
        issued = client.post(
            "/auth/step-up/totp-enroll", headers={"x-auth": "valid"}, json={"method": "password", "credential": "pw"}
        )
        consumed = client.post(
            "/auth/mfa/totp/enroll", headers={"x-auth": "valid"}, json={"label": "User", "step_up_grant": "grant"}
        )

    assert issued.status_code == 401
    assert consumed.status_code == 401


async def test_step_up_grant_survives_cookie_backend_reencryption_for_native_sessions() -> None:
    """Verify native session step-up grants match across CookieBackendConfig nonce rotations.

    Mounts build_mfa_routes directly onto InMemorySecurityBackend stores pending MFAConfig migration.
    """
    now = datetime.now(timezone.utc)
    backend = InMemorySecurityBackend(clock=lambda: now)
    hasher = accounts.Argon2PasswordHasher()
    password_hash = await hasher.hash("correct-horse-battery-staple")
    registration = await backend.accounts.create_account(
        accounts.RegistrationCommand(normalized_identifier="alice@example.com", display_name="Alice"),
        verified=True,
        now=now,
        event=accounts.SecurityEvent(
            event_id="evt-register", occurred_at=now, operation="local.registration", outcome="created"
        ),
    )
    assert registration.account is not None
    await backend.credentials.create(
        accounts.CredentialState(
            credential_id="password",
            account_id=registration.account.account_id,
            kind="password",
            data={"password_hash": password_hash},
            created_at=now,
        ),
        event=accounts.SecurityEvent(
            event_id="evt-password",
            occurred_at=now,
            operation="local.registration",
            outcome="created",
            account_id=registration.account.account_id,
        ),
    )
    local_auth = accounts.LocalAuth.session(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        store=backend.store,
        secrets=accounts.LocalAuthSecrets.session(purpose_token_pepper=b"p" * 32),
        binding=accounts.SessionBindingConfig(pepper=b"b" * 32, max_age=600),
        password_hasher=hasher,
        rate_limiter=accounts.UnlimitedRateLimiter(),
    )
    mfa_service = accounts.MFAService(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=accounts.AESGCMSecretProtector(active_key=accounts.SecretProtectorKey("v1", b"s" * 32)),
        recovery_peppers=(accounts.RecoveryCodePepper("v1", b"r" * 32),),
    )
    step_up_service = accounts.StepUpService(backend.store)
    mfa_router = accounts.build_mfa_routes(
        step_up=step_up_service, epochs=backend.accounts, mfa=mfa_service, local_auth=local_auth.local_auth_service
    )
    csrf_key = token_hex()
    app = Litestar(
        route_handlers=[mfa_router],
        csrf_config=CSRFConfig(secret=csrf_key),
        middleware=[CookieBackendConfig(secret=bytes(range(16)), secure=True, httponly=True).middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )
    credentials = {"identifier": "alice@example.com", "password": "correct-horse-battery-staple"}

    async with (
        app.lifespan(),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://testserver.local") as first_client,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://testserver.local") as second_client,
    ):
        first_csrf = _seed_csrf(first_client, csrf_key)
        second_csrf = _seed_csrf(second_client, csrf_key)
        assert (await first_client.post("/auth/login", headers=first_csrf, json=credentials)).status_code == 200
        assert (await second_client.post("/auth/login", headers=second_csrf, json=credentials)).status_code == 200

        cookie_before = first_client.cookies.get("session")
        assert cookie_before is not None

        issued = await first_client.post(
            "/auth/step-up/totp-enroll",
            headers=first_csrf,
            json={"method": "password", "credential": "correct-horse-battery-staple"},
        )
        assert issued.status_code == 200
        cookie_after = first_client.cookies.get("session")
        assert cookie_after is not None
        assert cookie_after != cookie_before

        enrolled = await first_client.post(
            "/auth/mfa/totp/enroll",
            headers=first_csrf,
            json={"label": "alice@example.com", "step_up_grant": issued.json()["grant"]},
        )
        assert enrolled.status_code == 201

        second_grant = await first_client.post(
            "/auth/step-up/totp-enroll",
            headers=first_csrf,
            json={"method": "password", "credential": "correct-horse-battery-staple"},
        )
        assert second_grant.status_code == 200

        stolen = await second_client.post(
            "/auth/mfa/totp/enroll",
            headers=second_csrf,
            json={"label": "other-session", "step_up_grant": second_grant.json()["grant"]},
        )
        assert stolen.status_code == 401


@pytest.mark.parametrize("backend_kind", ["cookie", "server_side"])
async def test_step_up_grant_survives_custom_litestar_sessions(backend_kind: str) -> None:
    """Verify non-NativeSessionAuth Litestar sessions bind to stable decrypted state or server session IDs."""
    backend = InMemorySecurityBackend(clock=lambda: _ISSUED_AT)
    step_up_service = accounts.StepUpService(backend.store, clock=lambda: _ISSUED_AT)
    epochs = SimpleNamespace(current_epoch=AsyncOutcome(1, 1, 1, 1, 1, 1))
    harness = _MFAHarness(enable_passkeys=False)

    @post("/seed-session", auth=public())
    async def seed_session(request: Request[Any, Any, Any], data: JSONBody[dict[str, str]]) -> dict[str, str]:
        request.session.clear()
        request.session.update(data)
        return {"seeded": data["token"]}

    @post("/mutate-session", auth=public())
    async def mutate_session(request: Request[Any, Any, Any]) -> dict[str, str]:
        request.session["mutated"] = "yes"
        return {"ok": "true"}

    router = accounts.build_mfa_routes(
        step_up=step_up_service,
        epochs=cast("Any", epochs),
        mfa=cast("Any", harness.mfa),
        local_auth=cast("Any", harness.local_auth),
    )
    security = SecurityConfig(
        slots=(_HeaderSlot(),),
        mechanisms=(
            AuthenticationMechanism(
                authenticator=_HeaderAuthenticator(),
                resolver=_AccountResolver(),
                scheme_name="HeaderAuth",
                security_scheme=SecurityScheme(type="apiKey", name="x-auth", security_scheme_in="header"),
                session_capable=False,
            ),
        ),
    )
    session_middleware = (
        CookieBackendConfig(secret=bytes(range(16)), secure=False, httponly=True).middleware
        if backend_kind == "cookie"
        else ServerSideSessionConfig(secure=False, httponly=True).middleware
    )
    app = Litestar(
        route_handlers=[seed_session, mutate_session, router],
        middleware=[session_middleware],
        stores={"sessions": MemoryStore()},
        openapi_config=None,
        plugins=[SecurityPlugin(security)],
    )
    auth_headers = {"x-auth": "valid"}

    async with (
        app.lifespan(),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver.local") as first_client,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver.local") as second_client,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver.local") as empty_client,
    ):
        assert (
            await first_client.post("/seed-session", json={"user_id": "account-1", "token": "tok-1"})
        ).status_code == 201
        assert (
            await second_client.post("/seed-session", json={"user_id": "account-1", "token": "tok-2"})
        ).status_code == 201

        cookie_before = first_client.cookies.get("session")
        issued = await first_client.post(
            "/auth/step-up/totp-enroll", headers=auth_headers, json={"method": "password", "credential": "pw"}
        )
        assert issued.status_code == 200
        if backend_kind == "cookie":
            assert first_client.cookies.get("session") != cookie_before
        else:
            assert (await first_client.post("/mutate-session")).status_code == 201

        enrolled = await first_client.post(
            "/auth/mfa/totp/enroll",
            headers=auth_headers,
            json={"label": "User", "step_up_grant": issued.json()["grant"]},
        )
        assert enrolled.status_code == 201

        other_grant = await first_client.post(
            "/auth/step-up/totp-enroll", headers=auth_headers, json={"method": "password", "credential": "pw"}
        )
        assert other_grant.status_code == 200
        rejected_other = await second_client.post(
            "/auth/mfa/totp/enroll",
            headers=auth_headers,
            json={"label": "User", "step_up_grant": other_grant.json()["grant"]},
        )
        assert rejected_other.status_code == 401

        rejected_empty = await empty_client.post(
            "/auth/step-up/totp-enroll", headers=auth_headers, json={"method": "password", "credential": "pw"}
        )
        assert rejected_empty.status_code == 401


@pytest.mark.parametrize(
    "bad_epoch", [False, -1, OSError("epoch backend offline")], ids=["bool-epoch", "negative-epoch", "oserror-epoch"]
)
def test_epoch_failures_sanitize_to_service_unavailable(bad_epoch: object) -> None:
    """Verify invalid or raising security epochs map to sanitized 503 responses on issue and consume."""
    harness = _MFAHarness()
    harness.epochs.current_epoch = AsyncOutcome(bad_epoch, bad_epoch)
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        issued = client.post(
            "/auth/step-up/totp-enroll", headers=headers, json={"method": "password", "credential": "pw"}
        )
        consumed = client.post(
            "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "grant"}
        )

    assert issued.status_code == 503
    assert issued.json() == {"status_code": 503, "detail": "Authentication service is unavailable."}
    assert "offline" not in issued.text
    assert consumed.status_code == 503
    assert consumed.json() == {"status_code": 503, "detail": "Authentication service is unavailable."}


def test_step_up_factor_and_issuance_outcomes_sanitize_errors() -> None:
    """Verify password, passkey, and grant issuance failures map to sanitized 401 and 503 responses."""
    harness = _MFAHarness()
    harness.password_outcomes = AsyncOutcome(
        InvalidCredentials(), VerificationUnavailable(), _password_proof(), _password_proof()
    )
    harness.passkey_auth_outcomes = AsyncOutcome(InvalidCredentials(), VerificationUnavailable())
    harness.step_up_issue_outcomes = AsyncOutcome(InvalidCredentials(), VerificationUnavailable())
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        pw_invalid = client.post(
            "/auth/step-up/totp-enroll", headers=headers, json={"method": "password", "credential": "bad"}
        )
        pw_unavailable = client.post(
            "/auth/step-up/totp-enroll", headers=headers, json={"method": "password", "credential": "pw"}
        )
        pk_invalid = client.post(
            "/auth/step-up/passkey-remove", headers=headers, json={"method": "passkey", "credential": "{}"}
        )
        pk_unavailable = client.post(
            "/auth/step-up/passkey-remove", headers=headers, json={"method": "passkey", "credential": "{}"}
        )
        issue_invalid = client.post(
            "/auth/step-up/recovery-codes", headers=headers, json={"method": "password", "credential": "pw"}
        )
        issue_unavailable = client.post(
            "/auth/step-up/recovery-codes", headers=headers, json={"method": "password", "credential": "pw"}
        )

    assert (pw_invalid.status_code, pw_unavailable.status_code) == (401, 503)
    assert (pk_invalid.status_code, pk_unavailable.status_code) == (401, 503)
    assert (issue_invalid.status_code, issue_unavailable.status_code) == (401, 503)


def test_mfa_totp_and_recovery_endpoints_project_typed_outcomes_and_errors() -> None:
    """Verify TOTP enroll, verify, and recovery-code replacement project grants and sanitize failures."""
    harness = _MFAHarness()
    harness.step_up_consume_outcomes = AsyncOutcome(
        _factor_evidence(),
        InvalidCredentials(),
        _factor_evidence(),
        _factor_evidence(),
        InvalidCredentials(),
        _factor_evidence(),
        _factor_evidence(),
    )
    harness.totp_enroll_outcomes = AsyncOutcome(_provisioning_grant(), VerificationUnavailable())
    harness.totp_activate_outcomes = AsyncOutcome(
        accounts.RecoveryCodeGrant(codes=("rc_v1_00000000000000000000000000000000",)),
        InvalidCredentials(),
        VerificationUnavailable(),
    )
    harness.recovery_replace_outcomes = AsyncOutcome(
        accounts.RecoveryCodeGrant(codes=("rc_v1_11111111111111111111111111111111",)),
        InvalidCredentials(),
        VerificationUnavailable(),
    )
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        enrolled = client.post(
            "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "grant"}
        )
        enroll_denied = client.post(
            "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "bad"}
        )
        enroll_unavailable = client.post(
            "/auth/mfa/totp/enroll", headers=headers, json={"label": "User", "step_up_grant": "grant"}
        )
        verified = client.post("/auth/mfa/totp/verify", headers=headers, json={"enrollment_id": "e1", "code": "123456"})
        verify_invalid = client.post(
            "/auth/mfa/totp/verify", headers=headers, json={"enrollment_id": "e1", "code": "000000"}
        )
        verify_unavailable = client.post(
            "/auth/mfa/totp/verify", headers=headers, json={"enrollment_id": "e1", "code": "123456"}
        )
        replaced = client.post("/auth/mfa/recovery-codes", headers=headers, json={"step_up_grant": "grant"})
        replace_step_up_denied = client.post("/auth/mfa/recovery-codes", headers=headers, json={"step_up_grant": "bad"})
        replace_invalid = client.post("/auth/mfa/recovery-codes", headers=headers, json={"step_up_grant": "grant"})
        replace_unavailable = client.post("/auth/mfa/recovery-codes", headers=headers, json={"step_up_grant": "grant"})

    assert enrolled.status_code == 201
    assert enrolled.json()["enrollment_id"] == "enrollment-1"
    assert (enroll_denied.status_code, enroll_unavailable.status_code) == (401, 503)
    assert verified.status_code == 200
    assert verified.json() == {"codes": ["rc_v1_00000000000000000000000000000000"]}
    assert (verify_invalid.status_code, verify_unavailable.status_code) == (401, 503)
    assert replaced.status_code == 200
    assert replaced.json() == {"codes": ["rc_v1_11111111111111111111111111111111"]}
    assert (replace_step_up_denied.status_code, replace_invalid.status_code, replace_unavailable.status_code) == (
        401,
        401,
        503,
    )


@pytest.mark.parametrize("path", ["/auth/mfa/totp/m1/remove", "/auth/passkeys/Y3JlZGVudGlhbA/remove"])
@pytest.mark.parametrize(
    ("outcome", "expected_status", "expected_body"),
    [
        (
            accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.REVOKED),
            200,
            {"detail": "Login method removed."},
        ),
        (
            accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.FINAL_METHOD),
            409,
            {"detail": "At least one viable login method is required."},
        ),
        (
            accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.NOT_FOUND),
            400,
            {"status_code": 400, "detail": "The request is invalid."},
        ),
        (VerificationUnavailable(), 503, {"status_code": 503, "detail": "Authentication service is unavailable."}),
    ],
    ids=["revoked", "final-method", "not-found", "unavailable"],
)
def test_removal_outcomes_keep_their_http_classification(
    path: str, outcome: object, expected_status: int, expected_body: dict[str, object]
) -> None:
    """Verify TOTP and passkey removal endpoints map REVOKED, FINAL_METHOD, NOT_FOUND, and unavailable outcomes."""
    harness = _MFAHarness()
    harness.totp_remove_outcomes = AsyncOutcome(outcome)
    harness.passkey_remove_outcomes = AsyncOutcome(outcome)
    app, _ = _mfa_http_app(harness)

    with TestClient(app) as client:
        response = client.post(
            path, headers={"x-auth": "valid", "authorization": "Bearer transport"}, json={"step_up_grant": "grant"}
        )

    assert response.status_code == expected_status
    assert response.json() == expected_body


def test_passkey_ceremony_inventory_and_removal_validation_over_http() -> None:
    """Verify passkey options, registration, safe listing, step-up denial, and malformed base64 removal."""
    harness = _MFAHarness()
    harness.step_up_consume_outcomes = AsyncOutcome(
        InvalidCredentials(), _factor_evidence(), InvalidCredentials(), _factor_evidence(), InvalidCredentials()
    )
    harness.reg_options_outcomes = AsyncOutcome(VerificationUnavailable())
    harness.reg_verify_outcomes = AsyncOutcome(
        SimpleNamespace(credential_id=b"credential"),
        SimpleNamespace(credential_id=b"credential"),
        InvalidCredentials(),
        VerificationUnavailable(),
    )
    harness.auth_options_outcomes = AsyncOutcome(_webauthn_options(), VerificationUnavailable(), InvalidCredentials())
    harness.list_outcomes = AsyncOutcome((_passkey_metadata(),), VerificationUnavailable())
    app, _ = _mfa_http_app(harness)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        reg_step_up_denied = client.post(
            "/auth/passkeys/registration/options", headers=headers, json={"user_name": "User", "step_up_grant": "bad"}
        )
        reg_options_503 = client.post(
            "/auth/passkeys/registration/options", headers=headers, json={"user_name": "User", "step_up_grant": "ok"}
        )
        reg_ok = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "account-1", "response": "{}"}
        )
        reg_mismatch = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "other", "response": "{}"}
        )
        reg_missing_account = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"response": "{}"}
        )
        reg_invalid = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "account-1", "response": "{}"}
        )
        reg_unavailable = client.post(
            "/auth/passkeys/registration/verify", headers=headers, json={"account_id": "account-1", "response": "{}"}
        )
        auth_opts = client.post("/auth/passkeys/authentication/options", json={"account_id": "account-1"})
        auth_opts_503 = client.post("/auth/passkeys/authentication/options", json={"account_id": "account-1"})
        auth_opts_refused = client.post("/auth/passkeys/authentication/options", json={})
        listed = client.get("/auth/passkeys", headers=headers)
        listed_503 = client.get("/auth/passkeys", headers=headers)
        totp_remove_denied = client.post("/auth/mfa/totp/m1/remove", headers=headers, json={"step_up_grant": "bad"})
        bad_b64 = client.post("/auth/passkeys/a/remove", headers=headers, json={"step_up_grant": "grant"})
        pk_remove_denied = client.post(
            "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=headers, json={"step_up_grant": "bad"}
        )

    assert (reg_step_up_denied.status_code, reg_options_503.status_code) == (401, 503)
    assert reg_ok.status_code == 201
    assert reg_ok.json() == {"detail": "Passkey registered."}
    assert (
        reg_mismatch.status_code,
        reg_missing_account.status_code,
        reg_invalid.status_code,
        reg_unavailable.status_code,
    ) == (401, 201, 401, 503)
    assert auth_opts.status_code == 200
    assert isinstance(auth_opts.json()["binding"], str)
    assert auth_opts.json()["binding"] != ""
    assert auth_opts_503.status_code == 503
    assert auth_opts_refused.status_code == 400
    assert listed.status_code == 200
    assert listed.json()[0]["credential_id"] == "Y3JlZGVudGlhbA"
    assert "public_key" not in listed.text
    assert listed_503.status_code == 503
    assert (totp_remove_denied.status_code, bad_b64.status_code, pk_remove_denied.status_code) == (401, 400, 401)
    assert bad_b64.json() == {"status_code": 400, "detail": "The request is invalid."}


@pytest.mark.parametrize(
    ("session_capable", "token_capable"), [(True, False), (False, True)], ids=["session-only", "tokens-only"]
)
def test_passkey_single_transport_authentication_verify_enforces_csrf_and_transport(
    *, session_capable: bool, token_capable: bool
) -> None:
    """Verify single-transport passkey verification requires CSRF only when session-capable."""
    harness = _MFAHarness()
    app, csrf_key = _mfa_http_app(harness, session_capable=session_capable, token_capable=token_capable)
    requested_transport = "session" if session_capable else "tokens"
    payload = {"account_id": "account-1", "response": "{}", "binding": "ceremony-binding"}

    with TestClient(app) as client:
        without_csrf = client.post("/auth/passkeys/authentication/verify", json=payload)
        if session_capable:
            assert without_csrf.status_code == 403
            csrf_headers = _seed_csrf(client, csrf_key)
            verified = client.post("/auth/passkeys/authentication/verify", headers=csrf_headers, json=payload)
        else:
            verified = without_csrf

    assert verified.status_code == 200
    expected_body = (
        {"account_id": "account-1", "display_name": None}
        if session_capable
        else {
            "access_token": _TEST_ACCESS_TOKEN,
            "refresh_token": _TEST_REFRESH_TOKEN,
            "expires_in": 900,
            "token_type": "Bearer",
        }
    )
    assert verified.json() == expected_body
    assert harness.transports == [requested_transport]


@pytest.mark.parametrize(
    ("session_capable", "token_capable", "override_transport"),
    [(True, False, "tokens"), (False, True, "session")],
    ids=["session-pinned-ignores-tokens", "tokens-pinned-ignores-session"],
)
def test_passkey_single_transport_verify_rejects_client_transport_override(
    override_transport: str, *, session_capable: bool, token_capable: bool
) -> None:
    """Verify single-transport routes reject unknown client transport fields and preserve CSRF checks."""
    harness = _MFAHarness()
    app, csrf_key = _mfa_http_app(harness, session_capable=session_capable, token_capable=token_capable)
    payload = {
        "account_id": "account-1",
        "response": "{}",
        "binding": "ceremony-binding",
        "transport": override_transport,
    }

    with TestClient(app) as client:
        without_csrf = client.post("/auth/passkeys/authentication/verify", json=payload)
        if session_capable:
            assert without_csrf.status_code == 403
            csrf_headers = _seed_csrf(client, csrf_key)
            verified = client.post("/auth/passkeys/authentication/verify", headers=csrf_headers, json=payload)
        else:
            verified = without_csrf

    assert verified.status_code == 400
    assert harness.transports == []


@pytest.mark.parametrize(
    ("session_capable", "token_capable", "mismatched_outcome"),
    [
        (
            True,
            False,
            accounts.TokenPair(access_token=_TEST_ACCESS_TOKEN, refresh_token=_TEST_REFRESH_TOKEN, expires_in=900),
        ),
        (False, True, accounts.LocalAccount(account_id="account-1")),
    ],
    ids=["session-route-rejects-token-pair", "tokens-route-rejects-local-account"],
)
def test_passkey_verify_fails_closed_on_mismatched_transport_result(
    mismatched_outcome: object, *, session_capable: bool, token_capable: bool
) -> None:
    """Verify mismatched transport results fail closed with HTTP 503."""
    harness = _MFAHarness()
    harness.verified_login_outcomes = AsyncOutcome(mismatched_outcome)
    app, csrf_key = _mfa_http_app(harness, session_capable=session_capable, token_capable=token_capable)

    with TestClient(app) as client:
        headers = _seed_csrf(client, csrf_key) if session_capable else {}
        response = client.post(
            "/auth/passkeys/authentication/verify",
            headers=headers,
            json={"account_id": "account-1", "response": "{}", "binding": "ceremony-binding"},
        )

    assert response.status_code == 503
    assert response.json() == {"status_code": 503, "detail": "Authentication service is unavailable."}


def test_passkey_controller_return_annotations_and_openapi_schemas_are_concrete() -> None:
    """Verify passkey controller methods expose concrete Response[...] annotations and OpenAPI schemas."""
    options_fn = mfa_controllers._PasskeyController._options_response  # noqa: SLF001
    assert get_type_hints(options_fn)["return"] == Response[accounts.PasskeyOptions]
    assert (
        get_type_hints(mfa_controllers._PASSKEY_SESSION_AUTH_CONTROLLER.authentication_verify.fn)[  # noqa: SLF001
            "return"
        ]
        == Response[accounts.LocalAccount]
    )
    assert (
        get_type_hints(mfa_controllers._PASSKEY_HYBRID_SESSION_CONTROLLER.authentication_verify.fn)[  # noqa: SLF001
            "return"
        ]
        == Response[accounts.LocalAccount]
    )
    assert (
        get_type_hints(mfa_controllers._PASSKEY_TOKEN_AUTH_CONTROLLER.authentication_verify.fn)[  # noqa: SLF001
            "return"
        ]
        == Response[accounts.TokenPair]
    )
    assert (
        get_type_hints(mfa_controllers._PASSKEY_HYBRID_TOKEN_CONTROLLER.authentication_verify.fn)[  # noqa: SLF001
            "return"
        ]
        == Response[accounts.TokenPair]
    )

    harness = _MFAHarness()
    session_app, _ = _mfa_http_app(harness, session_capable=True, openapi=True)
    token_app, _ = _mfa_http_app(harness, token_capable=True, openapi=True)
    session_ref = (
        session_app.openapi_schema
        .paths["/auth/passkeys/authentication/verify"]
        .post.responses["200"]
        .content["application/json"]
        .schema.ref
    )
    token_ref = (
        token_app.openapi_schema
        .paths["/auth/passkeys/authentication/verify"]
        .post.responses["200"]
        .content["application/json"]
        .schema.ref
    )
    assert session_ref is not None
    assert "LocalAccount" in session_ref
    assert token_ref is not None
    assert "TokenPair" in token_ref


@pytest.mark.parametrize(
    "bad_credential_id",
    ["abc=", "not+valid/", "a", "%C3%A9"],
    ids=["padded", "standard-base64-chars", "non-canonical-length", "non-ascii"],
)
def test_passkey_removal_rejects_non_canonical_base64url_with_problem_details(bad_credential_id: str) -> None:
    """Verify strict base64url decode and NOT_FOUND raise HTTP 400 aligned with ProblemDetailsPlugin."""
    harness = _MFAHarness()
    app, _ = _mfa_http_app(harness, problem_details=True)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        response = client.post(
            f"/auth/passkeys/{bad_credential_id}/remove", headers=headers, json={"step_up_grant": "grant"}
        )

    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json() == {"status": 400, "title": "The request is invalid.", "detail": "Bad Request"}


def test_passkey_removal_not_found_and_final_method_match_problem_details_contract() -> None:
    """Verify NOT_FOUND raises 400 problem details while FINAL_METHOD preserves 409 OperationMessage."""
    harness = _MFAHarness()
    harness.passkey_remove_outcomes = AsyncOutcome(
        accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.NOT_FOUND),
        accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.FINAL_METHOD),
    )
    app, _ = _mfa_http_app(harness, problem_details=True)
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        not_found = client.post(
            "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=headers, json={"step_up_grant": "grant"}
        )
        final_method = client.post(
            "/auth/passkeys/Y3JlZGVudGlhbA/remove", headers=headers, json={"step_up_grant": "grant"}
        )

    assert not_found.status_code == 400
    assert not_found.headers["content-type"].startswith("application/problem+json")
    assert not_found.json() == {"status": 400, "title": "The request is invalid.", "detail": "Bad Request"}
    assert final_method.status_code == 409
    assert final_method.json() == {"detail": "At least one viable login method is required."}


def test_custom_step_up_factor_and_purposes_enforce_allowlist_and_rate_limit() -> None:
    """Verify custom async StepUpFactor callbacks execute for configured purposes and reject others."""
    seen: list[tuple[str, str, str]] = []

    async def hardware_key_factor(
        account_id: str, credential: str, request: Request[Any, Any, Any]
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        seen.append((account_id, credential, request.url.path))
        if credential != "proof":
            return InvalidCredentials()
        return AuthenticationEvidence(
            mechanism="hardware-key",
            slot="mfa",
            authenticated_at=_ISSUED_AT,
            expires_at=_EXPIRES_AT,
            methods=frozenset({"hardware-key"}),
            amr=("hwk",),
        )

    harness = _MFAHarness()
    rate_limits = _RecordingRateLimits(outcome=None)
    app, _ = _mfa_http_app(
        harness,
        rate_limits=rate_limits,
        step_up_factors={"hardware-key": hardware_key_factor},
        step_up_purposes={"billing-transfer": frozenset({"hardware-key"})},
    )
    headers = {"x-auth": "valid", "authorization": "Bearer transport"}

    with TestClient(app) as client:
        issued = client.post(
            "/auth/step-up/billing-transfer", headers=headers, json={"method": "hardware-key", "credential": "proof"}
        )
        disallowed_factor = client.post(
            "/auth/step-up/billing-transfer", headers=headers, json={"method": "password", "credential": "pw"}
        )
        unknown_purpose = client.post(
            "/auth/step-up/other-transfer", headers=headers, json={"method": "hardware-key", "credential": "proof"}
        )
        bad_proof = client.post(
            "/auth/step-up/billing-transfer", headers=headers, json={"method": "hardware-key", "credential": "wrong"}
        )

    assert issued.status_code == 200
    assert issued.json()["purpose"] == "billing-transfer"
    assert issued.json()["grant"] == "step-up-grant"
    assert disallowed_factor.status_code == 401
    assert unknown_purpose.status_code == 401
    assert bad_proof.status_code == 401
    assert seen == [
        ("account-1", "proof", "/auth/step-up/billing-transfer"),
        ("account-1", "wrong", "/auth/step-up/billing-transfer"),
    ]
    assert rate_limits.calls == [
        ("step_up.hardware-key", None, "account-1"),
        ("step_up.hardware-key", None, "account-1"),
    ]


@pytest.mark.parametrize(
    "step_up_factors",
    [{"   ": AsyncOutcome()}, {"hardware-key": lambda *_args: None}],
    ids=["blank-factor-name", "sync-factor-callback"],
)
def test_build_mfa_routes_rejects_invalid_custom_step_up_factors(step_up_factors: dict[str, Any]) -> None:
    """Verify custom step-up factor registration rejects blank names and synchronous callables."""
    harness = _MFAHarness()
    with pytest.raises(ImproperlyConfiguredException):
        accounts.build_mfa_routes(
            step_up=cast("Any", harness.step_up),
            epochs=cast("Any", harness.epochs),
            mfa=cast("Any", harness.mfa),
            step_up_factors=step_up_factors,
        )


def test_accounts_controllers_lazy_exports_include_local_auth_controller_and_step_up_factor() -> None:
    """Verify LocalAuthController and StepUpFactor are lazily exported from accounts.controllers."""
    assert "LocalAuthController" in account_controllers.__all__
    assert "StepUpFactor" in account_controllers.__all__
    assert account_controllers.LocalAuthController is local_controllers.LocalAuthController
    assert account_controllers.StepUpFactor is mfa_controllers.StepUpFactor


def test_passkey_hybrid_authentication_verify_splits_csrf_and_fixes_transport() -> None:
    """Verify hybrid passkey authentication fixes transport by route and enforces CSRF on session verify."""
    harness = _MFAHarness()
    app, csrf_key = _mfa_http_app(harness, session_capable=True, token_capable=True)
    token_payload = {"account_id": "account-1", "response": "{}", "binding": "b1"}
    session_payload = {"account_id": "account-1", "response": "{}", "binding": "b2"}

    with TestClient(app) as client:
        single_route = client.post("/auth/passkeys/authentication/verify", json=token_payload)
        token_ok = client.post("/auth/passkeys/authentication/tokens/verify", json=token_payload)
        session_blocked = client.post("/auth/passkeys/authentication/session/verify", json=session_payload)
        csrf_headers = _seed_csrf(client, csrf_key)
        session_ok = client.post(
            "/auth/passkeys/authentication/session/verify", headers=csrf_headers, json=session_payload
        )

    assert single_route.status_code == 404
    assert token_ok.status_code == 200
    assert session_blocked.status_code == 403
    assert session_ok.status_code == 200
    assert harness.transports == ["tokens", "session"]


def test_passkey_authentication_verify_sanitizes_missing_binding_and_login_failures() -> None:
    """Verify passkey authentication rejects missing bindings and sanitizes factor or login failures."""
    harness = _MFAHarness()
    verified_outcome = accounts.VerifiedPasskeyAuthentication(account_id="account-1", evidence=_factor_evidence())
    harness.passkey_auth_outcomes = AsyncOutcome(
        InvalidCredentials(), VerificationUnavailable(), verified_outcome, verified_outcome
    )
    harness.verified_login_outcomes = AsyncOutcome(InvalidCredentials(), VerificationUnavailable())
    app, _ = _mfa_http_app(harness, token_capable=True)

    with TestClient(app) as client:
        missing_binding = client.post(
            "/auth/passkeys/authentication/verify", json={"account_id": "account-1", "response": "{}"}
        )
        factor_invalid = client.post(
            "/auth/passkeys/authentication/verify", json={"account_id": "account-1", "response": "{}", "binding": "b1"}
        )
        factor_unavailable = client.post(
            "/auth/passkeys/authentication/verify", json={"account_id": "account-1", "response": "{}", "binding": "b1"}
        )
        login_invalid = client.post(
            "/auth/passkeys/authentication/verify", json={"account_id": "account-1", "response": "{}", "binding": "b1"}
        )
        login_unavailable = client.post(
            "/auth/passkeys/authentication/verify", json={"account_id": "account-1", "response": "{}", "binding": "b1"}
        )

    assert missing_binding.status_code == 401
    assert (factor_invalid.status_code, factor_unavailable.status_code) == (401, 503)
    assert (login_invalid.status_code, login_unavailable.status_code) == (401, 503)


@pytest.mark.parametrize(
    ("session_capable", "token_capable", "client_key", "limiter"),
    [(True, False, "peer", None), (False, True, None, accounts.UnlimitedRateLimiter())],
    ids=["session-only-client-bucket", "tokens-only-edge-limited"],
)
def test_usernameless_passkey_authentication_establishes_transport_for_credential_owner(
    *, session_capable: bool, token_capable: bool, client_key: str | None, limiter: object
) -> None:
    """Verify usernameless options and verify resolve the credential owner under a usable limiter."""
    harness = _MFAHarness()
    harness.passkey_auth_outcomes = AsyncOutcome(
        accounts.VerifiedPasskeyAuthentication(account_id="resolved-owner", evidence=_factor_evidence())
    )
    rate_limits = _RecordingRateLimits(outcome=None, limiter=limiter)
    app, csrf_key = _mfa_http_app(
        harness,
        rate_limits=rate_limits,
        client_key=(lambda _connection: client_key) if client_key is not None else None,
        session_capable=session_capable,
        token_capable=token_capable,
    )

    with TestClient(app) as client:
        options = client.post("/auth/passkeys/authentication/options", json={})
        headers = _seed_csrf(client, csrf_key) if session_capable else {}
        verified = client.post(
            "/auth/passkeys/authentication/verify",
            headers=headers,
            json={"response": "{}", "binding": options.json()["binding"]},
        )

    assert options.status_code == 200
    assert isinstance(options.json()["binding"], str)
    assert verified.status_code == 200
    expected_body = (
        {"account_id": "resolved-owner", "display_name": None}
        if session_capable
        else {
            "access_token": _TEST_ACCESS_TOKEN,
            "refresh_token": _TEST_REFRESH_TOKEN,
            "expires_in": 900,
            "token_type": "Bearer",
        }
    )
    assert verified.json() == expected_body
    assert harness.auth_account_ids == [None, None]
    assert harness.login_account_ids == ["resolved-owner"]
    assert rate_limits.calls == [
        ("local.passkey.authentication.options", client_key, None),
        ("local.passkey.assert", client_key, None),
    ]


def test_usernameless_passkey_requests_fail_closed_when_no_bucket_identifies_the_caller() -> None:
    """Verify a usernameless request with no client key is refused before any challenge is created."""
    harness = _MFAHarness()
    rate_limits = _RecordingRateLimits(outcome=None)
    app, _ = _mfa_http_app(harness, rate_limits=rate_limits, token_capable=True, session_capable=False)

    with TestClient(app) as client:
        options = client.post("/auth/passkeys/authentication/options", json={})
        verified = client.post("/auth/passkeys/authentication/verify", json={"response": "{}", "binding": "binding"})
        bound = client.post("/auth/passkeys/authentication/options", json={"account_id": "account-1"})

    assert (options.status_code, verified.status_code, bound.status_code) == (503, 503, 200)
    assert harness.auth_account_ids == ["account-1"]
    assert rate_limits.calls == [("local.passkey.authentication.options", None, "account-1")]


class _HeaderSlot:
    def __init__(self, name: str = "header", header: str = "x-auth") -> None:
        self.name = name
        self.header = header

    def extract(self, connection: ASGIConnection[Any, Any, Any, Any]) -> CredentialExtraction[str]:
        value = connection.headers.get(self.header)
        if value is None:
            return NoCredentials()
        if value != "valid":
            return InvalidCredentials()
        return PresentedCredential("account-1")


class _HeaderAuthenticator:
    participates_by_default = True

    def __init__(self, name: str = "header", slot: str = "header") -> None:
        self.name = name
        self.slot = slot

    async def authenticate(self, credential: str, connection: ASGIConnection[Any, Any, Any, Any]) -> Authenticated[str]:
        del connection
        return Authenticated(
            claims=credential,
            evidence=AuthenticationEvidence(mechanism=self.name, slot=self.slot, authenticated_at=_ISSUED_AT),
        )


class _AccountResolver:
    async def resolve(self, claims: str) -> Principal[object]:
        return Principal(id=claims)


class _RecordingRateLimits:
    def __init__(self, outcome: object = None, limiter: object = None) -> None:
        self.outcome = outcome
        self.limiter = limiter
        self.calls: list[tuple[str, str | None, str | None]] = []

    async def check(self, operation: str, *, client_key: str | None = None, identifier: str | None = None) -> object:
        self.calls.append((operation, client_key, identifier))
        return self.outcome


class _MFAHarness:
    def __init__(self, *, enable_passkeys: bool = True, enable_local_auth: bool = True) -> None:
        self.enable_passkeys = enable_passkeys
        self.enable_local_auth = enable_local_auth
        self.reject_empty_binding = False
        self.bindings: list[tuple[str, bytes]] = []
        self.transports: list[str | None] = []
        self.auth_account_ids: list[str | None] = []
        self.login_account_ids: list[str] = []
        self.epochs = SimpleNamespace(current_epoch=self._default_epoch)
        self.password_outcomes: AsyncOutcome | None = None
        self.passkey_auth_outcomes: AsyncOutcome | None = None
        self.verified_login_outcomes: AsyncOutcome | None = None
        self.step_up_issue_outcomes: AsyncOutcome | None = None
        self.step_up_consume_outcomes: AsyncOutcome | None = None
        self.totp_enroll_outcomes: AsyncOutcome | None = None
        self.totp_activate_outcomes: AsyncOutcome | None = None
        self.totp_remove_outcomes: AsyncOutcome | None = None
        self.recovery_replace_outcomes: AsyncOutcome | None = None
        self.reg_options_outcomes: AsyncOutcome | None = None
        self.reg_verify_outcomes: AsyncOutcome | None = None
        self.auth_options_outcomes: AsyncOutcome | None = None
        self.list_outcomes: AsyncOutcome | None = None
        self.passkey_remove_outcomes: AsyncOutcome | None = None
        self.step_up = SimpleNamespace(issue=self.issue_step_up, consume=self.consume_step_up)
        self.mfa = SimpleNamespace(
            begin_totp_enrollment=self.begin_totp_enrollment,
            activate_totp_with_recovery_codes=self.activate_totp_with_recovery_codes,
            remove_totp_method=self.remove_totp_method,
            generate_recovery_codes=self.generate_recovery_codes,
        )
        self.passkeys = (
            SimpleNamespace(
                authenticate=self.authenticate,
                verify_authentication=self.verify_authentication,
                begin_registration=self.begin_registration,
                verify_registration=self.verify_registration,
                begin_authentication=self.begin_authentication,
                list_credentials=self.list_credentials,
                remove_credential=self.remove_credential,
            )
            if enable_passkeys
            else None
        )
        self.local_auth = (
            SimpleNamespace(
                password_reauthentication=SimpleNamespace(verify=self.verify_password),
                verified_login=self.verified_login,
            )
            if enable_local_auth
            else None
        )

    async def issue_step_up(self, **kwargs: Any) -> object:
        binding = cast("bytes", kwargs["transport_binding"])
        purpose = cast("str", kwargs["purpose"])
        self.bindings.append(("step_up.issue", binding))
        if self.reject_empty_binding and not binding:
            return InvalidCredentials()
        if self.step_up_issue_outcomes is not None:
            return await self.step_up_issue_outcomes()
        return accounts.StepUpCredential(
            token="step-up-grant",  # noqa: S106
            purpose=purpose,
            expires_at=_EXPIRES_AT,
        )

    async def consume_step_up(self, _grant: str, **kwargs: Any) -> object:
        binding = cast("bytes", kwargs["transport_binding"])
        self.bindings.append(("step_up.consume", binding))
        if self.reject_empty_binding and not binding:
            return InvalidCredentials()
        if self.step_up_consume_outcomes is not None:
            return await self.step_up_consume_outcomes()
        return _factor_evidence()

    async def verify_password(self, account_id: str, password: str) -> object:
        del account_id, password
        if self.password_outcomes is not None:
            return await self.password_outcomes()
        return _password_proof()

    async def verified_login(
        self, request: object, account_id: str, *, transport: str | None, evidence: object
    ) -> object:
        del request, evidence
        self.transports.append(transport)
        self.login_account_ids.append(account_id)
        if self.verified_login_outcomes is not None:
            return await self.verified_login_outcomes()
        if transport == "tokens":
            return accounts.TokenPair(
                access_token=_TEST_ACCESS_TOKEN, refresh_token=_TEST_REFRESH_TOKEN, expires_in=900
            )
        return accounts.LocalAccount(account_id=account_id)

    async def begin_totp_enrollment(self, account_id: str, *, label: str) -> object:
        del account_id, label
        if self.totp_enroll_outcomes is not None:
            return await self.totp_enroll_outcomes()
        return _provisioning_grant()

    async def activate_totp_with_recovery_codes(self, account_id: str, enrollment_id: str, code: str) -> object:
        del account_id, enrollment_id, code
        if self.totp_activate_outcomes is not None:
            return await self.totp_activate_outcomes()
        return accounts.RecoveryCodeGrant(codes=("rc_v1_00000000000000000000000000000000",))

    async def remove_totp_method(self, account_id: str, method_id: str) -> object:
        del account_id, method_id
        if self.totp_remove_outcomes is not None:
            return await self.totp_remove_outcomes()
        return accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.REVOKED)

    async def generate_recovery_codes(self, account_id: str) -> object:
        del account_id
        if self.recovery_replace_outcomes is not None:
            return await self.recovery_replace_outcomes()
        return accounts.RecoveryCodeGrant(codes=("rc_v1_00000000000000000000000000000000",))

    async def authenticate(self, account_id: str | None = None, *, binding: bytes, response: str) -> object:
        del response
        self.auth_account_ids.append(account_id)
        self.bindings.append(("passkeys.authenticate", binding))
        if self.passkey_auth_outcomes is not None:
            return await self.passkey_auth_outcomes()
        return accounts.VerifiedPasskeyAuthentication(account_id=account_id or "account-1", evidence=_factor_evidence())

    async def verify_authentication(self, account_id: str | None = None, *, binding: bytes, response: str) -> object:
        del account_id, response
        self.bindings.append(("passkeys.verify_authentication", binding))
        if self.passkey_auth_outcomes is not None:
            return await self.passkey_auth_outcomes()
        return _factor_evidence()

    async def begin_registration(self, account_id: str, *, user_name: str, binding: bytes) -> object:
        del account_id, user_name
        self.bindings.append(("passkeys.begin_registration", binding))
        if self.reg_options_outcomes is not None:
            return await self.reg_options_outcomes()
        return _webauthn_options()

    async def verify_registration(self, account_id: str, *, binding: bytes, response: str) -> object:
        del account_id, response
        self.bindings.append(("passkeys.verify_registration", binding))
        if self.reg_verify_outcomes is not None:
            return await self.reg_verify_outcomes()
        return SimpleNamespace(credential_id=b"credential")

    async def begin_authentication(self, account_id: str | None = None, *, binding: bytes) -> object:
        self.auth_account_ids.append(account_id)
        self.bindings.append(("passkeys.begin_authentication", binding))
        if self.auth_options_outcomes is not None:
            return await self.auth_options_outcomes()
        return _webauthn_options()

    async def list_credentials(self, account_id: str) -> object:
        del account_id
        if self.list_outcomes is not None:
            return await self.list_outcomes()
        return (_passkey_metadata(),)

    async def remove_credential(self, account_id: str, credential_id: bytes) -> object:
        del account_id
        assert credential_id == b"credential"
        if self.passkey_remove_outcomes is not None:
            return await self.passkey_remove_outcomes()
        return accounts.RevokeLoginMethodOutcome(accounts.RevokeLoginMethodStatus.REVOKED)

    @staticmethod
    async def _default_epoch(_account_id: str) -> int:
        return 1


def _password_proof() -> accounts.PasswordReauthenticationProof:
    return accounts.PasswordReauthenticationProof(
        account_id="account-1", security_epoch=1, authenticated_at=_ISSUED_AT, expires_at=_EXPIRES_AT
    )


def _factor_evidence() -> AuthenticationEvidence:
    return AuthenticationEvidence(
        mechanism="totp", slot="mfa", authenticated_at=_ISSUED_AT, methods=frozenset({"totp"})
    )


def _provisioning_grant() -> accounts.TOTPProvisioningGrant:
    return accounts.TOTPProvisioningGrant(
        enrollment_id="enrollment-1",
        method_id="method-1",
        provisioning_uri="otpauth://totp/Example?secret=SECRET",
        expires_at=_EXPIRES_AT,
    )


def _webauthn_options() -> accounts.WebAuthnOptions:
    return accounts.WebAuthnOptions(challenge="challenge", json='{"challenge":"challenge"}', expires_at=_EXPIRES_AT)


def _passkey_metadata() -> accounts.PasskeyMetadata:
    return accounts.PasskeyMetadata(
        credential_id="Y3JlZGVudGlhbA",
        display_name="Laptop",
        backup_eligible=True,
        backup_state=False,
        suspect=False,
        created_at=_ISSUED_AT,
        last_used_at=None,
    )


def _client_key_callback(mode: str) -> Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] | None:
    if mode == "none":
        return None
    if mode == "named":
        return lambda _request: "edge-client"

    def _fail(_request: ASGIConnection[Any, Any, Any, Any]) -> str | None:
        raise RuntimeError

    return _fail


def _router_paths(router: Any) -> set[str]:
    return {path for path, _ in iter_router_handlers(router)}


def _seed_csrf(client: Any, csrf_key: str) -> dict[str, str]:
    value = generate_csrf_token(csrf_key)
    client.cookies.set("csrftoken", value)
    return {"x-csrftoken": value}


def _mfa_http_app(
    harness: _MFAHarness,
    *,
    rate_limits: _RecordingRateLimits | None = None,
    client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] | None = None,
    step_up_factors: dict[str, mfa_controllers.StepUpFactor] | None = None,
    step_up_purposes: dict[str, frozenset[str]] | None = None,
    session_capable: bool = False,
    token_capable: bool = False,
    openapi: bool = False,
    problem_details: bool = False,
) -> tuple[Litestar, str]:
    csrf_key = token_hex()
    router = accounts.build_mfa_routes(
        step_up=cast("Any", harness.step_up),
        epochs=cast("Any", harness.epochs),
        mfa=cast("Any", harness.mfa),
        passkeys=cast("Any", harness.passkeys),
        rate_limits=cast("Any", rate_limits),
        client_key=client_key,
        local_auth=cast("Any", harness.local_auth),
        step_up_factors=step_up_factors or {},
        step_up_purposes=step_up_purposes or {},
        session_capable=session_capable,
        token_capable=token_capable,
    )
    security = SecurityConfig(
        slots=(_HeaderSlot(),),
        mechanisms=(
            AuthenticationMechanism(
                authenticator=_HeaderAuthenticator(),
                resolver=_AccountResolver(),
                scheme_name="HeaderAuth",
                security_scheme=SecurityScheme(type="apiKey", name="x-auth", security_scheme_in="header"),
                session_capable=False,
            ),
        ),
    )
    plugins: list[Any] = [SecurityPlugin(security)]
    if problem_details:
        plugins.append(ProblemDetailsPlugin(ProblemDetailsConfig(enable_for_all_http_exceptions=True)))
    app = Litestar(
        route_handlers=[router],
        csrf_config=CSRFConfig(secret=csrf_key) if session_capable else None,
        openapi_config=OpenAPIConfig(title="MFA Test", version="1.0.0") if openapi else None,
        plugins=plugins,
    )
    return app, csrf_key
