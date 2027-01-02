"""Unit tests for local access-token issuance, verification, and password login."""

import json
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import pytest
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security.accounts as accounts_module
import litestar_security.accounts._access_tokens as access_tokens_module
from litestar_security._store import resolve_security_store
from litestar_security.accounts.operations import LOGIN, RATE_LIMITED_OPERATIONS, REGISTRATION
from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence, AuthorizationSnapshot, Principal
from litestar_security.providers.jwt import JWTClaims, JWTValidationConfig, LocalKeyRing, build_access_token_claims
from litestar_security.providers.jwt import _claims as jwt_claims
from litestar_security.testing import FakeClock, InMemorySecurityBackend
from tests.fixtures.accounts import (
    InvalidAssuranceVerifier,
    PasswordLogin,
    RefreshTokens,
    _AccessSigner,
    _local_access_account,
    _LocalAccessStore,
    _PasswordHasher,
    _RefreshEntropy,
)

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_JWT_ISSUER = "https://issuer.example"
_JWT_AUDIENCE = "litestar-security"


@pytest.mark.parametrize("scope", ["admin read", "admin\tread", '"quoted', "back\\slash", "é"])
def test_access_token_claims_reject_non_oauth_scope_tokens(scope: str) -> None:
    with pytest.raises(ValueError, match="scope"):
        build_access_token_claims(
            issuer=_JWT_ISSUER,
            audience=_JWT_AUDIENCE,
            subject="account-1",
            client_id="local",
            security_epoch=1,
            now=_JWT_NOW,
            lifetime=timedelta(minutes=10),
            scopes=frozenset({scope}),
        )


async def test_local_access_issue_cross_verifies_exact_minimal_claims_without_generic_scope_grants(
    local_key_ring: LocalKeyRing,
) -> None:
    issued, outcome = await _issue_and_verify_minimal_access_token(local_key_ring)

    assert (issued.token_type, issued.expires_in) == ("Bearer", 600)
    assert "access_token" not in repr(issued)
    assert outcome.grants == AuthorizationSnapshot()
    assert outcome.claims.raw == {
        "iss": local_key_ring.issuer,
        "sub": "account-1",
        "aud": _JWT_AUDIENCE,
        "exp": int((_JWT_NOW + timedelta(minutes=10)).timestamp()),
        "iat": int(_JWT_NOW.timestamp()),
        "client_id": "local-web",
        "jti": "access-token-1",
        "se": 3,
        "scope": "read write",
    }


@pytest.mark.parametrize(
    "forbidden", ["person@example.com", "Local Person", "application object", "password", "roles", "team"]
)
async def test_local_access_issue_omits_forbidden_claims(forbidden: str, local_key_ring: LocalKeyRing) -> None:
    _, outcome = await _issue_and_verify_minimal_access_token(local_key_ring)

    assert forbidden not in json.dumps(dict(outcome.claims.raw))


async def test_local_access_token_preserves_passkey_assurance(local_key_ring: LocalKeyRing) -> None:
    validation = JWTValidationConfig(
        issuer=local_key_ring.issuer,
        audiences=frozenset({_JWT_AUDIENCE}),
        algorithms=frozenset(key.algorithm for key in local_key_ring.all_verification_keys),
        required_claims=frozenset({"se"}),
        maximum_lifetime=timedelta(minutes=10),
    )
    issuer = accounts_module.LocalAccessTokenIssuer(
        signer=local_key_ring.build_signer(),
        issuer=local_key_ring.issuer,
        audience=_JWT_AUDIENCE,
        clock=lambda: _JWT_NOW,
        token_ids=lambda: "passkey-access-token",
    )
    evidence = AuthenticationEvidence(
        mechanism="passkey",
        slot="mfa",
        authenticated_at=_JWT_NOW,
        methods=frozenset({"passkey"}),
        traits=frozenset({"phishing-resistant", "user-verified"}),
        amr=("passkey",),
    )
    issued = await issuer.issue(_local_access_account(), evidence=evidence)
    assert isinstance(issued, accounts_module.LocalAccessToken)
    verifier = access_tokens_module.LocalAccessVerifier(
        config=validation,
        verifier=local_key_ring.build_verifier(validation, mechanism_name="bearer", slot_name="local"),
    )

    outcome = await verifier.verify(issued.access_token, now=_JWT_NOW)

    assert isinstance(outcome, Authenticated)
    assert outcome.evidence.methods == frozenset({"passkey"})
    assert outcome.evidence.traits == frozenset({"phishing-resistant", "user-verified"})
    assert outcome.evidence.amr == ("passkey",)

    invalid = access_tokens_module.LocalAccessVerifier(
        config=validation, verifier=cast("Any", InvalidAssuranceVerifier(outcome))
    )
    assert isinstance(await invalid.verify("token", now=_JWT_NOW), InvalidCredentials)
    assert access_tokens_module.LocalAccessVerifier._claim_set("passkey") is None  # noqa: SLF001

    malformed = dict(outcome.claims.raw)
    malformed["amr"] = []
    with pytest.raises(ValueError, match="Invalid local access-token claims"):
        jwt_claims.validate_local_access_claims(malformed, issuer=local_key_ring.issuer, now=_JWT_NOW)
    malformed = dict(outcome.claims.raw)
    malformed["auth_time"] = int(_JWT_NOW.timestamp()) + 1
    with pytest.raises(ValueError, match="Invalid local access-token claims"):
        jwt_claims.validate_local_access_claims(malformed, issuer=local_key_ring.issuer, now=_JWT_NOW)
    with pytest.raises(ValueError, match="authentication time"):
        build_access_token_claims(
            issuer=local_key_ring.issuer,
            audience=_JWT_AUDIENCE,
            subject="account-1",
            client_id="local",
            security_epoch=1,
            now=_JWT_NOW,
            lifetime=timedelta(minutes=10),
            authenticated_at=_JWT_NOW + timedelta(seconds=1),
        )
    invalid_time: object = True
    assert (
        access_tokens_module.LocalAccessVerifier._claim_authentication_time(  # noqa: SLF001
            invalid_time, fallback=_JWT_NOW
        )
        is None
    )
    assert (
        access_tokens_module.LocalAccessVerifier._claim_authentication_time(  # noqa: SLF001
            10**30, fallback=_JWT_NOW
        )
        is None
    )


async def test_legacy_local_access_assurance_falls_back_to_issued_at(local_key_ring: LocalKeyRing) -> None:
    """Legacy access tokens without auth_time retain their frozen issuance time."""
    validation = JWTValidationConfig(
        issuer=local_key_ring.issuer,
        audiences=frozenset({_JWT_AUDIENCE}),
        algorithms=frozenset(key.algorithm for key in local_key_ring.all_verification_keys),
        required_claims=frozenset({"se"}),
        maximum_lifetime=timedelta(minutes=10),
    )
    issued_at = _JWT_NOW
    verified_at = issued_at + timedelta(minutes=5)
    claims = build_access_token_claims(
        issuer=local_key_ring.issuer,
        audience=_JWT_AUDIENCE,
        subject="account-1",
        client_id="local",
        security_epoch=3,
        now=issued_at,
        lifetime=timedelta(minutes=10),
        methods=frozenset({"password"}),
    )
    token = await local_key_ring.build_signer().sign(claims, now=issued_at)
    verifier = access_tokens_module.LocalAccessVerifier(
        config=validation,
        verifier=local_key_ring.build_verifier(validation, mechanism_name="bearer", slot_name="local"),
    )

    outcome = await verifier.verify(token, now=verified_at)

    assert isinstance(outcome, Authenticated)
    assert outcome.evidence.authenticated_at == issued_at


async def test_token_login_preserves_password_assurance_at_refresh_issuance() -> None:
    """Password token login carries its original assurance into the refresh family."""
    account = _local_access_account()
    issued_at = _JWT_NOW + timedelta(minutes=1)
    response = accounts_module.TokenPair(
        access_token="e30.e30.YQ",  # noqa: S106
        refresh_token=(
            accounts_module.RefreshTokenCodec(pepper=b"p" * 32, entropy=_RefreshEntropy()).issue().refresh_token
        ),
        expires_in=600,
    )

    refresh_tokens = RefreshTokens(issued_at=issued_at, account=account, response=response)
    service = accounts_module.LocalAuthService(
        accounts=cast("Any", object()),
        credentials=cast("Any", object()),
        password_login=cast("Any", PasswordLogin(account)),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        refresh_tokens=cast("Any", refresh_tokens),
    )

    credentials = accounts_module.LocalCredentials(identifier="person@example.com", password="password")  # noqa: S106
    assert await service.token_login(cast("Any", object()), credentials) == response
    assert refresh_tokens.evidence == AuthenticationEvidence(
        mechanism="bearer", slot="local", authenticated_at=issued_at, methods=frozenset({"password"}), amr=("pwd",)
    )


async def test_token_login_fails_closed_when_refresh_issuance_clock_is_unavailable() -> None:
    """A failed refresh issuance clock never mints a token with invented assurance time."""
    account = _local_access_account()

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", object()),
        credentials=cast("Any", object()),
        password_login=cast("Any", PasswordLogin(account)),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        refresh_tokens=cast("Any", RefreshTokens(clock_failure=True)),
    )

    credentials = accounts_module.LocalCredentials(identifier="person@example.com", password="password")  # noqa: S106
    assert isinstance(await service.token_login(cast("Any", object()), credentials), VerificationUnavailable)


@pytest.mark.parametrize(
    ("account", "fail_lookup", "fail_epoch", "epoch", "expected_type"),
    [
        (_local_access_account(), False, False, 3, Principal),
        (None, False, False, 3, InvalidCredentials),
        (_local_access_account(active=False), False, False, 3, InvalidCredentials),
        (_local_access_account(verified=False), False, False, 3, InvalidCredentials),
        (_local_access_account(), True, False, 3, VerificationUnavailable),
        (_local_access_account(), False, True, 3, VerificationUnavailable),
        (_local_access_account(), False, False, 2, InvalidCredentials),
    ],
)
async def test_local_bearer_identity_resolution_checks_account_and_exact_epoch(
    account: accounts_module.LocalAccountState[object] | None,
    fail_lookup: bool,  # noqa: FBT001
    fail_epoch: bool,  # noqa: FBT001
    epoch: int,
    expected_type: type[object],
) -> None:
    store = _LocalAccessStore(account, fail_lookup=fail_lookup, fail_epoch=fail_epoch)
    resolver = accounts_module.LocalBearerIdentityResolver(accounts=store)
    claims = JWTClaims(
        issuer=_JWT_ISSUER,
        subject="account-1",
        audiences=frozenset({_JWT_AUDIENCE}),
        expires_at=_JWT_NOW + timedelta(minutes=10),
        issued_at=_JWT_NOW,
        not_before=None,
        token_id="access-token-1",  # noqa: S106
        client_id="local",
        scopes=frozenset(),
        raw={"se": epoch},
    )

    outcome = await resolver.resolve(claims)

    assert isinstance(outcome, expected_type)
    if isinstance(outcome, Principal):
        assert (outcome.id, outcome.display_name, outcome.user) == (
            "account-1",
            "Local Person",
            {"safe": "application object"},
        )


async def test_local_bearer_revocation_rejects_non_store_and_missing_jti(local_key_ring: LocalKeyRing) -> None:
    _, verified = await _issue_and_verify_minimal_access_token(local_key_ring)
    accounts = InMemorySecurityBackend(clock=lambda: _JWT_NOW).accounts
    accounts.seed_account(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Local Person",
        security_epoch=3,
        user={"safe": "application object"},
    )

    with pytest.raises(ImproperlyConfiguredException, match="Litestar Store"):
        accounts_module.LocalBearerIdentityResolver(accounts=accounts, revocation=cast("Any", object()))

    resolver = accounts_module.LocalBearerIdentityResolver(accounts=accounts, revocation=MemoryStore())
    assert isinstance(await resolver.resolve(replace(verified.claims, token_id=None)), InvalidCredentials)


async def test_revoke_access_token_uses_store_revoked_jti_until_expiry(local_key_ring: LocalKeyRing) -> None:
    clock = FakeClock(_JWT_NOW)
    backend = InMemorySecurityBackend(clock=clock)
    backend.accounts.seed_account(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Local Person",
        security_epoch=3,
        user={"safe": "application object"},
    )
    store = backend.store
    security_store = resolve_security_store(store, clock=clock)
    _, verified = await _issue_and_verify_minimal_access_token(local_key_ring)
    resolver = access_tokens_module.LocalBearerIdentityResolver(
        accounts=backend.accounts, revocation=store, clock=clock
    )

    assert isinstance(await resolver.resolve(verified.claims), Principal)
    assert isinstance(await resolver.resolve(replace(verified.claims, token_id=None)), InvalidCredentials)

    expires_at = _JWT_NOW + timedelta(minutes=10)
    assert await access_tokens_module.revoke_access_token(
        store, jti="access-token-1", subject="account-1", expires_at=expires_at, now=_JWT_NOW
    )
    assert await security_store.get("revoked_jti", "access-token-1") == b"account-1"
    assert isinstance(await resolver.resolve(verified.claims), InvalidCredentials)

    clock.advance(timedelta(minutes=9, seconds=59))
    assert await security_store.get("revoked_jti", "access-token-1") == b"account-1"
    assert isinstance(await resolver.resolve(verified.claims), InvalidCredentials)

    clock.advance(timedelta(seconds=1))
    assert await security_store.get("revoked_jti", "access-token-1") is None
    assert isinstance(await resolver.resolve(verified.claims), Principal)


@pytest.mark.parametrize("delta", [timedelta(0), timedelta(seconds=-5)])
async def test_revoke_access_token_skips_write_when_already_expired(delta: timedelta) -> None:
    clock = FakeClock(_JWT_NOW)
    store = MemoryStore()

    written = await access_tokens_module.revoke_access_token(
        store, jti="test-token-placeholder", subject="account-1", expires_at=_JWT_NOW + delta, now=_JWT_NOW
    )

    assert written is False
    assert await resolve_security_store(store, clock=clock).get("revoked_jti", "test-token-placeholder") is None


@pytest.mark.parametrize(
    ("store_override", "jti", "subject", "expires_at", "now", "exc_type"),
    [
        (
            object(),
            "test-token-placeholder",
            "account-1",
            _JWT_NOW + timedelta(minutes=1),
            _JWT_NOW,
            ImproperlyConfiguredException,
        ),
        (None, " ", "account-1", _JWT_NOW + timedelta(minutes=1), _JWT_NOW, ValueError),
        (None, "test-token-placeholder", " ", _JWT_NOW + timedelta(minutes=1), _JWT_NOW, ValueError),
        (None, "test-token-placeholder", "account-1", datetime(2026, 7, 26, 12, 5), _JWT_NOW, ValueError),  # noqa: DTZ001
        (
            None,
            "test-token-placeholder",
            "account-1",
            _JWT_NOW + timedelta(minutes=1),
            datetime(2026, 7, 26, 12, 0),  # noqa: DTZ001
            ValueError,
        ),
    ],
)
async def test_revoke_access_token_validates_inputs(  # noqa: PLR0917
    store_override: object, jti: str, subject: str, expires_at: datetime, now: datetime, exc_type: type[Exception]
) -> None:
    store = MemoryStore() if store_override is None else store_override
    with pytest.raises(exc_type):
        await access_tokens_module.revoke_access_token(
            cast("Any", store), jti=jti, subject=subject, expires_at=expires_at, now=now
        )


async def test_local_bearer_store_revocation_fails_closed_on_store_error(local_key_ring: LocalKeyRing) -> None:
    backend = InMemorySecurityBackend(clock=FakeClock(_JWT_NOW))
    backend.accounts.seed_account(
        account_id="account-1",
        normalized_identifier="person@example.com",
        display_name="Local Person",
        security_epoch=3,
        user={"safe": "application object"},
    )

    class FailingStore(MemoryStore):
        async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
            del key, renew_for
            msg = "store backend offline"
            raise RuntimeError(msg)

    _, verified = await _issue_and_verify_minimal_access_token(local_key_ring)
    resolver = access_tokens_module.LocalBearerIdentityResolver(
        accounts=backend.accounts, revocation=FailingStore(), clock=FakeClock(_JWT_NOW)
    )

    assert isinstance(await resolver.resolve(verified.claims), VerificationUnavailable)


def test_standard_rate_limit_operations_are_public() -> None:
    assert {LOGIN, REGISTRATION} <= RATE_LIMITED_OPERATIONS
    assert accounts_module.DEFAULT_RATE_LIMIT_POLICIES.keys() == RATE_LIMITED_OPERATIONS


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"accounts": object()}, "AccountStore"),
        ({"hasher": object()}, "PasswordHasher"),
        ({"normalizer": None}, "normalizer"),
    ],
)
def test_password_login_rejects_invalid_configuration(kwargs: dict[str, object], match: str) -> None:
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    values = {"accounts": backend.accounts, "credentials": backend.credentials, "hasher": _PasswordHasher(), **kwargs}

    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.PasswordLoginService(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("identifier", "unavailable", "expected_type"),
    [(" ", False, InvalidCredentials), ("person@example.com", True, VerificationUnavailable)],
)
async def test_password_login_dummy_work_handles_empty_identifiers_and_worker_failure(
    identifier: str,
    unavailable: bool,  # noqa: FBT001
    expected_type: type[object],
) -> None:
    backend = InMemorySecurityBackend(clock=lambda: _JWT_NOW)
    hasher = _PasswordHasher(unavailable=unavailable)
    service = accounts_module.PasswordLoginService(
        accounts=backend.accounts, credentials=backend.credentials, hasher=hasher
    )

    outcome = await service.authenticate(identifier, "presented secret", now=_JWT_NOW)

    assert isinstance(outcome, expected_type)
    assert hasher.calls == [(None, "presented secret")]


@pytest.mark.parametrize(
    ("token", "expires_in"),
    [
        (cast("Any", object()), 600),
        ("not-compact", 600),
        ("a..c", 600),
        ("a.b.c", 600),
        ("e30.%.YQ", 600),
        ("é.b.c", 600),
        ("e30.e30.YQ", True),
        ("e30.e30.YQ", 29),
        ("e30.e30.YQ", 3_601),
    ],
)
def test_local_access_token_rejects_invalid_response_values(token: object, expires_in: int) -> None:
    with pytest.raises(ValueError, match="bounded expiry"):
        accounts_module.LocalAccessToken(access_token=token, expires_in=expires_in)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"signer": object()}, "TokenSigner"),
        ({"issuer": " "}, "issuer"),
        ({"audience": "bad audience"}, "audience"),
        ({"client_id": "e\u0301"}, "client id"),
        ({"lifetime": object()}, "timedelta"),
        ({"clock": None}, "clock"),
        ({"token_ids": None}, "token id"),
    ],
)
def test_local_access_token_issuer_rejects_invalid_configuration(kwargs: dict[str, object], match: str) -> None:
    values = {
        "signer": _AccessSigner(),
        "issuer": _JWT_ISSUER,
        "audience": _JWT_AUDIENCE,
        "client_id": "local",
        **kwargs,
    }

    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.LocalAccessTokenIssuer(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("account", "signer", "clock", "token_ids", "scopes", "expected_type"),
    [
        (
            _local_access_account(active=False),
            _AccessSigner(),
            lambda: _JWT_NOW,
            lambda: "token",
            frozenset(),
            InvalidCredentials,
        ),
        (
            _local_access_account(),
            _AccessSigner(),
            lambda: 1 / 0,
            lambda: "token",
            frozenset(),
            VerificationUnavailable,
        ),
        (
            _local_access_account(),
            _AccessSigner(),
            lambda: _JWT_NOW,
            lambda: 1 / 0,
            frozenset(),
            VerificationUnavailable,
        ),
        (
            _local_access_account(),
            _AccessSigner(),
            lambda: _JWT_NOW,
            lambda: "token",
            frozenset({"bad scope"}),
            InvalidCredentials,
        ),
        (
            _local_access_account(),
            _AccessSigner(fail=True),
            lambda: _JWT_NOW,
            lambda: "token",
            frozenset(),
            VerificationUnavailable,
        ),
        (
            _local_access_account(),
            _AccessSigner("malformed"),
            lambda: _JWT_NOW,
            lambda: "token",
            frozenset(),
            VerificationUnavailable,
        ),
    ],
)
async def test_local_access_token_issuer_maps_invalid_and_unavailable_composition(
    *,
    account: accounts_module.LocalAccountState[object],
    signer: _AccessSigner,
    clock: Callable[[], datetime],
    token_ids: Callable[[], str],
    scopes: frozenset[str],
    expected_type: type[object],
) -> None:
    service = accounts_module.LocalAccessTokenIssuer(
        signer=signer, issuer=_JWT_ISSUER, audience=_JWT_AUDIENCE, clock=clock, token_ids=token_ids
    )

    outcome = await service.issue(account, scopes=scopes)

    assert isinstance(outcome, expected_type)


def test_local_bearer_resolver_rejects_missing_capabilities() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="AccountStore"):
        accounts_module.LocalBearerIdentityResolver(accounts=object())  # type: ignore[arg-type]


@pytest.mark.parametrize("epoch", [None, True, -1, 1.0, "1"])
async def test_local_bearer_resolver_rejects_malformed_epoch_without_lookup(epoch: object) -> None:
    store = _LocalAccessStore(_local_access_account())
    resolver = accounts_module.LocalBearerIdentityResolver(accounts=store)
    claims = JWTClaims(
        issuer=_JWT_ISSUER,
        subject="account-1",
        audiences=frozenset({_JWT_AUDIENCE}),
        expires_at=_JWT_NOW + timedelta(minutes=10),
        issued_at=_JWT_NOW,
        not_before=None,
        token_id="public-token-id",  # noqa: S106
        client_id="local",
        scopes=frozenset(),
        raw={"se": cast("Any", epoch)},
    )

    outcome = await resolver.resolve(claims)

    assert isinstance(outcome, InvalidCredentials)
    assert store.id_lookups == []


async def _issue_and_verify_minimal_access_token(
    local_key_ring: LocalKeyRing,
) -> tuple[accounts_module.LocalAccessToken, Authenticated[JWTClaims]]:
    account = _local_access_account()
    issuer = accounts_module.LocalAccessTokenIssuer(
        signer=local_key_ring.build_signer(),
        issuer=local_key_ring.issuer,
        audience=_JWT_AUDIENCE,
        client_id="local-web",
        clock=lambda: _JWT_NOW,
        token_ids=lambda: "access-token-1",
    )
    issued = await issuer.issue(account, scopes=frozenset({"write", "read"}))
    assert isinstance(issued, accounts_module.LocalAccessToken)
    verifier = local_key_ring.build_verifier(
        JWTValidationConfig(
            issuer=local_key_ring.issuer,
            audiences=frozenset({_JWT_AUDIENCE}),
            algorithms=frozenset(key.algorithm for key in local_key_ring.all_verification_keys),
            required_claims=frozenset({"se"}),
            maximum_lifetime=timedelta(minutes=10),
        ),
        mechanism_name="bearer",
        slot_name="local",
    )
    outcome = await verifier.verify(issued.access_token, now=_JWT_NOW)
    assert isinstance(outcome, Authenticated)
    return issued, outcome
