"""Unit tests for local-auth profiles, secrets, and service composition."""

import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from importlib import import_module
from importlib.metadata import requires
from types import SimpleNamespace
from typing import Any, cast

import pytest
from cryptography.exceptions import InvalidTag
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore
from litestar.stores.registry import StoreRegistry

import litestar_security.accounts as accounts_module
from litestar_security._crypto import SecretKeyRing
from litestar_security._store import DEFAULT_STORE_NAME, _SecurityStore
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers.jwt import BearerTokenSlot, LocalKeyRing
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.accounts import AsyncOutcome, _RefreshEntropy

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)
_MASTER_SECRET = b"m" * 32
_RETAINED_SECRET = b"n" * 32


def _secret_ring(*, retained: bool = False) -> SecretKeyRing:
    return SecretKeyRing.from_secret(
        _MASTER_SECRET, version="v2" if retained else "v1", retained={"v1": _RETAINED_SECRET} if retained else None
    )


def _local_auth_secrets(*, refresh: bool = False) -> accounts_module.LocalAuthSecrets:
    return accounts_module.LocalAuthSecrets(
        purpose_tokens=accounts_module.PurposeTokenCodec(pepper=b"p" * 32),
        refresh_codec=(accounts_module.RefreshTokenCodec(pepper=b"q" * 32) if refresh else None),
        refresh_receipts=(
            accounts_module.RefreshReceiptSealer(active_key=accounts_module.RefreshReceiptKey("test-key", b"r" * 32))
            if refresh
            else None
        ),
    )


def _session_config(**kwargs: Any) -> accounts_module.LocalAuthConfig[Any]:
    backend = InMemorySecurityBackend()
    defaults: dict[str, Any] = {
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "sessions": backend.sessions,
        "store": backend.store,
        "secret": _secret_ring(),
    }
    defaults.update(kwargs)
    return accounts_module.LocalAuth.session(**defaults)


def _token_config(local_key_ring: LocalKeyRing, **kwargs: Any) -> accounts_module.LocalAuthConfig[Any]:
    backend = InMemorySecurityBackend()
    defaults: dict[str, Any] = {
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "refresh_tokens": backend.refresh_tokens,
        "store": backend.store,
        "secret": _secret_ring(),
        "key_ring": local_key_ring,
        "token_audience": "local-api",
    }
    defaults.update(kwargs)
    return accounts_module.LocalAuth.tokens(**defaults)


def _hybrid_config(local_key_ring: LocalKeyRing, **kwargs: Any) -> accounts_module.LocalAuthConfig[Any]:
    backend = InMemorySecurityBackend()
    defaults: dict[str, Any] = {
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "sessions": backend.sessions,
        "refresh_tokens": backend.refresh_tokens,
        "store": backend.store,
        "secret": _secret_ring(),
        "key_ring": local_key_ring,
        "token_audience": "local-api",
    }
    defaults.update(kwargs)
    return accounts_module.LocalAuth.hybrid(**defaults)


def test_package_declares_account_feature_dependencies_only_through_extras() -> None:
    declared = tuple(requirement.lower().replace(" ", "") for requirement in requires("litestar-security") or ())

    assert "argon2-cffi>=25.1;extra=='argon2'" in declared
    assert "pyotp>=2.10;extra=='mfa'" in declared
    assert "webauthn>=3;extra=='passkeys'" in declared
    assert not any(";extra=='all'" in requirement for requirement in declared)
    assert not any(
        requirement.startswith(("argon2-cffi", "pyotp", "webauthn")) and ";extra==" not in requirement
        for requirement in declared
    )
    assert all(
        not requirement.startswith(dependency)
        for dependency in ("advanced-alchemy", "redis", "sqlalchemy", "sqlspec")
        for requirement in declared
    )
    assert import_module("argon2")
    assert import_module("litestar_security.accounts")


async def test_aesgcm_secret_protector_is_nondeterministic_and_aad_bound() -> None:
    key = accounts_module.SecretProtectorKey("v1", b"k" * 32)
    nonces = iter((b"1" * 12, b"2" * 12))
    protector = accounts_module.AESGCMSecretProtector(active_key=key, entropy=lambda _length: next(nonces))
    first = await protector.protect(b"secret", associated_data=b"account-1")
    second = await protector.protect(b"secret", associated_data=b"account-1")
    assert first.ciphertext != second.ciphertext
    assert await protector.unprotect(first, associated_data=b"account-1") == b"secret"
    with pytest.raises(InvalidTag):
        await protector.unprotect(first, associated_data=b"account-2")
    with pytest.raises(ImproperlyConfiguredException, match="32-byte"):
        accounts_module.SecretProtectorKey("v1", b"short")


def test_profiles_lazily_imports_generated_controllers() -> None:
    check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "import litestar_security.accounts._profiles; "
                "assert 'litestar_security.accounts.controllers' not in sys.modules; "
                "assert 'litestar_security.accounts.controllers._local' not in sys.modules"
            ),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert check.returncode == 0, check.stderr

    config = _session_config()
    routers = config.build_route_handlers()
    assert len(routers) == 1
    assert "litestar_security.accounts.controllers" in sys.modules
    assert "litestar_security.accounts.controllers._local" in sys.modules


def test_local_auth_secrets_from_keyring_derives_domain_separated_keys() -> None:
    ring = _secret_ring(retained=True)
    session_secrets = accounts_module.LocalAuthSecrets.from_keyring(ring, tokens=False)
    token_secrets = accounts_module.LocalAuthSecrets.from_keyring(ring, tokens=True)

    assert session_secrets.purpose_tokens.pepper == ring.pepper("purpose-tokens")
    assert session_secrets.refresh_codec is None
    assert session_secrets.refresh_receipts is None

    assert token_secrets.purpose_tokens.pepper == ring.pepper("purpose-tokens")
    assert token_secrets.refresh_codec is not None
    assert token_secrets.refresh_codec.pepper == ring.pepper("refresh-tokens")
    assert token_secrets.refresh_codec.pepper != token_secrets.purpose_tokens.pepper
    assert token_secrets.refresh_receipts is not None
    assert tuple(token_secrets.refresh_receipts._keys) == ("v2", "v1")  # noqa: SLF001

    with pytest.raises(ImproperlyConfiguredException, match="SecretKeyRing"):
        accounts_module.LocalAuthSecrets.from_keyring(cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="boolean"):
        accounts_module.LocalAuthSecrets.from_keyring(ring, tokens=cast("Any", 1))


def test_local_auth_profiles_wire_unified_stores_and_derive_keyring_secrets(local_key_ring: LocalKeyRing) -> None:
    ring = _secret_ring()
    backend = InMemorySecurityBackend()

    session = accounts_module.LocalAuth.session(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        store=backend.store,
        secret=ring,
        route_prefix="/security/",
    )
    tokens = accounts_module.LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secret=_MASTER_SECRET,
        key_ring=local_key_ring,
        token_audience=" local-client ",  # noqa: S106
    )
    hybrid = accounts_module.LocalAuth.hybrid(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        refresh_tokens=backend.refresh_tokens,
        invitations=backend.invitations,
        store=backend.store,
        secret=ring,
        key_ring=local_key_ring,
        token_audience="local-client",  # noqa: S106
        registration=accounts_module.RegistrationPolicy.invite_only(),
    )

    assert (session.mode, session.route_prefix, session.accounts, session.credentials, session.sessions) == (
        accounts_module.LocalAuthMode.SESSION,
        "/security",
        backend.accounts,
        backend.credentials,
        backend.sessions,
    )
    assert session.binding is not None
    assert session.binding.pepper == ring.pepper("session-binding")
    assert session.secrets is not None
    assert session.secrets.purpose_tokens.pepper == ring.pepper("purpose-tokens")

    assert (tokens.mode, tokens.token_audience, tokens.key_ring) == (
        accounts_module.LocalAuthMode.TOKENS,
        "local-client",
        local_key_ring,
    )
    assert tokens.bearer_slot is not None
    assert tokens.bearer_resolver is not None
    tokens_resolver = tokens.bearer_resolver
    assert tokens.bearer_slot.resolver is tokens_resolver
    assert isinstance(tokens_resolver.revocation, _SecurityStore)
    assert tokens_resolver.revocation.raw_store is backend.store

    assert hybrid.mode is accounts_module.LocalAuthMode.HYBRID
    assert hybrid.registration.mode is accounts_module.RegistrationMode.INVITE_ONLY
    assert hybrid.invitations is backend.invitations
    assert hybrid.binding is not None
    assert hybrid.binding.pepper == ring.pepper("session-binding")
    assert hybrid.bearer_slot is not None
    assert hybrid.bearer_slot.resolver is hybrid.bearer_resolver


def test_local_auth_defers_and_binds_runtime_without_mutating_template(local_key_ring: LocalKeyRing) -> None:
    backend = InMemorySecurityBackend()
    ring = _secret_ring()
    deferred: accounts_module.LocalAuthConfig[Any] = accounts_module.LocalAuth.hybrid(
        key_ring=local_key_ring,
        token_audience="local-api",  # noqa: S106
        registration=accounts_module.RegistrationPolicy.invite_only(),
    )

    assert deferred._bound is False  # noqa: SLF001
    with pytest.raises(ImproperlyConfiguredException, match="must be bound"):
        deferred.build_route_handlers()
    with pytest.raises(ImproperlyConfiguredException, match="missing required bindings"):
        deferred.bind_runtime(accounts=backend.accounts, secret=ring)

    bound = deferred.bind_runtime(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        refresh_tokens=backend.refresh_tokens,
        invitations=backend.invitations,
        store=backend.store,
        secret=ring,
    )
    assert deferred._bound is False  # noqa: SLF001
    assert bound._bound is True  # noqa: SLF001
    assert bound.accounts is backend.accounts
    assert bound.credentials is backend.credentials
    assert bound.sessions is backend.sessions
    assert bound.refresh_tokens is backend.refresh_tokens
    assert bound.invitations is backend.invitations
    assert bound.store is backend.store
    assert bound.bearer_slot is not None
    assert bound.bearer_slot.resolver is bound.bearer_resolver

    bound.build_route_handlers()
    with pytest.raises(ImproperlyConfiguredException, match="before routes or MFA login"):
        bound.bind_runtime(store=backend.store)


@pytest.mark.parametrize("mode", ["session", "tokens", "hybrid"])
def test_local_auth_profiles_are_frozen_and_slotted(mode: str, local_key_ring: LocalKeyRing) -> None:
    if mode == "session":
        config = _session_config()
    elif mode == "tokens":
        config = _token_config(local_key_ring)
    else:
        config = _hybrid_config(local_key_ring)

    assert not hasattr(config, "__dict__")
    with pytest.raises(FrozenInstanceError):
        config.route_prefix = "/changed"  # type: ignore[misc]


@pytest.mark.parametrize("callback_name", ["on_notify", "on_login", "on_register"])
def test_local_auth_profiles_validate_async_lifecycle_callbacks(callback_name: str) -> None:
    async def async_hook(*_args: object) -> None:
        return None

    class AsyncCallable:
        async def __call__(self, *_args: object) -> None:
            return None

    def sync_hook(*_args: object) -> None:
        return None

    assert getattr(_session_config(**{callback_name: async_hook}), callback_name) is async_hook
    callable_obj = AsyncCallable()
    assert getattr(_session_config(**{callback_name: callable_obj}), callback_name) is callable_obj
    with pytest.raises(ImproperlyConfiguredException, match=f"{callback_name} must be an async callback"):
        _session_config(**{callback_name: sync_hook})
    with pytest.raises(ImproperlyConfiguredException, match=f"{callback_name} must be an async callback"):
        _session_config(**{callback_name: object()})


def test_local_auth_rejects_transport_inconsistent_custom_session_runtime(local_key_ring: LocalKeyRing) -> None:
    backend = InMemorySecurityBackend()
    binding = accounts_module.SessionBindingConfig(pepper=b"p" * 32)
    runtime = accounts_module.NativeSessionAuth(accounts=backend.accounts, sessions=backend.sessions, binding=binding)
    matching = accounts_module.LocalAuth.session(
        accounts=backend.accounts,
        credentials=backend.credentials,
        sessions=backend.sessions,
        store=backend.store,
        secrets=_local_auth_secrets(),
        binding=binding,
        session_auth=runtime,
    )
    assert matching.session_auth is runtime

    with pytest.raises(ImproperlyConfiguredException, match="Token-only"):
        accounts_module.LocalAuthConfig(
            mode=accounts_module.LocalAuthMode.TOKENS,
            accounts=backend.accounts,
            credentials=backend.credentials,
            refresh_tokens=backend.refresh_tokens,
            store=backend.store,
            secrets=_local_auth_secrets(refresh=True),
            key_ring=local_key_ring,
            token_audience="local-client",  # noqa: S106
            session_auth=runtime,
        )


@pytest.mark.parametrize("mismatch_kind", ["accounts", "sessions", "binding"])
def test_local_auth_rejects_mismatched_custom_session_runtime(mismatch_kind: str) -> None:
    backend = InMemorySecurityBackend()
    other = InMemorySecurityBackend()
    binding = accounts_module.SessionBindingConfig(pepper=b"p" * 32)
    if mismatch_kind == "accounts":
        mismatched = accounts_module.NativeSessionAuth(
            accounts=other.accounts, sessions=backend.sessions, binding=binding
        )
    elif mismatch_kind == "sessions":
        mismatched = accounts_module.NativeSessionAuth(
            accounts=backend.accounts, sessions=other.sessions, binding=binding
        )
    else:
        mismatched = accounts_module.NativeSessionAuth(
            accounts=backend.accounts,
            sessions=backend.sessions,
            binding=accounts_module.SessionBindingConfig(pepper=b"q" * 32),
        )

    with pytest.raises(ImproperlyConfiguredException, match="must share"):
        accounts_module.LocalAuth.session(
            accounts=backend.accounts,
            credentials=backend.credentials,
            sessions=backend.sessions,
            store=backend.store,
            secrets=_local_auth_secrets(),
            binding=binding,
            session_auth=mismatched,
        )


@pytest.mark.parametrize(
    ("field_name", "invalid_value", "match"),
    [
        ("mode", "bogus", "LocalAuthMode"),
        ("registration", object(), "RegistrationPolicy"),
        ("route_prefix", object(), "absolute non-root path"),
        ("route_prefix", "/", "absolute non-root path"),
        ("route_prefix", "auth", "absolute non-root path"),
        ("route_prefix", "//auth", "absolute non-root path"),
        ("route_prefix", "/auth?next=/", "absolute non-root path"),
        ("route_prefix", "/auth#login", "absolute non-root path"),
        ("route_prefix", "/auth\\login", "absolute non-root path"),
        ("route_prefix", "/auth/{account_id}", "absolute non-root path"),
        ("route_prefix", "/auth/../login", "absolute non-root path"),
        ("route_prefix", "/auth/./login", "absolute non-root path"),
        ("route_prefix", "/auth /login", "absolute non-root path"),
        ("route_prefix", "/auth\n/login", "absolute non-root path"),
        ("binding", None, "explicit binding"),
        ("binding", object(), "explicit binding"),
        ("key_ring", None, "explicit key ring and audience"),
        ("key_ring", object(), "explicit key ring and audience"),
        ("token_audience", " ", "explicit key ring and audience"),
        ("token_audience", object(), "explicit key ring and audience"),
        ("secret", object(), "SecretKeyRing"),
        ("revoke_access_tokens", 1, "revoke_access_tokens must be boolean"),
    ],
)
def test_local_auth_config_rejects_incomplete_transport_values(
    field_name: str, invalid_value: object, match: str, local_key_ring: LocalKeyRing
) -> None:
    backend = InMemorySecurityBackend()
    binding = accounts_module.SessionBindingConfig(pepper=b"p" * 32)
    kwargs: dict[str, Any] = {
        "mode": accounts_module.LocalAuthMode.HYBRID,
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "sessions": backend.sessions,
        "refresh_tokens": backend.refresh_tokens,
        "store": backend.store,
        "secrets": _local_auth_secrets(refresh=True),
        "registration": accounts_module.RegistrationPolicy.disabled(),
        "route_prefix": "/auth",
        "binding": binding,
        "key_ring": local_key_ring,
        "token_audience": "local-client",
    }
    kwargs[field_name] = invalid_value

    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.LocalAuthConfig(**kwargs)


def test_local_token_profile_builds_one_customizable_runtime_with_safe_defaults(local_key_ring: LocalKeyRing) -> None:
    backend = InMemorySecurityBackend()
    config = accounts_module.LocalAuth.tokens(
        accounts=backend.accounts,
        credentials=backend.credentials,
        refresh_tokens=backend.refresh_tokens,
        store=backend.store,
        secret=_secret_ring(),
        key_ring=local_key_ring,
        token_audience="local-api",  # noqa: S106
    )

    assert config.token_client_id == "local"  # noqa: S105
    assert config.access_token_lifetime == timedelta(minutes=10)
    assert isinstance(config.password_hasher, accounts_module.Argon2PasswordHasher)
    assert config.password_hasher.worker_limits is local_key_ring.worker_limits
    assert isinstance(config.password_login, accounts_module.PasswordLoginService)
    assert isinstance(config.access_token_issuer, accounts_module.LocalAccessTokenIssuer)
    assert isinstance(config.bearer_slot, BearerTokenSlot)
    assert config.bearer_slot.name == "local"
    assert isinstance(config.bearer_resolver, accounts_module.LocalBearerIdentityResolver)
    bearer_resolver = config.bearer_resolver
    assert config.bearer_slot.resolver is bearer_resolver
    assert config.password_login.accounts is backend.accounts
    assert config.password_login.credentials is backend.credentials
    assert bearer_resolver.accounts is backend.accounts
    assert isinstance(bearer_resolver.revocation, _SecurityStore)
    assert bearer_resolver.revocation.raw_store is backend.store


@pytest.mark.parametrize(
    ("field_name", "invalid_value", "match"),
    [
        ("token_client_id", " ", "client id"),
        ("token_client_id", object(), "client id"),
        ("access_token_lifetime", timedelta(seconds=29), "30 seconds"),
        ("access_token_lifetime", timedelta(hours=1, microseconds=1), "one hour"),
        ("access_token_lifetime", timedelta(seconds=30, microseconds=1), "whole seconds"),
        ("password_hasher", object(), "PasswordHasher"),
    ],
)
def test_local_token_profile_rejects_invalid_runtime_configuration(
    field_name: str, invalid_value: object, match: str, local_key_ring: LocalKeyRing
) -> None:
    kwargs: dict[str, Any] = {field_name: invalid_value}
    with pytest.raises(ImproperlyConfiguredException, match=match):
        _token_config(local_key_ring, **kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"purpose_tokens": object()},
        {
            "purpose_tokens": accounts_module.PurposeTokenCodec(b"p" * 32),
            "refresh_codec": accounts_module.RefreshTokenCodec(b"q" * 32),
        },
        {
            "purpose_tokens": accounts_module.PurposeTokenCodec(b"p" * 32),
            "refresh_codec": object(),
            "refresh_receipts": accounts_module.RefreshReceiptSealer(
                active_key=accounts_module.RefreshReceiptKey("key", b"r" * 32)
            ),
        },
        {
            "purpose_tokens": accounts_module.PurposeTokenCodec(b"p" * 32),
            "refresh_codec": accounts_module.RefreshTokenCodec(b"q" * 32),
            "refresh_receipts": object(),
        },
    ],
)
def test_local_auth_secrets_reject_incomplete_or_invalid_crypto(kwargs: dict[str, object]) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        accounts_module.LocalAuthSecrets(**kwargs)  # type: ignore[arg-type]


def test_local_auth_secrets_offer_concise_explicit_transport_factories() -> None:
    session = accounts_module.LocalAuthSecrets.session(purpose_token_pepper=b"p" * 32)
    tokens = accounts_module.LocalAuthSecrets.tokens(
        purpose_token_pepper=b"p" * 32,
        refresh_token_pepper=b"q" * 32,
        active_receipt_key_id="active",
        active_receipt_key=b"r" * 32,
        retained_receipt_keys=(accounts_module.RefreshReceiptKey("retained", b"s" * 32),),
    )

    assert session.refresh_codec is None
    assert session.refresh_receipts is None
    assert isinstance(tokens.refresh_codec, accounts_module.RefreshTokenCodec)
    assert tokens.refresh_receipts is not None
    assert tuple(tokens.refresh_receipts._keys) == ("active", "retained")  # noqa: SLF001


@pytest.mark.parametrize(
    ("mode", "secrets", "register_routes", "match"),
    [
        (accounts_module.LocalAuthMode.SESSION, object(), True, "secrets"),
        (accounts_module.LocalAuthMode.SESSION, _local_auth_secrets(), 1, "boolean"),
        (accounts_module.LocalAuthMode.SESSION, _local_auth_secrets(refresh=True), True, "Session-only"),
        (accounts_module.LocalAuthMode.TOKENS, _local_auth_secrets(), True, "requires explicit refresh"),
    ],
)
def test_local_auth_config_rejects_invalid_route_and_secret_mode_combinations(
    mode: accounts_module.LocalAuthMode,
    secrets: object,
    register_routes: object,
    match: str,
    local_key_ring: LocalKeyRing,
) -> None:
    backend = InMemorySecurityBackend()
    kwargs: dict[str, object] = {
        "mode": mode,
        "accounts": backend.accounts,
        "credentials": backend.credentials,
        "sessions": backend.sessions if mode is not accounts_module.LocalAuthMode.TOKENS else None,
        "refresh_tokens": backend.refresh_tokens if mode is not accounts_module.LocalAuthMode.SESSION else None,
        "store": backend.store,
        "secrets": secrets,
        "registration": accounts_module.RegistrationPolicy.disabled(),
        "route_prefix": "/auth",
        "register_routes": register_routes,
        "binding": accounts_module.SessionBindingConfig(pepper=b"b" * 32),
        "key_ring": local_key_ring,
        "token_audience": "local-client",
    }
    with pytest.raises(ImproperlyConfiguredException, match=match):
        accounts_module.LocalAuthConfig(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"events": object()}, "events must implement SecurityEventSink"),
        ({"client_key": object()}, "client key extractor must be callable"),
        ({"rate_limiter": object()}, "rate limiter must implement RateLimiter"),
    ],
)
def test_local_auth_config_validates_limiting_and_audit_options(kwargs: dict[str, Any], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        _session_config(**kwargs)


def test_local_auth_binds_the_bundled_limiter_store_once_and_leaves_custom_limiters_alone() -> None:
    backend = InMemorySecurityBackend()
    config = _session_config(store=backend.store)
    registry = StoreRegistry()
    config.bind_rate_limit_store(registry)
    limiter = cast("Any", config.rate_limiter)
    bound = limiter.store

    assert isinstance(bound, _SecurityStore)
    assert bound.raw_store is backend.store

    registry_config = _session_config(store=DEFAULT_STORE_NAME)
    registry_config.bind_rate_limit_store(registry)
    registry_limiter = cast("Any", registry_config.rate_limiter)
    registry_bound = registry_limiter.store
    assert isinstance(registry_bound, _SecurityStore)
    assert registry_bound.raw_store is registry.get(DEFAULT_STORE_NAME)
    registry_config.bind_rate_limit_store(StoreRegistry({DEFAULT_STORE_NAME: MemoryStore()}))
    assert registry_limiter.store is registry_bound

    custom = _session_config(rate_limiter=accounts_module.UnlimitedRateLimiter())
    custom.bind_rate_limit_store(registry)
    assert isinstance(custom.rate_limiter, accounts_module.UnlimitedRateLimiter)


def test_local_auth_rate_limit_pepper_is_derived_and_domain_separated() -> None:
    secrets = accounts_module.LocalAuthSecrets.session(purpose_token_pepper=b"p" * 32)
    other = accounts_module.LocalAuthSecrets.session(purpose_token_pepper=b"q" * 32)

    assert len(secrets.rate_limit_pepper) == 32
    assert secrets.rate_limit_pepper != secrets.purpose_tokens.pepper
    assert secrets.rate_limit_pepper != other.rate_limit_pepper


def test_bind_mfa_login_uses_store_and_credentials_without_login_method_store() -> None:
    backend = InMemorySecurityBackend()
    config = _session_config(
        accounts=backend.accounts, credentials=backend.credentials, sessions=backend.sessions, store=backend.store
    )
    mfa_service = accounts_module.MFAService(
        credentials=backend.credentials,
        store=backend.store,
        secret_protector=accounts_module.AESGCMSecretProtector(
            active_key=accounts_module.SecretProtectorKey("v1", b"s" * 32)
        ),
        recovery_peppers=(accounts_module.RecoveryCodePepper("v1", b"r" * 32),),
    )
    mfa_cfg = SimpleNamespace(require_at_login="enrolled", mfa_service=mfa_service)

    config.bind_mfa_login(cast("Any", mfa_cfg))
    assert config.mfa_login is not None
    assert isinstance(config.mfa_login.store, _SecurityStore)
    assert config.mfa_login.store.raw_store is backend.store
    assert config.mfa_login.credentials is backend.credentials
    assert config.local_auth_service.mfa_login is config.mfa_login
    assert config.local_auth_service.mfa_require_at_login == "enrolled"

    config.bind_mfa_login(cast("Any", mfa_cfg))
    with pytest.raises(ImproperlyConfiguredException, match="already bound"):
        config.bind_mfa_login(cast("Any", SimpleNamespace(require_at_login=True, mfa_service=mfa_service)))

    unbound: accounts_module.LocalAuthConfig[Any] = accounts_module.LocalAuth.session()
    with pytest.raises(ImproperlyConfiguredException, match="must be bound"):
        unbound.bind_mfa_login(cast("Any", mfa_cfg))


@pytest.mark.parametrize(
    ("method", "expected_amr"), [("totp", ("pwd", "otp")), ("recovery-code", ("pwd", "recovery-code"))]
)
async def test_complete_mfa_login_sets_method_specific_amr(method: str, expected_amr: tuple[str, ...]) -> None:
    account: accounts_module.LocalAccountState[Any] = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="user@example.com",
        display_name="User",
        active=True,
        verified=True,
        security_epoch=1,
    )
    challenge = accounts_module.MFALoginChallenge(
        challenge_digest=b"d" * 32,
        account_id="account-1",
        security_epoch=1,
        client_key="127.0.0.1",
        issued_at=_JWT_NOW,
        expires_at=_JWT_NOW + timedelta(minutes=5),
    )
    factor_method = "totp" if method == "totp" else "recovery_code"
    factor_evidence = AuthenticationEvidence(
        mechanism="mfa",
        slot="mfa",
        authenticated_at=_JWT_NOW,
        methods=frozenset({factor_method}),
        traits=frozenset({"mfa"}),
        amr=("otp",) if method == "totp" else ("recovery-code",),
    )
    captured_evidence: list[AuthenticationEvidence] = []
    hook_calls: list[tuple[accounts_module.LocalAccountState[Any], AuthenticationEvidence]] = []

    async def establish(
        _request: object, _account: object, *, evidence: AuthenticationEvidence | None = None, **_kwargs: object
    ) -> accounts_module.SessionAuthentication:
        assert evidence is not None
        captured_evidence.append(evidence)
        return accounts_module.SessionAuthentication(
            session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
            binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
            account_id="account-1",
            security_epoch=1,
            authenticated_at=_JWT_NOW,
            expires_at=_JWT_NOW + timedelta(hours=1),
            methods=evidence.methods,
            traits=evidence.traits,
            amr=evidence.amr,
        )

    async def on_login(acct: accounts_module.LocalAccountState[Any], ev: AuthenticationEvidence) -> None:
        hook_calls.append((acct, ev))

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=AsyncOutcome(account, account))),
        credentials=cast("Any", object()),
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        session_auth=cast("Any", SimpleNamespace(establish=establish)),
        rate_limits=cast("Any", SimpleNamespace(check=AsyncOutcome(None))),
        mfa_login=cast("Any", SimpleNamespace(consume=AsyncOutcome(challenge), verify=AsyncOutcome(factor_evidence))),
        on_login=on_login,
    )
    request = cast("Any", SimpleNamespace(client=SimpleNamespace(host="127.0.0.1")))

    outcome = await service.complete_mfa_login(
        request, "test-token-placeholder", account_id="account-1", method=method, code="123456", transport="session"
    )

    assert outcome == accounts_module.LocalAccount(account_id="account-1", display_name="User")
    assert len(captured_evidence) == 1
    assert captured_evidence[0].amr == expected_amr
    assert len(hook_calls) == 1
    assert hook_calls[0][0] == account
    assert hook_calls[0][1].amr == expected_amr


async def test_login_hook_receives_evidence_and_fails_safely() -> None:
    account: accounts_module.LocalAccountState[Any] = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="user@example.com",
        display_name="User",
        active=True,
        verified=True,
        security_epoch=1,
    )
    captured_external: list[dict[str, object]] = []
    hook_calls: list[tuple[accounts_module.LocalAccountState[Any], AuthenticationEvidence]] = []

    async def establish(
        _request: object,
        _account: object,
        *,
        evidence: AuthenticationEvidence | None = None,
        external_provider: str | None = None,
        external_issuer: str | None = None,
        external_subject: str | None = None,
        external_sid: str | None = None,
    ) -> accounts_module.SessionAuthentication:
        captured_external.append({
            "provider": external_provider,
            "issuer": external_issuer,
            "subject": external_subject,
            "sid": external_sid,
            "evidence": evidence,
        })
        return accounts_module.SessionAuthentication(
            session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
            binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
            account_id="account-1",
            security_epoch=1,
            authenticated_at=_JWT_NOW,
            expires_at=_JWT_NOW + timedelta(hours=1),
        )

    async def failing_on_login(acct: accounts_module.LocalAccountState[Any], ev: AuthenticationEvidence) -> None:
        hook_calls.append((acct, ev))
        msg = "hook failure"
        raise RuntimeError(msg)

    service = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=AsyncOutcome(account))),
        credentials=cast("Any", object()),
        password_login=cast("Any", SimpleNamespace(authenticate=AsyncOutcome(account))),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        session_auth=cast("Any", SimpleNamespace(establish=establish)),
        on_login=failing_on_login,
    )
    request = cast("Any", SimpleNamespace())
    credentials = accounts_module.LocalCredentials(
        identifier="user@example.com",
        password="test-token-placeholder",  # noqa: S106
    )

    session_result = await service.session_login(request, credentials)
    assert session_result == accounts_module.LocalAccount(account_id="account-1", display_name="User")

    evidence = AuthenticationEvidence(mechanism="oidc", slot="oauth", authenticated_at=_JWT_NOW, amr=("pwd",))
    verified_result = await service.verified_login(
        request,
        "account-1",
        transport="session",
        evidence=evidence,
        external_provider="google",
        external_issuer="https://accounts.google.com",
        external_subject="sub-1",
        external_sid="sid-1",
    )
    assert verified_result == accounts_module.LocalAccount(account_id="account-1", display_name="User")
    assert len(hook_calls) == 2
    assert hook_calls[0][0] == account
    assert hook_calls[1] == (account, evidence)
    assert captured_external[1]["provider"] == "google"
    assert captured_external[1]["issuer"] == "https://accounts.google.com"
    assert captured_external[1]["subject"] == "sub-1"
    assert captured_external[1]["sid"] == "sid-1"

    def sync_hook(*_args: object) -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match="on_login must be an async callback"):
        replace(service, on_login=cast("Any", sync_hook))
    with pytest.raises(ImproperlyConfiguredException, match="on_register must be an async callback"):
        replace(service, on_register=cast("Any", sync_hook))


@pytest.mark.parametrize(
    ("kinds", "expected"),
    [(("password",), False), (("password", "oauth"), False), (("password", "totp"), True), (("passkey",), True)],
)
async def test_requires_mfa_challenge_checks_credential_store(kinds: tuple[str, ...], *, expected: bool) -> None:
    creds = tuple(
        accounts_module.CredentialState(
            credential_id=f"{kind}-1",
            account_id="account-1",
            kind=cast("accounts_module.CredentialKind", kind),
            data={},
            created_at=_JWT_NOW,
        )
        for kind in kinds
    )
    backend = InMemorySecurityBackend()
    for cred in creds:
        await backend.credentials.create(
            cred,
            event=accounts_module.SecurityEvent(
                event_id=f"evt-{cred.credential_id}",
                occurred_at=_JWT_NOW,
                operation="test.seed",
                outcome="created",
                account_id="account-1",
            ),
        )
    service = accounts_module.LocalAuthService(
        accounts=backend.accounts,
        credentials=backend.credentials,
        password_login=cast("Any", object()),
        password_reauthentication=cast("Any", object()),
        password_change=cast("Any", object()),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        mfa_require_at_login="enrolled",
    )

    assert await service._requires_mfa_challenge("account-1") is expected  # noqa: SLF001


async def test_local_auth_service_graph_composes_existing_services_without_handler_logic() -> None:
    account: accounts_module.LocalAccountState[Any] = accounts_module.LocalAccountState(
        account_id="account-1",
        normalized_identifier="user@example.com",
        display_name="User",
        active=True,
        verified=True,
        security_epoch=1,
    )
    proof = accounts_module.PasswordReauthenticationProof(
        account_id="account-1", security_epoch=1, authenticated_at=_JWT_NOW, expires_at=_JWT_NOW + timedelta(minutes=5)
    )
    authentication = SimpleNamespace(account_id="account-1", session_id="session-old")
    plan = SimpleNamespace(prior_session_id="session-old", command=object())
    changed = accounts_module.PasswordChangeOutcome(accounts_module.PasswordChangeStatus.CHANGED, security_epoch=2)
    refresh_response = accounts_module.TokenPair(
        access_token="e30.e30.YQ",  # noqa: S106
        refresh_token=accounts_module
        .RefreshTokenCodec(pepper=b"p" * 32, entropy=_RefreshEntropy())
        .issue()
        .refresh_token,
        expires_in=600,
    )
    session_auth = SimpleNamespace(
        establish=AsyncOutcome(
            VerificationUnavailable(),
            accounts_module.SessionAuthentication(
                session_id="c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",
                binding_id="sb_aWlpaWlpaWlpaWlpaWlpaQ",
                account_id="account-1",
                security_epoch=1,
                authenticated_at=_JWT_NOW,
                expires_at=_JWT_NOW + timedelta(hours=1),
            ),
        ),
        current_authentication=lambda _request: authentication,
        prepare_password_rebind=lambda _request, _account: plan,
        activate_password_rebind=AsyncOutcome(bool(1)),
        logout=AsyncOutcome(bool(0)),
    )
    auth_outcome = AsyncOutcome(InvalidCredentials(), account, account)
    reauth_outcome = AsyncOutcome(InvalidCredentials(), proof, proof, proof, proof, proof)
    get_by_id_outcome = AsyncOutcome(account, OSError(), None)
    services = accounts_module.LocalAuthService(
        accounts=cast("Any", SimpleNamespace(get_by_id=get_by_id_outcome)),
        credentials=cast("Any", object()),
        password_login=cast("Any", SimpleNamespace(authenticate=auth_outcome)),
        password_reauthentication=cast("Any", SimpleNamespace(verify=reauth_outcome)),
        password_change=cast("Any", SimpleNamespace(change=AsyncOutcome(changed, changed, changed))),
        verification=cast("Any", object()),
        recovery=cast("Any", object()),
        session_auth=cast("Any", session_auth),
        refresh_tokens=cast("Any", SimpleNamespace(clock=lambda: _JWT_NOW, issue=AsyncOutcome(refresh_response))),
    )
    credentials = accounts_module.LocalCredentials(
        identifier="user@example.com",
        password="test-token-placeholder",  # noqa: S106
    )
    password_request = accounts_module.LocalPasswordChange(
        current_password="old",  # noqa: S106
        password="new-password",  # noqa: S106
    )
    request = cast("Any", SimpleNamespace())

    assert isinstance(await services.session_login(request, credentials), InvalidCredentials)
    assert isinstance(await services.session_login(request, credentials), VerificationUnavailable)
    assert isinstance(await services.session_login(request, credentials), accounts_module.LocalAccount)
    auth_outcome.outcomes.append(account)
    assert isinstance(
        await replace(services, session_auth=None).session_login(request, credentials), VerificationUnavailable
    )

    auth_outcome.outcomes.extend((InvalidCredentials(), account))
    assert isinstance(await services.token_login(request, credentials), InvalidCredentials)
    assert await services.token_login(request, credentials) == refresh_response
    auth_outcome.outcomes.append(account)
    assert isinstance(
        await replace(services, refresh_tokens=None).token_login(request, credentials), VerificationUnavailable
    )

    assert isinstance(
        await services.change_session_password(request, "account-1", password_request), InvalidCredentials
    )
    compromised = accounts_module.LocalPasswordChange(
        current_password="old",  # noqa: S106
        password="new-password",  # noqa: S106
        compromise=True,
    )
    assert await services.change_session_password(request, "account-1", compromised) == changed
    assert session_auth.logout.outcomes == []
    compromised_failure = replace(
        services, password_change=cast("Any", SimpleNamespace(change=AsyncOutcome(accounts_module.LifecycleRejected())))
    )
    assert isinstance(
        await compromised_failure.change_session_password(request, "account-1", compromised),
        accounts_module.LifecycleRejected,
    )
    assert await services.change_session_password(request, "account-1", password_request) == changed
    assert session_auth.activate_password_rebind.outcomes == []
    assert isinstance(
        await services.change_session_password(request, "account-1", password_request), VerificationUnavailable
    )
    assert isinstance(
        await services.change_session_password(request, "account-1", password_request), InvalidCredentials
    )
    assert isinstance(
        await replace(services, session_auth=None).change_session_password(request, "account-1", password_request),
        VerificationUnavailable,
    )

    reauth_outcome.outcomes.extend((proof, proof, proof))
    no_authentication = SimpleNamespace(**vars(session_auth))
    no_authentication.current_authentication = lambda _request: None
    assert isinstance(
        await replace(services, session_auth=cast("Any", no_authentication)).change_session_password(
            request, "account-1", password_request
        ),
        InvalidCredentials,
    )

    get_by_id_outcome.outcomes.append(account)
    no_plan = SimpleNamespace(**vars(session_auth))
    no_plan.prepare_password_rebind = lambda _request, _account: VerificationUnavailable()
    assert isinstance(
        await replace(services, session_auth=cast("Any", no_plan)).change_session_password(
            request, "account-1", password_request
        ),
        VerificationUnavailable,
    )

    get_by_id_outcome.outcomes.append(account)
    unchanged_services = replace(
        services, password_change=cast("Any", SimpleNamespace(change=AsyncOutcome(accounts_module.LifecycleRejected())))
    )
    assert isinstance(
        await unchanged_services.change_session_password(request, "account-1", password_request),
        accounts_module.LifecycleRejected,
    )

    reauth_outcome.outcomes.extend((InvalidCredentials(), proof))
    assert isinstance(await services.change_token_password("account-1", password_request), InvalidCredentials)
    assert await services.change_token_password("account-1", password_request) == changed


def test_local_auth_profiles_wire_and_validate_access_token_revocation(local_key_ring: LocalKeyRing) -> None:
    revocation = MemoryStore()
    token_profile = _token_config(local_key_ring, access_token_revocation=revocation)
    assert token_profile.bearer_resolver is not None
    assert isinstance(token_profile.bearer_resolver.revocation, _SecurityStore)
    assert token_profile.bearer_resolver.revocation.raw_store is revocation

    disabled_revocation = _token_config(local_key_ring, revoke_access_tokens=False)
    assert disabled_revocation.bearer_resolver is not None
    assert disabled_revocation.bearer_resolver.revocation is None

    hybrid_profile = _hybrid_config(local_key_ring, access_token_revocation=revocation)
    assert hybrid_profile.bearer_resolver is not None
    assert isinstance(hybrid_profile.bearer_resolver.revocation, _SecurityStore)
    assert hybrid_profile.bearer_resolver.revocation.raw_store is revocation

    backend = InMemorySecurityBackend()
    with pytest.raises(ImproperlyConfiguredException, match="cannot configure access-token revocation"):
        accounts_module.LocalAuthConfig(
            mode=accounts_module.LocalAuthMode.SESSION,
            accounts=backend.accounts,
            credentials=backend.credentials,
            sessions=backend.sessions,
            store=backend.store,
            secrets=_local_auth_secrets(),
            registration=accounts_module.RegistrationPolicy(mode=accounts_module.RegistrationMode.DISABLED),
            route_prefix="/auth",
            binding=accounts_module.SessionBindingConfig(pepper=b"p" * 32),
            access_token_revocation=revocation,
        )
