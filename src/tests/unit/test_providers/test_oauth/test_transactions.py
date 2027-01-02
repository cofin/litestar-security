"""OAuth transaction behavior."""

import asyncio
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta, timezone, tzinfo
from hashlib import sha256
from typing import Any, cast

import pytest
from cryptography.exceptions import InvalidTag
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store
from litestar.stores.memory import MemoryStore

from litestar_security._crypto import SecretKeyRing, SecretProtector
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.providers.oauth import (
    AESGCMOAuthTransactionProtector,
    InvalidOAuthCallback,
    OAuthOperation,
    OAuthRedirectPolicy,
    OAuthTransaction,
    OAuthTransactionProtectorKey,
    OAuthTransactionService,
    OAuthTransactionUnavailable,
    ProtectedOAuthSecret,
    SecretStr,
    aware_utc,
    oauth_binding_cookie,
    oauth_transaction_associated_data,
    pkce_s256,
)
from litestar_security.providers.oauth._transactions import frontchannel_marker_key
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.collaborators import RecordingOAuthProtector as _Protector

_NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)

_PEPPER = b"p" * 32

_CALLBACK = "https://app.example/auth/google/callback"


def _service(
    *,
    store: Store | None = None,
    protector: SecretProtector | None = None,
    entropy: Callable[[int], bytes] | None = None,
) -> OAuthTransactionService:
    return OAuthTransactionService(
        store=store if store is not None else InMemorySecurityBackend(clock=lambda: _NOW).store,
        pepper=_PEPPER,
        redirects=OAuthRedirectPolicy(
            callback_uris={"google": frozenset({_CALLBACK})},
            return_to=frozenset({"/", "/settings/security", "https://app.example/account"}),
        ),
        protector=protector if protector is not None else _Protector(),
        entropy=entropy,
    )


def _decode_secret(value: SecretStr) -> bytes:
    encoded = value.get_secret_value()
    return urlsafe_b64decode(f"{encoded}{'=' * (-len(encoded) % 4)}")


def _transaction() -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=b"s" * 32,
        binding_digest=b"b" * 32,
        operation=OAuthOperation.LOGIN,
        provider="google",
        expected_issuer="https://accounts.google.com",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        pkce_verifier=SecretStr("v" * 43),
        nonce=SecretStr("n" * 43),
        account_id="account-1",
        session_binding="session-1",
        expires_at=_NOW + timedelta(minutes=10),
    )


async def test_start_generates_independent_256_bit_material_and_s256_pkce() -> None:
    calls: list[int] = []

    def entropy(length: int) -> bytes:
        calls.append(length)
        return bytes([len(calls)]) * length

    start = await _service(entropy=entropy).start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid", "email"}),
        expected_issuer="https://accounts.google.com",
        now=_NOW,
        include_nonce=True,
    )

    assert calls == [32, 32, 32, 32]
    assert start.nonce is not None
    assert {_decode_secret(start.state), _decode_secret(start.browser_binding), _decode_secret(start.nonce)} == {
        b"\x01" * 32,
        b"\x02" * 32,
        b"\x04" * 32,
    }
    assert len(start.transaction.pkce_verifier.get_secret_value()) == 43
    assert start.pkce_challenge == pkce_s256(start.transaction.pkce_verifier)
    assert "AQEBAQ" not in repr(start)
    assert "AwMDAw" not in repr(start.transaction)


async def test_start_reuses_valid_browser_binding_for_concurrent_tabs() -> None:
    service = _service()
    binding = SecretStr("b" * 43)
    arguments = {
        "operation": OAuthOperation.LOGIN,
        "provider": "google",
        "redirect_uri": _CALLBACK,
        "return_to": "/",
        "requested_scopes": frozenset({"openid"}),
        "expected_issuer": "https://accounts.google.com",
        "now": _NOW,
        "include_nonce": True,
        "browser_binding": binding,
    }

    first = await service.start(**arguments)  # type: ignore[arg-type]
    second = await service.start(**arguments)  # type: ignore[arg-type]

    assert first.browser_binding is binding
    assert second.browser_binding is binding
    assert first.state != second.state


def test_pkce_s256_matches_rfc_7636_vector() -> None:
    verifier = SecretStr("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

    assert pkce_s256(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@pytest.mark.parametrize("value", ["", cast("Any", None)])
def test_secret_string_rejects_empty_values(value: Any) -> None:
    with pytest.raises(ValueError, match="Secret string"):
        SecretStr(value)


def test_secret_string_string_forms_are_redacted() -> None:
    value = SecretStr("do-not-print")

    assert str(value) == "**********"
    assert repr(value) == "SecretStr('**********')"


@pytest.mark.parametrize(
    ("ciphertext", "key_version"),
    [(b"", "key"), (cast("Any", "bytes"), "key"), (b"value", ""), (b"value", cast("Any", None))],
)
def test_protected_secret_rejects_incomplete_envelopes(ciphertext: Any, key_version: Any) -> None:
    with pytest.raises(ValueError, match="Protected secret"):
        ProtectedOAuthSecret(ciphertext=ciphertext, key_version=key_version)


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("state_digest", b""),
        ("binding_digest", b""),
        ("operation", cast("Any", "login")),
        ("provider", ""),
        ("requested_scopes", cast("Any", {"openid"})),
        ("requested_scopes", frozenset({""})),
        ("pkce_verifier", cast("Any", "verifier")),
        ("nonce", cast("Any", "nonce")),
        ("expected_issuer", ""),
        ("account_id", ""),
        ("session_binding", ""),
        ("expires_at", _NOW.replace(tzinfo=None)),
    ],
)
def test_transaction_rejects_malformed_storage_state(field_name: str, value: Any) -> None:
    with pytest.raises(ValueError, match="OAuth transaction is invalid"):
        replace(_transaction(), **{field_name: value})


def test_transaction_allows_optional_bindings_to_be_absent() -> None:
    transaction = replace(
        _transaction(),
        expected_issuer=None,
        nonce=None,
        account_id=None,
        session_binding=None,
        requested_scopes=frozenset(),
    )

    assert transaction.nonce is None


async def test_concurrent_consume_is_atomic_and_replay_safe() -> None:
    service = _service()
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        now=_NOW,
        include_nonce=False,
    )

    async def consume() -> OAuthTransaction | None:
        try:
            return await service.consume(
                state=start.state,
                browser_binding=start.browser_binding,
                provider="google",
                operation=OAuthOperation.LOGIN,
                session_binding=None,
                now=_NOW,
            )
        except InvalidOAuthCallback:
            return None

    first, second = await asyncio.gather(consume(), consume())

    assert sum(transaction is not None for transaction in (first, second)) == 1
    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW,
        )


@pytest.mark.parametrize(
    ("change", "value"),
    [("state", SecretStr("A" * 43)), ("browser_binding", SecretStr("B" * 43)), ("provider", "github")],
)
async def test_lookup_mismatch_is_one_generic_failure_and_does_not_consume(change: str, value: SecretStr | str) -> None:
    service = _service()
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=False,
    )
    state = value if change == "state" else start.state
    browser_binding = value if change == "browser_binding" else start.browser_binding
    provider = value if change == "provider" else "google"
    assert isinstance(state, (SecretStr, str))
    assert isinstance(browser_binding, (SecretStr, str))
    assert isinstance(provider, str)

    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        await service.consume(
            state=state,
            browser_binding=browser_binding,
            provider=provider,
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW,
        )

    transaction = await service.consume(
        state=start.state,
        browser_binding=start.browser_binding,
        provider="google",
        operation=OAuthOperation.LOGIN,
        session_binding=None,
        now=_NOW,
    )
    assert transaction.provider == "google"


@pytest.mark.parametrize(
    ("stored_session", "callback_session", "operation"),
    [
        ("session-1", "session-2", OAuthOperation.LOGIN),
        ("session-1", None, OAuthOperation.LOGIN),
        (None, "session-1", OAuthOperation.LOGIN),
        ("session-1", "session-1", OAuthOperation.LINK),
    ],
)
async def test_session_and_operation_mismatch_are_consumed_generic_failures(
    stored_session: str | None, callback_session: str | None, operation: OAuthOperation
) -> None:
    service = _service()
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        session_binding=stored_session,
        now=_NOW,
        include_nonce=False,
    )

    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=operation,
            session_binding=callback_session,
            now=_NOW,
        )
    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=stored_session,
            now=_NOW,
        )


async def test_expired_transaction_and_absent_nonce_are_generic() -> None:
    service = _service()
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=False,
    )

    assert start.nonce is None
    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW + timedelta(minutes=10),
        )


async def test_multi_tab_transactions_do_not_overwrite_each_other() -> None:
    service = _service()
    first = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=False,
    )
    second = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/settings/security",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=False,
    )

    first_transaction = await service.consume(
        state=first.state,
        browser_binding=first.browser_binding,
        provider="google",
        operation=OAuthOperation.LOGIN,
        session_binding=None,
        now=_NOW,
    )
    second_transaction = await service.consume(
        state=second.state,
        browser_binding=second.browser_binding,
        provider="google",
        operation=OAuthOperation.LOGIN,
        session_binding=None,
        now=_NOW,
    )

    assert (first_transaction.return_to, second_transaction.return_to) == ("/", "/settings/security")


async def test_security_store_rejects_duplicate_put_when_overwrite_false() -> None:
    store = resolve_security_store(MemoryStore(), clock=lambda: _NOW)
    assert await store.put("oauth_tx", "dup", b"first", ttl=timedelta(minutes=1), overwrite=False) is True
    assert await store.put("oauth_tx", "dup", b"second", ttl=timedelta(minutes=1), overwrite=False) is False
    assert await store.get("oauth_tx", "dup") == b"first"


def test_security_store_rejects_non_store_object() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Litestar Store"):
        resolve_security_store(cast("Any", object()))


async def test_security_store_expires_entries_at_exact_ttl_boundary() -> None:
    current = [_NOW]
    store = resolve_security_store(MemoryStore(), clock=lambda: current[0])
    assert await store.put("oauth_tx", "expiring", b"value", ttl=timedelta(seconds=30), overwrite=False) is True
    current[0] = _NOW + timedelta(seconds=29, microseconds=999_999)
    assert await store.get("oauth_tx", "expiring") == b"value"
    current[0] = _NOW + timedelta(seconds=30)
    assert await store.get("oauth_tx", "expiring") is None
    assert await store.put("oauth_tx", "expiring", b"reborn", ttl=timedelta(seconds=30), overwrite=False) is True


async def test_security_store_rejects_a_naive_clock() -> None:
    store = resolve_security_store(MemoryStore(), clock=lambda: _NOW.replace(tzinfo=None))

    with pytest.raises(ValueError, match="timezone-aware"):
        await store.put("oauth_tx", "key", b"value", ttl=timedelta(seconds=30), overwrite=False)


async def test_security_store_pop_purges_expired_and_returns_none_on_miss() -> None:
    current = [_NOW]
    store = resolve_security_store(MemoryStore(), clock=lambda: current[0])
    assert await store.put("oauth_tx", "key", b"value", ttl=timedelta(seconds=30), overwrite=False) is True

    assert await store.pop("oauth_tx", "missing") is None
    current[0] = _NOW + timedelta(seconds=30)
    assert await store.pop("oauth_tx", "key") is None


def test_oauth_cookie_uses_dedicated_host_only_policy() -> None:
    cookie = oauth_binding_cookie(SecretStr("cookie-secret"))

    assert cookie.key == "__Host-litestar-security-oauth"
    assert cookie.value == "cookie-secret"
    assert cookie.secure is True
    assert cookie.httponly is True
    assert cookie.samesite == "lax"
    assert cookie.path == "/"
    assert cookie.domain is None
    assert cookie.max_age == 600


@pytest.mark.parametrize(
    ("callbacks", "return_to", "provider", "redirect_uri", "requested_return_to"),
    [
        ({"google": frozenset({_CALLBACK})}, frozenset({"/"}), "google", f"{_CALLBACK}/", "/"),
        ({"google": frozenset({_CALLBACK})}, frozenset({"/"}), "google", _CALLBACK, "//evil.example"),
        ({"google": frozenset({_CALLBACK})}, frozenset({"/"}), "google", _CALLBACK, "https://evil.example"),
        ({"google": frozenset({_CALLBACK})}, frozenset({"/"}), "github", _CALLBACK, "/"),
        ({"google": frozenset({"https://*.example/callback"})}, frozenset({"/"}), "google", _CALLBACK, "/"),
        ({"google": frozenset({"http://app.example/callback"})}, frozenset({"/"}), "google", _CALLBACK, "/"),
    ],
)
def test_redirect_policy_rejects_non_exact_or_unsafe_values(
    callbacks: dict[str, frozenset[str]],
    return_to: frozenset[str],
    provider: str,
    redirect_uri: str,
    requested_return_to: str,
) -> None:
    if "*" in next(iter(callbacks["google"])) or next(iter(callbacks["google"])).startswith("http:"):
        with pytest.raises(ImproperlyConfiguredException):
            OAuthRedirectPolicy(callback_uris=callbacks, return_to=return_to)
        return

    policy = OAuthRedirectPolicy(callback_uris=callbacks, return_to=return_to)
    with pytest.raises(InvalidOAuthCallback, match="OAuth callback is invalid"):
        policy.validate(provider=provider, redirect_uri=redirect_uri, return_to=requested_return_to)


def test_redirect_policy_allows_exact_same_origin_absolute_return() -> None:
    policy = OAuthRedirectPolicy(
        callback_uris={"google": frozenset({_CALLBACK})}, return_to=frozenset({"https://app.example/account"})
    )

    policy.validate(provider="google", redirect_uri=_CALLBACK, return_to="https://app.example/account")


@pytest.mark.parametrize(
    "callback_uris",
    [
        cast("Any", None),
        cast("dict[str, frozenset[str]]", {}),
        {"": frozenset({_CALLBACK})},
        {" google": frozenset({_CALLBACK})},
        {"google": cast("Any", {_CALLBACK})},
        {"google": frozenset[str]()},
    ],
)
def test_redirect_policy_rejects_invalid_provider_mapping(callback_uris: Any) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        OAuthRedirectPolicy(callback_uris=callback_uris)


@pytest.mark.parametrize("return_to", [cast("Any", {"/"}), frozenset[str]()])
def test_redirect_policy_requires_non_empty_immutable_return_allowlist(return_to: Any) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        OAuthRedirectPolicy(callback_uris={"google": frozenset({_CALLBACK})}, return_to=return_to)


@pytest.mark.parametrize(
    "uri",
    [
        "",
        " https://app.example/callback",
        "https://app.example/*",
        "https://app.example\\callback",
        "/relative",
        "https://user@app.example/callback",
        "https://user:pass@app.example/callback",
        "https://app.example/callback#fragment",
        "ftp://app.example/callback",
        "http://app.example/callback",
        "https://app.example:invalid/callback",
    ],
)
def test_redirect_policy_rejects_malformed_callback_configuration(uri: str) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        OAuthRedirectPolicy(callback_uris={"google": frozenset({uri})})


@pytest.mark.parametrize(
    "return_to",
    [
        "",
        " /account",
        "/*",
        "/account\\settings",
        "/account#fragment",
        "https://user@app.example/account",
        "account",
        "//app.example/account",
        "https://evil.example/account",
    ],
)
def test_redirect_policy_rejects_malformed_return_configuration(return_to: str) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        OAuthRedirectPolicy(callback_uris={"google": frozenset({_CALLBACK})}, return_to=frozenset({return_to}))


@pytest.mark.parametrize(
    "callback",
    [
        "http://localhost:8000/auth/callback",
        "http://127.0.0.1/auth/callback",
        "http://[::1]/auth/callback",
        "https://app.example:8443/auth/callback",
    ],
)
def test_redirect_policy_allows_explicit_local_development_and_exact_ports(callback: str) -> None:
    policy = OAuthRedirectPolicy(callback_uris={"dev": frozenset({callback})}, allow_insecure_localhost=True)

    policy.validate(provider="dev", redirect_uri=callback, return_to="/")


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"store": cast("Any", object())}, "store"),
        ({"pepper": b"short"}, "pepper"),
        ({"pepper": cast("Any", "p" * 32)}, "pepper"),
        ({"redirects": cast("Any", object())}, "redirect policy"),
        ({"protector": cast("Any", object())}, "protector"),
        ({"lifetime": timedelta()}, "lifetime"),
        ({"lifetime": timedelta(minutes=11)}, "lifetime"),
        ({"entropy": cast("Any", 1)}, "entropy"),
    ],
)
def test_service_rejects_invalid_configuration(overrides: dict[str, Any], match: str) -> None:
    arguments: dict[str, Any] = {
        "store": MemoryStore(),
        "pepper": _PEPPER,
        "redirects": OAuthRedirectPolicy(callback_uris={"google": frozenset({_CALLBACK})}),
        "protector": _Protector(),
    }
    arguments.update(overrides)

    with pytest.raises(ImproperlyConfiguredException, match=match):
        OAuthTransactionService(**arguments)


@pytest.mark.parametrize(
    "overrides",
    [
        {"operation": cast("Any", "login")},
        {"requested_scopes": cast("Any", {"openid"})},
        {"requested_scopes": frozenset({""})},
        {"now": _NOW.replace(tzinfo=None)},
    ],
)
async def test_start_rejects_invalid_transaction_input(overrides: dict[str, Any]) -> None:
    arguments: dict[str, Any] = {
        "operation": OAuthOperation.LOGIN,
        "provider": "google",
        "redirect_uri": _CALLBACK,
        "return_to": "/",
        "requested_scopes": frozenset(),
        "now": _NOW,
        "include_nonce": False,
    }
    arguments.update(overrides)

    with pytest.raises(InvalidOAuthCallback):
        await _service().start(**arguments)


@pytest.mark.parametrize("result", [b"short", cast("Any", "x" * 32)])
async def test_start_sanitizes_invalid_entropy(result: Any) -> None:
    def entropy(length: int) -> bytes:
        del length
        return cast("bytes", result)

    with pytest.raises(OAuthTransactionUnavailable):
        await _service(entropy=entropy).start(
            operation=OAuthOperation.LOGIN,
            provider="google",
            redirect_uri=_CALLBACK,
            return_to="/",
            requested_scopes=frozenset(),
            now=_NOW,
            include_nonce=False,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"state": "short"},
        {"state": "!" * 43},
        {"browser_binding": "short"},
        {"provider": ""},
        {"operation": cast("Any", "login")},
        {"now": _NOW.replace(tzinfo=None)},
    ],
)
async def test_consume_rejects_malformed_callback_input(overrides: dict[str, Any]) -> None:
    arguments: dict[str, Any] = {
        "state": "s" * 43,
        "browser_binding": "b" * 43,
        "provider": "google",
        "operation": OAuthOperation.LOGIN,
        "session_binding": None,
        "now": _NOW,
    }
    arguments.update(overrides)

    with pytest.raises(InvalidOAuthCallback):
        await _service().consume(**arguments)


async def test_consume_sanitizes_unprotect_failure() -> None:
    protector = _Protector()
    service = _service(protector=protector)
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=False,
    )
    protector.fail = True

    with pytest.raises(OAuthTransactionUnavailable, match="unavailable"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW,
        )


@pytest.mark.parametrize("verifier", [cast("Any", None), "x" * 42, "x" * 129, "!" * 43])
def test_pkce_rejects_non_canonical_verifiers(verifier: Any) -> None:
    with pytest.raises(ValueError, match="PKCE verifier"):
        pkce_s256(verifier)


@pytest.mark.parametrize(
    ("binding", "max_age"),
    [(cast("Any", None), 600), ("", 600), ("binding", cast("Any", 1.5)), ("binding", 0), ("binding", 601)],
)
def test_cookie_rejects_invalid_values_and_lifetimes(binding: Any, max_age: Any) -> None:
    with pytest.raises(ValueError, match="cookie"):
        oauth_binding_cookie(binding, max_age=max_age)


async def test_protector_failure_is_secret_free_unavailable_error() -> None:
    protector = _Protector(fail=True)
    service = _service(protector=protector)

    with pytest.raises(OAuthTransactionUnavailable, match="OAuth transaction service is unavailable") as exc_info:
        await service.start(
            operation=OAuthOperation.LOGIN,
            provider="google",
            redirect_uri=_CALLBACK,
            return_to="/",
            requested_scopes=frozenset(),
            now=_NOW,
            include_nonce=False,
        )

    assert "protect detail" not in repr(exc_info.value)


async def test_start_rejects_invalid_reused_browser_binding() -> None:
    with pytest.raises(OAuthTransactionUnavailable, match="unavailable"):
        await _service().start(
            operation=OAuthOperation.LOGIN,
            provider="google",
            redirect_uri=_CALLBACK,
            return_to="/",
            requested_scopes=frozenset(),
            browser_binding=SecretStr("invalid"),
            now=_NOW,
            include_nonce=False,
        )


_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)


async def test_aesgcm_oauth_transaction_protector_round_trips_bound_transaction_secrets() -> None:
    protector = AESGCMOAuthTransactionProtector(active_key=OAuthTransactionProtectorKey("v1", b"k" * 32))
    associated_data = b"transaction=1|purpose=pkce"
    first = await protector.protect(b"pkce-verifier", associated_data=associated_data)
    second = await protector.protect(b"pkce-verifier", associated_data=associated_data)

    assert first.key_version == protector.active_key_version == "v1"
    assert first.ciphertext != second.ciphertext
    assert await protector.unprotect(first, associated_data=associated_data) == b"pkce-verifier"
    with pytest.raises(InvalidTag):
        await protector.unprotect(first, associated_data=b"transaction=2|purpose=pkce")

    service = _service(protector=protector)
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        expected_issuer="https://accounts.google.com",
        now=_JWT_NOW,
        include_nonce=True,
    )

    assert (
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider=start.transaction.provider,
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_JWT_NOW,
        )
        == start.transaction
    )


async def test_aesgcm_oauth_protector_rejects_invalid_configuration_entropy_and_envelopes() -> None:
    """OAuth AES-GCM protection rejects malformed configuration and entropy."""
    oauth_key = OAuthTransactionProtectorKey("v1", b"o" * 32)
    with pytest.raises(ImproperlyConfiguredException, match="unique SecretKey instances"):
        AESGCMOAuthTransactionProtector(active_key=oauth_key, retained_keys=(oauth_key,))

    def _bad_entropy(_size: int) -> bytes:
        return cast("bytes", bytearray(12))

    protector = AESGCMOAuthTransactionProtector(active_key=oauth_key, entropy=_bad_entropy)
    with pytest.raises(ValueError, match="entropy"):
        await protector.protect(b"secret", associated_data=b"bound")


@pytest.mark.parametrize(
    "protected",
    [
        ProtectedOAuthSecret(ciphertext=b"x" * 12, key_version="unknown"),
        ProtectedOAuthSecret(ciphertext=b"x" * 12, key_version="v1"),
    ],
    ids=["unknown-key-version", "nonce-only-ciphertext"],
)
async def test_aesgcm_oauth_protector_rejects_invalid_envelopes(protected: ProtectedOAuthSecret) -> None:
    """OAuth AES-GCM protection rejects unknown key versions and truncated envelopes."""
    protector = AESGCMOAuthTransactionProtector(active_key=OAuthTransactionProtectorKey("v1", b"o" * 32))
    with pytest.raises(ValueError, match="envelope"):
        await protector.unprotect(protected, associated_data=b"bound")


@pytest.mark.parametrize(("key_version", "key"), [("", b"o" * 32), ("v1", b"o" * 31), ("v1", bytearray(b"o" * 32))])
def test_oauth_transaction_protector_key_rejects_invalid_key_material(key_version: str, key: object) -> None:
    """OAuth transaction encryption only accepts exact versioned AES-256 keys."""
    with pytest.raises(ImproperlyConfiguredException, match="32-byte key"):
        OAuthTransactionProtectorKey(key_version, key)  # type: ignore[arg-type]


class _NullOffsetTimezone(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        del dt
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        del dt
        return "NULL"

    def dst(self, dt: datetime | None) -> timedelta | None:
        del dt
        return None


def test_aware_utc_normalizes_aware_timestamps_to_utc() -> None:
    offset_time = datetime(2026, 7, 28, 12, 30, tzinfo=timezone(timedelta(hours=2)))
    utc_time = datetime(2026, 7, 28, 10, 30, tzinfo=timezone.utc)

    assert aware_utc(offset_time) == utc_time
    assert aware_utc(offset_time).tzinfo is timezone.utc
    assert aware_utc(utc_time) == utc_time


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 7, 28, 10, 30),  # noqa: DTZ001
        datetime(2026, 7, 28, 10, 30, tzinfo=_NullOffsetTimezone()),
        cast("Any", "2026-07-28T10:30:00Z"),
        cast("Any", None),
    ],
    ids=["naive", "null-utcoffset", "string", "none"],
)
def test_aware_utc_rejects_naive_or_non_datetime_values(value: Any) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        aware_utc(value)


def test_oauth_transaction_associated_data_builds_canonical_prefix_and_purposes() -> None:
    state_digest = b"s" * 32
    binding_digest = b"b" * 32

    prefix = oauth_transaction_associated_data(state_digest, binding_digest, "google")
    pkce_aad = oauth_transaction_associated_data(state_digest, binding_digest, "google", purpose="pkce")
    nonce_aad = oauth_transaction_associated_data(state_digest, binding_digest, "google", purpose="nonce")

    assert prefix == b"litestar-security:oauth:transaction:v1\x00" + state_digest + binding_digest + b"google\x00"
    assert pkce_aad == prefix + b"pkce"
    assert nonce_aad == prefix + b"nonce"


@pytest.mark.parametrize(
    ("state_digest", "binding_digest", "provider", "purpose"),
    [
        (b"s" * 31, b"b" * 32, "google", None),
        (bytearray(b"s" * 32), b"b" * 32, "google", None),
        (b"s" * 32, b"b" * 31, "google", None),
        (b"s" * 32, bytearray(b"b" * 32), "google", None),
        (b"s" * 32, b"b" * 32, "", None),
        (b"s" * 32, b"b" * 32, "   ", None),
        (b"s" * 32, b"b" * 32, "google", "other"),
    ],
    ids=[
        "short-state",
        "bytearray-state",
        "short-binding",
        "bytearray-binding",
        "empty-provider",
        "blank-provider",
        "invalid-purpose",
    ],
)
def test_oauth_transaction_associated_data_rejects_invalid_inputs(
    state_digest: Any, binding_digest: Any, provider: Any, purpose: Any
) -> None:
    with pytest.raises(ValueError, match="OAuth transaction"):
        oauth_transaction_associated_data(state_digest, binding_digest, provider, purpose=purpose)


async def test_oauth_transaction_associated_data_matches_memory_store_envelopes() -> None:
    class _AssociatedDataProtector:
        active_key_version = "v1"

        def __init__(self) -> None:
            self.protected_aad: list[bytes] = []
            self.unprotected_aad: list[bytes] = []

        async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedOAuthSecret:
            self.protected_aad.append(associated_data)
            return ProtectedOAuthSecret(ciphertext=secret, key_version=self.active_key_version)

        async def unprotect(self, protected: ProtectedOAuthSecret, *, associated_data: bytes) -> bytes:
            self.unprotected_aad.append(associated_data)
            return protected.ciphertext

    protector = _AssociatedDataProtector()
    service = _service(protector=protector)
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        expected_issuer="https://accounts.google.com",
        now=_NOW,
        include_nonce=True,
    )
    tx = start.transaction
    expected = [
        oauth_transaction_associated_data(tx.state_digest, tx.binding_digest, tx.provider, purpose="pkce"),
        oauth_transaction_associated_data(tx.state_digest, tx.binding_digest, tx.provider, purpose="nonce"),
    ]

    consumed = await service.consume(
        state=start.state,
        browser_binding=start.browser_binding,
        provider=tx.provider,
        operation=OAuthOperation.LOGIN,
        session_binding=None,
        now=_NOW,
    )

    assert consumed == tx
    assert protector.protected_aad == expected
    assert protector.unprotected_aad == expected


@pytest.mark.parametrize("samesite", ["lax", "strict", "none"])
def test_oauth_binding_cookie_supports_valid_samesite_policies(samesite: Any) -> None:
    cookie = oauth_binding_cookie(SecretStr("b" * 43), samesite=samesite)

    assert cookie.secure is True
    assert cookie.httponly is True
    assert cookie.path == "/"
    assert cookie.domain is None
    assert cookie.samesite == samesite


@pytest.mark.parametrize("samesite", ["invalid", "None", "", cast("Any", None)])
def test_oauth_binding_cookie_rejects_invalid_samesite(samesite: Any) -> None:
    with pytest.raises(ValueError, match="SameSite"):
        oauth_binding_cookie(SecretStr("b" * 43), samesite=samesite)


def test_frontchannel_marker_key_prefixes_and_separates_inputs() -> None:
    base = frontchannel_marker_key("google", "https://accounts.google.com", "sid-1", "bind-1")
    expected_digest = sha256(b"google\x00https://accounts.google.com\x00sid-1\x00bind-1").hexdigest()

    assert base == f"fc:{expected_digest}"
    assert (
        len({
            base,
            frontchannel_marker_key("github", "https://accounts.google.com", "sid-1", "bind-1"),
            frontchannel_marker_key("google", "https://other.example", "sid-1", "bind-1"),
            frontchannel_marker_key("google", "https://accounts.google.com", "sid-2", "bind-1"),
            frontchannel_marker_key("google", "https://accounts.google.com", "sid-1", "bind-2"),
        })
        == 5
    )


async def test_service_persists_aead_encrypted_envelope_under_composite_key() -> None:
    raw_store = InMemorySecurityBackend(clock=lambda: _NOW).store
    store_view = resolve_security_store(raw_store, clock=lambda: _NOW)
    ring = SecretKeyRing.from_secret(b"m" * 32)
    service = _service(store=raw_store, protector=ring.aead("oauth-tx"))
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset({"openid"}),
        expected_issuer="https://accounts.google.com",
        now=_NOW,
        include_nonce=True,
    )
    tx_key = sha256(b"google\x00" + start.transaction.state_digest + start.transaction.binding_digest).hexdigest()
    raw = await store_view.get("oauth_tx", tx_key)

    assert raw is not None
    assert start.transaction.pkce_verifier.get_secret_value().encode("ascii") not in raw
    assert start.nonce is not None
    assert start.nonce.get_secret_value().encode("ascii") not in raw
    envelope = json.loads(raw)
    assert envelope["version"] == 1
    assert envelope["pkce_verifier"]["key_version"] == "v1"
    assert envelope["nonce"]["key_version"] == "v1"

    consumed = await service.consume(
        state=start.state,
        browser_binding=start.browser_binding,
        provider="google",
        operation=OAuthOperation.LOGIN,
        session_binding=None,
        now=_NOW + timedelta(seconds=30),
    )
    assert consumed == start.transaction


class _CollisionOrFailingStore(BaseSecurityStore):
    def __init__(self, *, put_result: bool = True, fail_put: bool = False, fail_pop: bool = False) -> None:
        self.put_result = put_result
        self.fail_put = fail_put
        self.fail_pop = fail_pop

    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del key, renew_for
        return None

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del key, value, expires_in

    async def delete(self, key: str) -> None:
        del key

    async def delete_all(self) -> None:
        return None

    async def exists(self, key: str) -> bool:
        del key
        return False

    async def expires_in(self, key: str) -> int | None:
        del key
        return None

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        del key, value, expires_in
        if self.fail_put:
            msg = "store secret failure"
            raise RuntimeError(msg)
        return self.put_result

    async def pop(self, key: str) -> bytes | None:
        del key
        if self.fail_pop:
            msg = "pop secret failure"
            raise RuntimeError(msg)
        return None


async def test_service_maps_put_collision_and_store_errors_to_unavailable() -> None:
    with pytest.raises(OAuthTransactionUnavailable):
        await _service(store=_CollisionOrFailingStore(put_result=False)).start(
            operation=OAuthOperation.LOGIN,
            provider="google",
            redirect_uri=_CALLBACK,
            return_to="/",
            requested_scopes=frozenset(),
            now=_NOW,
            include_nonce=False,
        )

    with pytest.raises(OAuthTransactionUnavailable) as put_exc:
        await _service(store=_CollisionOrFailingStore(fail_put=True)).start(
            operation=OAuthOperation.LOGIN,
            provider="google",
            redirect_uri=_CALLBACK,
            return_to="/",
            requested_scopes=frozenset(),
            now=_NOW,
            include_nonce=False,
        )
    assert "store secret failure" not in repr(put_exc.value)

    with pytest.raises(OAuthTransactionUnavailable) as pop_exc:
        await _service(store=_CollisionOrFailingStore(fail_pop=True)).consume(
            state="s" * 43,
            browser_binding="b" * 43,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW,
        )
    assert "pop secret failure" not in repr(pop_exc.value)


@pytest.mark.parametrize(
    "tamper", ["not-json", "list", "version", "provider", "pkce-not-mapping", "pkce-bad-field", "aead-tag"]
)
async def test_service_rejects_corrupt_or_tampered_envelopes_as_unavailable(tamper: str) -> None:
    raw_store = InMemorySecurityBackend(clock=lambda: _NOW).store
    store = resolve_security_store(raw_store, clock=lambda: _NOW)
    ring = SecretKeyRing.from_secret(b"m" * 32)
    service = _service(store=raw_store, protector=ring.aead("oauth-tx"))
    start = await service.start(
        operation=OAuthOperation.LOGIN,
        provider="google",
        redirect_uri=_CALLBACK,
        return_to="/",
        requested_scopes=frozenset(),
        now=_NOW,
        include_nonce=True,
    )
    tx_key = sha256(b"google\x00" + start.transaction.state_digest + start.transaction.binding_digest).hexdigest()
    raw = await store.get("oauth_tx", tx_key)
    assert raw is not None
    document = json.loads(raw)
    mutated: bytes
    if tamper == "not-json":
        mutated = b"{"
    elif tamper == "list":
        mutated = b"[]"
    elif tamper == "version":
        document["version"] = 2
        mutated = json.dumps(document).encode("utf-8")
    elif tamper == "provider":
        document["provider"] = "github"
        mutated = json.dumps(document).encode("utf-8")
    elif tamper == "pkce-not-mapping":
        document["pkce_verifier"] = "invalid"
        mutated = json.dumps(document).encode("utf-8")
    elif tamper == "pkce-bad-field":
        document["pkce_verifier"]["key_version"] = 123
        mutated = json.dumps(document).encode("utf-8")
    else:
        encoded = document["pkce_verifier"]["ciphertext"]
        raw_ct = bytearray(urlsafe_b64decode(f"{encoded}{'=' * (-len(encoded) % 4)}"))
        raw_ct[-1] ^= 0xFF
        document["pkce_verifier"]["ciphertext"] = urlsafe_b64encode(bytes(raw_ct)).rstrip(b"=").decode("ascii")
        mutated = json.dumps(document).encode("utf-8")
    await store.put("oauth_tx", tx_key, mutated, ttl=timedelta(minutes=10), overwrite=True)

    with pytest.raises(OAuthTransactionUnavailable, match="unavailable"):
        await service.consume(
            state=start.state,
            browser_binding=start.browser_binding,
            provider="google",
            operation=OAuthOperation.LOGIN,
            session_binding=None,
            now=_NOW,
        )
