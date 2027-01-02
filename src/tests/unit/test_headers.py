"""Unit tests for browser response security headers."""

from typing import TYPE_CHECKING, Any, Literal, cast

import pytest
from litestar.config.app import AppConfig
from litestar.di import Provide
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security import headers as headers_module
from litestar_security._compat import HAS_PROVIDER, make_provider
from litestar_security.headers import (
    ROUTE_HEADERS_APPLIED_SCOPE_KEY,
    ROUTE_HEADERS_SCOPE_KEY,
    ContentSecurityPolicy,
    CSPMode,
    SecurityHeadersConfig,
    apply_route_headers_override,
    build_csp_nonce_provider,
    configure_route_headers_hook,
    configure_security_headers,
    csp_nonce,
    install_csp_nonce_dependency,
    managed_header_names_for,
)

if TYPE_CHECKING:
    from litestar.types import HTTPResponseStartEvent, Message, Scope

_EMPTY_HEADER_NAMES: frozenset[bytes] = frozenset()
_NONCE_SCOPE_KEY = "litestar_security.csp_nonce"


def test_csp_serializes_deterministically_with_empty_and_report_directives() -> None:
    policy = ContentSecurityPolicy(
        mode=CSPMode.REPORT_ONLY,
        directives={
            "script-src": ("https://cdn.example", "'self'"),
            "upgrade-insecure-requests": (),
            "report-uri": ("/csp-report",),
            "default-src": ("'none'",),
        },
    )

    assert policy.header_name == "Content-Security-Policy-Report-Only"
    assert policy.serialize() == (
        "default-src 'none'; report-uri /csp-report; script-src https://cdn.example 'self'; upgrade-insecure-requests"
    )


def test_csp_normalizes_duplicate_sources_and_requires_configured_nonce() -> None:
    policy = ContentSecurityPolicy(
        directives={"script-src": ("'self'", "'self'")}, nonce_directives=("script-src", "script-src")
    )

    assert policy.directives == {"script-src": ("'self'",)}
    assert policy.nonce_directives == ("script-src",)
    assert policy.serialize(nonce="response") == "script-src 'self' 'nonce-response'"
    with pytest.raises(ImproperlyConfiguredException, match="requires a response nonce"):
        policy.serialize()


def test_csp_rejects_invalid_mode() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="CSP mode"):
        ContentSecurityPolicy(directives={}, mode=cast("CSPMode", "enforce"))


@pytest.mark.parametrize(
    ("directives", "nonce_directives"),
    [
        ({"default_src": ("'self'",)}, ()),
        ({"default-src\r\nx-owned": ("'self'",)}, ()),
        ({"default-src": ("'self'\nX-Owned: yes",)}, ()),
        ({"default-src": ("'self'; script-src *",)}, ()),
        ({"default-src": ("",)}, ()),
        ({cast("str", 1): ("'self'",)}, ()),
        ({"default-src": (cast("str", 1),)}, ()),
        ({"default-src": ("'self'",)}, ("script_src",)),
        ({"default-src": ("'self'",)}, ("script-src",)),
    ],
)
def test_csp_rejects_unsafe_or_inconsistent_configuration(
    directives: dict[str, tuple[str, ...]], nonce_directives: tuple[str, ...]
) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        ContentSecurityPolicy(directives=directives, nonce_directives=nonce_directives)


def test_security_headers_freeze_input_and_reject_csp_collisions() -> None:
    configured = {"X-Content-Type-Options": "nosniff"}
    headers = SecurityHeadersConfig(static=configured)
    configured["X-Content-Type-Options"] = "unsafe"

    assert headers.static == {"X-Content-Type-Options": "nosniff"}

    policy = ContentSecurityPolicy(directives={"default-src": ("'self'",)})
    with pytest.raises(ImproperlyConfiguredException):
        SecurityHeadersConfig(static={"Content-Security-Policy": "default-src *"}, csp=policy)

    matching = SecurityHeadersConfig(static={"content-security-policy": "default-src 'self'"}, csp=policy)
    assert matching.static == {}

    nonce_policy = ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",))
    with pytest.raises(ImproperlyConfiguredException):
        SecurityHeadersConfig(static={"Content-Security-Policy": "script-src 'self'"}, csp=nonce_policy)


def test_security_headers_normalize_case_insensitive_duplicates() -> None:
    headers = SecurityHeadersConfig(static={"X-Owned": "same", "x-owned": "same"})

    assert headers.static == {"X-Owned": "same"}
    with pytest.raises(ImproperlyConfiguredException, match="Conflicting static response header"):
        SecurityHeadersConfig(static={"X-Owned": "first", "x-owned": "second"})


def test_security_headers_hardened_baseline() -> None:
    assert SecurityHeadersConfig.hardened().static == {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    }


@pytest.mark.parametrize(
    ("name", "value"), [("X Bad", "value"), ("X-Owned\r\n", "value"), ("X-Owned", "value\ninjected")]
)
def test_security_headers_reject_invalid_names_and_values(name: str, value: str) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        SecurityHeadersConfig(static={name: value})


def test_headers_dunder_all_unchanged() -> None:
    assert headers_module.__all__ == ("CSPMode", "ContentSecurityPolicy", "SecurityHeadersConfig", "csp_nonce")


def test_build_csp_nonce_provider_binds_handler_key_without_thread_offload() -> None:
    provider = build_csp_nonce_provider()

    assert provider.sync_to_thread is False
    scope = cast("Scope", {"type": "http", "state": {}})
    if HAS_PROVIDER:
        assert provider.key == "csp_nonce"
        assert provider.scope == "handler"

        class _ConnectionStub:
            def __init__(self, target_scope: "Scope") -> None:
                self.scope = target_scope

        token = provider.fn(_ConnectionStub(scope))
    else:
        assert isinstance(provider, Provide)
        token = provider.dependency(scope)
    assert isinstance(token, str)
    assert token
    assert scope["state"][_NONCE_SCOPE_KEY] == token


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (None, _EMPTY_HEADER_NAMES),
        (SecurityHeadersConfig(static={"X-Frame-Options": "DENY"}), frozenset({b"x-frame-options"})),
        (
            SecurityHeadersConfig(
                static={"X-Frame-Options": "DENY"}, csp=ContentSecurityPolicy(directives={"default-src": ("'self'",)})
            ),
            frozenset({b"x-frame-options", b"content-security-policy"}),
        ),
        (
            SecurityHeadersConfig(
                csp=ContentSecurityPolicy(
                    mode=CSPMode.REPORT_ONLY, directives={"script-src": ("'self'",)}, nonce_directives=("script-src",)
                )
            ),
            frozenset({b"content-security-policy-report-only"}),
        ),
    ],
)
def test_managed_header_names_for_returns_lowercased_names(
    config: SecurityHeadersConfig | None, expected: frozenset[bytes]
) -> None:
    assert managed_header_names_for(config) == expected


def test_install_csp_nonce_dependency_handles_mappings_and_sequences() -> None:
    owned = build_csp_nonce_provider()
    competing = make_provider(lambda: "test-token-placeholder", key="csp_nonce", scope="handler", sync_to_thread=False)

    mapping_config = AppConfig()
    install_csp_nonce_dependency(mapping_config, owned)
    assert mapping_config.dependencies["csp_nonce"] is owned
    assert mapping_config.signature_namespace["csp_nonce"] is csp_nonce
    install_csp_nonce_dependency(mapping_config, owned)
    with pytest.raises(ImproperlyConfiguredException, match="already owns"):
        install_csp_nonce_dependency(mapping_config, competing)
    install_csp_nonce_dependency(mapping_config, competing, allow_existing=True)
    assert mapping_config.dependencies["csp_nonce"] is owned

    null_entry_config = AppConfig(dependencies=cast("Any", {"csp_nonce": None}))
    with pytest.raises(ImproperlyConfiguredException, match="already owns"):
        install_csp_nonce_dependency(null_entry_config, owned)

    class _KeyedProvider:
        def __init__(self, key: str) -> None:
            self.key = key

    keyed_owned = _KeyedProvider("csp_nonce")
    keyed_other = _KeyedProvider("csp_nonce")
    list_config = AppConfig(dependencies=cast("Any", []))
    install_csp_nonce_dependency(list_config, keyed_owned)
    assert list_config.dependencies == cast("Any", [keyed_owned])
    with pytest.raises(ImproperlyConfiguredException, match="already owns"):
        install_csp_nonce_dependency(list_config, keyed_other)

    tuple_config = AppConfig(dependencies=cast("Any", ()))
    install_csp_nonce_dependency(tuple_config, keyed_owned)
    assert tuple_config.dependencies == cast("Any", [keyed_owned])


def test_configure_security_headers_installs_nonce_provider_and_is_idempotent() -> None:
    config = SecurityHeadersConfig(
        static={"X-Frame-Options": "DENY"},
        csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",)),
    )
    owned = build_csp_nonce_provider()
    app_config = AppConfig()

    hooks = configure_security_headers(app_config, config, nonce_provider=owned)
    assert [hook.__name__ for hook in hooks] == ["add_static_headers", "add_csp_header", "apply_route_headers"]
    assert app_config.before_send == list(hooks)
    assert app_config.dependencies["csp_nonce"] is owned
    assert app_config.signature_namespace["csp_nonce"] is csp_nonce

    repeated = configure_security_headers(app_config, config, hooks=hooks, nonce_provider=owned)
    assert repeated == hooks
    assert app_config.before_send == list(hooks)

    competing = make_provider(lambda: "test-token-placeholder", key="csp_nonce", scope="handler", sync_to_thread=False)
    conflicting_config = AppConfig(dependencies={"csp_nonce": competing})
    with pytest.raises(ImproperlyConfiguredException, match="already owns"):
        configure_security_headers(conflicting_config, config, nonce_provider=owned)

    default_provider_config = AppConfig()
    default_hooks = configure_security_headers(default_provider_config, config)
    assert "csp_nonce" in default_provider_config.dependencies
    assert configure_security_headers(default_provider_config, config, hooks=default_hooks) == default_hooks

    static_only_config = AppConfig()
    static_hooks = configure_security_headers(static_only_config, SecurityHeadersConfig(static={"X-A": "1"}))
    assert [hook.__name__ for hook in static_hooks] == ["add_static_headers", "apply_route_headers"]
    assert "csp_nonce" not in static_only_config.dependencies

    empty_config = AppConfig()
    empty_hooks = configure_security_headers(empty_config, SecurityHeadersConfig())
    assert [hook.__name__ for hook in empty_hooks] == ["apply_route_headers"]


def test_apply_route_headers_override_false_strips_only_managed_headers_copy_on_write() -> None:
    scope = cast("Scope", {"type": "http", "state": {}})
    body_message = cast("Message", {"type": "http.response.body", "body": b"ok", "more_body": False})
    assert (
        apply_route_headers_override(
            body_message, scope, override=False, managed_header_names=frozenset({b"x-frame-options"})
        )
        is body_message
    )
    assert ROUTE_HEADERS_APPLIED_SCOPE_KEY not in scope["state"]

    original_headers = [
        (b"X-Frame-Options", b"DENY"),
        (b"Content-Security-Policy", b"default-src 'self'"),
        (b"X-Custom", b"keep"),
    ]
    message = cast(
        "HTTPResponseStartEvent", {"type": "http.response.start", "status": 200, "headers": original_headers}
    )
    updated = apply_route_headers_override(
        message, scope, override=False, managed_header_names=frozenset({b"x-frame-options", b"content-security-policy"})
    )

    assert updated is not message
    assert updated["type"] == "http.response.start"
    assert updated["headers"] == [(b"X-Custom", b"keep")]
    assert updated["headers"] is not original_headers
    assert message["headers"] is original_headers
    assert original_headers == [
        (b"X-Frame-Options", b"DENY"),
        (b"Content-Security-Policy", b"default-src 'self'"),
        (b"X-Custom", b"keep"),
    ]
    assert scope["state"][ROUTE_HEADERS_APPLIED_SCOPE_KEY] is True


@pytest.mark.parametrize("nonce_directives", [("script-src",), ()])
def test_apply_route_headers_override_config_replaces_appends_and_skips_repeat(
    nonce_directives: tuple[str, ...],
) -> None:
    scope = cast("Scope", {"type": "http", "state": {}})
    original_headers = [
        (b"X-Content-Type-Options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"X-FRAME-OPTIONS", b"DENY"),
        (b"X-Custom", b"keep"),
    ]
    message = cast(
        "HTTPResponseStartEvent", {"type": "http.response.start", "status": 200, "headers": original_headers}
    )
    csp = ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=nonce_directives)
    override = SecurityHeadersConfig(
        static={"X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "no-referrer"}, csp=csp
    )

    updated = apply_route_headers_override(
        message, scope, override, managed_header_names=frozenset({b"x-content-type-options"})
    )
    expected_csp = (
        f"script-src 'self' 'nonce-{scope['state'][_NONCE_SCOPE_KEY]}'".encode("latin-1")
        if nonce_directives
        else b"script-src 'self'"
    )

    assert updated is not message
    assert updated["type"] == "http.response.start"
    assert updated["headers"] is not original_headers
    assert message["headers"] is original_headers
    assert updated["headers"] == [
        (b"X-Frame-Options", b"SAMEORIGIN"),
        (b"X-Custom", b"keep"),
        (b"Referrer-Policy", b"no-referrer"),
        (b"content-security-policy", expected_csp),
    ]

    second_message = cast("Message", {"type": "http.response.start", "status": 200, "headers": [(b"X-Other", b"1")]})
    assert apply_route_headers_override(second_message, scope, override) is second_message


@pytest.mark.parametrize(
    ("managed_names", "override", "expected_present"),
    [
        (frozenset({b"x-frame-options", b"content-security-policy"}), False, [(b"X-Custom", b"keep")]),
        (
            _EMPTY_HEADER_NAMES,
            SecurityHeadersConfig(static={"X-Route": "yes"}),
            [
                (b"X-Frame-Options", b"DENY"),
                (b"Content-Security-Policy", b"default-src 'self'"),
                (b"X-Custom", b"keep"),
                (b"X-Route", b"yes"),
            ],
        ),
        (
            frozenset({b"x-frame-options", b"content-security-policy"}),
            SecurityHeadersConfig(static={"X-Frame-Options": "SAMEORIGIN"}),
            [(b"X-Custom", b"keep"), (b"X-Frame-Options", b"SAMEORIGIN")],
        ),
    ],
)
async def test_before_send_hooks_route_overrides_once_without_mutating_prior_headers(
    managed_names: frozenset[bytes],
    override: SecurityHeadersConfig | Literal[False],
    expected_present: list[tuple[bytes, bytes]],
) -> None:
    app_headers = SecurityHeadersConfig(
        static={"X-Frame-Options": "DENY"},
        csp=ContentSecurityPolicy(directives={"script-src": ("'self'",)}, nonce_directives=("script-src",)),
    )
    app_config = AppConfig()
    static_hook, csp_hook, _ = configure_security_headers(app_config, app_headers)
    route_config = AppConfig()
    route_hook = configure_route_headers_hook(route_config, managed_header_names=managed_names)
    assert configure_route_headers_hook(route_config, existing_hook=route_hook) is route_hook
    assert route_config.before_send == [route_hook]

    scope = cast("Scope", {"type": "http", "state": {ROUTE_HEADERS_SCOPE_KEY: override}})
    body_message = cast("Message", {"type": "http.response.body", "body": b"ok", "more_body": False})
    for hook in (static_hook, csp_hook, route_hook):
        await hook(body_message, scope)
    assert ROUTE_HEADERS_APPLIED_SCOPE_KEY not in scope["state"]

    original_headers = [
        (b"X-Frame-Options", b"DENY"),
        (b"Content-Security-Policy", b"default-src 'self'"),
        (b"X-Custom", b"keep"),
    ]
    message = cast(
        "HTTPResponseStartEvent", {"type": "http.response.start", "status": 200, "headers": original_headers}
    )
    for hook in (static_hook, csp_hook, route_hook, route_hook):
        await hook(message, scope)

    assert message["type"] == "http.response.start"
    assert message["headers"] == expected_present
    assert message["headers"] is not original_headers
    assert original_headers == [
        (b"X-Frame-Options", b"DENY"),
        (b"Content-Security-Policy", b"default-src 'self'"),
        (b"X-Custom", b"keep"),
    ]

    default_scope = cast("Scope", {"type": "http", "state": {}})
    default_message = cast("Message", {"type": "http.response.start", "status": 200, "headers": []})
    for hook in (static_hook, csp_hook, route_hook):
        await hook(default_message, default_scope)
    assert default_message["type"] == "http.response.start"
    assert default_message["headers"] == [
        (b"X-Frame-Options", b"DENY"),
        (
            b"content-security-policy",
            f"script-src 'self' 'nonce-{default_scope['state'][_NONCE_SCOPE_KEY]}'".encode("latin-1"),
        ),
    ]
    assert ROUTE_HEADERS_APPLIED_SCOPE_KEY not in default_scope["state"]
