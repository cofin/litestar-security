"""Unit tests for security and wire configuration."""

import ast
from collections import UserList
from dataclasses import FrozenInstanceError, fields
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar, cast

import msgspec
import pytest
from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.memory import MemoryStore

import litestar_security
from litestar_security.providers.iap import GoogleIAPConfig
from litestar_security.providers.jwt import OpaqueTokenClaims, OpaqueTokenSlot
from litestar_security.providers.oidc import ServiceTokenConfig
from litestar_security.schema import WirePolicy

_TESTS_ROOT = Path(__file__).resolve().parents[1]


def _anyio_marked_functions(path: Path) -> list[str]:
    """Return function names decorated with an explicit ``anyio`` marker."""
    module = ast.parse(path.read_text(encoding="utf-8"))
    marked: list[str] = []
    for node in ast.walk(module):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(target, ast.Attribute) and target.attr == "anyio":
                marked.append(node.name)
    return marked


def test_security_config_declares_its_fields_in_order() -> None:
    config = litestar_security.SecurityConfig()

    expected_fields = (
        "slots",
        "mechanisms",
        "max_openapi_combinations",
        "external_csrf",
        "csrf_exempt_header_credentials",
        "exclude_opt_key",
        "exclude",
        "require_default",
        "secret",
        "store",
        "accounts",
        "credentials",
        "sessions",
        "refresh_tokens",
        "invitations",
        "local_auth",
        "local_jwks",
        "oauth",
        "protected_resource",
        "mfa",
        "passkeys",
        "api_key",
        "iap",
        "bearer",
        "http_client",
        "headers",
        "websocket",
        "authorization_resolver",
        "jwks_providers",
        "jwks_warmup_failure",
        "wire",
        "raised_error_schema",
        "on_notify",
        "on_login",
        "on_register",
        "on_oauth_link",
    )
    field_names = tuple(field.name for field in fields(config))
    assert field_names == expected_fields
    assert "service_token" not in field_names
    assert "wire_rename" not in field_names
    assert "wire_forbid_unknown_fields" not in field_names


class _IAPJWKS:
    async def select_key(self, *_args: object, **_kwargs: object) -> None:
        return None

    async def warmup(self, *, now: object) -> None:
        del now

    async def aclose(self) -> None:
        return None


class _IAPResolver:
    async def resolve(self, _claims: object) -> None:
        return None


def _iap_config(jwks: object, **arguments: object) -> Any:
    return GoogleIAPConfig(
        audience="/projects/123/global/backendServices/456",
        identity_resolver=cast("Any", _IAPResolver()),
        jwks=cast("Any", jwks),
        **cast("Any", arguments),
    )


def test_security_config_keeps_one_iap_config_and_freezes_a_sequence() -> None:
    shared = _IAPJWKS()
    separate = _IAPJWKS()
    single = _iap_config(shared)
    second = _iap_config(shared, name="second", header_name="X-Example-Assertion")
    third = _iap_config(separate, name="third", header_name="X-Example-Other-Assertion")

    one = litestar_security.SecurityConfig(iap=single)
    many = litestar_security.SecurityConfig(iap=[single, second, third])
    custom_sequence = litestar_security.SecurityConfig(iap=UserList([single, second]))

    assert litestar_security.SecurityConfig().iap == ()
    assert litestar_security.SecurityConfig().iap_configs == ()
    assert one.iap == (single,)
    assert one.iap_configs == (single,)
    assert one.jwks_providers == (shared,)
    assert many.iap == (single, second, third)
    assert many.iap_configs == (single, second, third)
    assert many.jwks_providers == (shared, separate)
    assert custom_sequence.iap == (single, second)
    assert custom_sequence.iap_configs == (single, second)


@pytest.mark.parametrize(
    "second",
    [
        {"header_name": "X-Example-Assertion"},
        {"name": "second"},
        {"name": "second", "header_name": "x-goog-iap-jwt-assertion"},
    ],
    ids=["duplicate-name", "duplicate-header", "duplicate-header-in-another-case"],
)
def test_security_config_rejects_iap_configs_sharing_a_name_or_header(second: dict[str, object]) -> None:
    jwks = _IAPJWKS()

    with pytest.raises(ImproperlyConfiguredException, match="distinct names and header names"):
        litestar_security.SecurityConfig(iap=[_iap_config(jwks), _iap_config(jwks, **second)])


def test_security_config_reads_iap_configs_assigned_after_construction() -> None:
    jwks = _IAPJWKS()
    first = _iap_config(jwks)
    second = _iap_config(jwks, name="second", header_name="X-Example-Assertion")
    config = litestar_security.SecurityConfig()

    config.iap = [first, second]

    assert config.iap_configs == (first, second)


@pytest.mark.parametrize(
    "value",
    [
        None,
        [object()],
        [SimpleNamespace(name="only-a-name", header_name=None)],
        [SimpleNamespace(name="first", header_name="X-First"), SimpleNamespace(name="second", header_name="X-Second")],
        SimpleNamespace(name="single", header_name="X-Single"),
        "google-iap",
    ],
)
def test_security_config_rejects_an_empty_or_malformed_iap_sequence(value: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Google IAP configurations"):
        litestar_security.SecurityConfig(iap=cast("Any", value))


def test_raised_error_schema_is_frozen_slotted_and_hashable() -> None:
    schema = litestar_security.RaisedErrorSchema(dict, "application/problem+json")

    assert {schema: "configured"}[litestar_security.RaisedErrorSchema(dict, "application/problem+json")] == "configured"
    assert not hasattr(schema, "__dict__")
    with pytest.raises(FrozenInstanceError):
        cast("Any", schema).media_type = "application/json"


@pytest.mark.parametrize("value", [object(), {"schema": dict}, {"media_type": "application/json"}])
def test_security_config_rejects_an_incomplete_raised_error_schema(value: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Raised-error schema"):
        litestar_security.SecurityConfig(raised_error_schema=cast("Any", value))


@pytest.mark.parametrize(
    ("schema", "media_type"), [(object(), "application/json"), (dict, ""), (dict, "   "), (dict, object())]
)
def test_raised_error_schema_rejects_invalid_fields(schema: object, media_type: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Raised-error"):
        litestar_security.RaisedErrorSchema(cast("Any", schema), cast("Any", media_type))


def test_security_config_wire_casing_defaults_to_snake_case_and_strict() -> None:
    config = litestar_security.SecurityConfig()

    assert config.wire == WirePolicy()
    assert config.wire_policy() == WirePolicy()


@pytest.mark.parametrize("rename", ["lower", "upper", "camel", "pascal", "kebab", str.upper])
def test_security_config_accepts_every_supported_wire_rename_strategy(rename: object) -> None:
    policy = WirePolicy(rename=cast("Any", rename))
    config = litestar_security.SecurityConfig(wire=policy)

    assert config.wire_policy() == policy


@pytest.mark.parametrize("wire", [object(), "camel", None])
def test_security_config_rejects_invalid_wire_policy(wire: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Wire policy"):
        litestar_security.SecurityConfig(wire=cast("Any", wire))


@pytest.mark.parametrize("removed_kwarg", ["service_token", "wire_rename", "wire_forbid_unknown_fields"])
def test_security_config_removes_legacy_fields(removed_kwarg: str) -> None:
    with pytest.raises(TypeError):
        litestar_security.SecurityConfig(**cast("Any", {removed_kwarg: None}))


class _FakeHTTPTransport:
    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        data: dict[str, str] | None = None,
        json_body: object | None = None,
        sni_hostname: str | None = None,
        maximum_bytes: int,
    ) -> None:
        del method, url, headers, data, json_body, sni_hostname, maximum_bytes

    async def aclose(self) -> None:
        return None


class _FakeOpaqueVerifier:
    async def verify(self, _token: str, *, now: object) -> OpaqueTokenClaims:
        del now
        return OpaqueTokenClaims(subject="user-1")


class _FakeResolver:
    async def resolve(self, _claims: object) -> None:
        return None


def test_security_config_accepts_unified_runtime_fields_and_collects_bearer_jwks() -> None:
    jwks = _IAPJWKS()
    service_cfg = ServiceTokenConfig(
        issuer="https://id.example.com",
        audiences=frozenset({"service-api"}),
        allowed_algorithms=frozenset({"ES256"}),
        jwks=cast("Any", jwks),
        jwks_uri="https://id.example.com/jwks",
    )
    opaque_slot = OpaqueTokenSlot(name="opaque", verifier=cast("Any", _FakeOpaqueVerifier()))
    transport = _FakeHTTPTransport()

    config = litestar_security.SecurityConfig(
        secret=b"x" * 32,
        store="custom",
        bearer=[service_cfg, opaque_slot],
        wire=WirePolicy(rename="camel"),
        http_client=cast("Any", transport),
    )

    assert isinstance(config.secret, litestar_security.SecretKeyRing)
    assert config.store == "custom"
    assert config.bearer == (service_cfg, opaque_slot)
    assert config.bearer_sources == (service_cfg, opaque_slot)
    assert config.jwks_providers == (jwks,)
    assert config.wire_policy() == WirePolicy(rename="camel")
    assert config.http_client is transport


def test_security_config_normalizes_single_bearer_item_and_pair() -> None:
    opaque_slot = OpaqueTokenSlot(name="opaque", verifier=cast("Any", _FakeOpaqueVerifier()))
    resolver = _FakeResolver()

    assert litestar_security.SecurityConfig(bearer=opaque_slot).bearer == (opaque_slot,)
    assert litestar_security.SecurityConfig(bearer=(opaque_slot, cast("Any", resolver))).bearer == (
        (opaque_slot, resolver),
    )
    assert litestar_security.SecurityConfig(store=MemoryStore()).store is not None


@pytest.mark.parametrize("secret", [b"short", "x" * 32, bytearray(b"x" * 32), 123])
def test_security_config_rejects_invalid_secret(secret: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        litestar_security.SecurityConfig(secret=cast("Any", secret))


@pytest.mark.parametrize("store", ["", "   ", 123, object()])
def test_security_config_rejects_invalid_store(store: object) -> None:
    with pytest.raises(ImproperlyConfiguredException):
        litestar_security.SecurityConfig(store=cast("Any", store))


def test_security_config_rejects_invalid_http_client() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="HTTPTransport"):
        litestar_security.SecurityConfig(http_client=cast("Any", object()))


@pytest.mark.parametrize(
    "bearer",
    [
        "bad",
        b"bad",
        123,
        [object()],
        (OpaqueTokenSlot(name="opaque", verifier=cast("Any", _FakeOpaqueVerifier())), "bad"),
        (object(), _FakeResolver()),
    ],
)
def test_security_config_rejects_invalid_bearer_sources(bearer: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Bearer sources"):
        litestar_security.SecurityConfig(bearer=cast("Any", bearer))


@pytest.mark.parametrize("hook_name", ["on_notify", "on_login", "on_register", "on_oauth_link"])
def test_security_config_rejects_sync_lifecycle_hooks(hook_name: str) -> None:
    def sync_hook(*_args: object) -> None:
        return None

    with pytest.raises(ImproperlyConfiguredException, match="async callback"):
        litestar_security.SecurityConfig(**cast("Any", {hook_name: sync_hook}))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"route_prefix": "relative"}, "MFA route prefix"),
        ({"step_up_factors": {"custom": lambda *_args: None}}, "async callback"),
        ({"step_up_purposes": {"delete": ["totp"]}}, "frozenset"),
        ({"recovery_peppers": "not-a-sequence"}, "recovery_peppers"),
    ],
)
def test_mfa_config_validates_deferred_fields(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        litestar_security.MFAConfig(**cast("Any", kwargs))


def test_wire_policy_is_frozen_slotted_and_hashable() -> None:
    policy = WirePolicy(rename="camel", forbid_unknown_fields=False)

    assert {policy: "cached"}[WirePolicy(rename="camel", forbid_unknown_fields=False)] == "cached"
    assert not hasattr(policy, "__dict__")
    with pytest.raises(FrozenInstanceError):
        cast("Any", policy).rename = "kebab"


def test_security_config_rejects_invalid_jwks_warmup_failure_mode() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="JWKS warmup failure mode"):
        litestar_security.SecurityConfig(jwks_warmup_failure="invalid")  # type: ignore[arg-type]


def test_security_config_rejects_invalid_headers_config() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Browser security headers"):
        litestar_security.SecurityConfig(headers=object())  # type: ignore[arg-type]


@pytest.mark.parametrize("exclude", [object(), 5, [object()], ["/ok", 5], (name for name in ())])
def test_security_config_rejects_invalid_exclude_patterns(exclude: object) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Route exclusion patterns"):
        litestar_security.SecurityConfig(exclude=cast("Any", exclude))


@pytest.mark.parametrize(
    ("exclude", "expected"),
    [(None, None), ("^/static", "^/static"), (["^/static", "^/assets"], ("^/static", "^/assets"))],
)
def test_security_config_freezes_exclude_patterns(exclude: object, expected: object) -> None:
    assert litestar_security.SecurityConfig(exclude=cast("Any", exclude)).exclude == expected


def test_every_wire_schema_in_the_tree_shares_one_casing_and_strictness_policy() -> None:
    """Verify every wire schema is frozen and strict unless explicitly documented as tolerant.

    Schemas that must tolerate members they do not model declare that policy on
    themselves and are recorded in ``tolerant`` alongside the reason.
    """
    import_module("litestar_security.accounts")
    import_module("litestar_security.providers.oauth")

    def descendants(base: type) -> set[type]:
        found: set[type] = set()
        for subclass in base.__subclasses__():
            found.add(subclass)
            found |= descendants(subclass)
        return found

    schemas = descendants(litestar_security.WireStruct)
    tolerant = {
        "RouteError": "Litestar renders this body, and an application exception handler may add members.",
        "ProblemDetail": "RFC 9457 permits extension members, and Litestar renders this body.",
        "OAuthFormPostCallback": "Identity providers post form_post callback fields and may add extension fields.",
        "AppleServerNotificationPayload": "Apple posts Server-to-Server webhook envelopes that may add future members.",
    }

    assert len(schemas) >= 30
    for schema in schemas:
        assert schema.__struct_config__.frozen, schema.__name__
        assert schema.__struct_encode_fields__ == schema.__struct_fields__, schema.__name__
        strict = schema.__struct_config__.forbid_unknown_fields
        assert strict is (schema.__name__ not in tolerant), schema.__name__


def test_wire_struct_redacts_declared_fields_without_exposing_classvar() -> None:
    """Verify ``_redacted_fields`` redacts non-None values and stays off the wire."""

    class _SecretProbe(litestar_security.WireStruct, frozen=True):
        _redacted_fields: ClassVar[frozenset[str]] = frozenset({"secret", "opt"})

        label: str
        secret: str
        opt: str | None = None

    class _PlainProbe(litestar_security.WireStruct, frozen=True):
        label: str

    placeholder = "test-token-placeholder"
    opt_value = "test-opt-placeholder"
    redacted = _SecretProbe(label="visible", secret=placeholder)
    both_set = _SecretProbe(label="visible", secret=placeholder, opt=opt_value)
    plain = _PlainProbe(label="visible")

    assert "_redacted_fields" not in _SecretProbe.__struct_fields__
    assert msgspec.json.encode(redacted) == b'{"label":"visible","secret":"test-token-placeholder","opt":null}'
    assert repr(redacted) == "_SecretProbe(label='visible', secret=<redacted>, opt=None)"
    assert repr(both_set) == "_SecretProbe(label='visible', secret=<redacted>, opt=<redacted>)"
    assert repr(plain) == "_PlainProbe(label='visible')"


def test_wire_struct_is_frozen_strict_and_never_renamed() -> None:
    class _Probe(litestar_security.WireStruct, frozen=True):
        account_identifier: str
        step_up_grant: str

    probe = _Probe(account_identifier="user@example.com", step_up_grant="grant")

    assert _Probe.__struct_config__.frozen
    assert _Probe.__struct_config__.forbid_unknown_fields
    assert _Probe.__struct_encode_fields__ == _Probe.__struct_fields__
    assert msgspec.json.encode(probe) == b'{"account_identifier":"user@example.com","step_up_grant":"grant"}'
    with pytest.raises(AttributeError):
        probe.account_identifier = "other@example.com"  # type: ignore[misc]


def test_wire_struct_subclasses_reject_unknown_and_camel_case_members() -> None:
    class _Probe(litestar_security.WireStruct, frozen=True):
        account_identifier: str

    with pytest.raises(msgspec.ValidationError, match="unknown field"):
        msgspec.json.decode(b'{"account_identifier":"user@example.com","extra":1}', type=_Probe)
    with pytest.raises(msgspec.ValidationError, match="accountIdentifier"):
        msgspec.json.decode(b'{"accountIdentifier":"user@example.com"}', type=_Probe)


def test_wire_struct_subclasses_may_relax_strictness_without_losing_casing_or_immutability() -> None:
    class _Tolerant(litestar_security.WireStruct, frozen=True, forbid_unknown_fields=False):
        account_identifier: str
        return_to: str = "/"

    decoded = msgspec.json.decode(
        b'{"account_identifier":"user@example.com","return_to":"/dashboard","unrecognized":1}', type=_Tolerant
    )

    assert decoded.return_to == "/dashboard"
    assert _Tolerant.__struct_config__.frozen
    assert not _Tolerant.__struct_config__.forbid_unknown_fields
    assert _Tolerant.__struct_encode_fields__ == _Tolerant.__struct_fields__


def test_pyproject_configures_pytest_anyio_auto_mode() -> None:
    """Verify ``pyproject.toml`` enables ``anyio_mode = "auto"`` under pytest options."""
    pyproject = (_TESTS_ROOT.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    in_pytest_section = False
    anyio_modes: list[str] = []
    for raw_line in pyproject.splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_pytest_section = line == "[tool.pytest.ini_options]"
        elif in_pytest_section and line.partition("=")[0].strip() == "anyio_mode":
            anyio_modes.append(line.partition("=")[2].strip())
    assert anyio_modes == ['"auto"']


def test_pyproject_omits_empty_oauth_extra() -> None:
    """Verify ``pyproject.toml`` does not declare an empty ``oauth`` optional extra."""
    pyproject = (_TESTS_ROOT.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    in_optional_deps = False
    extras: list[str] = []
    for raw_line in pyproject.splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_optional_deps = line == "[project.optional-dependencies]"
        elif in_optional_deps and "=" in line:
            extras.append(line.partition("=")[0].strip())
    assert "oauth" not in extras
    assert extras == ["argon2", "cli", "httpx", "httpx2", "mfa", "passkeys"]


@pytest.mark.parametrize("suite", ["unit", "integration", "examples"])
def test_active_test_suites_omit_explicit_anyio_markers(suite: str) -> None:
    """Verify ``anyio_mode = 'auto'`` avoids redundant ``@pytest.mark.anyio`` decorators."""
    offenders: dict[str, list[str]] = {}
    for path in sorted((_TESTS_ROOT / suite).rglob("*.py")):
        marked = _anyio_marked_functions(path)
        if marked:
            offenders[str(path.relative_to(_TESTS_ROOT))] = marked
    assert offenders == {}


def test_anyio_marker_detector_flags_decorated_functions() -> None:
    """Verify the AST check detects ``@pytest.mark.anyio`` in isolated downstream tests."""
    downstream_test = _TESTS_ROOT / "fixtures" / "downstream_consumer" / "tests" / "test_backend.py"
    assert _anyio_marked_functions(downstream_test) == [
        "test_backend_passes_the_imported_conformance_scenario",
        "test_unified_conformance_scenarios_are_importable",
    ]
