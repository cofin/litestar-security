"""Unit tests for public context, session, and package contracts."""

import sys
from collections.abc import Callable
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from importlib import import_module
from importlib.metadata import requires
from json import loads
from subprocess import run
from typing import ClassVar, get_type_hints

import pytest
from litestar import Controller
from litestar.exceptions import NotAuthorizedException
from litestar.serialization import encode_json

import litestar_security
import litestar_security._openapi as openapi_module
import litestar_security._typing as typing_module
import litestar_security.authentication as authentication_module
import litestar_security.typing as public_typing
from litestar_security import CSRF_REQUIRED_OPT_KEY, exclude
from litestar_security.accounts._mfa import StepUpCredential
from litestar_security.context import (
    AuthenticationEvidence,
    AuthorizationSnapshot,
    CredentialRestrictions,
    LitestarSessionHandle,
    NullSessionHandle,
    Principal,
    ResourcePermission,
    SecurityContext,
    SessionHandle,
    SessionPersistenceUnavailableError,
    SessionUnavailableError,
)
from litestar_security.testing import StaticAuthorizationSnapshotRefresher


class _Session:
    is_available = False
    can_persist = False

    def get(self, _key: str, default: object = None) -> object:
        return default

    def set(self, _key: str, _value: object) -> None:
        raise AssertionError

    def pop(self, _key: str, default: object = None) -> object:
        return default

    def clear(self) -> None:
        raise AssertionError


def test_typing_public_surface_reexports_the_private_implementation() -> None:
    assert public_typing.__all__ == typing_module.__all__
    assert all(getattr(public_typing, name) is getattr(typing_module, name) for name in public_typing.__all__)
    assert public_typing.HTTPX_INSTALLED is typing_module.HTTPX_INSTALLED
    assert public_typing.HTTPX2_INSTALLED is typing_module.HTTPX2_INSTALLED
    assert public_typing.Never is typing_module.Never
    assert public_typing.Self is typing_module.Self


@pytest.mark.parametrize(
    ("package", "install_package", "expected_install_hint"),
    [
        ("argon2", None, "Install it with 'pip install litestar-security[argon2]' or 'pip install argon2-cffi'."),
        ("click", None, "Install it with 'pip install litestar-security[cli]' or 'pip install click'."),
        ("httpx", None, "Install it with 'pip install litestar-security[httpx]' or 'pip install httpx'."),
        ("httpx2", None, "Install it with 'pip install litestar-security[httpx2]' or 'pip install httpx2'."),
        ("pyotp", None, "Install it with 'pip install litestar-security[mfa]' or 'pip install PyOTP'."),
        ("webauthn", None, "Install it with 'pip install litestar-security[passkeys]' or 'pip install webauthn'."),
        ("jwt", None, "Install it with 'pip install PyJWT'."),
        ("custom", "custom-dist", "Install it with 'pip install custom-dist'."),
        ("plain", None, "Install it with 'pip install plain'."),
    ],
)
def test_missing_dependency_error_names_the_actionable_distribution(
    package: str, install_package: str | None, expected_install_hint: str
) -> None:
    error = typing_module.MissingDependencyError(package, install_package)

    assert str(error) == (
        f"Package {package!r} is not installed but is required for this feature. {expected_install_hint}"
    )


def test_optional_dependency_resolution_is_cached_and_resettable(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = object()
    find_calls: list[str] = []
    import_calls: list[str] = []

    def find(module_name: str) -> object | None:
        find_calls.append(module_name)
        if module_name == "invalid.parent.child":
            raise ImportError
        if module_name == "missing.__path__":
            raise ValueError
        return sentinel if module_name == "available" else None

    def load(module_name: str) -> object:
        import_calls.append(module_name)
        if module_name == "missing":
            raise ImportError
        return sentinel

    typing_module.reset_dependency_cache()
    monkeypatch.setattr(typing_module, "find_spec", find)
    monkeypatch.setattr(typing_module, "import_module", load)

    assert typing_module.module_available("available")
    assert typing_module.module_available("available")
    assert not typing_module.module_available("absent")
    assert not typing_module.module_available("invalid.parent.child")
    assert not typing_module.module_available("missing.__path__")
    assert find_calls == ["available", "absent", "invalid.parent.child", "missing.__path__"]

    assert typing_module.import_optional("available") is sentinel
    assert typing_module.import_optional("available") is sentinel
    assert typing_module.import_optional("missing") is None
    assert typing_module.import_optional("missing") is None
    assert import_calls == ["available", "missing"]

    typing_module.reset_dependency_cache("available")
    assert typing_module.module_available("available")
    assert typing_module.import_optional("available") is sentinel
    assert find_calls.count("available") == 2
    assert import_calls.count("available") == 2
    typing_module.reset_dependency_cache()


def test_optional_dependency_attributes_and_requirement(monkeypatch: pytest.MonkeyPatch) -> None:
    class Module:
        exported = object()

    module = Module()
    fallback = object()
    monkeypatch.setattr(
        typing_module, "import_optional", lambda module_name: None if module_name == "missing" else module
    )

    assert typing_module.import_optional_attr("available", "exported") is module.exported
    assert typing_module.import_optional_attr("available", "absent") is None
    assert typing_module.import_optional_attr("missing", "exported") is None
    assert typing_module.resolve_optional_attr("missing", "exported", fallback) is fallback
    assert typing_module.resolve_optional_attr("available", None, fallback) is module
    assert typing_module.resolve_optional_attr("available", "absent", fallback) is fallback
    assert typing_module.resolve_optional_attr("available", "exported", fallback) is module.exported
    assert typing_module.require_dependency("available") is module

    with pytest.raises(typing_module.MissingDependencyError, match="custom-dist"):
        typing_module.require_dependency("missing", "custom-dist")


def test_optional_dependency_flag_resolves_lazily(monkeypatch: pytest.MonkeyPatch) -> None:
    available = True
    calls: list[str] = []

    def module_available(module_name: str) -> bool:
        calls.append(module_name)
        return available

    monkeypatch.setattr(typing_module, "module_available", module_available)
    flag = typing_module.dependency_flag("feature")

    assert bool(flag)
    assert repr(flag) == "OptionalDependencyFlag(module='feature', status='available')"
    available = False
    assert not flag
    assert repr(flag) == "OptionalDependencyFlag(module='feature', status='missing')"
    assert calls == ["feature", "feature", "feature", "feature"]


def test_typing_facade_optional_dependency_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    assert bool(public_typing.ARGON2_INSTALLED) is True
    assert bool(public_typing.PYOTP_INSTALLED) is True
    assert bool(public_typing.WEBAUTHN_INSTALLED) is True
    assert repr(public_typing.ARGON2_INSTALLED) == "OptionalDependencyFlag(module='argon2', status='available')"
    assert "module='httpx'" in repr(public_typing.HTTPX_INSTALLED)
    assert "module='httpx2'" in repr(public_typing.HTTPX2_INSTALLED)

    missing_flag = public_typing.OptionalDependencyFlag("litestar_security_missing_optional_pkg")
    assert bool(missing_flag) is False
    assert (
        repr(missing_flag)
        == "OptionalDependencyFlag(module='litestar_security_missing_optional_pkg', status='missing')"
    )
    assert public_typing.module_available("litestar_security_missing_optional_pkg") is False
    assert public_typing.module_available("") is False
    assert public_typing.import_optional_attr("litestar_security_missing_optional_pkg", "attr") is None
    assert public_typing.resolve_optional_attr("litestar_security_missing_optional_pkg", None, "fallback") == "fallback"

    public_typing.reset_dependency_cache("litestar_security_missing_optional_pkg")
    public_typing.reset_dependency_cache()
    assert public_typing.resolve_optional_attr("pyotp", None, "fallback") is import_module("pyotp")
    assert public_typing.__all__ == typing_module.__all__
    for hook in ("__getattr__", "__dir__"):
        assert hook not in vars(public_typing), hook
        assert hook not in vars(typing_module), hook
    for removed_name in (
        "CRYPTOGRAPHY_INSTALLED",
        "JWT_INSTALLED",
        "MSGSPEC_INSTALLED",
        "OAUTH_ROOT_EXPORTS",
        "OAUTH_PROVIDER_EXPORTS",
        "import_optional_attribute",
        "_LAZY_EXPORTS",
        "_unavailable_argon2",
        "_unavailable_webauthn",
        "Argon2PasswordHasherEngine",
        "_Argon2ParametersShim",
        "_Argon2EngineShim",
        "_Argon2TypeShim",
        "_PyOTPShim",
        "_WebAuthnAttestationConveyanceShim",
        "_WebAuthnAttestationFormatShim",
        "_WebAuthnAuthenticatorSelectionShim",
        "_WebAuthnCOSEAlgorithmShim",
        "_WebAuthnCredentialDeviceTypeShim",
        "_WebAuthnResidentKeyShim",
        "_WebAuthnUserVerificationShim",
    ):
        assert not hasattr(public_typing, removed_name), removed_name
        assert not hasattr(typing_module, removed_name), removed_name
        assert removed_name not in dir(public_typing), removed_name
        assert removed_name not in dir(typing_module), removed_name

    unknown_name = "unknown_export"
    with pytest.raises(AttributeError, match="has no attribute 'unknown_export'"):
        getattr(public_typing, unknown_name)
    with pytest.raises(AttributeError, match="has no attribute 'unknown_export'"):
        getattr(typing_module, unknown_name)

    monkeypatch.setitem(sys.modules, "argon2", None)
    assert bool(public_typing.ARGON2_INSTALLED) is False
    monkeypatch.setitem(sys.modules, "httpx", None)
    assert bool(public_typing.HTTPX_INSTALLED) is False
    monkeypatch.setitem(sys.modules, "httpx2", None)
    assert bool(public_typing.HTTPX2_INSTALLED) is False


def test_principal_supports_anonymous_user_and_service_states() -> None:
    user = object()

    anonymous = Principal[object].anonymous()
    application_user = Principal(id="user-1", display_name="User One", user=user)
    service = Principal(id="service-1", display_name="Worker")

    assert (anonymous.id, anonymous.is_authenticated, anonymous.has_user) == (None, False, False)
    assert (application_user.id, application_user.is_authenticated, application_user.has_user) == ("user-1", True, True)
    assert (service.id, service.is_authenticated, service.has_user) == ("service-1", True, False)


def test_principal_require_user_preserves_identity_and_fails_generically() -> None:
    user = object()

    assert Principal(id="user-1", user=user).require_user() is user


@pytest.mark.parametrize(
    "principal", [Principal.anonymous(), Principal(id="service-1")], ids=["anonymous", "service-without-user"]
)
def test_principal_require_user_fails_generically(principal: Principal[object]) -> None:
    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        principal.require_user()


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"id": None, "user": object()}, "Anonymous principals cannot contain an application user"),
        ({"id": ""}, "Principal id must not be blank"),
        ({"id": "  "}, "Principal id must not be blank"),
        ({"id": "user-1", "display_name": " "}, "Display name must not be blank"),
    ],
)
def test_principal_rejects_invalid_states(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        Principal(**kwargs)


def test_evidence_normalizes_utc_and_preserves_assurance_details() -> None:
    offset = timezone(timedelta(hours=2))
    evidence = AuthenticationEvidence(
        mechanism=" oidc ",
        slot=" authorization.bearer ",
        authenticated_at=datetime(2026, 7, 26, 12, tzinfo=offset),
        expires_at=datetime(2026, 7, 26, 13, tzinfo=offset),
        methods={" pwd ", "otp"},
        traits={" phishing-resistant "},
        acr="urn:example:aal2",
        amr=("pwd", "otp"),
    )

    assert evidence.mechanism == "oidc"
    assert evidence.slot == "authorization.bearer"
    assert evidence.authenticated_at == datetime(2026, 7, 26, 10, tzinfo=timezone.utc)
    assert evidence.expires_at == datetime(2026, 7, 26, 11, tzinfo=timezone.utc)
    assert evidence.methods == frozenset({"pwd", "otp"})
    assert evidence.traits == frozenset({"phishing-resistant"})
    assert evidence.acr == "urn:example:aal2"
    assert evidence.amr == ("pwd", "otp")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"mechanism": "", "slot": "header", "authenticated_at": datetime.now(timezone.utc)},
        {"mechanism": "local", "slot": " ", "authenticated_at": datetime.now(timezone.utc)},
        {"mechanism": "local", "slot": "session", "authenticated_at": datetime(2026, 7, 26)},  # noqa: DTZ001
        {
            "mechanism": "local",
            "slot": "session",
            "authenticated_at": datetime.now(timezone.utc),
            "expires_at": datetime(2026, 7, 27),  # noqa: DTZ001
        },
        {"mechanism": "local", "slot": "session", "authenticated_at": datetime.now(timezone.utc), "methods": {" "}},
        {"mechanism": "local", "slot": "session", "authenticated_at": datetime.now(timezone.utc), "traits": {""}},
        {"mechanism": "local", "slot": "session", "authenticated_at": datetime.now(timezone.utc), "amr": (" ",)},
    ],
)
def test_evidence_rejects_blank_names_and_naive_timestamps(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"must not be blank|must be timezone-aware"):
        AuthenticationEvidence(**kwargs)


def test_authorization_snapshot_defensively_freezes_input() -> None:
    scopes = {"read"}
    tenant_roles = {"tenant-1": {"member"}}
    attributes = {"region": "us"}
    snapshot = AuthorizationSnapshot(
        scopes=scopes,
        roles={"admin"},
        capabilities={"reports.export"},
        tenant_roles=tenant_roles,
        tenant_ids={"tenant-1"},
        attributes=attributes,
    )

    scopes.add("write")
    tenant_roles["tenant-1"].add("owner")
    tenant_roles["tenant-2"] = {"member"}
    attributes["region"] = "eu"

    assert snapshot.scopes == frozenset({"read"})
    assert snapshot.roles == frozenset({"admin"})
    assert snapshot.capabilities == frozenset({"reports.export"})
    assert snapshot.tenant_roles == {"tenant-1": frozenset({"member"})}
    assert snapshot.tenant_ids == frozenset({"tenant-1"})
    assert snapshot.attributes == {"region": "us"}
    with pytest.raises(TypeError):
        snapshot.tenant_roles["tenant-2"] = frozenset({"member"})  # type: ignore[index]
    with pytest.raises(TypeError):
        snapshot.attributes["region"] = "eu"  # type: ignore[index]
    assert loads(encode_json({"tenant_roles": snapshot.tenant_roles, "attributes": snapshot.attributes})) == {
        "tenant_roles": {"tenant-1": ["member"]},
        "attributes": {"region": "us"},
    }


@pytest.mark.parametrize(
    "kwargs",
    [
        {"scopes": {" "}},
        {"roles": {""}},
        {"capabilities": {" "}},
        {"tenant_roles": {"": {"member"}}},
        {"tenant_roles": {"tenant-1": {" "}}},
        {"tenant_ids": {" "}},
    ],
)
def test_authorization_snapshot_rejects_blank_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="must not be blank"):
        AuthorizationSnapshot(**kwargs)


async def test_static_authorization_snapshot_refresher_returns_its_immutable_snapshot() -> None:
    previous = AuthorizationSnapshot(attributes={"previous": "value"})
    snapshot = AuthorizationSnapshot(scopes={"reports:read"}, attributes={"source": "static"})

    refreshed = await StaticAuthorizationSnapshotRefresher(snapshot).refresh(
        principal=Principal(id="user-1"), previous=previous, route_name="reports.socket"
    )

    assert refreshed is snapshot
    assert previous.attributes == {"previous": "value"}
    with pytest.raises(TypeError):
        refreshed.attributes["mutated"] = True  # type: ignore[index]


def test_credential_restrictions_normalize_sets_and_preserve_empty() -> None:
    restrictions = CredentialRestrictions(
        scopes={" read "}, roles=frozenset(), capabilities=None, tenant_ids={"tenant-1"}
    )

    assert restrictions.scopes == frozenset({"read"})
    assert restrictions.roles == frozenset()
    assert restrictions.capabilities is None
    assert restrictions.tenant_ids == frozenset({"tenant-1"})
    assert not hasattr(restrictions, "team_ids")


def test_resource_permission_is_immutable_and_normalized() -> None:
    permission = ResourcePermission(resource=" report-1 ", scopes={" read "})

    assert permission == ResourcePermission(resource="report-1", scopes=frozenset({"read"}))
    with pytest.raises(ValueError, match="must not be blank"):
        ResourcePermission(resource="", scopes=frozenset())
    with pytest.raises(ValueError, match="must not be blank"):
        ResourcePermission(resource="report-1", scopes={""})


@pytest.mark.parametrize("kwargs", [{"scopes": {" "}}, {"roles": {""}}, {"capabilities": {" "}}, {"tenant_ids": {" "}}])
def test_credential_restrictions_reject_blank_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="must not be blank"):
        CredentialRestrictions(**kwargs)


def test_security_context_derives_earliest_expiry_without_principal() -> None:
    authenticated_at = datetime(2026, 7, 26, tzinfo=timezone.utc)
    context = SecurityContext(
        session=_Session(),
        evidence=(
            AuthenticationEvidence(
                mechanism="local",
                slot="session",
                authenticated_at=authenticated_at,
                expires_at=authenticated_at + timedelta(hours=2),
            ),
            AuthenticationEvidence(
                mechanism="oidc",
                slot="authorization.bearer",
                authenticated_at=authenticated_at,
                expires_at=authenticated_at + timedelta(hours=1),
            ),
            AuthenticationEvidence(mechanism="api-key", slot="x-api-key", authenticated_at=authenticated_at),
        ),
    )

    assert context.expires_at == authenticated_at + timedelta(hours=1)
    assert not hasattr(context, "principal")
    with pytest.raises(FrozenInstanceError):
        context.evidence = ()  # type: ignore[misc]


def test_native_http_session_supports_live_mapping_operations() -> None:
    scope = {"type": "http", "session": {"existing": "value"}}
    handle = LitestarSessionHandle(scope=scope)  # type: ignore[arg-type]

    assert isinstance(handle, SessionHandle)
    assert handle.is_available
    assert handle.can_persist
    assert handle.get("existing") == "value"
    assert handle.get("missing", "default") == "default"

    handle.set("new", 42)
    assert handle.pop("new") == 42
    assert handle.pop("missing", "default") == "default"

    scope["session"] = {"value": "replacement"}
    assert handle.get("value") == "replacement"
    handle.clear()
    assert scope["session"] == {}


def test_anonymous_context_retains_existing_session() -> None:
    anonymous_principal: Principal[object] = Principal.anonymous()
    scope = {"type": "http", "session": {"cart": ["item-1"]}}
    context = SecurityContext(
        session=LitestarSessionHandle(scope=scope)  # type: ignore[arg-type]
    )

    assert not anonymous_principal.is_authenticated
    assert context.session.get("cart") == ["item-1"]
    assert scope["session"] == {"cart": ["item-1"]}


def test_null_session_reads_defaults_and_rejects_mutations() -> None:
    handle = NullSessionHandle()

    assert isinstance(handle, SessionHandle)
    assert not handle.is_available
    assert not handle.can_persist
    assert handle.get("missing") is None
    assert handle.get("missing", "default") == "default"
    assert handle.pop("missing", "default") == "default"


@pytest.mark.parametrize(
    "mutation", [lambda handle: handle.set("key", "value"), lambda handle: handle.clear()], ids=["set", "clear"]
)
def test_null_session_rejects_mutations(mutation: Callable[[NullSessionHandle], object]) -> None:
    with pytest.raises(SessionUnavailableError, match="Session storage is unavailable"):
        mutation(NullSessionHandle())


@pytest.mark.parametrize(
    "operation",
    [
        lambda handle: handle.get("missing"),
        lambda handle: handle.set("key", "value"),
        lambda handle: handle.pop("missing"),
        lambda handle: handle.clear(),
    ],
    ids=["get", "set", "pop", "clear"],
)
def test_native_handle_rejects_operations_when_session_disappears(
    operation: Callable[[LitestarSessionHandle], object],
) -> None:
    scope = {"type": "http", "session": {}}
    handle = LitestarSessionHandle(scope=scope)  # type: ignore[arg-type]
    del scope["session"]

    assert not handle.is_available
    assert not handle.can_persist
    with pytest.raises(SessionUnavailableError, match="Session storage is unavailable"):
        operation(handle)


@pytest.mark.parametrize(
    "mutation",
    [lambda handle: handle.set("key", "value"), lambda handle: handle.pop("existing"), lambda handle: handle.clear()],
    ids=["set", "pop", "clear"],
)
def test_websocket_native_session_is_read_only(mutation: Callable[[LitestarSessionHandle], object]) -> None:
    scope = {"type": "websocket", "session": {"existing": "value"}}
    handle = LitestarSessionHandle(scope=scope)  # type: ignore[arg-type]
    original_session = dict(scope["session"])  # type: ignore[arg-type]

    assert handle.is_available
    assert not handle.can_persist
    assert handle.get("existing") == "value"
    with pytest.raises(SessionPersistenceUnavailableError, match="cannot persist"):
        mutation(handle)
    assert scope["session"] == original_session


def test_package_root_exports_its_foundational_contract() -> None:
    assert litestar_security.__project__ == "litestar-security"
    assert CSRF_REQUIRED_OPT_KEY == "csrf_required"
    assert exclude() == authentication_module.exclude()
    assert "CSRF_REQUIRED_OPT_KEY" in authentication_module.__all__
    assert openapi_module.__all__ == ()


def test_plain_controller_auth_attribute_remains_inert() -> None:
    """The helper must not alter ordinary Litestar controller class behavior."""

    class Plain(Controller):
        auth: ClassVar = authentication_module.required("bearer")

    assert "opt" not in Plain.__dict__
    assert Plain.auth == authentication_module.required("bearer")


def test_provider_package_declares_crypto_dependency_without_duplicates() -> None:
    declared = tuple(requirement.lower().replace(" ", "") for requirement in requires("litestar-security") or ())
    package_names = [
        requirement.split(";", 1)[0].split("[", 1)[0].split(">=", 1)[0].split("==", 1)[0] for requirement in declared
    ]

    assert len(package_names) == len(set(package_names))
    assert any(requirement.startswith("pyjwt[crypto]") and ">=2.13" in requirement for requirement in declared)
    assert all(
        not requirement.startswith(("anyio", "cryptography", "msgspec", "typing-extensions"))
        for requirement in declared
    )
    httpx_requirements = tuple(requirement for requirement in declared if requirement.startswith("httpx"))
    assert sorted(httpx_requirements) == ["httpx2>=2.14.0;extra=='httpx2'", "httpx>=0.28.1;extra=='httpx'"]
    assert import_module("cryptography")
    assert import_module("jwt")

    providers = import_module("litestar_security.providers")
    jwt_module = import_module("litestar_security.providers.jwt")
    capability_module = import_module("litestar_security.providers.jwt._capabilities")

    assert "VerifiedCapability" in jwt_module.__all__
    assert providers.VerifiedCapability is jwt_module.VerifiedCapability is capability_module.VerifiedCapability


def test_root_import_has_no_optional_integration_dependencies() -> None:
    script = """
import sys
import litestar

litestar_modules = set(sys.modules)
import litestar_security

for module_name in set(sys.modules) - litestar_modules:
    if module_name.startswith("litestar_security.providers") or module_name.split(".", maxsplit=1)[0] in {
        "advanced_alchemy", "authlib", "cryptography", "jwt", "redis", "sqlalchemy", "sqlspec"
    }:
        print(module_name)
"""
    result = run([sys.executable, "-c", script], check=True, capture_output=True, text=True)  # noqa: S603

    assert not result.stdout


def test_oauth_boundary_keeps_provider_tree_unloaded_until_requested() -> None:
    script = """
import sys

import litestar_security
import litestar_security.accounts

assert not any(module_name.startswith("litestar_security.providers.oauth") for module_name in sys.modules)
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603

    assert result.returncode == 0, result.stderr


def test_lazy_extra_exports_preserve_eager_export_identity() -> None:
    script = """
from importlib import import_module

import litestar_security
import litestar_security.accounts as accounts

for name in litestar_security.__all__:
    assert getattr(litestar_security, name) is litestar_security.__dict__[name], name

for name in accounts.__all__:
    resolved = getattr(accounts, name)
    eager = (
        getattr(import_module("litestar_security.accounts.controllers"), name)
        if name in accounts._CONTROLLER_EXPORTS
        else accounts.__dict__[name]
    )
    assert resolved is eager, name
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("module_name", "name", "target_module"),
    [
        ("litestar_security.accounts", "LOCAL_AUTH_TAGS", "litestar_security.accounts.controllers._local"),
        ("litestar_security.accounts.controllers", "LOCAL_AUTH_TAGS", "litestar_security.accounts.controllers._local"),
        ("litestar_security.accounts.controllers", "build_mfa_routes", "litestar_security.accounts.controllers._mfa"),
        ("litestar_security.providers", "OAuthConfig", "litestar_security.providers.oauth"),
        ("litestar_security.providers", "OAuthIntrospectionVerifier", "litestar_security.providers.oauth"),
        ("litestar_security.providers", "GoogleTokenInfoVerifier", "litestar_security.providers.oauth"),
        ("litestar_security.providers", "CachedOpaqueTokenVerifier", "litestar_security.providers.oauth"),
        ("litestar_security.providers", "OIDCMetadata", "litestar_security.providers.oidc"),
    ],
)
def test_lazy_export_packages_resolve_optional_attributes(module_name: str, name: str, target_module: str) -> None:
    module = import_module(module_name)

    assert getattr(module, name) is getattr(import_module(target_module), name)


@pytest.mark.parametrize(
    "module_name",
    ["litestar_security.accounts", "litestar_security.accounts.controllers", "litestar_security.providers"],
)
def test_lazy_export_packages_reject_unknown_attributes(module_name: str) -> None:
    module = import_module(module_name)

    with pytest.raises(AttributeError, match="has no attribute 'missing'"):
        module.__getattr__("missing")


@pytest.mark.parametrize(
    ("blocked_dependency", "expected_extra"), [("argon2", "argon2"), ("pyotp", "mfa"), ("webauthn", "passkeys")]
)
def test_accounts_lazy_extra_exports_isolate_missing_dependencies(blocked_dependency: str, expected_extra: str) -> None:
    script = f"""
import asyncio
import sys
from importlib import import_module

sys.modules[{blocked_dependency!r}] = None
from litestar.stores.memory import MemoryStore

from litestar_security import SecretKey
import litestar_security.accounts as accounts
from litestar_security.testing import InMemoryCredentialStore

assert not hasattr(accounts, "_OPTIONAL_EXPORTS")
for name in accounts.__all__:
    assert getattr(accounts, name) is not None, name


def annotated_consumer(
    hasher: accounts.Argon2PasswordHasher,
    mfa: accounts.MFAService,
    mfa_login: accounts.MFALoginService,
    verifier: accounts.PyWebAuthnVerifier,
) -> None:
    del hasher, mfa, mfa_login, verifier


assert annotated_consumer.__annotations__["hasher"] is accounts.Argon2PasswordHasher

controllers = import_module("litestar_security.accounts.controllers")
for name in controllers.__all__:
    assert getattr(controllers, name) is not None

protector = accounts.AESGCMSecretProtector(active_key=SecretKey("v1", b"k" * 32))
factories = {{
    "argon2": (
        lambda: accounts.Argon2PasswordHasher(),
        lambda: asyncio.run(accounts.Argon2PasswordHasher.create()),
    ),
    "pyotp": (
        lambda: accounts.MFAService(
            credentials=InMemoryCredentialStore(), store=MemoryStore(), secret_protector=protector
        ),
        lambda: accounts.MFALoginService(
            store=MemoryStore(), credentials=InMemoryCredentialStore(), mfa=object(), pepper=b"p" * 32
        ),
    ),
    "webauthn": (lambda: accounts.PyWebAuthnVerifier(),),
}}
from litestar_security.typing import MissingDependencyError

for build in factories[{blocked_dependency!r}]:
    try:
        build()
    except MissingDependencyError as error:
        assert "litestar-security[{expected_extra}]" in str(error), str(error)
    else:
        raise AssertionError("expected an actionable optional-extra MissingDependencyError at instantiation")
"""

    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("blocked_dependency", ["pyotp", "webauthn", "cbor2", "argon2"])
def test_testing_module_isolates_missing_optional_dependencies(blocked_dependency: str) -> None:
    script = f"""
import asyncio
import sys
sys.modules[{blocked_dependency!r}] = None

from litestar.stores.memory import MemoryStore

import litestar_security.testing as testing
from litestar_security.testing import InMemoryCredentialStore, InMemorySecurityBackend

backend = InMemorySecurityBackend()
assert backend.accounts is not None
assert backend.credentials is not None
assert backend.sessions is not None
assert backend.refresh_tokens is not None
assert backend.invitations is not None
assert backend.store is not None


async def seed_invitation(store, digest, expires_at):
    store.seed(digest, expires_at=expires_at)


def seeded_refresh_store():
    store_backend = InMemorySecurityBackend()
    store_backend.accounts.seed_account(
        account_id="conformance-account", normalized_identifier="conformance-account@example.com"
    )
    return store_backend.refresh_tokens


asyncio.run(testing.assert_security_store_conformance(MemoryStore))
asyncio.run(testing.assert_account_store_conformance(lambda: InMemorySecurityBackend().accounts))
asyncio.run(testing.assert_credential_store_conformance(InMemoryCredentialStore))
asyncio.run(testing.assert_session_store_conformance(lambda: InMemorySecurityBackend().sessions))
asyncio.run(testing.assert_refresh_store_conformance(seeded_refresh_store))
asyncio.run(
    testing.assert_invitation_store_conformance(lambda: InMemorySecurityBackend().invitations, seed=seed_invitation)
)
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("blocked_dependency", ["pyotp", "webauthn"])
def test_oauth_routes_isolate_missing_optional_dependencies(blocked_dependency: str) -> None:
    script = f"""
import sys
sys.modules[{blocked_dependency!r}] = None

import litestar_security.providers.oauth._routes as oauth_routes

assert oauth_routes.OAuthAuthorization is not None
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


def test_pyotp_absent_step_up_credential_mirror_matches_the_canonical_struct() -> None:
    script = """
import json
import sys
from typing import get_type_hints

sys.modules["pyotp"] = None

import litestar_security.accounts as accounts
import litestar_security.providers.oauth._routes as oauth_routes

assert oauth_routes.StepUpCredential is accounts.StepUpCredential
fields = [(name, str(kind)) for name, kind in get_type_hints(oauth_routes.StepUpCredential).items()]
print(json.dumps(fields))
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr
    fallback_fields = [tuple(field) for field in loads(result.stdout)]
    canonical_fields = [(name, str(kind)) for name, kind in get_type_hints(StepUpCredential).items()]
    assert fallback_fields == canonical_fields, (
        "the pyotp-absent StepUpCredential mirror must match the canonical wire struct field-for-field"
    )


def test_imports_succeed_without_any_http_backend() -> None:
    script = """
import sys

sys.modules["httpx"] = None
sys.modules["httpx2"] = None

import litestar_security
import litestar_security.providers
import litestar_security.testing

assert litestar_security.providers.HTTPTransport is not None
assert litestar_security.testing.FakeOAuthHTTPTransport is not None
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr
