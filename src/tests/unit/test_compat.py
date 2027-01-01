"""Unit tests for Litestar 2 / 3 feature-detected compatibility helpers."""

import warnings
from typing import TYPE_CHECKING, Any, cast

import pytest
from litestar import Controller, Router, get
from litestar.config.app import AppConfig
from litestar.exceptions import (
    HTTPException,
    ImproperlyConfiguredException,
    LitestarDeprecationWarning,
    NotAuthorizedException,
)
from litestar.openapi.config import OpenAPIConfig
from litestar.params import Body
from litestar.status_codes import HTTP_500_INTERNAL_SERVER_ERROR
from litestar.typing import FieldDefinition

import litestar_security._compat as compat_module
from litestar_security import SecurityPlugin, SecurityRouteConfig, public, required

if TYPE_CHECKING:
    from litestar.routes import HTTPRoute


def _sample_provider() -> str:
    return "value"


def test_app_dependency_scope_uses_outermost_scope_or_defaults_to_app() -> None:
    app_config = AppConfig()
    assert compat_module.app_dependency_scope(app_config) == "app"

    class _ScopedConfig:
        dependency_scopes = ("session_root", "request", "handler")

    assert compat_module.app_dependency_scope(cast("AppConfig", _ScopedConfig())) == "session_root"


def test_iter_dependency_entries_supports_mappings_and_provider_sequences() -> None:
    class _ProviderItem:
        def __init__(self, key: object) -> None:
            self.key = key

    first = _ProviderItem("alpha")
    second = _ProviderItem(int)
    unkeyed = _ProviderItem(None)

    assert list(compat_module.iter_dependency_entries({"a": 1, "b": 2})) == [("a", 1), ("b", 2)]
    assert list(compat_module.iter_dependency_entries([first, unkeyed, second])) == [("alpha", first), (int, second)]
    assert list(compat_module.iter_dependency_entries("ignored")) == []


def test_make_provider_uses_feature_detected_di_wrapper() -> None:
    request_provider = compat_module.make_provider(_sample_provider, scope="handler", sync_to_thread=False)
    app_provider = compat_module.make_provider(_sample_provider, key="sample", scope="app", sync_to_thread=False)

    if compat_module.HAS_PROVIDER:
        assert getattr(request_provider, "scope", None) == "handler"
        assert getattr(app_provider, "scope", None) == "app"
        assert getattr(app_provider, "key", None) == "sample"
    else:
        assert getattr(request_provider, "use_cache", None) is False
        assert getattr(app_provider, "use_cache", None) is True


def test_unwrap_guard_callable_unwraps_nested_async_callables() -> None:
    def raw_guard(_connection: Any, _handler: Any) -> None:
        return None

    class _Wrapped:
        def __init__(self, func: object) -> None:
            self.func = func

    wrapped = _Wrapped(raw_guard)
    double_wrapped = _Wrapped(wrapped)

    assert compat_module.unwrap_guard_callable(raw_guard) is raw_guard
    assert compat_module.unwrap_guard_callable(wrapped) is raw_guard
    assert compat_module.unwrap_guard_callable(double_wrapped) is raw_guard


def test_iter_http_handlers_returns_sorted_method_handler_pairs() -> None:
    @get("/items", sync_to_thread=False)
    def list_items() -> list[str]:
        return []

    @get("/other", sync_to_thread=False)
    def other_item() -> str:
        return "other"

    class _RouteStub:
        def __init__(self, handler_map: dict[str, Any]) -> None:
            self.route_handler_map = handler_map

    v2_pairs = compat_module.iter_http_handlers(
        cast("HTTPRoute", _RouteStub({"POST": (other_item, None), "GET": (list_items, None)}))
    )
    v3_pairs = compat_module.iter_http_handlers(cast("HTTPRoute", _RouteStub({"POST": other_item, "GET": list_items})))

    assert v2_pairs == [("GET", list_items), ("POST", other_item)]
    assert v3_pairs == [("GET", list_items), ("POST", other_item)]


def test_iter_handler_layers_and_router_entries_cover_routers_controllers_and_handlers() -> None:
    @get("/leaf", sync_to_thread=False)
    def leaf() -> str:
        return "leaf"

    class SampleController(Controller):
        path = "/ctrl"

        @get("/item", sync_to_thread=False)
        def item(self) -> str:
            return "item"

    router = Router(path="/api", route_handlers=[leaf, SampleController])

    entries = compat_module.iter_router_entries(router)
    assert entries
    assert list(compat_module.iter_handler_layers(leaf))
    assert list(compat_module.iter_handler_layers(SampleController))
    assert list(compat_module.iter_handler_layers(router))


def test_clone_handler_does_not_mutate_original_handler() -> None:
    @get("/clone", opt={"existing": True}, sync_to_thread=False)
    def target() -> str:
        return "ok"

    cloned = compat_module.clone_handler(target, opt={"existing": True, "added": 1})

    assert cloned is not target
    assert "added" not in target.opt
    assert cloned.opt["added"] == 1


def test_replace_openapi_config_emits_no_litestar_deprecation_warning() -> None:
    config = OpenAPIConfig(title="Demo", version="1.0.0")

    with warnings.catch_warnings():
        warnings.simplefilter("error", LitestarDeprecationWarning)
        updated = compat_module.replace_openapi_config(config, title="Updated")

    assert updated.title == "Updated"
    assert updated.version == "1.0.0"


def test_resolve_exception_handler_prefers_status_then_mro_then_500() -> None:
    status_handler = object()
    auth_handler = object()
    http_handler = object()
    fallback_handler = object()
    handlers: dict[Any, Any] = {
        401: status_handler,
        NotAuthorizedException: auth_handler,
        HTTPException: http_handler,
        HTTP_500_INTERNAL_SERVER_ERROR: fallback_handler,
    }

    assert compat_module.resolve_exception_handler({}, ValueError("x")) is None
    assert compat_module.resolve_exception_handler(handlers, NotAuthorizedException()) is status_handler
    assert (
        compat_module.resolve_exception_handler({NotAuthorizedException: auth_handler}, NotAuthorizedException())
        is auth_handler
    )
    assert (
        compat_module.resolve_exception_handler({HTTPException: http_handler}, NotAuthorizedException()) is http_handler
    )
    assert compat_module.resolve_exception_handler(handlers, ValueError("boom")) is fallback_handler


@pytest.mark.parametrize(
    ("name", "kwarg_definition", "expected"),
    [("payload", Body(), True), ("data", None, compat_module.HAS_OWNERSHIP_LAYERS), ("query_param", None, False)],
)
def test_is_body_field_detects_body_kwarg_and_v2_data_parameter(
    name: str, kwarg_definition: object, *, expected: bool
) -> None:
    field = FieldDefinition.from_kwarg(annotation=dict[str, str], name=name, kwarg_definition=kwarg_definition)

    assert compat_module.is_body_field(field) is expected


def test_openapi_handler_modules_and_options_creator_resolve() -> None:
    modules = compat_module.openapi_handler_modules()

    assert modules
    assert compat_module.options_handler_creator() is not None
    assert compat_module.dto_backend_cls() is not None
    assert compat_module.dto_backend_base() is not None


def test_security_route_config_validation_and_layer_merge() -> None:
    assert SecurityRouteConfig.plugin_class is SecurityPlugin
    assert SecurityRouteConfig(auth=public()).alters_schema("encode") is False

    with pytest.raises(ImproperlyConfiguredException, match="Invalid Litestar Security auth policy"):
        SecurityRouteConfig(auth=cast("Any", "public"))
    with pytest.raises(ImproperlyConfiguredException, match="exclude_from_auth must be a bool"):
        SecurityRouteConfig(exclude_from_auth=cast("Any", 1))
    with pytest.raises(ImproperlyConfiguredException, match="csrf_required must be exactly True"):
        SecurityRouteConfig(csrf_required=False)
    with pytest.raises(ImproperlyConfiguredException, match="both auth and exclude_from_auth"):
        SecurityRouteConfig(auth=public(), exclude_from_auth=True)

    excluded = SecurityRouteConfig(exclude_from_auth=True)
    protected = SecurityRouteConfig(auth=required())
    re_enabled = SecurityRouteConfig(exclude_from_auth=False)
    csrf_only = SecurityRouteConfig(csrf_required=True)

    assert protected.merge(excluded) == SecurityRouteConfig(auth=required(), exclude_from_auth=None)
    assert excluded.merge(protected) == SecurityRouteConfig(auth=None, exclude_from_auth=True)
    assert re_enabled.merge(excluded) == SecurityRouteConfig(auth=None, exclude_from_auth=False)
    assert csrf_only.merge(protected) == SecurityRouteConfig(auth=required(), csrf_required=True)
    inherited_csrf = protected.merge(csrf_only)
    assert inherited_csrf.auth == required()
    assert inherited_csrf.csrf_required is True
    assert inherited_csrf._csrf_from_outer is True  # noqa: SLF001 - verifies outer-layer propagation flag
    assert protected.merge(cast("Any", object())) is protected
