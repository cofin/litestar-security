"""Unit tests for Litestar 2 / 3 feature-detected compatibility helpers."""

import builtins
import sys
import warnings
from datetime import timedelta
from typing import TYPE_CHECKING, Any, cast

import pytest
from litestar import Controller, Router, get, websocket
from litestar import di as litestar_di
from litestar.config.app import AppConfig
from litestar.exceptions import (
    HTTPException,
    ImproperlyConfiguredException,
    LitestarDeprecationWarning,
    NotAuthorizedException,
)
from litestar.handlers.base import BaseRouteHandler
from litestar.handlers.websocket_handlers import WebsocketListener
from litestar.handlers.websocket_handlers.listener import WebsocketListenerRouteHandler
from litestar.openapi.config import OpenAPIConfig
from litestar.params import Body
from litestar.status_codes import HTTP_500_INTERNAL_SERVER_ERROR
from litestar.typing import FieldDefinition

import litestar_security._compat as compat_module

if compat_module.HAS_OWNERSHIP_LAYERS:
    import litestar_security._v2 as v2_module
else:
    v2_module = cast("Any", None)
from litestar_security import (
    RateLimitRule,
    RouteSecurity,
    SecurityHeadersConfig,
    SecurityPlugin,
    exclude,
    optional,
    public,
    required,
    requires_role,
    requires_scope,
)
from litestar_security import plugin as plugin_module
from tests.fixtures.auth_stubs import iter_router_handlers, unwrap_exception

if sys.version_info < (3, 11):
    from exceptiongroup import ExceptionGroup as _ExceptionGroup
else:
    _ExceptionGroup = cast("Any", builtins).ExceptionGroup

if TYPE_CHECKING:
    from litestar.routes import HTTPRoute


def _sample_provider() -> str:
    return "value"


@pytest.mark.parametrize(
    ("scopes", "expected"),
    [
        (None, "app"),
        ((), "app"),
        (("global", "app", "request"), "app"),
        (("session_root", "request", "handler"), "session_root"),
    ],
)
def test_app_dependency_scope_prefers_app_or_outermost_scope(scopes: tuple[str, ...] | None, expected: str) -> None:
    if scopes is None:
        assert compat_module.app_dependency_scope(AppConfig()) == expected
        return

    class _ScopedConfig:
        dependency_scopes = scopes

    assert compat_module.app_dependency_scope(cast("AppConfig", _ScopedConfig())) == expected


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


def test_iter_handler_layers_cover_routers_controllers_listeners_and_handlers() -> None:
    @get("/leaf", sync_to_thread=False)
    def leaf() -> str:
        return "leaf"

    class SampleController(Controller):
        path = "/ctrl"

        @get("/item", sync_to_thread=False)
        def item(self) -> str:
            return "item"

    class SampleListener(WebsocketListener):
        path = "/ws"

        async def on_receive(self, data: str) -> str:
            return data

    router = Router(path="/api", route_handlers=[leaf, SampleController, SampleListener])

    assert list(compat_module.iter_handler_layers(leaf))
    assert list(compat_module.iter_handler_layers(SampleController))
    assert list(compat_module.iter_handler_layers(SampleListener)) == [SampleListener]
    assert list(compat_module.iter_handler_layers(router))
    assert not hasattr(compat_module, "iter_router_entries")
    assert not hasattr(compat_module, "resolve_signature_namespace")
    if compat_module.HAS_OWNERSHIP_LAYERS:
        assert not hasattr(v2_module, "iter_router_entries")
        assert not hasattr(v2_module, "resolve_signature_namespace")


class _UnmergedRouter(Router):
    route_handlers: tuple[object, ...]


def _make_unmerged_router(path: str, entries: tuple[object, ...], *, tags: list[str] | None = None) -> Router:
    router = _UnmergedRouter(path=path, route_handlers=[], tags=tags)
    router.route_handlers = entries
    return router


def test_class_layer_cloning_suppresses_init_subclass_hooks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compat_module, "HAS_OWNERSHIP_LAYERS", False)
    if v2_module is not None:
        monkeypatch.setattr(compat_module, "clone_handler", v2_module.clone_handler)

    def _forbid_v2() -> Any:
        msg = "_v2 should not be imported when HAS_OWNERSHIP_LAYERS is False"
        raise AssertionError(msg)

    monkeypatch.setattr(compat_module, "_v2_module", _forbid_v2)
    hook_calls: list[str] = []

    class BaseController(Controller):
        path = "/ctrl"
        tags = ("old",)

        def __init_subclass__(cls, **kwargs: object) -> None:
            super().__init_subclass__(**kwargs)
            hook_calls.append(cls.__name__)

        @get("/item", sync_to_thread=False)
        def item(self) -> str:
            return "item"

    class HookedController(BaseController):
        pass

    class BaseListener(WebsocketListener):
        path = "/ws"

        def __init_subclass__(cls, **kwargs: object) -> None:
            super().__init_subclass__(**kwargs)
            hook_calls.append(cls.__name__)

        async def on_receive(self, data: str) -> str:
            return data

    class HookedListener(BaseListener):
        pass

    assert hook_calls == ["HookedController", "HookedListener"]

    router = _make_unmerged_router("/api", (HookedController, HookedListener), tags=["old"])

    documented = compat_module.apply_router_docs(
        router,
        renames={"old": "new"},
        rename_tags=lambda tags, renames: tuple(renames.get(tag, tag) for tag in tags) if tags is not None else None,
        transform_operation_id=lambda op: f"prefixed_{op}" if op else "prefixed_op",
        transform_route_name=lambda name: f"prefixed_{name}" if name else "prefixed_name",
    )
    transformed = compat_module.transform_router_handlers(
        router, lambda handler, _ns: {"opt": {**handler.opt, "transformed": True}}
    )
    prepared = compat_module.prepare_route_entry(
        router,
        prefix="",
        ancestor_layers=(),
        prepare_handler=lambda handler, full_path, scope_type, _layers: {
            "opt": {**(getattr(handler, "opt", None) or {}), "path": full_path, "scope": scope_type}
        },
    )

    assert documented is not router
    assert transformed is not router
    assert prepared is not router
    assert hook_calls == ["HookedController", "HookedListener"]
    assert cast("Any", documented).route_handlers[0].tags == ("new",)
    assert issubclass(cast("Any", prepared).route_handlers[0], HookedController)
    assert issubclass(cast("Any", prepared).route_handlers[1], HookedListener)


def test_overridden_controller_handlers_appear_once_in_layers_and_prepare(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compat_module, "HAS_OWNERSHIP_LAYERS", False)

    class ParentController(Controller):
        path = "/items"

        @get("/one", sync_to_thread=False)
        def one(self) -> str:
            return "parent"

        @get("/two", sync_to_thread=False)
        def two(self) -> str:
            return "two"

    class ChildController(ParentController):
        @get("/one", sync_to_thread=False)
        def one(self) -> str:
            return "child"

    layers = list(compat_module.iter_handler_layers(ChildController))
    child_one = ChildController.__dict__["one"]
    parent_one = ParentController.__dict__["one"]
    two = ParentController.__dict__["two"]

    assert layers[0] is ChildController
    assert child_one in layers
    assert two in layers
    assert parent_one not in layers
    assert len(layers) == 3

    seen: list[tuple[object, str]] = []

    def _record_prepare(
        handler: BaseRouteHandler, full_path: str, _scope: str, _layers: tuple[object, ...]
    ) -> dict[str, Any]:
        seen.append((handler, full_path))
        return {}

    prepared = compat_module.prepare_route_entry(
        ChildController, prefix="/api", ancestor_layers=(), prepare_handler=_record_prepare
    )
    assert prepared is ChildController
    assert seen == [(child_one, "/api/items/one"), (two, "/api/items/two")]


@pytest.mark.parametrize(
    ("raw_path", "expected_paths"),
    [(None, ["/api"]), ("/ws", ["/api/ws"]), (["/ws-b", "/ws-a"], ["/api/ws-a", "/api/ws-b"]), ([], ["/api"])],
)
def test_prepare_route_entry_handles_websocket_listener_paths(
    raw_path: str | list[str] | None, expected_paths: list[str]
) -> None:
    class SampleListener(WebsocketListener):
        path = raw_path

        async def on_receive(self, data: str) -> str:
            return data

    calls: list[tuple[str, str, tuple[object, ...]]] = []

    def _prepare(
        _handler: BaseRouteHandler, full_path: str, scope_type: str, layers: tuple[object, ...]
    ) -> dict[str, Any]:
        calls.append((full_path, scope_type, layers))
        return {"opt": {"prepared": True}}

    prepared = compat_module.prepare_route_entry(
        SampleListener, prefix="/api", ancestor_layers=("root",), prepare_handler=_prepare
    )

    assert calls == [(path, "websocket", ("root", SampleListener)) for path in expected_paths]
    assert isinstance(prepared, type)
    assert issubclass(prepared, SampleListener)
    assert prepared is not SampleListener
    assert prepared.opt == {"prepared": True}


def test_prepare_route_entry_rejects_conflicting_websocket_listener_paths() -> None:
    class ConflictListener(WebsocketListener):
        path = ["/ws-a", "/ws-b"]  # noqa: RUF012

        async def on_receive(self, data: str) -> str:
            return data

    with pytest.raises(ImproperlyConfiguredException, match="websocket /api/ws-b"):
        compat_module.prepare_route_entry(
            ConflictListener,
            prefix="/api",
            ancestor_layers=(),
            prepare_handler=lambda _handler, full_path, _scope, _layers: {"opt": {"path": full_path}},
        )


def test_prepare_single_handler_classifies_scope_by_isinstance() -> None:
    @get("/http", sync_to_thread=False)
    def http_handler() -> str:
        return "ok"

    @websocket("/ws")
    async def ws_handler(socket: Any) -> None:
        del socket

    class WebsocketFakeHandler(BaseRouteHandler):
        def __init__(self) -> None:
            if compat_module.HAS_OWNERSHIP_LAYERS:
                cast("Any", super()).__init__(path="/fake")
            else:
                cast("Any", super()).__init__(path="/fake", fn=lambda: None)

    async def listener_fn(socket: Any) -> None:
        del socket

    listener_handler = WebsocketListenerRouteHandler(path="/listener", fn=listener_fn)
    fake_handler = WebsocketFakeHandler()
    observed: dict[str, str] = {}

    def _record(
        handler: BaseRouteHandler, full_path: str, scope_type: str, _layers: tuple[object, ...]
    ) -> dict[str, Any]:
        del handler
        observed[full_path] = scope_type
        return {}

    for handler in (http_handler, ws_handler, listener_handler, fake_handler):
        compat_module.prepare_route_entry(handler, prefix="", ancestor_layers=(), prepare_handler=_record)

    assert observed == {"/http": "http", "/ws": "websocket", "/listener": "websocket", "/fake": "asgi"}


def test_reset_resolved_security_and_type_dependency_type_respect_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    @get("/sec", sync_to_thread=False)
    def sec_handler() -> str:
        return "ok"

    sentinel = object()
    monkeypatch.setattr(compat_module, "HAS_TYPE_DEPENDENCY", True)
    monkeypatch.setattr(litestar_di, "TypeDependency", sentinel, raising=False)
    assert compat_module.type_dependency_type() is sentinel

    monkeypatch.setattr(compat_module, "HAS_TYPE_DEPENDENCY", False)
    assert compat_module.type_dependency_type() is None

    reset_calls: list[object] = []

    class _V2Stub:
        @staticmethod
        def reset_resolved_security(handler: object) -> None:
            reset_calls.append(handler)

    monkeypatch.setattr(compat_module, "_v2_module", _V2Stub)
    monkeypatch.setattr(compat_module, "HAS_OWNERSHIP_LAYERS", False)
    compat_module.reset_resolved_security(sec_handler)
    assert reset_calls == []

    monkeypatch.setattr(compat_module, "HAS_OWNERSHIP_LAYERS", True)
    compat_module.reset_resolved_security(sec_handler)
    assert reset_calls == [sec_handler]


@pytest.mark.skipif(not compat_module.HAS_OWNERSHIP_LAYERS, reason="Litestar 2 _v2 transformer only")
def test_transform_router_handlers_v2_deduplicates_handlers_by_identity() -> None:
    @get(["/a", "/b"], sync_to_thread=False)
    def shared() -> str:
        return "shared"

    @websocket("/ws")
    async def ws_leaf(socket: Any) -> None:
        del socket

    router = Router(path="/api", route_handlers=[shared, ws_leaf])
    seen_handlers: list[BaseRouteHandler] = []

    def _transform(handler: BaseRouteHandler, _namespace: Any) -> dict[str, Any]:
        seen_handlers.append(handler)
        return {"opt": {**handler.opt, "seen": True}}

    updated = v2_module.transform_router_handlers_v2(router, _transform)
    seen_ids = [id(handler) for handler in seen_handlers]
    assert updated is router
    assert len(seen_ids) == len(set(seen_ids))
    assert sum(1 for handler in seen_handlers if handler.fn is shared.fn) == 1
    assert any(handler.fn is ws_leaf.fn for handler in seen_handlers)


def test_clone_handler_does_not_mutate_original_handler() -> None:
    @get("/clone", opt={"existing": True}, sync_to_thread=False)
    def target() -> str:
        return "ok"

    cloned = compat_module.clone_handler(target, opt={"existing": True, "added": 1})

    assert cloned is not target
    assert "added" not in target.opt
    assert cloned.opt["added"] == 1


def test_prepare_route_entry_cloned_controller_preserves_controller_slots() -> None:
    init_calls: list[type[Controller]] = []

    class SampleController(Controller):
        path = "/items"

        def __init_subclass__(cls, **kwargs: object) -> None:
            super().__init_subclass__(**kwargs)
            init_calls.append(cls)

        @get("/one", sync_to_thread=False)
        def one(self) -> str:
            return "one"

    class ChildController(SampleController):
        pass

    init_calls.clear()
    prepared = compat_module.prepare_route_entry(
        ChildController,
        prefix="/api",
        ancestor_layers=(),
        prepare_handler=lambda _handler, _path, _scope, _layers: {"opt": {"prepared": True}},
    )

    assert isinstance(prepared, type)
    assert issubclass(prepared, ChildController)
    assert prepared is not ChildController
    assert init_calls == []
    assert prepared.__slots__ == Controller.__slots__
    if compat_module.HAS_OWNERSHIP_LAYERS:
        instance = prepared(owner=Router(path="/api", route_handlers=[]))
        assert instance.response_cookies is None
        assert instance.response_headers is None
    else:
        instance = prepared()
        assert isinstance(instance, ChildController)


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
    field = FieldDefinition.from_kwarg(
        annotation=dict[str, str], name=name, kwarg_definition=cast("Any", kwarg_definition)
    )

    assert compat_module.is_body_field(field) is expected


def test_openapi_handler_modules_and_options_creator_resolve() -> None:
    modules = compat_module.openapi_handler_modules()

    assert modules
    assert compat_module.options_handler_creator() is not None
    assert compat_module.dto_backend_cls() is not None
    assert compat_module.dto_backend_base() is not None


def test_route_security_constructors_and_exports() -> None:
    assert RouteSecurity.plugin_class is SecurityPlugin
    assert plugin_module.__all__ == ("CurrentUser", "RateLimitRule", "RouteSecurity", "SecurityPlugin")
    assert RouteSecurity.public().alters_schema("encode") is False
    assert RouteSecurity.public(issue_csrf_cookie=True).auth == public(issue_csrf_cookie=True)
    assert RouteSecurity.exempt() == RouteSecurity(exclude_from_auth=True)
    assert RouteSecurity.required("a").auth == required("a")
    assert RouteSecurity.optional("a").auth == optional(required("a"))
    assert RouteSecurity.optional(policy=required("a", "b")).auth == optional(required("a", "b"))
    admin = requires_role("admin")
    limit = RateLimitRule(limit=5, window=timedelta(seconds=60))
    headers = SecurityHeadersConfig(static={"X-Test": "1"})
    built = RouteSecurity.required("a", require=[admin], headers=headers, rate_limits=[limit])
    assert built.require == (admin,)
    assert built.rate_limits == (limit,)


_INVALID_TRUE: Any = True


@pytest.mark.parametrize(
    ("factory", "match"),
    [
        (lambda: RouteSecurity(auth=cast("Any", "public")), "Invalid Litestar Security auth policy"),
        (lambda: RouteSecurity(exclude_from_auth=cast("Any", 1)), "exclude_from_auth must be a bool"),
        (lambda: RouteSecurity(csrf_required=False), "csrf_required must be exactly True"),
        (lambda: RouteSecurity(auth=public(), exclude_from_auth=True), "both auth and exclude_from_auth"),
        (
            lambda: RouteSecurity(auth=exclude(), exclude_from_auth=False),
            "contradictory exclude\\(\\) auth policy and exclude_from_auth=False",
        ),
        (lambda: RouteSecurity(require=cast("Any", "admin")), "require must be a sequence"),
        (lambda: RouteSecurity(require=cast("Any", (object(),))), "AuthorizationPredicate instances"),
        (lambda: RouteSecurity(replace_require=cast("Any", 1)), "replace_require must be a bool"),
        (lambda: RouteSecurity(headers=_INVALID_TRUE), "headers must be a SecurityHeadersConfig"),
        (lambda: RouteSecurity(rate_limits=()), "Use rate_limits=False"),
        (lambda: RouteSecurity(rate_limits=_INVALID_TRUE), "rate_limits must be a sequence"),
        (lambda: RouteSecurity(rate_limits=cast("Any", "1/s")), "rate_limits must be a sequence"),
        (lambda: RouteSecurity(rate_limits=cast("Any", (object(),))), "RateLimitRule instances"),
        (lambda: RouteSecurity.optional("a", policy=required("b")), "either mechanisms or policy"),
    ],
    ids=[
        "bad-auth",
        "bad-exclude-type",
        "csrf-false",
        "auth-and-exclude-true",
        "exclude-policy-and-exclude-false",
        "require-str",
        "require-entry",
        "replace-require-int",
        "headers-true",
        "rate-limits-empty",
        "rate-limits-true",
        "rate-limits-str",
        "rate-limits-entry",
        "optional-both",
    ],
)
def test_route_security_validation_errors(factory: "Any", match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        factory()


def test_route_security_layer_merge_semantics() -> None:
    admin = requires_role("admin")
    reader = requires_scope("read")
    custom = requires_role("custom")
    outer_headers = SecurityHeadersConfig(static={"X-Outer": "1"})
    inner_headers = SecurityHeadersConfig(static={"X-Inner": "1"})
    outer_limit = RateLimitRule(limit=10, window=timedelta(seconds=60))
    inner_limit = RateLimitRule(limit=2, window=timedelta(seconds=10))

    outer_required = RouteSecurity.required("a", require=(admin,), headers=outer_headers, rate_limits=(outer_limit,))
    excluded = RouteSecurity.exempt()
    exclude_policy = RouteSecurity(auth=exclude())
    re_enabled = RouteSecurity(exclude_from_auth=False)
    csrf_only = RouteSecurity(csrf_required=True)

    assert RouteSecurity.required("b").merge(excluded) == RouteSecurity.required("b")
    assert excluded.merge(outer_required) == RouteSecurity(
        exclude_from_auth=True, headers=outer_headers, rate_limits=(outer_limit,)
    )
    assert exclude_policy.merge(outer_required) == RouteSecurity(
        auth=exclude(), headers=outer_headers, rate_limits=(outer_limit,)
    )
    assert re_enabled.merge(excluded) == RouteSecurity(exclude_from_auth=False)
    assert csrf_only.merge(outer_required) == RouteSecurity.required(
        "a", require=(admin,), csrf_required=True, headers=outer_headers, rate_limits=(outer_limit,)
    )
    inherited_csrf = RouteSecurity.required("b").merge(csrf_only)
    assert inherited_csrf.auth == required("b")
    assert inherited_csrf.csrf_required is True
    assert inherited_csrf.has_outer_csrf is True
    assert RouteSecurity.public().merge(outer_required).require == ()
    assert RouteSecurity.public(require=(custom,)).merge(outer_required).require == (custom,)
    assert RouteSecurity(require=(reader,)).merge(outer_required).require == (admin, reader)
    assert RouteSecurity(require=(reader,), replace_require=True).merge(outer_required).require == (reader,)
    assert RouteSecurity(headers=False).merge(outer_required).headers is False
    assert RouteSecurity(headers=inner_headers).merge(outer_required).headers == inner_headers
    assert RouteSecurity(rate_limits=False).merge(outer_required).rate_limits is False
    assert RouteSecurity(rate_limits=(inner_limit,)).merge(outer_required).rate_limits == (inner_limit,)
    assert outer_required.merge(cast("Any", object())) is outer_required


def _single_leaf_cases() -> list[tuple[BaseException, BaseException]]:
    plain = ValueError("leaf")
    single = ValueError("single")
    nested = RuntimeError("nested")
    return [
        (plain, plain),
        (_ExceptionGroup("outer", [single]), single),
        (_ExceptionGroup("outer", [_ExceptionGroup("inner", [nested])]), nested),
    ]


@pytest.mark.parametrize(("exc", "expected"), _single_leaf_cases(), ids=["plain", "single", "nested-single"])
def test_unwrap_exception_returns_single_leaf(exc: BaseException, expected: BaseException) -> None:
    assert unwrap_exception(exc) is expected


@pytest.mark.parametrize(
    "exc",
    [
        _ExceptionGroup("boom", [ValueError("a"), RuntimeError("b")]),
        _ExceptionGroup("outer", [_ExceptionGroup("inner", [ValueError("a"), RuntimeError("b")])]),
    ],
    ids=["top-level-multi", "nested-multi"],
)
def test_unwrap_exception_rejects_multi_exception_groups(exc: BaseException) -> None:
    with pytest.raises(AssertionError, match="Expected single leaf exception"):
        unwrap_exception(exc)


def test_iter_router_handlers_delegates_to_compat_route_walker(monkeypatch: pytest.MonkeyPatch) -> None:
    @get("/items", sync_to_thread=False)
    def list_items() -> list[str]:
        return []

    class _ItemController(Controller):
        path = "/ctrl"

        @get("/one", sync_to_thread=False)
        def one(self) -> str:
            return "one"

    v2_router = Router(path="/api", route_handlers=[list_items, _ItemController])
    v2_pairs = iter_router_handlers(v2_router)
    assert any(path == "/api/items" and handler.fn is list_items.fn for path, handler in v2_pairs)
    assert any(
        path == "/api/ctrl/one" and getattr(handler.fn, "__func__", handler.fn) is _ItemController.one.fn
        for path, handler in v2_pairs
    )
    assert all(getattr(handler, "http_methods", None) != {"OPTIONS"} for _, handler in v2_pairs)

    monkeypatch.setattr(compat_module, "HAS_OWNERSHIP_LAYERS", False)
    v3_router = _make_unmerged_router("/api", (list_items, _ItemController))
    v3_pairs = iter_router_handlers(v3_router)
    assert v3_pairs == [("/api/items", list_items), ("/api/ctrl/one", _ItemController.__dict__["one"])]
