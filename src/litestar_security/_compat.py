"""Feature-detected compatibility helpers for Litestar 2.25+ and Litestar 3.

All private Litestar imports and version-branching helpers live here. Larger
Litestar 2 helpers live in :mod:`litestar_security._v2`, which is imported
lazily only when Litestar 2 features are detected so Litestar 3 never loads it.
"""

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from copy import copy
from dataclasses import dataclass, replace
from importlib import import_module
from inspect import getmro
from types import MemberDescriptorType
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeVar, cast

from litestar import di as litestar_di
from litestar.controller import Controller
from litestar.enums import ScopeType
from litestar.exceptions import HTTPException, ImproperlyConfiguredException
from litestar.handlers.base import BaseRouteHandler
from litestar.handlers.http_handlers import HTTPRouteHandler
from litestar.handlers.websocket_handlers import WebsocketListener, WebsocketRouteHandler
from litestar.openapi.plugins import OpenAPIRenderPlugin
from litestar.params import BodyKwarg
from litestar.router import Router
from litestar.routes import BaseRoute, HTTPRoute, WebSocketRoute
from litestar.status_codes import HTTP_500_INTERNAL_SERVER_ERROR

from litestar_security._typing import MissingDependencyError, Self

if TYPE_CHECKING:
    from litestar.config.app import AppConfig
    from litestar.config.csrf import CSRFConfig
    from litestar.openapi.config import OpenAPIConfig
    from litestar.types import ASGIApp
    from litestar.typing import FieldDefinition

__all__ = (
    "HAS_CONFIGURABLE_PLUGIN",
    "HAS_DTO_CODEGEN_BACKEND",
    "HAS_MIDDLEWARE_CONSTRAINTS",
    "HAS_OWNERSHIP_LAYERS",
    "HAS_PROVIDER",
    "HAS_TYPE_DEPENDENCY",
    "ClickPrimitives",
    "ConfigurablePluginBase",
    "DTOBackendBase",
    "FallbackTable",
    "LitestarCLIPrimitives",
    "PlainConsole",
    "PluginConfigBase",
    "WireBackendBase",
    "app_dependency_scope",
    "apply_router_docs",
    "build_annotation_for_backend",
    "build_middleware_constraints",
    "clone_handler",
    "dto_backend_base",
    "dto_backend_cls",
    "handler_ownership_layers",
    "init_dto_subclass",
    "is_body_field",
    "iter_dependency_entries",
    "iter_handler_layers",
    "iter_http_handlers",
    "join_paths",
    "layer_attr",
    "load_cli_renderer",
    "load_click_primitives",
    "load_litestar_cli_primitives",
    "make_provider",
    "openapi_handler_modules",
    "options_handler_creator",
    "prepare_route_entry",
    "register_union_backend",
    "replace_openapi_config",
    "reset_resolved_security",
    "resolve_exception_handler",
    "resolve_exception_handlers",
    "resolve_guards",
    "resolve_response_class",
    "resolve_security",
    "route_scope_type",
    "strip_rich_markup",
    "transform_router_handlers",
    "type_dependency_type",
    "unwrap_guard_callable",
    "wrap_csrf_middleware",
    "wrap_exception_handler",
)


def _import_attr(module_names: Sequence[str], attr: str) -> Any:
    for module_name in module_names:
        try:
            module = import_module(module_name)
        except ImportError:
            continue
        if hasattr(module, attr):
            return getattr(module, attr)
    return None


def _has_dto_codegen_backend() -> bool:
    return _import_attr(("litestar.dto._codegen_backend",), "DTOCodegenBackend") is not None


def _has_middleware_constraints() -> bool:
    return _import_attr(("litestar.middleware", "litestar.middleware.constraints"), "MiddlewareConstraints") is not None


HAS_PROVIDER: bool = hasattr(litestar_di, "Provider")
HAS_TYPE_DEPENDENCY: bool = hasattr(litestar_di, "TypeDependency")
HAS_OWNERSHIP_LAYERS: bool = hasattr(BaseRouteHandler, "ownership_layers")
HAS_MIDDLEWARE_CONSTRAINTS: bool = _has_middleware_constraints()
HAS_DTO_CODEGEN_BACKEND: bool = _has_dto_codegen_backend()
HAS_CONFIGURABLE_PLUGIN: bool = (
    _import_attr(("litestar.plugins",), "ConfigurablePlugin") is not None
    and _import_attr(("litestar.plugins",), "PluginConfig") is not None
)

_ClassT = TypeVar("_ClassT")
_ConfigT = TypeVar("_ConfigT")
_StateT = TypeVar("_StateT")

if TYPE_CHECKING:

    class ConfigurablePluginBase(Generic[_ConfigT]):
        """Static stand-in for Litestar 3 ``ConfigurablePlugin``."""

        __slots__ = ()

    class PluginConfigBase:
        """Static stand-in for Litestar 3 ``PluginConfig``."""

        __slots__ = ()
        plugin_class: ClassVar[type[Any]]

        def merge(self, outer: object) -> Self:
            """Return this configuration."""
            ...

        def alters_schema(self, mode: str) -> bool:
            """Report whether this configuration alters JSON schemas."""
            ...

elif HAS_CONFIGURABLE_PLUGIN:
    ConfigurablePluginBase = _import_attr(("litestar.plugins",), "ConfigurablePlugin")
    PluginConfigBase = _import_attr(("litestar.plugins",), "PluginConfig")
else:

    class ConfigurablePluginBase(Generic[_ConfigT]):
        """Litestar 2 stand-in base when ``ConfigurablePlugin`` is absent."""

        __slots__ = ()

    class PluginConfigBase:
        """Litestar 2 stand-in base when ``PluginConfig`` is absent."""

        __slots__ = ()
        plugin_class: ClassVar[type[Any]]

        def merge(self, outer: object) -> Self:
            """Return this configuration (closest layer wins)."""
            del outer
            return self

        def alters_schema(self, mode: str) -> bool:
            """Report whether this configuration alters JSON schemas."""
            del mode
            return False


def _v2_module() -> Any:
    return import_module("litestar_security._v2")


def make_provider(fn: Any, *, key: Any = None, scope: str = "handler", sync_to_thread: bool | None = None) -> Any:
    """Create a Litestar 3 ``Provider`` or Litestar 2 ``Provide`` wrapper."""
    if HAS_PROVIDER:
        provider_cls = cast("Any", litestar_di).Provider
        kwargs: dict[str, Any] = {"key": key, "scope": scope}
        if sync_to_thread is not None:
            kwargs["sync_to_thread"] = sync_to_thread
        return provider_cls(fn, **kwargs)
    return _v2_module().make_provider(fn, scope=scope, sync_to_thread=sync_to_thread)


def type_dependency_type() -> object | None:
    """Return Litestar's ``TypeDependency`` class when available, else ``None``."""
    if HAS_TYPE_DEPENDENCY:
        return getattr(litestar_di, "TypeDependency", None)
    return None


def reset_resolved_security(handler: HTTPRouteHandler) -> None:
    """Clear Litestar 2 memoized resolved security after updating ``handler.security``."""
    if HAS_OWNERSHIP_LAYERS:
        _v2_module().reset_resolved_security(handler)


def app_dependency_scope(app_config: "AppConfig") -> str:
    """Return ``"app"`` when available or unconfigured, else the outermost dependency scope."""
    scopes = cast("Sequence[str] | None", getattr(app_config, "dependency_scopes", None))
    if not scopes or "app" in scopes:
        return "app"
    return scopes[0]


def iter_dependency_entries(dependencies: object) -> Iterator[tuple[object, object]]:
    """Yield ``(key, provider)`` pairs from either a mapping or a sequence of providers."""
    if isinstance(dependencies, Mapping):
        for key, value in cast("Mapping[object, object]", dependencies).items():
            yield key, value
        return
    if isinstance(dependencies, Sequence) and not isinstance(dependencies, (str, bytes)):
        for item in cast("Sequence[object]", dependencies):
            key = getattr(item, "key", None)
            if key is not None:
                yield key, item


def iter_handler_layers(route_handler: object) -> Iterator[object]:
    """Yield all ownership layers reachable from one route handler entry."""
    if HAS_OWNERSHIP_LAYERS:
        yield from _v2_module().iter_handler_layers(route_handler)
        return
    yield from _iter_unmerged_layers(route_handler, seen=set())


def _iter_unmerged_layers(entry: object, *, seen: set[int]) -> Iterator[object]:
    entry_id = id(entry)
    if entry_id in seen:
        return
    seen.add(entry_id)
    if isinstance(entry, Router):
        yield entry
        for child in cast("Sequence[object]", getattr(entry, "route_handlers", ())):
            yield from _iter_unmerged_layers(child, seen=seen)
        return
    if isinstance(entry, type) and issubclass(entry, Controller):
        yield entry
        for _, handler in _iter_controller_handler_items(entry):
            if id(handler) not in seen:
                seen.add(id(handler))
                yield handler
        return
    if isinstance(entry, type) and issubclass(entry, WebsocketListener):
        yield entry
        return
    if isinstance(entry, BaseRouteHandler):
        yield entry


def iter_http_handlers(route: HTTPRoute) -> list[tuple[str, HTTPRouteHandler]]:
    """Return ``(method, handler)`` pairs in deterministic method order across v2 and v3."""
    handler_map = cast("Mapping[str, Any]", route.route_handler_map)
    pairs: list[tuple[str, HTTPRouteHandler]] = []
    for method in sorted(handler_map):
        entry = handler_map[method]
        handler = cast("HTTPRouteHandler", entry[0] if isinstance(entry, tuple) else entry)
        pairs.append((method, handler))
    return pairs


def clone_handler(handler: Any, **changes: Any) -> Any:
    """Return a copy of one route handler with ``changes`` applied."""
    with_changes = getattr(handler, "_with_changes", None)
    if callable(with_changes):
        return with_changes(**changes)
    return _v2_module().clone_handler(handler, **changes)


def resolve_response_class(handler: "HTTPRouteHandler") -> type[object]:
    """Return the handler's resolved response class without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("type[object]", _v2_module().resolve_response_class(handler))
    return cast("type[object]", getattr(handler, "response_class", object))


def resolve_guards(handler: BaseRouteHandler) -> tuple[object, ...]:
    """Return the handler's merged guards without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("tuple[object, ...]", _v2_module().resolve_guards(handler))
    return tuple(cast("Sequence[object]", getattr(handler, "guards", None) or ()))


def resolve_exception_handlers(handler: BaseRouteHandler) -> Mapping[Any, Any]:
    """Return the handler's merged exception handler map without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("Mapping[Any, Any]", _v2_module().resolve_exception_handlers(handler))
    return cast("Mapping[Any, Any]", getattr(handler, "exception_handlers", None) or {})


def layer_attr(layer: object, name: str, default: Any = None) -> Any:
    """Read one layer attribute, treating slotted ``Controller`` class descriptors as absent."""
    value = getattr(layer, name, default)
    return default if isinstance(value, MemberDescriptorType) else value


def route_scope_type(route: BaseRoute) -> str:
    """Return ``'http'``, ``'websocket'``, or ``'asgi'`` for ``route`` across Litestar 2 and 3."""
    scope_type = layer_attr(route, "scope_type")
    if scope_type is not None:
        return str(getattr(scope_type, "value", scope_type))
    if isinstance(route, HTTPRoute):
        return str(ScopeType.HTTP.value)
    if isinstance(route, WebSocketRoute):
        return str(ScopeType.WEBSOCKET.value)
    return str(ScopeType.ASGI.value)


def resolve_security(handler: HTTPRouteHandler) -> Sequence[Any]:
    """Return the handler's OpenAPI security requirements without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("Sequence[Any]", _v2_module().resolve_security(handler))
    return tuple(cast("Sequence[Any]", layer_attr(handler, "security") or ()))


def unwrap_guard_callable(guard: object) -> object:
    """Unwrap Litestar's ``AsyncCallable`` wrapper to expose the original guard object."""
    current = guard
    while True:
        wrapped = getattr(current, "func", None)
        if wrapped is None or wrapped is current:
            return current
        current = wrapped


def options_handler_creator() -> object:
    """Return the function or method Litestar uses to build auto-generated OPTIONS handlers."""
    creator = getattr(HTTPRoute, "create_options_handler", None)
    if creator is not None:
        return creator
    found = _import_attr(("litestar.handlers.http_handlers._options",), "create_options_handler")
    if found is None:  # pragma: no cover - Litestar always ships an OPTIONS handler creator
        message = "Litestar OPTIONS handler factory is unavailable"
        raise RuntimeError(message)
    return found


def openapi_handler_modules() -> frozenset[str]:
    """Return the module names defining Litestar's built-in OpenAPI schema handlers."""
    modules = {OpenAPIRenderPlugin.__module__}
    plugin_cls = _import_attr(("litestar.openapi", "litestar._openapi.plugin"), "OpenAPIPlugin")
    if plugin_cls is not None:
        modules.add(cast("str", plugin_cls.__module__))
    if HAS_OWNERSHIP_LAYERS:
        modules.update(_v2_module().openapi_controller_modules())
    return frozenset(modules)


def wrap_csrf_middleware(app: "ASGIApp", config: "CSRFConfig") -> "ASGIApp":
    """Wrap an ASGI app in Litestar's native CSRF middleware across v2 and v3."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("ASGIApp", _v2_module().wrap_csrf_middleware(app, config))
    csrf_cls = _import_attr(("litestar.middleware.csrf", "litestar.middleware._internal.csrf"), "CSRFMiddleware")
    if csrf_cls is None:  # pragma: no cover - Litestar always ships CSRFMiddleware
        message = "Litestar CSRFMiddleware is unavailable"
        raise RuntimeError(message)
    middleware = csrf_cls(
        secret=config.secret,
        cookie_name=config.cookie_name,
        cookie_path=config.cookie_path,
        header_name=config.header_name,
        cookie_secure=config.cookie_secure,
        cookie_httponly=config.cookie_httponly,
        cookie_samesite=config.cookie_samesite,
        cookie_domain=config.cookie_domain,
        safe_methods=config.safe_methods,
        exclude=config.exclude,
        exclude_path_pattern=getattr(config, "exclude_path_pattern", None),
        exclude_opt_key=config.exclude_from_csrf_key,
    )
    return cast("ASGIApp", middleware(app))


def wrap_exception_handler(app: "ASGIApp") -> "ASGIApp":
    """Wrap an ASGI app in Litestar's exception handler middleware across v2 and v3."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("ASGIApp", _v2_module().wrap_exception_handler(app))
    exc_cls = _import_attr(
        ("litestar.middleware.exceptions", "litestar.middleware._internal.exceptions"), "ExceptionHandlerMiddleware"
    )
    if exc_cls is None:  # pragma: no cover - Litestar always ships ExceptionHandlerMiddleware
        message = "Litestar ExceptionHandlerMiddleware is unavailable"
        raise RuntimeError(message)
    return cast("ASGIApp", exc_cls(app=app))


def build_middleware_constraints(session_middleware: type[Any]) -> Any:
    """Return ordering constraints requiring ``session_middleware`` ahead of security middleware."""
    if not HAS_MIDDLEWARE_CONSTRAINTS:
        return None
    constraints_cls = _import_attr(("litestar.middleware", "litestar.middleware.constraints"), "MiddlewareConstraints")
    if constraints_cls is None:  # pragma: no cover - guarded by HAS_MIDDLEWARE_CONSTRAINTS
        return None
    return constraints_cls().apply_after(session_middleware).require_unique(unique=True)


def replace_openapi_config(config: "OpenAPIConfig", **changes: object) -> "OpenAPIConfig":
    """Return a copy of ``config`` with ``changes`` applied and without deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("OpenAPIConfig", _v2_module().replace_openapi_config(config, **changes))
    return replace(config, **cast("dict[str, Any]", changes))


def is_body_field(field_definition: "FieldDefinition") -> bool:
    """Return whether a parsed handler parameter represents the request body."""
    if isinstance(field_definition.kwarg_definition, BodyKwarg):
        return True
    return HAS_OWNERSHIP_LAYERS and field_definition.name == "data"


def resolve_exception_handler(exception_handlers: Mapping[Any, Any], exc: Exception) -> Any:
    """Resolve the matching exception handler by HTTP status code, then MRO, then 500 fallback."""
    if not exception_handlers:
        return None
    default_handler: Any = None
    if isinstance(exc, HTTPException):
        if (status_handler := exception_handlers.get(exc.status_code)) is not None:
            return status_handler
    else:
        default_handler = exception_handlers.get(HTTP_500_INTERNAL_SERVER_ERROR)
    for cls in getmro(type(exc)):
        if cls in exception_handlers:
            return exception_handlers[cls]
    return default_handler


def dto_backend_base() -> type[Any]:
    """Return the Litestar DTO backend base class (codegen on v2, unified backend on v3)."""
    if HAS_DTO_CODEGEN_BACKEND:
        return cast("type[Any]", _v2_module().dto_codegen_backend_cls())
    return dto_backend_cls()


def dto_backend_cls() -> type[Any]:
    """Return Litestar's ``DTOBackend`` class, trying public export before private module."""
    cls = _import_attr(("litestar.dto", "litestar.dto._backend"), "DTOBackend")
    if cls is None:  # pragma: no cover - Litestar always ships DTOBackend
        message = "Litestar DTOBackend is unavailable"
        raise RuntimeError(message)
    return cast("type[Any]", cls)


def build_annotation_for_backend(
    model_type: type[Any], field_definition: "FieldDefinition", transfer_model: type[Any]
) -> Any:
    """Rebuild a wrapper annotation around a transfer struct."""
    helper = _import_attr(("litestar.dto", "litestar.dto._backend"), "build_annotation_for_backend")
    if helper is None:  # pragma: no cover - Litestar always ships build_annotation_for_backend
        message = "Litestar build_annotation_for_backend is unavailable"
        raise RuntimeError(message)
    return helper(model_type, field_definition, transfer_model)


if TYPE_CHECKING:
    from litestar.dto._backend import DTOBackend as DTOBackendBase
    from litestar.dto._backend import DTOBackend as WireBackendBase
else:
    DTOBackendBase = dto_backend_cls()
    WireBackendBase = dto_backend_base()


def init_dto_subclass(cls: type[Any]) -> None:
    """Initialize Litestar 2 per-subclass backend storage; no-op on Litestar 3."""
    if HAS_DTO_CODEGEN_BACKEND:
        _v2_module().init_dto_subclass(cls)


def register_union_backend(dto_cls: type[Any], handler_id: str, build: Callable[[], Any]) -> Any:
    """Register or return one return-only union DTO backend across v2 and v3."""
    if HAS_DTO_CODEGEN_BACKEND:
        return _v2_module().register_union_backend(dto_cls, handler_id, build)
    return build()


def handler_ownership_layers(handler: BaseRouteHandler) -> tuple[object, ...] | None:
    """Return Litestar 2 ownership layers, or ``None`` on Litestar 3."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("tuple[object, ...]", _v2_module().handler_ownership_layers(handler))
    return None


def join_paths(*parts: str) -> str:
    """Join route path segments into one normalized absolute Litestar path."""
    segments = [part.strip("/") for part in parts if part and part.strip("/")]
    return "/" + "/".join(segments)


class _NoInitSubclass:
    """Mixin suppressing ``__init_subclass__`` hooks when cloning route class layers.

    Intentionally omits ``__slots__`` so cloned ``Controller`` subclasses inherit
    ``Controller.__slots__`` via MRO instead of shadowing it with ``()`` during
    Litestar 2 ``Controller.__init__`` slot initialization.
    """

    def __init_subclass__(cls, **kwargs: object) -> None:
        del kwargs


def _clone_class_layer(cls: type[_ClassT], attrs: Mapping[str, Any]) -> type[_ClassT]:
    metaclass = cast("Any", type(cls))
    base_cls: type[Any] = cls
    namespace = {"__module__": base_cls.__module__, **attrs}
    bases: tuple[type[Any], ...] = (cls,) if issubclass(cls, _NoInitSubclass) else (_NoInitSubclass, cls)
    return cast("type[_ClassT]", metaclass(base_cls.__name__, bases, namespace))


def _iter_controller_handler_items(controller_cls: type[Controller]) -> list[tuple[str, BaseRouteHandler]]:
    items: list[tuple[str, BaseRouteHandler]] = []
    seen_names: set[str] = set()
    for base in controller_cls.__mro__:
        if base in {Controller, object}:
            continue
        for attr_name, value in base.__dict__.items():
            if attr_name in seen_names:
                continue
            seen_names.add(attr_name)
            if isinstance(value, BaseRouteHandler):
                items.append((attr_name, value))
    return items


def _walk_router_node(
    entry: Router,
    state: _StateT,
    recurse: Callable[[object, _StateT], object],
    enter_router: Callable[[Router, _StateT], _StateT],
    router_changes: Callable[[Router, _StateT], Mapping[str, Any]],
) -> object:
    next_state = enter_router(entry, state)
    old_children = tuple(cast("Sequence[object]", getattr(entry, "route_handlers", ())))
    new_children = tuple(recurse(child, next_state) for child in old_children)
    changes = router_changes(entry, next_state)
    children_changed = any(new is not old for new, old in zip(new_children, old_children, strict=True))
    if not changes and not children_changed:
        return entry
    cloned = copy(entry)
    for name, value in changes.items():
        setattr(cloned, name, value)
    if children_changed:
        cast("Any", cloned).route_handlers = new_children
    return cloned


def _walk_controller_node(
    entry: type[Controller],
    state: _StateT,
    enter_controller: Callable[[type[Controller], _StateT], _StateT],
    controller_changes: Callable[[type[Controller], _StateT], Mapping[str, Any]],
    transform_handler: Callable[[BaseRouteHandler, _StateT], Mapping[str, Any]],
) -> object:
    next_state = enter_controller(entry, state)
    updated_attrs = dict(controller_changes(entry, next_state))
    for attr_name, handler in _iter_controller_handler_items(entry):
        changes = transform_handler(handler, next_state)
        if changes:
            updated_attrs[attr_name] = clone_handler(handler, **changes)
    if not updated_attrs:
        return entry
    return _clone_class_layer(entry, updated_attrs)


def _walk_route_tree(
    entry: object,
    state: _StateT,
    *,
    enter_router: Callable[[Router, _StateT], _StateT],
    router_changes: Callable[[Router, _StateT], Mapping[str, Any]],
    enter_controller: Callable[[type[Controller], _StateT], _StateT],
    controller_changes: Callable[[type[Controller], _StateT], Mapping[str, Any]],
    transform_handler: Callable[[BaseRouteHandler, _StateT], Mapping[str, Any]],
    transform_listener: Callable[[type[WebsocketListener], _StateT], Mapping[str, Any]],
) -> object:
    def _recurse(child: object, child_state: _StateT) -> object:
        return _walk_route_tree(
            child,
            child_state,
            enter_router=enter_router,
            router_changes=router_changes,
            enter_controller=enter_controller,
            controller_changes=controller_changes,
            transform_handler=transform_handler,
            transform_listener=transform_listener,
        )

    result: object = entry
    if isinstance(entry, Router):
        result = _walk_router_node(entry, state, _recurse, enter_router, router_changes)
    elif isinstance(entry, type) and issubclass(entry, Controller):
        result = _walk_controller_node(entry, state, enter_controller, controller_changes, transform_handler)
    elif isinstance(entry, type) and issubclass(entry, WebsocketListener):
        changes = transform_listener(entry, state)
        if changes:
            result = _clone_class_layer(entry, changes)
    elif isinstance(entry, BaseRouteHandler):
        changes = transform_handler(entry, state)
        if changes:
            result = clone_handler(entry, **changes)
    return result


def _tags_changed(current: Sequence[str] | None, updated: Sequence[str] | None) -> bool:
    if current is None or updated is None:
        return current is not updated
    return tuple(current) != tuple(updated)


def _handler_doc_changes(
    handler: BaseRouteHandler,
    *,
    renames: Mapping[str, str],
    rename_tags: Callable[[Sequence[str] | None, Mapping[str, str]], tuple[str, ...] | None],
    transform_operation_id: Callable[[str | None], str | None],
    transform_route_name: Callable[[str | None], str | None],
) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    new_name = transform_route_name(handler.name)
    if new_name != handler.name:
        changes["name"] = new_name
    if hasattr(handler, "tags"):
        current_tags = cast("Sequence[str] | None", getattr(handler, "tags", None))
        new_tags = rename_tags(current_tags, renames)
        if _tags_changed(current_tags, new_tags):
            changes["tags"] = new_tags
    if hasattr(handler, "operation_id"):
        current_op = cast("str | None", getattr(handler, "operation_id", None))
        new_op = transform_operation_id(current_op)
        if new_op != current_op:
            changes["operation_id"] = new_op
    return changes


def apply_router_docs(
    router: Router,
    *,
    renames: Mapping[str, str],
    rename_tags: Callable[[Sequence[str] | None, Mapping[str, str]], tuple[str, ...] | None],
    transform_operation_id: Callable[[str | None], str | None],
    transform_route_name: Callable[[str | None], str | None],
) -> Router:
    """Rewrite tags, operation IDs, and route names on a freshly built router across v2 and v3."""
    if HAS_OWNERSHIP_LAYERS:
        return cast(
            "Router",
            _v2_module().apply_route_docs_v2(
                router,
                renames=renames,
                rename_tags=rename_tags,
                transform_operation_id=transform_operation_id,
                transform_route_name=transform_route_name,
            ),
        )

    def _router_changes(entry: Router, _state: None) -> Mapping[str, Any]:
        new_tags = list(rename_tags(entry.tags, renames) or ())
        return {} if new_tags == list(entry.tags or ()) else {"tags": new_tags}

    def _controller_changes(entry: type[Controller], _state: None) -> Mapping[str, Any]:
        controller_tags = cast("Sequence[str] | None", layer_attr(entry, "tags"))
        if controller_tags is None:
            return {}
        new_tags = rename_tags(controller_tags, renames)
        return {"tags": new_tags} if _tags_changed(controller_tags, new_tags) else {}

    return cast(
        "Router",
        _walk_route_tree(
            router,
            None,
            enter_router=lambda _entry, state: state,
            router_changes=_router_changes,
            enter_controller=lambda _entry, state: state,
            controller_changes=_controller_changes,
            transform_handler=lambda handler, _state: _handler_doc_changes(
                handler,
                renames=renames,
                rename_tags=rename_tags,
                transform_operation_id=transform_operation_id,
                transform_route_name=transform_route_name,
            ),
            transform_listener=lambda _listener, _state: {},
        ),
    )


def _merge_namespace(base_ns: Mapping[str, Any], layer: object) -> dict[str, Any]:
    merged = dict(base_ns)
    layer_ns = layer_attr(layer, "signature_namespace")
    if isinstance(layer_ns, Mapping):
        merged.update(cast("Mapping[str, Any]", layer_ns))
    return merged


def transform_router_handlers(
    router: Router, transform: Callable[[BaseRouteHandler, Mapping[str, Any]], Mapping[str, Any]]
) -> Router:
    """Apply handler attribute changes across a freshly built router on v2 and v3."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("Router", _v2_module().transform_router_handlers_v2(router, transform))
    initial_namespace: Mapping[str, Any] = {}
    return cast(
        "Router",
        _walk_route_tree(
            router,
            initial_namespace,
            enter_router=lambda entry, namespace: _merge_namespace(namespace, entry),
            router_changes=lambda _entry, _namespace: {},
            enter_controller=lambda entry, namespace: _merge_namespace(namespace, entry),
            controller_changes=lambda _entry, _namespace: {},
            transform_handler=lambda handler, namespace: transform(handler, _merge_namespace(namespace, handler)),
            transform_listener=lambda _listener, _namespace: {},
        ),
    )


def prepare_route_entry(
    entry: object,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> object:
    """Walk one app route entry before registration and clone any handler needing changes."""
    if HAS_OWNERSHIP_LAYERS and isinstance(entry, Router):
        return _v2_module().prepare_v2_router(
            entry,
            prefix=prefix,
            ancestor_layers=ancestor_layers,
            join_paths=join_paths,
            prepare_handler=prepare_handler,
        )
    return _walk_route_tree(
        entry,
        (prefix, ancestor_layers),
        enter_router=lambda router, state: (join_paths(state[0], router.path), (*state[1], router)),
        router_changes=lambda _router, _state: {},
        enter_controller=lambda controller_cls, state: (
            join_paths(state[0], cast("str", layer_attr(controller_cls, "path", ""))),
            (*state[1], controller_cls),
        ),
        controller_changes=lambda _controller_cls, _state: {},
        transform_handler=lambda handler, state: _prepare_single_handler(
            handler, prefix=state[0], ancestor_layers=state[1], prepare_handler=prepare_handler
        ),
        transform_listener=lambda listener_cls, state: _prepare_websocket_listener(
            listener_cls, prefix=state[0], ancestor_layers=state[1], prepare_handler=prepare_handler
        ),
    )


def _merge_prepared_paths(
    target: BaseRouteHandler,
    full_paths: Sequence[str],
    *,
    scope_type: str,
    layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for full_path in full_paths:
        changes = prepare_handler(target, full_path, scope_type, layers)
        if not changes:
            continue
        if merged and merged != dict(changes):
            methods = getattr(target, "http_methods", None)
            method = ",".join(sorted(cast("Sequence[str]", methods))) if methods else scope_type
            message = f"Conflicting compiled security runtime plan for {method} {full_path}"
            raise ImproperlyConfiguredException(detail=message)
        merged = dict(changes)
    return merged


def _prepare_single_handler(
    handler: BaseRouteHandler,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> dict[str, Any]:
    if isinstance(handler, HTTPRouteHandler):
        scope_type = ScopeType.HTTP.value
    elif isinstance(handler, WebsocketRouteHandler):
        scope_type = ScopeType.WEBSOCKET.value
    else:
        scope_type = ScopeType.ASGI.value
    layers = (*ancestor_layers, handler)
    full_paths = [join_paths(prefix, handler_path) for handler_path in (sorted(handler.paths) or ["/"])]
    return _merge_prepared_paths(
        handler, full_paths, scope_type=scope_type, layers=layers, prepare_handler=prepare_handler
    )


def _prepare_websocket_listener(
    listener_cls: type[WebsocketListener],
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> dict[str, Any]:
    raw_path = layer_attr(listener_cls, "path")
    if raw_path is None:
        paths = ["/"]
    elif isinstance(raw_path, str):
        paths = [raw_path]
    else:
        paths = sorted(cast("Sequence[str]", raw_path)) or ["/"]
    layers = (*ancestor_layers, listener_cls)
    full_paths = [join_paths(prefix, listener_path) for listener_path in paths]
    return _merge_prepared_paths(
        cast("BaseRouteHandler", listener_cls),
        full_paths,
        scope_type=ScopeType.WEBSOCKET.value,
        layers=layers,
        prepare_handler=prepare_handler,
    )


_RICH_MARKUP_RE = re.compile(r"(?<!\\)\[/?[a-zA-Z0-9_ #=,.:/-]*\]")


def strip_rich_markup(text: str) -> str:
    """Strip unescaped Rich markup tags and unescape literal opening brackets."""
    return _RICH_MARKUP_RE.sub("", text).replace(r"\[", "[")


class FallbackTable:
    """Plain-text table renderer used when ``rich.table.Table`` is unavailable."""

    __slots__ = ("columns", "header_style", "rows", "title")

    def __init__(self, *, title: str | None = None, header_style: str | None = None, **_kwargs: object) -> None:
        """Create an empty plain-text table."""
        self.title = title
        self.header_style = header_style
        self.columns: list[str] = []
        self.rows: list[tuple[object, ...]] = []

    def add_column(self, header: str, **_kwargs: object) -> None:
        """Append a column header."""
        self.columns.append(header)

    def add_row(self, *renderables: object, **_kwargs: object) -> None:
        """Append a data row."""
        self.rows.append(renderables)

    def render(self) -> str:
        """Render the table as left-padded columns with ASCII dividers."""
        lines: list[str] = []
        if self.title:
            lines.append(strip_rich_markup(self.title))
        headers = [strip_rich_markup(column) for column in self.columns]
        stripped_rows = [[strip_rich_markup(str(cell)) for cell in row] for row in self.rows]
        column_count = max([len(headers), *(len(row) for row in stripped_rows)], default=0)
        if column_count:
            if len(headers) < column_count:
                headers.extend("" for _ in range(column_count - len(headers)))
            widths = [
                max(len(headers[index]), *(len(row[index]) if index < len(row) else 0 for row in stripped_rows))
                if stripped_rows
                else len(headers[index])
                for index in range(column_count)
            ]
            lines.append("  ".join(headers[index].ljust(widths[index]) for index in range(column_count)))
            lines.append("  ".join("-" * width for width in widths))
            lines.extend(
                "  ".join(
                    (row[index] if index < len(row) else "").ljust(widths[index]) for index in range(column_count)
                )
                for row in stripped_rows
            )
        return "\n".join(lines)

    def __str__(self) -> str:
        """Return the rendered plain-text table."""
        return self.render()


class PlainConsole:
    """Plain-text console fallback used when ``rich`` is unavailable."""

    __slots__ = ("_echo",)

    def __init__(self, echo: Callable[[str], None] | None = None) -> None:
        """Initialize the console with an output callback defaulting to ``print``."""
        self._echo: Callable[[str], None] = print if echo is None else echo

    def print(self, *objects: object, sep: str = " ", **_kwargs: object) -> None:
        """Emit objects as plain text with Rich markup removed."""
        parts = [obj.render() if isinstance(obj, FallbackTable) else strip_rich_markup(str(obj)) for obj in objects]
        self._echo(sep.join(parts))


@dataclass(frozen=True, slots=True)
class ClickPrimitives:
    """Dynamically resolved ``rich_click`` or ``click`` module primitives."""

    module: Any
    group_cls: type[Any]
    command_cls: type[Any]
    echo: Callable[..., None]
    is_rich_click: bool


@dataclass(frozen=True, slots=True)
class LitestarCLIPrimitives:
    """Dynamically resolved Litestar CLI group and Click primitives."""

    group: type[Any]
    click: ClickPrimitives


def load_click_primitives() -> ClickPrimitives:
    """Load ``rich_click`` when installed, falling back to plain ``click``."""
    try:
        module: Any = import_module("rich_click")
        is_rich_click = True
    except ImportError:
        try:
            module = import_module("click")
            is_rich_click = False
        except ImportError as exc:
            package = "click"
            raise MissingDependencyError(package) from exc
    return ClickPrimitives(
        module=module,
        group_cls=cast("type[Any]", getattr(module, "RichGroup", module.Group)),
        command_cls=cast("type[Any]", getattr(module, "RichCommand", module.Command)),
        echo=cast("Callable[..., None]", module.echo),
        is_rich_click=is_rich_click,
    )


def load_litestar_cli_primitives() -> LitestarCLIPrimitives:
    """Load ``LitestarGroup`` and Click primitives for CLI command groups."""
    click_primitives = load_click_primitives()
    litestar_group = _import_attr(("litestar.cli", "litestar.cli._utils"), "LitestarGroup")
    if litestar_group is None:
        package = "litestar.cli"
        raise MissingDependencyError(package, install_hint="Install it with 'pip install litestar[cli]'.")
    return LitestarCLIPrimitives(group=cast("type[Any]", litestar_group), click=click_primitives)


def load_cli_renderer(echo: Callable[[str], None] | None = None) -> tuple[Any, Any]:
    """Load a Rich console and ``Table``, falling back to plain-text renderers."""
    try:
        from rich.table import Table  # noqa: PLC0415
    except ImportError:
        return PlainConsole(echo=echo), FallbackTable
    console = _import_attr(("litestar.cli", "litestar.cli._utils"), "console")
    if console is None:
        from rich import get_console  # noqa: PLC0415

        console = get_console()
    return console, Table
