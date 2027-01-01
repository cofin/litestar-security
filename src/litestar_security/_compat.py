"""Feature-detected compatibility helpers for Litestar 2.25+ and Litestar 3.

All private Litestar imports and version-branching helpers live here. Larger
Litestar 2 helpers live in :mod:`litestar_security._v2`, which is imported
lazily only when Litestar 2 features are detected so Litestar 3 never loads it.
"""

from collections.abc import Callable, Iterator, Mapping, Sequence
from copy import copy
from dataclasses import replace
from importlib import import_module
from inspect import getmro
from types import MemberDescriptorType
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeVar, cast

from litestar import di as litestar_di
from litestar.controller import Controller
from litestar.enums import ScopeType
from litestar.exceptions import HTTPException
from litestar.handlers.base import BaseRouteHandler
from litestar.openapi.plugins import OpenAPIRenderPlugin
from litestar.params import BodyKwarg
from litestar.router import Router
from litestar.routes import BaseRoute, HTTPRoute, WebSocketRoute
from litestar.status_codes import HTTP_500_INTERNAL_SERVER_ERROR
from typing_extensions import Self

if TYPE_CHECKING:
    from litestar.config.app import AppConfig
    from litestar.config.csrf import CSRFConfig
    from litestar.handlers.http_handlers import HTTPRouteHandler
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
    "ConfigurablePluginBase",
    "DTOBackendBase",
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
    "iter_router_entries",
    "join_paths",
    "layer_attr",
    "make_provider",
    "openapi_handler_modules",
    "options_handler_creator",
    "prepare_route_entry",
    "register_union_backend",
    "replace_openapi_config",
    "resolve_exception_handler",
    "resolve_exception_handlers",
    "resolve_guards",
    "resolve_response_class",
    "resolve_security",
    "resolve_signature_namespace",
    "route_scope_type",
    "transform_router_handlers",
    "unwrap_guard_callable",
    "wrap_csrf_middleware",
    "wrap_exception_handler",
)


def _import_attr(module_names: Sequence[str], attr: str) -> Any:  # noqa: ANN401 - resolves dynamic framework symbols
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

_ConfigT = TypeVar("_ConfigT")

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


def _v2_module() -> Any:  # noqa: ANN401 - lazy Litestar 2 compatibility module
    return import_module("litestar_security._v2")


def make_provider(
    fn: Any,  # noqa: ANN401 - arbitrary dependency factory callable
    *,
    key: Any = None,  # noqa: ANN401 - dependency name or type key
    scope: str = "handler",
    sync_to_thread: bool | None = None,
) -> Any:  # noqa: ANN401 - returns Provider on v3 or Provide on v2
    """Create a Litestar 3 ``Provider`` or Litestar 2 ``Provide`` wrapper."""
    if HAS_PROVIDER:
        provider_cls = cast("Any", litestar_di).Provider
        kwargs: dict[str, Any] = {"key": key, "scope": scope}
        if sync_to_thread is not None:
            kwargs["sync_to_thread"] = sync_to_thread
        return provider_cls(fn, **kwargs)
    return _v2_module().make_provider(fn, scope=scope, sync_to_thread=sync_to_thread)


def app_dependency_scope(app_config: "AppConfig") -> str:
    """Return the outermost configured dependency scope, defaulting to ``"app"``."""
    scopes = cast("Sequence[str] | None", getattr(app_config, "dependency_scopes", None))
    return scopes[0] if scopes else "app"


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
        for handler in _iter_controller_handlers(entry):
            if id(handler) not in seen:
                seen.add(id(handler))
                yield handler
        return
    if isinstance(entry, BaseRouteHandler):
        yield entry


def _iter_controller_handlers(controller_cls: type[Controller]) -> Iterator[BaseRouteHandler]:
    yielded: set[int] = set()
    for base in reversed(controller_cls.__mro__):
        for value in base.__dict__.values():
            if isinstance(value, BaseRouteHandler) and id(value) not in yielded:
                yielded.add(id(value))
                yield value


def iter_router_entries(router: Router) -> tuple[object, ...]:
    """Return the child entries directly attached to an unregistered router."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("tuple[object, ...]", _v2_module().iter_router_entries(router))
    return tuple(cast("Sequence[object]", getattr(router, "route_handlers", ())))


def iter_http_handlers(route: HTTPRoute) -> list[tuple[str, "HTTPRouteHandler"]]:
    """Return ``(method, handler)`` pairs in deterministic method order across v2 and v3."""
    handler_map = cast("Mapping[str, Any]", route.route_handler_map)
    pairs: list[tuple[str, HTTPRouteHandler]] = []
    for method in sorted(handler_map):
        entry = handler_map[method]
        handler = cast("HTTPRouteHandler", entry[0] if isinstance(entry, tuple) else entry)
        pairs.append((method, handler))
    return pairs


def clone_handler(handler: Any, **changes: Any) -> Any:  # noqa: ANN401 - preserves concrete route handler type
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


def layer_attr(layer: object, name: str, default: Any = None) -> Any:  # noqa: ANN401 - arbitrary layer metadata attribute
    """Read one layer attribute, treating slotted ``Controller`` class descriptors as absent."""
    value = getattr(layer, name, default)
    return default if isinstance(value, MemberDescriptorType) else value


def route_scope_type(route: BaseRoute) -> str:
    """Return ``'http'``, ``'websocket'``, or ``'asgi'`` for ``route`` across Litestar 2 and 3."""
    scope_type = layer_attr(route, "scope_type")
    if scope_type is not None:
        return str(getattr(scope_type, "value", scope_type))
    if isinstance(route, HTTPRoute):
        return ScopeType.HTTP.value
    if isinstance(route, WebSocketRoute):
        return ScopeType.WEBSOCKET.value
    return ScopeType.ASGI.value


def resolve_signature_namespace(handler: BaseRouteHandler) -> dict[str, Any]:
    """Return the handler's signature namespace without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("dict[str, Any]", _v2_module().resolve_signature_namespace(handler))
    return dict(cast("Mapping[str, Any]", layer_attr(handler, "signature_namespace") or {}))


def resolve_security(handler: "HTTPRouteHandler") -> Sequence[Any]:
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


def build_middleware_constraints(session_middleware: type[Any]) -> Any:  # noqa: ANN401 - optional Litestar 3 constraint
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


def resolve_exception_handler(exception_handlers: Mapping[Any, Any], exc: Exception) -> Any:  # noqa: ANN401 - returns Litestar exception handler callable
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
) -> Any:  # noqa: ANN401 - rebuilt generic annotation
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


def register_union_backend(dto_cls: type[Any], handler_id: str, build: Callable[[], Any]) -> Any:  # noqa: ANN401 - returns DTOBackend on v3 or None on v2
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


def _clone_handler_docs(
    handler: BaseRouteHandler,
    *,
    renames: Mapping[str, str],
    rename_tags: Callable[[Sequence[str] | None, Mapping[str, str]], tuple[str, ...] | None],
    transform_operation_id: Callable[[str | None], str | None],
    transform_route_name: Callable[[str | None], str | None],
) -> BaseRouteHandler:
    changes: dict[str, Any] = {"name": transform_route_name(handler.name)}
    if hasattr(handler, "tags"):
        changes["tags"] = rename_tags(cast("Sequence[str] | None", getattr(handler, "tags", None)), renames)
    if hasattr(handler, "operation_id"):
        changes["operation_id"] = transform_operation_id(cast("str | None", getattr(handler, "operation_id", None)))
    return cast("BaseRouteHandler", clone_handler(handler, **changes))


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

    def _transform_entry(entry: object) -> object:
        result: object = entry
        if isinstance(entry, Router):
            cloned = copy(entry)
            cloned.tags = list(rename_tags(cloned.tags, renames) or ())
            children = tuple(
                _transform_entry(child) for child in cast("Sequence[object]", getattr(entry, "route_handlers", ()))
            )
            cast("Any", cloned).route_handlers = children
            result = cloned
        elif isinstance(entry, type) and issubclass(entry, Controller):
            updated_attrs: dict[str, Any] = {"__module__": entry.__module__}
            controller_tags = cast("Sequence[str] | None", layer_attr(entry, "tags"))
            if controller_tags is not None:
                updated_attrs["tags"] = rename_tags(controller_tags, renames)
            for attr_name, handler in _iter_controller_handler_items(entry):
                updated_attrs[attr_name] = _clone_handler_docs(
                    handler,
                    renames=renames,
                    rename_tags=rename_tags,
                    transform_operation_id=transform_operation_id,
                    transform_route_name=transform_route_name,
                )
            result = type(entry.__name__, (entry,), updated_attrs)
        elif isinstance(entry, BaseRouteHandler):
            result = _clone_handler_docs(
                entry,
                renames=renames,
                rename_tags=rename_tags,
                transform_operation_id=transform_operation_id,
                transform_route_name=transform_route_name,
            )
        return result

    return cast("Router", _transform_entry(router))


def _merge_namespace(base_ns: Mapping[str, Any], layer: object) -> dict[str, Any]:
    merged = dict(base_ns)
    layer_ns = layer_attr(layer, "signature_namespace")
    if isinstance(layer_ns, Mapping):
        merged.update(cast("Mapping[str, Any]", layer_ns))
    return merged


def _transform_controller_handlers(
    controller_cls: type[Controller],
    namespace: Mapping[str, Any],
    transform: Callable[[BaseRouteHandler, Mapping[str, Any]], Mapping[str, Any]],
) -> type[Controller]:
    next_ns = _merge_namespace(namespace, controller_cls)
    updated_attrs: dict[str, Any] = {}
    for attr_name, handler in _iter_controller_handler_items(controller_cls):
        changes = transform(handler, _merge_namespace(next_ns, handler))
        if changes:
            updated_attrs[attr_name] = clone_handler(handler, **changes)
    if not updated_attrs:
        return controller_cls
    updated_attrs["__module__"] = controller_cls.__module__
    return type(controller_cls.__name__, (controller_cls,), updated_attrs)


def _walk_router_handlers(
    entry: object,
    namespace: Mapping[str, Any],
    transform: Callable[[BaseRouteHandler, Mapping[str, Any]], Mapping[str, Any]],
) -> object:
    result: object = entry
    if isinstance(entry, Router):
        next_ns = _merge_namespace(namespace, entry)
        old_children = tuple(cast("Sequence[object]", getattr(entry, "route_handlers", ())))
        new_children = tuple(_walk_router_handlers(child, next_ns, transform) for child in old_children)
        if any(new is not old for new, old in zip(new_children, old_children, strict=True)):
            cloned = copy(entry)
            cast("Any", cloned).route_handlers = new_children
            result = cloned
    elif isinstance(entry, type) and issubclass(entry, Controller):
        result = _transform_controller_handlers(entry, namespace, transform)
    elif isinstance(entry, BaseRouteHandler):
        changes = transform(entry, _merge_namespace(namespace, entry))
        if changes:
            result = clone_handler(entry, **changes)
    return result


def transform_router_handlers(
    router: Router, transform: Callable[[BaseRouteHandler, Mapping[str, Any]], Mapping[str, Any]]
) -> Router:
    """Apply handler attribute changes across a freshly built router on v2 and v3."""
    if HAS_OWNERSHIP_LAYERS:
        for handler in iter_router_entries(router):
            if isinstance(handler, BaseRouteHandler):
                changes = transform(handler, resolve_signature_namespace(handler))
                for name, value in changes.items():
                    setattr(handler, name, value)
        return router
    return cast("Router", _walk_router_handlers(router, {}, transform))


def _prepare_router(
    router: Router,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> Router:
    if HAS_OWNERSHIP_LAYERS:
        return cast(
            "Router",
            _v2_module().prepare_v2_router(
                router,
                prefix=prefix,
                ancestor_layers=ancestor_layers,
                join_paths=join_paths,
                prepare_handler=prepare_handler,
            ),
        )
    next_prefix = join_paths(prefix, router.path)
    next_layers = (*ancestor_layers, router)
    old_children = tuple(cast("Sequence[object]", getattr(router, "route_handlers", ())))
    new_children = tuple(
        prepare_route_entry(child, prefix=next_prefix, ancestor_layers=next_layers, prepare_handler=prepare_handler)
        for child in old_children
    )
    if any(new is not old for new, old in zip(new_children, old_children, strict=True)):
        cloned = copy(router)
        cast("Any", cloned).route_handlers = new_children
        return cloned
    return router


def _prepare_controller(
    controller_cls: type[Controller],
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> type[Controller]:
    next_prefix = join_paths(prefix, cast("str", layer_attr(controller_cls, "path", "")))
    next_layers = (*ancestor_layers, controller_cls)
    updated_attrs: dict[str, Any] = {}
    for attr_name, handler in _iter_controller_handler_items(controller_cls):
        changes = _prepare_single_handler(
            handler, prefix=next_prefix, ancestor_layers=next_layers, prepare_handler=prepare_handler
        )
        if changes:
            updated_attrs[attr_name] = clone_handler(handler, **changes)
    if not updated_attrs:
        return controller_cls
    updated_attrs["__module__"] = controller_cls.__module__
    return type(controller_cls.__name__, (controller_cls,), updated_attrs)


def prepare_route_entry(
    entry: object,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> object:
    """Walk one app route entry before registration and clone any handler needing changes."""
    result: object = entry
    if isinstance(entry, Router):
        result = _prepare_router(entry, prefix=prefix, ancestor_layers=ancestor_layers, prepare_handler=prepare_handler)
    elif isinstance(entry, type) and issubclass(entry, Controller):
        result = _prepare_controller(
            entry, prefix=prefix, ancestor_layers=ancestor_layers, prepare_handler=prepare_handler
        )
    elif isinstance(entry, BaseRouteHandler):
        changes = _prepare_single_handler(
            entry, prefix=prefix, ancestor_layers=ancestor_layers, prepare_handler=prepare_handler
        )
        if changes:
            result = clone_handler(entry, **changes)
    return result


def _prepare_single_handler(
    handler: BaseRouteHandler,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> dict[str, Any]:
    scope_type = (
        "http"
        if hasattr(handler, "http_methods")
        else ("websocket" if type(handler).__name__.lower().startswith("websocket") else "asgi")
    )
    layers = (*ancestor_layers, handler)
    paths = sorted(handler.paths) or ["/"]
    merged: dict[str, Any] = {}
    for handler_path in paths:
        full_path = join_paths(prefix, handler_path)
        changes = prepare_handler(handler, full_path, scope_type, layers)
        if not changes:
            continue
        if merged and merged != dict(changes):
            from litestar.exceptions import ImproperlyConfiguredException  # noqa: PLC0415 - localized error path

            methods = getattr(handler, "http_methods", None)
            method = ",".join(sorted(cast("Sequence[str]", methods))) if methods else scope_type
            message = f"Conflicting compiled security runtime plan for {method} {full_path}"
            raise ImproperlyConfiguredException(detail=message)
        merged = dict(changes)
    return merged
