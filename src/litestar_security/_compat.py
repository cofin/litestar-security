"""Feature-detected compatibility helpers for Litestar 2.25+ and Litestar 3.

All private Litestar imports and version-branching helpers live here. Larger
Litestar 2 helpers live in :mod:`litestar_security._v2`, which is imported
lazily only when Litestar 2 features are detected so Litestar 3 never loads it.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from importlib import import_module
from inspect import getmro
from typing import TYPE_CHECKING, Any, cast

from litestar import di as litestar_di
from litestar.controller import Controller
from litestar.exceptions import HTTPException
from litestar.handlers.base import BaseRouteHandler
from litestar.openapi.plugins import OpenAPIRenderPlugin
from litestar.params import BodyKwarg
from litestar.router import Router
from litestar.routes import HTTPRoute
from litestar.status_codes import HTTP_500_INTERNAL_SERVER_ERROR

if TYPE_CHECKING:
    from litestar.config.app import AppConfig
    from litestar.config.csrf import CSRFConfig
    from litestar.handlers.http_handlers import HTTPRouteHandler
    from litestar.openapi.config import OpenAPIConfig
    from litestar.types import ASGIApp
    from litestar.typing import FieldDefinition

__all__ = (
    "HAS_DTO_CODEGEN_BACKEND",
    "HAS_MIDDLEWARE_CONSTRAINTS",
    "HAS_OWNERSHIP_LAYERS",
    "HAS_PROVIDER",
    "HAS_TYPE_DEPENDENCY",
    "app_dependency_scope",
    "build_annotation_for_backend",
    "build_middleware_constraints",
    "clone_handler",
    "dto_backend_base",
    "dto_backend_cls",
    "get_cli_console",
    "is_body_field",
    "iter_dependency_entries",
    "iter_handler_layers",
    "iter_http_handlers",
    "iter_router_entries",
    "make_provider",
    "openapi_handler_modules",
    "options_handler_creator",
    "replace_openapi_config",
    "resolve_exception_handler",
    "resolve_exception_handlers",
    "resolve_guards",
    "resolve_response_class",
    "resolve_security",
    "resolve_signature_namespace",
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


def _v2_module() -> Any:  # noqa: ANN401 - lazy Litestar 2 compatibility module
    return import_module("litestar_security._v2")


def make_provider(
    fn: Any,  # noqa: ANN401 - arbitrary dependency factory callable
    *,
    key: Any = None,  # noqa: ANN401 - dependency name or type key
    scope: str = "handler",
    sync_to_thread: bool = False,
) -> Any:  # noqa: ANN401 - returns Provider on v3 or Provide on v2
    """Create a Litestar 3 ``Provider`` or Litestar 2 ``Provide`` wrapper."""
    if HAS_PROVIDER:
        provider_cls = cast("Any", litestar_di).Provider
        return provider_cls(fn, key=key, scope=scope, sync_to_thread=sync_to_thread)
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


def resolve_signature_namespace(handler: BaseRouteHandler) -> dict[str, Any]:
    """Return the handler's signature namespace without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("dict[str, Any]", _v2_module().resolve_signature_namespace(handler))
    return dict(cast("Mapping[str, Any]", getattr(handler, "signature_namespace", None) or {}))


def resolve_security(handler: "HTTPRouteHandler") -> Sequence[Any]:
    """Return the handler's OpenAPI security requirements without v3 deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return cast("Sequence[Any]", _v2_module().resolve_security(handler))
    return tuple(cast("Sequence[Any]", getattr(handler, "security", None) or ()))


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


def get_cli_console() -> Any:  # noqa: ANN401 - rich Console when CLI extras are installed
    """Return Litestar's CLI console, trying the public export before the internal fallback."""
    return _import_attr(("litestar.cli", "litestar.cli._utils"), "console")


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
