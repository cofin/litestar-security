"""Litestar 2.x compatibility helpers imported lazily only on Litestar 2.

This module must never be imported when running against Litestar 3 (``main``).
"""

from collections.abc import Callable, Iterator, Mapping, Sequence
from copy import copy, deepcopy
from dataclasses import fields
from typing import TYPE_CHECKING, Any, cast

from litestar.controller import Controller
from litestar.di import Provide
from litestar.dto._codegen_backend import DTOCodegenBackend
from litestar.handlers.base import BaseRouteHandler
from litestar.middleware._internal.exceptions import ExceptionHandlerMiddleware
from litestar.middleware.csrf import CSRFMiddleware
from litestar.openapi.config import OpenAPIConfig
from litestar.openapi.controller import OpenAPIController
from litestar.router import Router
from litestar.types import Empty

if TYPE_CHECKING:
    from litestar.config.csrf import CSRFConfig
    from litestar.handlers.http_handlers import HTTPRouteHandler
    from litestar.types import ASGIApp

__all__ = (
    "V2DTOBackendBase",
    "apply_route_docs_v2",
    "clone_handler",
    "dto_codegen_backend_cls",
    "handler_ownership_layers",
    "init_dto_subclass",
    "iter_handler_layers",
    "iter_router_entries",
    "make_provider",
    "openapi_controller_modules",
    "prepare_v2_router",
    "register_union_backend",
    "replace_openapi_config",
    "reset_resolved_security",
    "resolve_exception_handlers",
    "resolve_guards",
    "resolve_response_class",
    "resolve_security",
    "resolve_signature_namespace",
    "wrap_csrf_middleware",
    "wrap_exception_handler",
)


class V2DTOBackendBase(DTOCodegenBackend):
    """Litestar 2 ``DTOCodegenBackend`` base preserving caller-chosen transfer struct names."""

    __slots__ = ()

    def _create_transfer_model_name(self, model_name: str) -> str:
        return model_name


def make_provider(
    fn: Any,  # noqa: ANN401 - arbitrary dependency factory callable
    *,
    scope: str = "handler",
    sync_to_thread: bool | None = None,
) -> Provide:
    """Create a Litestar 2 ``Provide`` wrapper matching v3 scope semantics."""
    return Provide(fn, use_cache=(scope != "handler"), sync_to_thread=sync_to_thread)


def iter_handler_layers(route_handler: object) -> Iterator[object]:
    """Yield every Litestar 2 ownership layer reachable from one app route entry."""
    if isinstance(route_handler, Router):
        for route in route_handler.routes:
            candidates = (
                *cast("tuple[BaseRouteHandler, ...]", getattr(route, "route_handlers", ())),
                getattr(route, "route_handler", None),
            )
            for handler in candidates:
                if isinstance(handler, BaseRouteHandler):
                    yield from handler.ownership_layers
    elif isinstance(route_handler, type) and issubclass(route_handler, Controller):
        yield route_handler
        for name in dir(route_handler):
            value = getattr(route_handler, name)
            if isinstance(value, BaseRouteHandler):
                yield value
    elif isinstance(route_handler, BaseRouteHandler):
        yield route_handler


def iter_router_entries(router: Router) -> tuple[object, ...]:
    """Return deduplicated route handlers owned by a Litestar 2 router."""
    handlers: dict[int, object] = {}
    for route in router.routes:
        for handler in cast("tuple[object, ...]", getattr(route, "route_handlers", ())):
            handlers[id(handler)] = handler
    return tuple(handlers.values())


def clone_handler(handler: Any, **changes: Any) -> Any:  # noqa: ANN401 - returns updated Litestar 2 route handler
    """Apply attribute changes onto a Litestar 2 route handler copy."""
    cloned = copy(handler)
    existing_opt = getattr(cloned, "opt", None)
    if "opt" not in changes and isinstance(existing_opt, dict):
        cloned.opt = dict(cast("dict[str, Any]", existing_opt))
    for name, value in changes.items():
        setattr(cloned, name, value)
    if "security" in changes:
        reset_resolved_security(cloned)
    return cloned


def resolve_response_class(handler: "HTTPRouteHandler") -> type[object]:
    """Resolve the handler response class via Litestar 2's layer lookup."""
    return cast(
        "type[object]",
        handler.resolve_response_class(),  # pyright: ignore[reportUnknownMemberType] - unparameterized Response type
    )


def resolve_guards(handler: BaseRouteHandler) -> tuple[object, ...]:
    """Resolve inherited guards from Litestar 2 ownership layers preserving raw types."""
    if hasattr(handler, "ownership_layers"):
        return tuple(
            guard
            for layer in handler.ownership_layers
            for guard in cast("Sequence[object]", getattr(layer, "guards", None) or ())
        )
    return tuple(cast("Sequence[object]", cast("Any", handler).resolve_guards()))


def resolve_exception_handlers(handler: BaseRouteHandler) -> dict[Any, Any]:
    """Resolve the merged exception handler map via Litestar 2's layer lookup."""
    return dict(cast("dict[Any, Any]", cast("Any", handler).resolve_exception_handlers()))


def resolve_signature_namespace(handler: BaseRouteHandler) -> dict[str, Any]:
    """Resolve the signature namespace via Litestar 2's layer lookup."""
    return dict(handler.resolve_signature_namespace())


def resolve_security(handler: "HTTPRouteHandler") -> Sequence[Any]:
    """Resolve OpenAPI security requirements via Litestar 2's layer lookup."""
    return tuple(cast("Sequence[Any]", handler.resolve_security() or ()))


def reset_resolved_security(handler: "HTTPRouteHandler") -> None:
    """Clear Litestar 2's memoized ``_resolved_security`` after updating ``handler.security``."""
    handler._resolved_security = Empty  # noqa: SLF001 # pyright: ignore[reportPrivateUsage] - Litestar 2 exposes no invalidation API


def openapi_controller_modules() -> tuple[str, ...]:
    """Return the Litestar 2 deprecated ``OpenAPIController`` module name."""
    return (OpenAPIController.__module__,)


def wrap_csrf_middleware(app: "ASGIApp", config: "CSRFConfig") -> "ASGIApp":
    """Wrap an ASGI app in Litestar 2's ``CSRFMiddleware``."""
    return CSRFMiddleware(app=app, config=config)


def wrap_exception_handler(app: "ASGIApp") -> "ASGIApp":
    """Wrap an ASGI app in Litestar 2's ``ExceptionHandlerMiddleware``."""
    return ExceptionHandlerMiddleware(app=app, debug=None)


def replace_openapi_config(config: OpenAPIConfig, **changes: object) -> OpenAPIConfig:
    """Copy a Litestar 2 ``OpenAPIConfig`` without re-emitting deprecated default warnings."""
    kwargs: dict[str, Any] = {item.name: getattr(config, item.name) for item in fields(config) if item.init}
    if kwargs.get("openapi_controller") is None and kwargs.get("render_plugins"):
        kwargs.pop("root_schema_site", None)
        kwargs.pop("enabled_endpoints", None)
    kwargs.update(changes)
    return OpenAPIConfig(**kwargs)


def dto_codegen_backend_cls() -> type[Any]:
    """Return Litestar 2's ``DTOCodegenBackend`` subclass."""
    return V2DTOBackendBase


def init_dto_subclass(cls: type[Any]) -> None:
    """Give each narrowed Litestar 2 DTO subclass its own ``_dto_backends`` registry."""
    cls._dto_backends = {}


def register_union_backend(dto_cls: type[Any], handler_id: str, build: Callable[[], Any]) -> Any:  # noqa: ANN401 - matches AbstractDTO.create_for_field_definition return contract
    """Register one return-only union backend on a Litestar 2 DTO class."""
    backends = cast("dict[str, dict[str, Any]]", dto_cls._dto_backends).setdefault(handler_id, {})  # noqa: SLF001 - Litestar 2 backend registry
    if "return_backend" not in backends:
        backends["return_backend"] = build()
    return None


def handler_ownership_layers(handler: BaseRouteHandler) -> tuple[object, ...]:
    """Return Litestar 2's ownership layers for one registered handler."""
    return tuple(handler.ownership_layers)


def apply_route_docs_v2(
    router: Router,
    *,
    renames: Mapping[str, str],
    rename_tags: Callable[[Sequence[str] | None, Mapping[str, str]], tuple[str, ...] | None],
    transform_operation_id: Callable[[str | None], str | None],
    transform_route_name: Callable[[str | None], str | None],
) -> Router:
    """Apply tag renames and handler ID/name transforms to a freshly built Litestar 2 router."""
    handlers: dict[int, HTTPRouteHandler] = {
        id(handler): handler
        for route in router.routes
        for handler in cast("tuple[HTTPRouteHandler, ...]", getattr(route, "route_handlers", ()))
    }
    retagged: set[int] = set()
    for handler in handlers.values():
        layer: Any = handler
        while layer is not router:
            if id(layer) not in retagged:
                retagged.add(id(layer))
                layer.tags = rename_tags(layer.tags, renames)
            layer = layer.owner
        if id(router) not in retagged:
            retagged.add(id(router))
            router.tags = list(rename_tags(router.tags, renames) or ())
        handler.operation_id = transform_operation_id(cast("str | None", handler.operation_id))
        handler.name = transform_route_name(handler.name)
    return router


def _iter_v2_route_handlers(route: object) -> Iterator[tuple[int | None, BaseRouteHandler]]:
    route_handlers = cast("tuple[BaseRouteHandler, ...] | None", getattr(route, "route_handlers", None))
    if route_handlers is not None:
        yield from enumerate(route_handlers)
        return
    single = cast("BaseRouteHandler | None", getattr(route, "route_handler", None))
    if single is not None:
        yield None, single


def prepare_v2_router(
    router: Router,
    *,
    prefix: str,
    ancestor_layers: tuple[object, ...],
    join_paths: Callable[[str, str], str],
    prepare_handler: Callable[[BaseRouteHandler, str, str, tuple[object, ...]], Mapping[str, Any]],
) -> Router:
    """Prepare handlers inside a Litestar 2 router without mutating the caller's router."""
    pending: list[tuple[int, int | None, Mapping[str, Any]]] = []
    for route_index, route in enumerate(router.routes):
        full_path = join_paths(prefix, route.path)
        scope_type = route.scope_type.value
        for handler_index, handler in _iter_v2_route_handlers(route):
            layers = (*ancestor_layers, *handler.ownership_layers)
            changes = prepare_handler(handler, full_path, scope_type, layers)
            if changes:
                pending.append((route_index, handler_index, changes))
    if not pending:
        return router
    copied = deepcopy(router)
    for route_index, handler_index, changes in pending:
        route = cast("Any", copied.routes[route_index])
        target = route.route_handlers[handler_index] if handler_index is not None else route.route_handler
        for name, value in changes.items():
            setattr(target, name, value)
        if "security" in changes:
            reset_resolved_security(cast("HTTPRouteHandler", target))
    return copied
