"""Litestar 2.x compatibility helpers imported lazily only on Litestar 2.

This module must never be imported when running against Litestar 3 (``main``).
"""

from collections.abc import Iterator, Sequence
from copy import copy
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
    "clone_handler",
    "dto_codegen_backend_cls",
    "iter_handler_layers",
    "iter_router_entries",
    "make_provider",
    "openapi_controller_modules",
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


def make_provider(
    fn: Any,  # noqa: ANN401 - arbitrary dependency factory callable
    *,
    scope: str = "handler",
    sync_to_thread: bool = False,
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
    """Return Litestar 2's ``DTOCodegenBackend`` base class."""
    return DTOCodegenBackend
