"""Shared authentication test stubs and Litestar 2/3 test helpers."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, cast

from litestar import Controller, Router
from litestar.handlers import BaseRouteHandler, HTTPRouteHandler
from litestar.middleware import ASGIMiddleware, DefineMiddleware
from litestar.middleware.session.base import BaseSessionBackend, SessionMiddleware
from litestar.routes import HTTPRoute

from litestar_security._compat import HAS_OWNERSHIP_LAYERS, iter_http_handlers, layer_attr, make_provider
from litestar_security.authentication import (
    Authenticated,
    AuthenticationEvidence,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
)
from litestar_security.context import Principal

__all__ = (
    "HeaderAuthenticator",
    "HeaderResolver",
    "HeaderSlot",
    "build_provider",
    "generate_csrf_token",
    "http_handler",
    "iter_router_handlers",
    "receive_ws_json",
    "resolved_data_dto",
    "resolved_return_dto",
    "session_middleware",
    "unwrap_exception",
    "websocket_session",
)

_DEFAULT_AUTH_TIME = datetime(2026, 8, 4, tzinfo=timezone.utc)


class HeaderSlot:
    """Minimal header-based credential slot for integration tests."""

    def __init__(
        self,
        name: str = "slot-api-key",
        *,
        header: str | None = None,
        expected: str | None = None,
        require_non_empty: bool = False,
    ) -> None:
        self.name = name
        self._header = header or f"x-auth-{name.removeprefix('slot-')}"
        self._expected = expected
        self._require_non_empty = require_non_empty

    def extract(self, connection: Any) -> object:
        value = cast("str | None", connection.headers.get(self._header))
        if value is None or (self._require_non_empty and not value):
            return NoCredentials()
        if self._expected is not None and value != self._expected:
            return InvalidCredentials()
        return PresentedCredential("user")


class HeaderAuthenticator:
    """Minimal authenticator paired with :class:`HeaderSlot`."""

    participates_by_default = True

    def __init__(self, name: str = "api-key", slot: str = "slot-api-key") -> None:
        self.name = name
        self.slot = slot

    async def authenticate(self, credential: object, _connection: object) -> Authenticated[str]:
        return Authenticated(
            claims=cast("str", credential),
            evidence=AuthenticationEvidence(mechanism=self.name, slot=self.slot, authenticated_at=_DEFAULT_AUTH_TIME),
        )


class HeaderResolver:
    """Minimal principal resolver for header-based test authenticators."""

    async def resolve(self, claims: str) -> Principal[object]:
        return Principal(id=claims)


def generate_csrf_token(secret: str) -> str:
    """Generate a signed Litestar CSRF token on both Litestar 2 and 3."""
    try:
        from litestar.middleware.csrf import generate_csrf_token as _generate  # noqa: PLC0415
    except ImportError:  # pragma: no cover - Litestar 3 path
        from litestar.middleware._internal.csrf import generate_csrf_token as _generate  # noqa: PLC0415
    return _generate(secret)


def build_provider(
    dependency: Callable[..., Any],
    *,
    key: str | type[Any] | None = None,
    scope: str | None = None,
    sync_to_thread: bool | None = None,
    use_cache: bool = False,
) -> Any:
    """Build a version-appropriate Litestar DI provider without deprecation warnings."""
    resolved_scope = scope if scope is not None else ("app" if use_cache else "handler")
    return make_provider(dependency, key=key, scope=resolved_scope, sync_to_thread=sync_to_thread)


def http_handler(route: HTTPRoute, method: str) -> HTTPRouteHandler:
    """Return the ``HTTPRouteHandler`` registered on ``route`` for ``method``."""
    for registered_method, handler in iter_http_handlers(route):
        if registered_method == method:
            return handler
    msg = f"No {method} handler registered on {route.path!r}"
    raise KeyError(msg)


def session_middleware(backend: BaseSessionBackend[Any]) -> ASGIMiddleware | DefineMiddleware:
    """Wrap ``backend`` in ``SessionMiddleware`` on both Litestar 2 and 3."""
    if issubclass(SessionMiddleware, ASGIMiddleware):
        return cast("Any", SessionMiddleware)(backend=backend)
    return DefineMiddleware(SessionMiddleware, backend=backend)


def resolved_data_dto(handler: Any) -> Any:
    """Return a mounted handler's resolved data DTO without deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return handler.resolve_data_dto()
    return handler.data_dto


def resolved_return_dto(handler: Any) -> Any:
    """Return a mounted handler's resolved return DTO without deprecation warnings."""
    if HAS_OWNERSHIP_LAYERS:
        return handler.resolve_return_dto()
    return handler.return_dto


def unwrap_exception(exc: BaseException) -> BaseException:
    """Unwrap nested single-item exception groups down to the leaf exception."""
    leaf = exc
    while hasattr(leaf, "exceptions"):
        leaf = cast("Any", leaf).exceptions[0]
    return leaf


@asynccontextmanager
async def websocket_session(client: Any, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
    """Open an ``AsyncTestClient`` websocket session across Litestar 2 and 3."""
    session = await client.websocket_connect(*args, **kwargs)
    if hasattr(session, "__aenter__"):
        async with session as socket:
            yield socket
    else:
        with session as socket:
            yield socket


async def receive_ws_json(socket: Any) -> Any:
    """Receive one JSON payload from a sync or async websocket test session."""
    if hasattr(socket, "__aenter__"):
        return await socket.receive_json()
    return socket.receive_json()


def iter_router_handlers(router: Router) -> list[tuple[str, BaseRouteHandler]]:
    """Collect ``(full_path, handler)`` pairs from an unmounted ``Router`` on Litestar 2 and 3."""
    routes = getattr(router, "routes", None)
    if routes is not None:
        return [
            (route.path, handler)
            for route in routes
            for handler in cast("tuple[BaseRouteHandler, ...]", getattr(route, "route_handlers", ()))
            if getattr(handler, "handler_name", None) != "options_handler"
            and getattr(handler, "http_methods", None) != {"OPTIONS"}
        ]
    results: list[tuple[str, BaseRouteHandler]] = []
    _collect_handlers(router, "", results)
    return results


def _join_path(prefix: str, suffix: str) -> str:
    joined = f"{prefix.rstrip('/')}/{suffix.lstrip('/')}"
    return "/" if joined == "/" else joined.rstrip("/") or "/"


def _controller_handlers(controller: type[Controller]) -> tuple[BaseRouteHandler, ...]:
    seen = {
        attr_name: value
        for base in reversed(controller.__mro__)
        if base is not object
        for attr_name, value in vars(base).items()
        if isinstance(value, BaseRouteHandler)
    }
    return tuple(seen.values())


def _collect_handlers(node: object, prefix: str, results: list[tuple[str, BaseRouteHandler]]) -> None:
    if isinstance(node, Router):
        nested_prefix = _join_path(prefix, node.path)
        for child in cast("tuple[object, ...]", getattr(node, "route_handlers", ())):
            _collect_handlers(child, nested_prefix, results)
    elif isinstance(node, type) and issubclass(node, Controller):
        controller_prefix = _join_path(prefix, cast("str", layer_attr(node, "path", "")))
        for handler in _controller_handlers(node):
            _collect_handlers(handler, controller_prefix, results)
    elif isinstance(node, BaseRouteHandler):
        results.extend((_join_path(prefix, path), node) for path in node.paths)
