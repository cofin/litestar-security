"""Bind Litestar's native CSRF validator inside the authentication middleware."""

from dataclasses import replace
from typing import TYPE_CHECKING

from litestar.middleware.csrf import CSRFMiddleware

if TYPE_CHECKING:
    from litestar.config.csrf import CSRFConfig
    from litestar.types import ASGIApp

__all__ = ("CSRF_INTERNAL_EXCLUDE_KEY", "SAFE_HTTP_METHODS", "bind_native_csrf")


CSRF_INTERNAL_EXCLUDE_KEY = "litestar_security_internal_csrf_exclude"
SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def bind_native_csrf(app: "ASGIApp", config: "CSRFConfig") -> "ASGIApp":
    """Bind the native validator for routes whose enforcement moves inside security."""
    return CSRFMiddleware(app=app, config=replace(config, exclude_from_csrf_key=CSRF_INTERNAL_EXCLUDE_KEY))
