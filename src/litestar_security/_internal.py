"""Runtime primitives shared across the package with no first-party dependency."""

from base64 import urlsafe_b64encode
from typing import TYPE_CHECKING, NoReturn, TypeVar, cast

from litestar_security._typing import Self
from litestar_security._validation import (
    aware_utc,
    exact_bool,
    exact_bytes,
    exact_int,
    exact_str,
    exact_type,
    is_aware_datetime,
    normalize_name,
    raise_config,
    strict_text,
    strict_trimmed_text,
)

__all__ = (
    "CSRF_INTERNAL_EXCLUDE_KEY",
    "GENERATED_ROUTE_OPT_KEY",
    "RUNTIME_PLAN_OPT_KEY",
    "SAFE_HTTP_METHODS",
    "FrozenDict",
    "aware_utc",
    "encode_base64url",
    "exact_bool",
    "exact_bytes",
    "exact_int",
    "exact_str",
    "exact_type",
    "is_aware_datetime",
    "normalize_name",
    "raise_config",
    "resolve_handler_plan",
    "scope_state",
    "strict_text",
    "strict_trimmed_text",
)

_KT = TypeVar("_KT")
_VT = TypeVar("_VT")

RUNTIME_PLAN_OPT_KEY = "litestar_security_plan"
CSRF_INTERNAL_EXCLUDE_KEY = "litestar_security_internal_csrf_exclude"
SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "QUERY"})

GENERATED_ROUTE_OPT_KEY = "litestar_security_generated_route"
"""Marks a route this plugin generated, so checks about generated routes skip the application's own."""


class FrozenDict(dict[_KT, _VT]):
    """Read-only ``dict`` that every JSON encoder serializes as a plain object.

    Exposed mappings use this instead of ``MappingProxyType``, which ``json``,
    ``msgspec``, and Litestar's serializers reject, so an application can
    persist or return a library value as-is.

    Every mutating method, attribute assignment, and re-initialization via
    ``__init__`` raises ``TypeError``. Because this remains a ``dict`` subclass
    for serializer compatibility, calling base-class functions directly
    (``dict.__setitem__(mapping, key, value)``) still mutates the storage.
    """

    __slots__ = ("_initialized",)

    if not TYPE_CHECKING:

        def __init__(self, *args: object, **kwargs: object) -> None:
            try:
                object.__getattribute__(self, "_initialized")
            except AttributeError:
                dict.__init__(self, *args, **kwargs)
                object.__setattr__(self, "_initialized", True)
                return
            self._immutable()

    def _immutable(self: object, *_: object, **__: object) -> NoReturn:
        msg = "This mapping is immutable"
        raise TypeError(msg)

    __setitem__ = __delitem__ = __ior__ = __setattr__ = __delattr__ = _immutable
    clear = pop = popitem = setdefault = update = _immutable

    def __reduce__(self) -> tuple[type[Self], tuple[dict[_KT, _VT]]]:
        return (type(self), (dict(self),))


def scope_state(scope: object) -> dict[str, object]:
    """Return the mutable ``scope["state"]`` dictionary without touching top-level keys."""
    scope_data = cast("dict[str, object]", scope)
    return cast("dict[str, object]", scope_data.setdefault("state", {}))


def resolve_handler_plan(app: object, handler: object) -> object | None:
    """Resolve one handler's compiled runtime plan from ``SecurityPlugin`` or ``handler.opt``."""
    plugins = getattr(app, "plugins", None)
    if plugins is not None and hasattr(plugins, "get"):
        try:
            plugin = plugins.get("SecurityPlugin")
        except KeyError:
            plugin = None
        plan_lookup = getattr(plugin, "plan_for", None)
        if callable(plan_lookup):
            resolved = cast("object | None", plan_lookup(handler))
            if resolved is not None:
                return resolved
    opt = getattr(handler, "opt", None)
    return cast("dict[str, object]", opt).get(RUNTIME_PLAN_OPT_KEY) if isinstance(opt, dict) else None


def encode_base64url(value: bytes) -> str:
    """Encode raw bytes using unpadded URL-safe base64."""
    return urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
