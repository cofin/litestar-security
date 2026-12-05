"""Runtime primitives shared across the package with no first-party dependency."""

from typing import NoReturn, TypeVar

from typing_extensions import Self

__all__ = ("GENERATED_ROUTE_OPT_KEY", "RUNTIME_PLAN_OPT_KEY", "FrozenDict")

_KT = TypeVar("_KT")
_VT = TypeVar("_VT")

RUNTIME_PLAN_OPT_KEY = "litestar_security_plan"

GENERATED_ROUTE_OPT_KEY = "litestar_security_generated_route"
"""Marks a route this plugin generated, so checks about generated routes skip the application's own."""


class FrozenDict(dict[_KT, _VT]):
    """Read-only ``dict`` that every JSON encoder serializes as a plain object.

    Exposed mappings use this instead of ``MappingProxyType``, which ``json``,
    ``msgspec``, and Litestar's serializers reject, so an application can
    persist or return a library value as-is.

    The mutating methods raise ``TypeError`` to catch accidental changes. It is
    still a ``dict``, so a caller that deliberately goes through the base class
    (``dict.__setitem__(mapping, key, value)``) can change it.
    """

    __slots__ = ()

    def _immutable(self: object, *_: object, **__: object) -> NoReturn:
        msg = "This mapping is immutable"
        raise TypeError(msg)

    __setitem__ = __delitem__ = __ior__ = _immutable
    clear = pop = popitem = setdefault = update = _immutable

    def __reduce__(self) -> tuple[type[Self], tuple[dict[_KT, _VT]]]:
        return (type(self), (dict(self),))
