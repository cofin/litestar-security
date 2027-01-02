"""Typing helpers and dependency-availability aliases.

This module is the supported import surface for the typing utilities. The
implementation lives in :mod:`litestar_security._typing`.

The ``*_INSTALLED`` flags resolve when they are read rather than when they are
built, so importing this module never imports the dependency it describes::

    from litestar_security.typing import WEBAUTHN_INSTALLED, require_dependency

    if WEBAUTHN_INSTALLED:
        ...

    webauthn = require_dependency("webauthn")
"""

from litestar_security._typing import (
    ARGON2_INSTALLED,
    HTTPX2_INSTALLED,
    HTTPX_INSTALLED,
    PYOTP_INSTALLED,
    WEBAUTHN_INSTALLED,
    MissingDependencyError,
    Never,
    OptionalDependencyFlag,
    Self,
    dependency_flag,
    ensure_argon2,
    ensure_pyotp,
    ensure_webauthn,
    import_optional,
    import_optional_attr,
    module_available,
    require_dependency,
    reset_dependency_cache,
    resolve_optional_attr,
)

__all__ = (
    "ARGON2_INSTALLED",
    "HTTPX2_INSTALLED",
    "HTTPX_INSTALLED",
    "PYOTP_INSTALLED",
    "WEBAUTHN_INSTALLED",
    "MissingDependencyError",
    "Never",
    "OptionalDependencyFlag",
    "Self",
    "dependency_flag",
    "ensure_argon2",
    "ensure_pyotp",
    "ensure_webauthn",
    "import_optional",
    "import_optional_attr",
    "module_available",
    "require_dependency",
    "reset_dependency_cache",
    "resolve_optional_attr",
)
