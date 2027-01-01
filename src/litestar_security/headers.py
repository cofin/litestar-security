"""Opt-in browser response security headers for Litestar applications."""

import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from secrets import token_urlsafe
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from litestar.connection import ASGIConnection
from litestar.datastructures import ResponseHeader
from litestar.di import NamedDependency
from litestar.exceptions import ImproperlyConfiguredException
from litestar.types import Message, Scope

from litestar_security._compat import HAS_PROVIDER, iter_dependency_entries, make_provider
from litestar_security._internal import FrozenDict, scope_state

if TYPE_CHECKING:
    from litestar.config.app import AppConfig

__all__ = ("CSPMode", "ContentSecurityPolicy", "SecurityHeadersConfig", "csp_nonce")

_DIRECTIVE_TOKEN = re.compile(r"^[a-z][a-z0-9-]*$")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_NONCE_SCOPE_KEY = "litestar_security.csp_nonce"
_ASCII_CONTROL_LIMIT = 32
_ASCII_DELETE = 127

csp_nonce: TypeAlias = NamedDependency[str]  # noqa: PYI042 - stable dependency name intentionally matches its DI key
CSPHook: TypeAlias = Callable[[Message, Scope], Awaitable[None]]


class CSPMode(str, Enum):
    """Select the browser CSP response-header mode."""

    ENFORCE = "enforce"
    REPORT_ONLY = "report-only"


@dataclass(frozen=True, slots=True)
class ContentSecurityPolicy:
    """Define one explicit Content Security Policy.

    Args:
        mode: Whether the policy enforces or only reports violations.
        directives: Explicit directive names and their ordered source values.
        nonce_directives: Directives that receive the response-local nonce.

    Raises:
        ImproperlyConfiguredException: If a directive or source is unsafe, or
            a nonce directive is absent from ``directives``.
    """

    directives: Mapping[str, Sequence[str]]
    mode: CSPMode = CSPMode.ENFORCE
    nonce_directives: Sequence[str] = ()

    def __post_init__(self) -> None:
        """Validate and freeze the policy."""
        mode = cast("object", self.mode)
        if not isinstance(mode, CSPMode):
            message = "CSP mode must be a CSPMode"
            raise ImproperlyConfiguredException(detail=message)
        normalized: dict[str, tuple[str, ...]] = {}
        for name, sources in self.directives.items():
            self._validate_directive(name)
            values: list[str] = []
            for source in sources:
                self._validate_source(source)
                if source not in values:
                    values.append(source)
            normalized[name] = tuple(values)
        nonce_directives = tuple(dict.fromkeys(self.nonce_directives))
        for name in nonce_directives:
            self._validate_directive(name)
            if name not in normalized:
                message = f"CSP nonce directive {name!r} must also be configured"
                raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "directives", FrozenDict(sorted(normalized.items())))
        object.__setattr__(self, "nonce_directives", nonce_directives)

    @property
    def header_name(self) -> str:
        """Return the standard header name for this policy.

        Returns:
            The enforcing or report-only CSP header name.
        """
        if self.mode is CSPMode.REPORT_ONLY:
            return "Content-Security-Policy-Report-Only"
        return "Content-Security-Policy"

    def serialize(self, *, nonce: str | None = None) -> str:
        """Serialize the policy deterministically.

        Args:
            nonce: Response-local nonce to append to configured directives.

        Returns:
            A CSP header value.

        Raises:
            ImproperlyConfiguredException: If nonce directives exist but no
                response nonce was supplied.
        """
        if self.nonce_directives and nonce is None:
            message = "Nonce-enabled CSP serialization requires a response nonce"
            raise ImproperlyConfiguredException(detail=message)
        serialized: list[str] = []
        for name, sources in self.directives.items():
            values = list(sources)
            if name in self.nonce_directives:
                values.append(f"'nonce-{nonce}'")
            serialized.append(" ".join((name, *values)))
        return "; ".join(serialized)

    @staticmethod
    def _validate_directive(name: object) -> None:
        if not isinstance(name, str) or _DIRECTIVE_TOKEN.fullmatch(name) is None:
            message = f"Invalid CSP directive name {name!r}"
            raise ImproperlyConfiguredException(detail=message)

    @staticmethod
    def _validate_source(source: object) -> None:
        if (
            not isinstance(source, str)
            or not source
            or ";" in source
            or any(
                character.isspace() or ord(character) < _ASCII_CONTROL_LIMIT or ord(character) == _ASCII_DELETE
                for character in source
            )
        ):
            message = f"Invalid CSP source value {source!r}"
            raise ImproperlyConfiguredException(detail=message)


@dataclass(frozen=True, slots=True)
class SecurityHeadersConfig:
    """Configure native static response headers and optional CSP.

    Args:
        static: Application-owned static security header values.
        csp: Optional explicit Content Security Policy.

    Raises:
        ImproperlyConfiguredException: If names or values are unsafe, or a
            configured CSP header conflicts with ``csp``.
    """

    static: Mapping[str, str] = field(default_factory=lambda: cast("Mapping[str, str]", {}))
    csp: ContentSecurityPolicy | None = None

    @classmethod
    def hardened(cls) -> "SecurityHeadersConfig":
        """Create the recommended opt-in static browser-security baseline.

        Returns:
            A configuration with HSTS, frame, content-type, and referrer
            protections. Callers may supply more restrictive per-route headers.
        """
        return cls(
            static={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            }
        )

    def __post_init__(self) -> None:
        """Validate and freeze header configuration."""
        normalized: dict[str, str] = {}
        seen: dict[str, str] = {}
        for name, value in self.static.items():
            self._validate_header(name, value)
            lower_name = name.lower()
            existing_name = seen.get(lower_name)
            if existing_name is not None and normalized[existing_name] != value:
                message = f"Conflicting static response header {name!r}"
                raise ImproperlyConfiguredException(detail=message)
            if existing_name is None:
                seen[lower_name] = name
                normalized[name] = value
        if self.csp is not None:
            csp_name = self.csp.header_name.lower()
            existing_name = seen.get(csp_name)
            if existing_name is not None:
                if self.csp.nonce_directives or normalized[existing_name] != self.csp.serialize():
                    message = f"Static response header conflicts with configured {self.csp.header_name}"
                    raise ImproperlyConfiguredException(detail=message)
                normalized.pop(existing_name)
        object.__setattr__(self, "static", FrozenDict(normalized))

    @staticmethod
    def _validate_header(name: object, value: object) -> None:
        if not isinstance(name, str) or _HEADER_TOKEN.fullmatch(name) is None:
            message = f"Invalid response header name {name!r}"
            raise ImproperlyConfiguredException(detail=message)
        if not isinstance(value, str) or any(
            ord(character) < _ASCII_CONTROL_LIMIT or ord(character) == _ASCII_DELETE for character in value
        ):
            message = f"Invalid response header value for {name!r}"
            raise ImproperlyConfiguredException(detail=message)


def configure_security_headers(
    app_config: "AppConfig", config: SecurityHeadersConfig, hooks: tuple[CSPHook, ...] = ()
) -> tuple[CSPHook, ...]:
    """Install validated headers through native Litestar configuration.

    Args:
        app_config: Application configuration being initialized.
        config: Validated security-header configuration.
        hooks: Previously created hooks when initialization is repeated.

    Returns:
        The managed backfill and nonce hooks.

    Raises:
        ImproperlyConfiguredException: If application-owned headers or
            dependencies collide with this integration.
    """
    static = dict(config.static)
    csp = config.csp
    if csp is not None and not csp.nonce_directives:
        static[csp.header_name] = csp.serialize()
    _merge_native_headers(app_config, static)
    managed: list[CSPHook] = []
    if static:
        static_hook = next((hook for hook in hooks if hook.__name__ == "add_static_headers"), None)
        managed.append(static_hook if static_hook is not None else _create_static_headers_hook(static))
    if csp is None or not csp.nonce_directives:
        managed_hooks = tuple(managed)
        _append_managed_hooks(app_config, managed_hooks)
        return managed_hooks
    existing_dependency = next(
        (provider for key, provider in iter_dependency_entries(app_config.dependencies) if key == "csp_nonce"), None
    )
    if existing_dependency is not None and not hooks:
        message = "Application config already owns the reserved 'csp_nonce' dependency"
        raise ImproperlyConfiguredException(detail=message)
    if existing_dependency is None:
        nonce_provider = _connection_nonce if HAS_PROVIDER else _scope_nonce
        app_config.dependencies["csp_nonce"] = make_provider(
            nonce_provider, key="csp_nonce", scope="handler", sync_to_thread=False
        )
    app_config.signature_namespace.setdefault("csp_nonce", csp_nonce)
    nonce_hook = next((hook for hook in hooks if hook.__name__ == "add_csp_header"), None)
    managed.append(nonce_hook if nonce_hook is not None else _create_csp_hook(csp))
    managed_hooks = tuple(managed)
    _append_managed_hooks(app_config, managed_hooks)
    return managed_hooks


def _append_managed_hooks(app_config: "AppConfig", hooks: tuple[CSPHook, ...]) -> None:
    for hook in hooks:
        if hook not in app_config.before_send:
            app_config.before_send.append(hook)


def _create_static_headers_hook(static: Mapping[str, str]) -> CSPHook:
    """Build an add-if-absent static-header backfill hook for every response."""
    encoded = tuple(
        (name.lower().encode("latin-1"), name.encode("latin-1"), value.encode("latin-1"))
        for name, value in static.items()
    )

    async def add_static_headers(message: Message, scope: Scope) -> None:
        del scope
        if message["type"] != "http.response.start":
            return
        existing = cast("Sequence[tuple[bytes, bytes]]", message.get("headers", ()))
        present = {name.lower() for name, _ in existing}
        additions = [(name, value) for lower, name, value in encoded if lower not in present]
        if additions:
            message["headers"] = [*existing, *additions]

    return add_static_headers


def _scope_nonce(scope: Scope) -> str:
    state = scope_state(scope)
    nonce = state.get(_NONCE_SCOPE_KEY)
    if nonce is None:
        nonce = token_urlsafe(16)
        state[_NONCE_SCOPE_KEY] = nonce
    return cast("str", nonce)


def _connection_nonce(connection: ASGIConnection[Any, Any, Any, Any]) -> str:
    return _scope_nonce(connection.scope)


def _create_csp_hook(policy: ContentSecurityPolicy) -> CSPHook:
    async def add_csp_header(message: Message, scope: Scope) -> None:
        if message["type"] != "http.response.start":
            return
        value = policy.serialize(nonce=_scope_nonce(scope)).encode("latin-1")
        expected_name = policy.header_name.lower().encode("ascii")
        existing = cast("Sequence[tuple[bytes, bytes]]", message.get("headers", ()))
        updated: list[tuple[bytes, bytes]] = []
        replaced = False
        for name, header_value in existing:
            if name.lower() == expected_name:
                if not replaced:
                    updated.append((expected_name, value))
                    replaced = True
            else:
                updated.append((name, header_value))
        if not replaced:
            updated.append((expected_name, value))
        message["headers"] = updated

    return add_csp_header


def _merge_native_headers(app_config: "AppConfig", configured: Mapping[str, str]) -> None:
    current = app_config.response_headers
    headers = (
        [ResponseHeader(name=name, value=value) for name, value in current.items()]
        if isinstance(current, Mapping)
        else list(current)
    )
    by_name = {header.name.lower(): header for header in headers}
    for name, value in configured.items():
        existing = by_name.get(name.lower())
        if existing is not None:
            if existing.value != value:
                message = f"Application response header conflicts with configured {name}"
                raise ImproperlyConfiguredException(detail=message)
            continue
        header = ResponseHeader(name=name, value=value)
        headers.append(header)
        by_name[name.lower()] = header
    app_config.response_headers = headers
