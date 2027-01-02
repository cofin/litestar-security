"""Opt-in browser response security headers for Litestar applications."""

import re
from collections.abc import Awaitable, Callable, Mapping, MutableMapping, MutableSequence, Sequence
from dataclasses import dataclass, field
from enum import Enum
from secrets import token_urlsafe
from typing import TYPE_CHECKING, Any, Literal, TypeAlias, cast

from litestar.connection import ASGIConnection
from litestar.datastructures import ResponseHeader
from litestar.di import NamedDependency
from litestar.exceptions import ImproperlyConfiguredException
from litestar.types import Message, Scope

from litestar_security._compat import HAS_PROVIDER, iter_dependency_entries, make_provider
from litestar_security._internal import FrozenDict, scope_state

if TYPE_CHECKING:
    from litestar.config.app import AppConfig
    from litestar.types import HTTPResponseStartEvent

__all__ = ("CSPMode", "ContentSecurityPolicy", "SecurityHeadersConfig", "csp_nonce")

_DIRECTIVE_TOKEN = re.compile(r"^[a-z][a-z0-9-]*$")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_NONCE_SCOPE_KEY = "litestar_security.csp_nonce"
ROUTE_HEADERS_SCOPE_KEY = "litestar_security.route_headers"
ROUTE_HEADERS_APPLIED_SCOPE_KEY = "litestar_security.route_headers_applied"
_MISSING = object()
_ASCII_CONTROL_LIMIT = 32
_ASCII_DELETE = 127

csp_nonce: TypeAlias = NamedDependency[str]  # noqa: PYI042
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


def build_csp_nonce_provider() -> Any:
    """Build the managed ``csp_nonce`` dependency provider.

    Returns:
        A handler-scoped dependency provider with ``sync_to_thread=False``.
    """
    return make_provider(
        _connection_nonce if HAS_PROVIDER else _scope_nonce, key="csp_nonce", scope="handler", sync_to_thread=False
    )


def managed_header_names_for(config: SecurityHeadersConfig | None) -> frozenset[bytes]:
    """Return lowercased header names owned by an app-level header configuration.

    Args:
        config: Application-level security-header configuration, if any.

    Returns:
        Lowercased latin-1/ASCII header names managed by ``config``.
    """
    if config is None:
        return frozenset()
    return frozenset({
        *(name.lower().encode("latin-1") for name in config.static),
        *(() if config.csp is None else (config.csp.header_name.lower().encode("ascii"),)),
    })


def install_csp_nonce_dependency(app_config: "AppConfig", provider: Any, *, allow_existing: bool = False) -> None:
    """Install the reserved ``csp_nonce`` dependency on ``app_config``.

    Args:
        app_config: Application configuration being initialized.
        provider: Managed ``csp_nonce`` dependency provider instance.
        allow_existing: Permit a pre-existing competing provider during repeat
            initialization.

    Raises:
        ImproperlyConfiguredException: If ``app_config.dependencies`` already
            owns a different ``csp_nonce`` dependency when ``allow_existing``
            is ``False``.
    """
    existing_dependency = next(
        (item for key, item in iter_dependency_entries(app_config.dependencies) if key == "csp_nonce"), _MISSING
    )
    if existing_dependency is not _MISSING and existing_dependency is not provider and not allow_existing:
        message = "Application config already owns the reserved 'csp_nonce' dependency"
        raise ImproperlyConfiguredException(detail=message)
    if existing_dependency is _MISSING:
        dependencies = cast("object", app_config.dependencies)
        if isinstance(dependencies, MutableMapping):
            cast("MutableMapping[str, Any]", dependencies)["csp_nonce"] = provider
        elif isinstance(dependencies, MutableSequence):
            cast("MutableSequence[object]", dependencies).append(provider)
        else:
            app_config.dependencies = cast("Any", [*cast("Sequence[Any]", dependencies), provider])
    app_config.signature_namespace.setdefault("csp_nonce", csp_nonce)


def apply_route_headers_override(
    message: Message,
    scope: Scope,
    override: SecurityHeadersConfig | Literal[False],
    *,
    managed_header_names: frozenset[bytes] = frozenset(),
) -> Message:
    """Apply a per-route header override without mutating input containers.

    Args:
        message: Outgoing ASGI message.
        scope: Active ASGI connection scope.
        override: Route-level header configuration, or ``False`` to strip
            app-managed security headers.
        managed_header_names: Lowercase header names owned by the application
            ``SecurityHeadersConfig``.

    Returns:
        The original ``message`` when skipped, or a copied ``Message`` with a
        fresh ``headers`` list.
    """
    if message["type"] != "http.response.start":
        return message
    state = scope_state(scope)
    if state.get(ROUTE_HEADERS_APPLIED_SCOPE_KEY):
        return message
    state[ROUTE_HEADERS_APPLIED_SCOPE_KEY] = True
    existing = cast("Sequence[tuple[bytes, bytes]]", message.get("headers", ()))
    filtered = [(name, value) for name, value in existing if name.lower() not in managed_header_names]
    if override is False:
        return cast("Message", {**message, "headers": filtered})
    replacements = _override_header_replacements(override, scope)
    updated: list[tuple[bytes, bytes]] = []
    replaced: set[bytes] = set()
    for name, value in filtered:
        lower = name.lower()
        replacement = replacements.get(lower)
        if replacement is not None:
            if lower not in replaced:
                updated.append(replacement)
                replaced.add(lower)
        else:
            updated.append((name, value))
    for lower, pair in replacements.items():
        if lower not in replaced:
            updated.append(pair)
    return cast("Message", {**message, "headers": updated})


def _override_header_replacements(config: SecurityHeadersConfig, scope: Scope) -> dict[bytes, tuple[bytes, bytes]]:
    replacements = {
        name.lower().encode("latin-1"): (name.encode("latin-1"), value.encode("latin-1"))
        for name, value in config.static.items()
    }
    if config.csp is not None:
        csp_value = (
            config.csp.serialize(nonce=_scope_nonce(scope)) if config.csp.nonce_directives else config.csp.serialize()
        )
        lower_name = config.csp.header_name.lower().encode("ascii")
        replacements[lower_name] = (lower_name, csp_value.encode("latin-1"))
    return replacements


def configure_route_headers_hook(
    app_config: "AppConfig",
    *,
    managed_header_names: frozenset[bytes] = frozenset(),
    existing_hook: CSPHook | None = None,
) -> CSPHook:
    """Install the dedicated ``before_send`` hook for route header overrides.

    Args:
        app_config: Application configuration being initialized.
        managed_header_names: Lowercase header names owned by the application
            ``SecurityHeadersConfig``.
        existing_hook: Previously created hook when initialization is repeated.

    Returns:
        The installed ``apply_route_headers`` hook.
    """
    if existing_hook is not None:
        _append_managed_hooks(app_config, (existing_hook,))
        return existing_hook

    async def apply_route_headers(message: Message, scope: Scope) -> None:
        if message["type"] != "http.response.start":
            return
        override = cast(
            "SecurityHeadersConfig | Literal[False] | None", scope_state(scope).get(ROUTE_HEADERS_SCOPE_KEY)
        )
        if override is None:
            return
        updated = apply_route_headers_override(message, scope, override, managed_header_names=managed_header_names)
        if updated is not message:
            message["headers"] = cast("HTTPResponseStartEvent", updated)["headers"]

    _append_managed_hooks(app_config, (apply_route_headers,))
    return apply_route_headers


def configure_security_headers(
    app_config: "AppConfig",
    config: SecurityHeadersConfig,
    hooks: tuple[CSPHook, ...] = (),
    *,
    nonce_provider: Any = None,
) -> tuple[CSPHook, ...]:
    """Install validated headers through native Litestar configuration.

    Args:
        app_config: Application configuration being initialized.
        config: Validated security-header configuration.
        hooks: Previously created hooks when initialization is repeated.
        nonce_provider: Optional plugin-owned ``csp_nonce`` dependency provider.

    Returns:
        The managed backfill, nonce, and route-override hooks.

    Raises:
        ImproperlyConfiguredException: If application-owned headers or
            dependencies collide with this integration.
    """
    static = dict(config.static)
    csp = config.csp
    if csp is not None and not csp.nonce_directives:
        static[csp.header_name] = csp.serialize()
    _merge_native_headers(app_config, static)
    managed_header_names = managed_header_names_for(config)
    managed: list[CSPHook] = []
    if static:
        static_hook = next((hook for hook in hooks if hook.__name__ == "add_static_headers"), None)
        managed.append(static_hook if static_hook is not None else _create_static_headers_hook(static))
    if csp is not None and csp.nonce_directives:
        resolved_provider = nonce_provider if nonce_provider is not None else build_csp_nonce_provider()
        install_csp_nonce_dependency(app_config, resolved_provider, allow_existing=bool(hooks))
        nonce_hook = next((hook for hook in hooks if hook.__name__ == "add_csp_header"), None)
        managed.append(nonce_hook if nonce_hook is not None else _create_csp_hook(csp))
    _append_managed_hooks(app_config, tuple(managed))
    existing_route_hook = next((hook for hook in hooks if hook.__name__ == "apply_route_headers"), None)
    route_hook = configure_route_headers_hook(
        app_config, managed_header_names=managed_header_names, existing_hook=existing_route_hook
    )
    managed.append(route_hook)
    return tuple(managed)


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
        if message["type"] != "http.response.start":
            return
        if scope_state(scope).get(ROUTE_HEADERS_SCOPE_KEY) is not None:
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
        if scope_state(scope).get(ROUTE_HEADERS_SCOPE_KEY) is not None:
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
