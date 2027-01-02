"""Litestar Security plugin integration."""

import asyncio
import logging
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from secrets import token_hex
from typing import TYPE_CHECKING, Any, ClassVar, Generic, Literal, TypeAlias, TypeVar, cast
from warnings import warn

from litestar import Litestar
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.controller import Controller
from litestar.di import NamedDependency
from litestar.enums import ScopeType
from litestar.exceptions import ImproperlyConfiguredException, LitestarWarning
from litestar.handlers.http_handlers import HTTPRouteHandler
from litestar.middleware import ASGIMiddleware, DefineMiddleware
from litestar.middleware.session.base import SessionMiddleware
from litestar.openapi.spec import SecurityScheme, Tag
from litestar.plugins import CLIPlugin, InitPlugin, ReceiveRoutePlugin
from litestar.router import Router
from litestar.routes import BaseRoute
from litestar.types import Scope

from litestar_security._compat import (
    HAS_PROVIDER,
    HAS_TYPE_DEPENDENCY,
    ConfigurablePluginBase,
    PluginConfigBase,
    app_dependency_scope,
    iter_dependency_entries,
    iter_handler_layers,
    layer_attr,
    make_provider,
    type_dependency_type,
)
from litestar_security._docs import LOCAL_TAG_KEYS, RouteDocs, merge_route_tags
from litestar_security._internal import SAFE_HTTP_METHODS, FrozenDict, exact_int, strict_text
from litestar_security._openapi import (
    OPENAPI_SECURITY_OPT_KEY,
    OWNED_ROUTE_OPT_KEY,
    OpenAPISchemeSet,
    RouteCompiler,
    merge_openapi_tags,
    prepare_openapi_config,
)
from litestar_security._store import _SecurityStore, resolve_security_store
from litestar_security.authentication import (
    AuthenticationMechanism,
    AuthenticationPolicy,
    AuthenticationRegistry,
    CredentialSlot,
    ExcludePolicy,
    MechanismRequirement,
    PublicPolicy,
    RateLimitRule,
    SecurityMiddlewareWrapper,
    SecurityRuntimeConfig,
    SecurityRuntimePlan,
    VerificationUnavailable,
    optional,
    public,
    required,
)
from litestar_security.config import MFAConfig, PasskeyConfig, SecurityConfig
from litestar_security.context import Principal, SecurityContext
from litestar_security.guards import AuthorizationPredicate
from litestar_security.headers import (
    CSPHook,
    SecurityHeadersConfig,
    build_csp_nonce_provider,
    configure_route_headers_hook,
    configure_security_headers,
    install_csp_nonce_dependency,
)
from litestar_security.websocket import WebSocketConnectTokenIssuer, WebSocketSecurityConfig

if TYPE_CHECKING:
    from click import Group as ClickGroup

    from litestar_security._crypto import SecretKeyRing
    from litestar_security.accounts import AccountStore, CredentialStore, LocalAuthConfig, SessionStore, StepUpService
    from litestar_security.providers._http import HTTPTransport
    from litestar_security.providers.oauth import OAuthConfig
    from litestar_security.schema import WirePolicy

__all__ = ("CurrentUser", "RateLimitRule", "RouteSecurity", "SecurityPlugin")


UserT = TypeVar("UserT")


CurrentUser: TypeAlias = NamedDependency[UserT]


_LOGGER = logging.getLogger(__name__)
_REQUIRED_CSRF_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


_SIGNATURE_NAMESPACE: Mapping[str, object] = {
    "CurrentUser": CurrentUser,
    "Principal": Principal,
    "SecurityContext": SecurityContext,
    "WebSocketConnectTokenIssuer": WebSocketConnectTokenIssuer,
}


def _validate_require_predicates(raw_require: object) -> tuple[AuthorizationPredicate, ...]:
    if not isinstance(raw_require, Sequence) or isinstance(raw_require, (str, bytes)):
        message = "require must be a sequence of AuthorizationPredicate instances"
        raise ImproperlyConfiguredException(detail=message)
    normalized = tuple(cast("Sequence[object]", raw_require))
    if any(not isinstance(item, AuthorizationPredicate) for item in normalized):
        message = "require entries must be AuthorizationPredicate instances"
        raise ImproperlyConfiguredException(detail=message)
    return cast("tuple[AuthorizationPredicate, ...]", normalized)


def _validate_rate_limits(raw_rate_limits: object) -> tuple[RateLimitRule, ...] | Literal[False] | None:
    if raw_rate_limits is None or raw_rate_limits is False:
        return raw_rate_limits
    if not isinstance(raw_rate_limits, Sequence) or isinstance(raw_rate_limits, (str, bytes)):
        message = "rate_limits must be a sequence of RateLimitRule instances, False, or None"
        raise ImproperlyConfiguredException(detail=message)
    normalized = tuple(cast("Sequence[object]", raw_rate_limits))
    if not normalized:
        message = "Use rate_limits=False to disable inherited rate limits or None to inherit"
        raise ImproperlyConfiguredException(detail=message)
    if any(not isinstance(item, RateLimitRule) for item in normalized):
        message = "rate_limits entries must be RateLimitRule instances"
        raise ImproperlyConfiguredException(detail=message)
    return cast("tuple[RateLimitRule, ...]", normalized)


@dataclass(frozen=True)
class RouteSecurity(PluginConfigBase):
    """Per-layer route security configuration for :class:`SecurityPlugin`.

    Attach via ``plugin_configs=[RouteSecurity(...)]`` on ``Litestar``,
    ``Router``, ``Controller``, or route decorators. Closest layer wins when
    merging layers, while ``csrf_required=True`` is valid only on individual
    HTTP route handlers.
    """

    plugin_class: ClassVar[type[Any]]
    auth: AuthenticationPolicy | None = None
    exclude_from_auth: bool | None = None
    require: tuple[AuthorizationPredicate, ...] = ()
    replace_require: bool = False
    csrf_required: bool | None = None
    headers: SecurityHeadersConfig | Literal[False] | None = None
    rate_limits: tuple[RateLimitRule, ...] | Literal[False] | None = None
    _csrf_from_outer: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate and freeze route policy, predicate, header, and rate-limit settings."""
        auth = cast("object", self.auth)
        if auth is not None and not isinstance(auth, AuthenticationPolicy):
            message = "Invalid Litestar Security auth policy"
            raise ImproperlyConfiguredException(detail=message)
        exclude_from_auth = cast("object", self.exclude_from_auth)
        if exclude_from_auth is not None and type(exclude_from_auth) is not bool:
            message = "exclude_from_auth must be a bool when set"
            raise ImproperlyConfiguredException(detail=message)
        if self.csrf_required is not None and self.csrf_required is not True:
            message = "csrf_required must be exactly True when present"
            raise ImproperlyConfiguredException(detail=message)
        if auth is not None and exclude_from_auth is True:
            message = "Route declares both auth and exclude_from_auth"
            raise ImproperlyConfiguredException(detail=message)
        if isinstance(auth, ExcludePolicy) and exclude_from_auth is False:
            message = "Route declares contradictory exclude() auth policy and exclude_from_auth=False"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "require", _validate_require_predicates(cast("object", self.require)))
        if type(cast("object", self.replace_require)) is not bool:
            message = "replace_require must be a bool"
            raise ImproperlyConfiguredException(detail=message)
        raw_headers = cast("object", self.headers)
        if raw_headers is not None and raw_headers is not False and not isinstance(raw_headers, SecurityHeadersConfig):
            message = "headers must be a SecurityHeadersConfig, False, or None"
            raise ImproperlyConfiguredException(detail=message)
        object.__setattr__(self, "rate_limits", _validate_rate_limits(cast("object", self.rate_limits)))

    @classmethod
    def public(
        cls,
        *,
        issue_csrf_cookie: bool = False,
        require: Sequence[AuthorizationPredicate] = (),
        replace_require: bool = False,
        csrf_required: bool | None = None,
        headers: SecurityHeadersConfig | Literal[False] | None = None,
        rate_limits: Sequence[RateLimitRule] | Literal[False] | None = None,
    ) -> "RouteSecurity":
        """Build a public route security configuration."""
        return cls(
            auth=public(issue_csrf_cookie=issue_csrf_cookie),
            require=cast("tuple[AuthorizationPredicate, ...]", require),
            replace_require=replace_require,
            csrf_required=csrf_required,
            headers=headers,
            rate_limits=cast("tuple[RateLimitRule, ...] | Literal[False] | None", rate_limits),
        )

    @classmethod
    def exempt(
        cls,
        *,
        require: Sequence[AuthorizationPredicate] = (),
        replace_require: bool = False,
        csrf_required: bool | None = None,
        headers: SecurityHeadersConfig | Literal[False] | None = None,
        rate_limits: Sequence[RateLimitRule] | Literal[False] | None = None,
    ) -> "RouteSecurity":
        """Build a route security configuration that excludes the route from authentication."""
        return cls(
            exclude_from_auth=True,
            require=cast("tuple[AuthorizationPredicate, ...]", require),
            replace_require=replace_require,
            csrf_required=csrf_required,
            headers=headers,
            rate_limits=cast("tuple[RateLimitRule, ...] | Literal[False] | None", rate_limits),
        )

    @classmethod
    def required(
        cls,
        *mechanisms: str | MechanismRequirement,
        require: Sequence[AuthorizationPredicate] = (),
        replace_require: bool = False,
        csrf_required: bool | None = None,
        headers: SecurityHeadersConfig | Literal[False] | None = None,
        rate_limits: Sequence[RateLimitRule] | Literal[False] | None = None,
    ) -> "RouteSecurity":
        """Build a route security configuration requiring one of the given mechanisms."""
        return cls(
            auth=required(*mechanisms),
            require=cast("tuple[AuthorizationPredicate, ...]", require),
            replace_require=replace_require,
            csrf_required=csrf_required,
            headers=headers,
            rate_limits=cast("tuple[RateLimitRule, ...] | Literal[False] | None", rate_limits),
        )

    @classmethod
    def optional(
        cls,
        *mechanisms: str | MechanismRequirement,
        policy: AuthenticationPolicy | None = None,
        require: Sequence[AuthorizationPredicate] = (),
        replace_require: bool = False,
        csrf_required: bool | None = None,
        headers: SecurityHeadersConfig | Literal[False] | None = None,
        rate_limits: Sequence[RateLimitRule] | Literal[False] | None = None,
    ) -> "RouteSecurity":
        """Build a route security configuration admitting anonymous and authenticated callers."""
        if mechanisms and policy is not None:
            message = "RouteSecurity.optional accepts either mechanisms or policy, not both"
            raise ImproperlyConfiguredException(detail=message)
        selected = optional(required(*mechanisms)) if policy is None else optional(policy)
        return cls(
            auth=selected,
            require=cast("tuple[AuthorizationPredicate, ...]", require),
            replace_require=replace_require,
            csrf_required=csrf_required,
            headers=headers,
            rate_limits=cast("tuple[RateLimitRule, ...] | Literal[False] | None", rate_limits),
        )

    @property
    def has_outer_csrf(self) -> bool:
        """Return whether an outer merged layer declared ``csrf_required``."""
        return self._csrf_from_outer

    def merge(self, outer: object) -> "RouteSecurity":
        """Merge an outer layer's security config with this inner layer's config.

        The closest layer declaring ``auth`` or ``exclude_from_auth`` wins.
        ``exempt()``, ``public()``, and ``ExcludePolicy`` drop outer ``require``
        predicates unless this layer declares its own ``require`` entries.
        ``require`` appends by default and replaces when ``replace_require=True``.
        Closest non-``None`` ``headers`` or ``rate_limits`` wins, while
        ``csrf_required`` preserves outer-layer provenance for validation.
        """
        if not isinstance(outer, RouteSecurity):
            return self
        has_inner_policy = self.auth is not None or self.exclude_from_auth is not None
        auth = self.auth if has_inner_policy else outer.auth
        exclude_from_auth = self.exclude_from_auth if has_inner_policy else outer.exclude_from_auth
        drops_outer_require = self.exclude_from_auth is True or isinstance(self.auth, (PublicPolicy, ExcludePolicy))
        require = self.require if (self.replace_require or drops_outer_require) else (*outer.require, *self.require)
        headers = self.headers if self.headers is not None else outer.headers
        rate_limits = self.rate_limits if self.rate_limits is not None else outer.rate_limits
        csrf_required = self.csrf_required if self.csrf_required is not None else outer.csrf_required
        merged = RouteSecurity(
            auth=auth,
            exclude_from_auth=exclude_from_auth,
            require=require,
            csrf_required=csrf_required,
            headers=headers,
            rate_limits=rate_limits,
        )
        if outer.csrf_required is not None or outer.has_outer_csrf:
            object.__setattr__(merged, "_csrf_from_outer", True)
        return merged

    def alters_schema(self, mode: str) -> bool:
        """Route security configuration does not alter decoded or encoded JSON schemas."""
        del mode
        return False


class SecurityPlugin(
    InitPlugin, ReceiveRoutePlugin, CLIPlugin, ConfigurablePluginBase["RouteSecurity"], Generic[UserT]
):
    """Expose the Litestar Security configuration and CLI integration points."""

    def __init__(self, config: SecurityConfig[UserT] | None = None) -> None:
        """Initialize the plugin."""
        self.config = config if config is not None else SecurityConfig[UserT]()
        principal_fn = self._provide_principal_connection if HAS_PROVIDER else self._provide_principal
        context_fn = self._provide_security_context_connection if HAS_PROVIDER else self._provide_security_context
        user_fn = self._provide_current_user_connection if HAS_PROVIDER else self._provide_current_user
        ws_tokens_fn = (
            self._provide_websocket_connect_tokens_connection
            if HAS_PROVIDER
            else self._provide_websocket_connect_tokens
        )
        self._providers: dict[str, Any] = {
            "principal": make_provider(principal_fn, key="principal", scope="handler", sync_to_thread=False),
            "security_context": make_provider(
                context_fn, key="security_context", scope="handler", sync_to_thread=False
            ),
            "current_user": make_provider(user_fn, key="current_user", scope="handler", sync_to_thread=False),
            "websocket_connect_tokens": make_provider(
                ws_tokens_fn, key="websocket_connect_tokens", scope="handler", sync_to_thread=False
            ),
        }
        self._type_providers: dict[type[Any], Any] = (
            {
                Principal: make_provider(principal_fn, key=Principal, scope="handler", sync_to_thread=False),
                SecurityContext: make_provider(context_fn, key=SecurityContext, scope="handler", sync_to_thread=False),
                WebSocketConnectTokenIssuer: make_provider(
                    ws_tokens_fn, key=WebSocketConnectTokenIssuer, scope="handler", sync_to_thread=False
                ),
            }
            if HAS_TYPE_DEPENDENCY
            else {}
        )
        self._route_compiler: RouteCompiler[UserT] | None = None
        self._runtime_config: SecurityRuntimeConfig[UserT] | None = None
        self._middleware: ASGIMiddleware | None = None
        self._jwks_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._headers_hooks: tuple[CSPHook, ...] = ()
        self._route_headers_hook: CSPHook | None = None
        self._csp_nonce_provider: object | None = None
        self._plugin_id: str = token_hex(16)
        self._api_key_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._api_key_service: object | None = None
        self._bearer_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._local_auth_route_handlers: dict[tuple[WirePolicy, str], tuple[Router, ...]] = {}
        self._mfa_route_handlers: dict[tuple[WirePolicy, str], tuple[Router, ...]] = {}
        self._oauth_route_handlers: dict[tuple[WirePolicy, str], tuple[Router, ...]] = {}
        self._local_jwks_handler: HTTPRouteHandler | None = None
        self._protected_resource_handler: HTTPRouteHandler | None = None
        self._oauth_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._rate_limit_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._exclusion_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._store_adapter: _SecurityStore | None = None
        self._store_lifespan_handler: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._http_client_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._websocket_config: WebSocketSecurityConfig | None = None
        self._local_auth: LocalAuthConfig[UserT] | None = None
        self._mfa: MFAConfig | None = None
        self._passkeys: PasskeyConfig | None = None
        self._oauth: OAuthConfig | None = None

    def on_app_init(self, app_config: AppConfig) -> AppConfig:
        """Validate ownership and install one typed security runtime.

        Args:
            app_config: The application configuration to extend.

        Returns:
            The same configuration, with the security middleware, dependencies,
            generated routes, and OpenAPI contributions installed.

        Raises:
            ImproperlyConfiguredException: If the application already owns
                something this plugin must own, such as a competing session
                middleware, CSRF config, or reserved dependency name.
        """
        self._configure_headers(app_config)
        self._bind_runtime_resources(app_config)
        self._configure_http_client(app_config)
        self._configure_local_auth_rate_limits(app_config)
        self._configure_mfa_login()
        self._configure_local_auth_routes(app_config)
        self._configure_mfa_routes(app_config)
        self._configure_oauth_routes(app_config)
        self._configure_oauth_lifespan(app_config)
        self._configure_local_jwks(app_config)
        self._configure_protected_resource(app_config)
        self._configure_jwks_lifespan(app_config)
        self._validate_dependency_map(
            app_config.dependencies, "application", csp_nonce_provider=self._csp_nonce_provider
        )
        self._validate_native_security(app_config)
        for dependencies, owner in self._iter_owned_dependency_maps(app_config):
            self._validate_dependency_map(dependencies, owner, csp_nonce_provider=self._csp_nonce_provider)

        native_sessions: list[tuple[int, object]] = [
            (index, middleware)
            for index, middleware in enumerate(app_config.middleware)
            if self._is_native_session_middleware(middleware)
        ]
        if len(native_sessions) > 1:
            message = "Application config contains multiple native Litestar session middleware definitions"
            raise ImproperlyConfiguredException(detail=message)
        self._configure_csrf(app_config)
        self._validate_local_session_backend(app_config, native_sessions)

        native_csrf, session_cookie, csrf_extra_cookies = self._csrf_runtime_cookies(app_config, native_sessions)
        runtime, middleware = self._get_runtime(
            native_csrf=native_csrf, session_cookie=session_cookie, csrf_extra_cookies=csrf_extra_cookies
        )
        self._configure_api_key_lifespan(app_config)
        self._configure_bearer_lifespan(app_config, runtime.registry)
        openapi_config = app_config.openapi_config
        schemes: OpenAPISchemeSet | None = None
        if openapi_config is not None:
            schemes = OpenAPISchemeSet.from_registry(cast("AuthenticationRegistry[object]", runtime.registry))
            openapi_config = prepare_openapi_config(openapi_config, schemes)
            openapi_config = merge_openapi_tags(openapi_config, self._generated_openapi_tags())
            app_config.openapi_config = openapi_config
        if self._route_compiler is None:
            self._route_compiler = RouteCompiler(
                registry=runtime.registry,
                openapi_config=openapi_config,
                max_openapi_combinations=self.config.max_openapi_combinations,
                csrf_exclude_key=(
                    app_config.csrf_config.exclude_from_csrf_key if app_config.csrf_config is not None else None
                ),
                external_csrf=self.config.external_csrf,
                csrf_exempt_header_credentials=self.config.csrf_exempt_header_credentials,
                websocket_config=self._active_websocket(),
                exclude=self.config.exclude,
                exclude_opt_key=self.config.exclude_opt_key,
                converts_to_problem_details=self._converts_to_problem_details(app_config),
                raised_error_schema=self.config.raised_error_schema,
                schemes=schemes,
                route_config_type=RouteSecurity,
            )
        self._route_compiler.prepare_app_config(app_config)
        if self._route_compiler.has_compiled_rate_limits(app_config) and self._store_adapter is None:
            message = "Route rate_limits require SecurityConfig.store to be configured"
            raise ImproperlyConfiguredException(detail=message)
        self._configure_exclusion_report(app_config)
        self._install_dependencies_and_middleware(app_config, middleware)
        return app_config

    def plan_for(self, route_handler: object) -> SecurityRuntimePlan | None:
        """Return the compiled security runtime plan for one registered route handler."""
        if self._route_compiler is None:
            return None
        return self._route_compiler.plan_for(route_handler)

    def _lookup_runtime_plan(self, scope: Scope) -> SecurityRuntimePlan | None:
        if self._route_compiler is None:
            return None
        route_handler = cast("Mapping[str, object]", scope).get("route_handler")
        return self._route_compiler.plan_for(route_handler) if route_handler is not None else None

    def _install_dependencies_and_middleware(self, app_config: AppConfig, middleware: ASGIMiddleware) -> None:
        app_config.dependencies.update(self._providers)
        if self._type_providers:
            cast("dict[Any, Any]", app_config.dependencies).update(self._type_providers)
        for name, value in _SIGNATURE_NAMESPACE.items():
            app_config.signature_namespace.setdefault(name, value)
        if (type_dep := type_dependency_type()) is not None:
            app_config.signature_namespace.setdefault("TypeDependency", type_dep)

        plugin_middleware: list[object] = [
            item
            for item in app_config.middleware
            if isinstance(item, SecurityMiddlewareWrapper)
            or (isinstance(item, DefineMiddleware) and cast("object", item.middleware) is SecurityMiddlewareWrapper)
        ]
        if any(item is not middleware for item in plugin_middleware):
            message = "Application config already contains a security middleware not owned by this plugin"
            raise ImproperlyConfiguredException(detail=message)
        if middleware in app_config.middleware:
            app_config.middleware.remove(middleware)
        native_session_index = next(
            (index for index, item in enumerate(app_config.middleware) if self._is_native_session_middleware(item)),
            None,
        )
        if native_session_index is not None:
            app_config.middleware.insert(native_session_index + 1, middleware)
        else:
            app_config.middleware.append(middleware)

    def receive_route(self, route: BaseRoute) -> None:
        """Compile every initial or dynamically registered route.

        Args:
            route: The route Litestar just registered.

        Raises:
            ImproperlyConfiguredException: If called before application
                initialization, or if the route's declared policy cannot compile.
        """
        if self._route_compiler is None:
            message = "Security route compiler is unavailable before application initialization"
            raise ImproperlyConfiguredException(detail=message)
        self._route_compiler.receive_route(route)
        if self._route_compiler.has_compiled_rate_limits() and self._store_adapter is None:
            message = "Route rate_limits require SecurityConfig.store to be configured"
            raise ImproperlyConfiguredException(detail=message)

    def on_cli_init(self, cli: "ClickGroup") -> None:
        """Attach the security command group to the Litestar CLI.

        Args:
            cli: The root Litestar CLI group.
        """
        from litestar_security._cli import register  # noqa: PLC0415

        register(cli)

    def _configure_headers(self, app_config: AppConfig) -> None:
        headers = self.config.headers
        has_nonces = self._has_csp_nonces(app_config)
        if has_nonces and self._csp_nonce_provider is None:
            self._csp_nonce_provider = build_csp_nonce_provider()
        if headers is not None:
            previously_initialized = bool(self._headers_hooks)
            self._headers_hooks = configure_security_headers(
                app_config, headers, self._headers_hooks, nonce_provider=self._csp_nonce_provider
            )
            if has_nonces and self._csp_nonce_provider is not None:
                install_csp_nonce_dependency(
                    app_config, self._csp_nonce_provider, allow_existing=previously_initialized
                )
            return
        if has_nonces and self._csp_nonce_provider is not None:
            install_csp_nonce_dependency(
                app_config, self._csp_nonce_provider, allow_existing=self._route_headers_hook is not None
            )
        if self._has_route_headers(app_config):
            self._route_headers_hook = configure_route_headers_hook(
                app_config, managed_header_names=frozenset(), existing_hook=self._route_headers_hook
            )

    def _active_local_auth(self) -> "LocalAuthConfig[UserT] | None":
        return self._local_auth if self._local_auth is not None else self.config.local_auth

    def _active_mfa(self) -> MFAConfig | None:
        return self._mfa if self._mfa is not None else self.config.mfa

    def _active_passkeys(self) -> PasskeyConfig | None:
        return self._passkeys if self._passkeys is not None else self.config.passkeys

    def _active_oauth(self) -> "OAuthConfig | None":
        return self._oauth if self._oauth is not None else self.config.oauth

    def _active_websocket(self) -> WebSocketSecurityConfig:
        return self._websocket_config if self._websocket_config is not None else self.config.websocket

    @staticmethod
    def _store_lifespan(store_adapter: _SecurityStore) -> Callable[[Litestar], AbstractAsyncContextManager[None]]:
        active = 0

        @asynccontextmanager
        async def store_lifespan(app: Litestar) -> AsyncGenerator[None, None]:
            nonlocal active
            active += 1
            try:
                if active == 1 and not store_adapter.is_bound:
                    store_adapter.bind(app.stores.get(store_adapter.store_name))
                yield
            finally:
                active -= 1

        return store_lifespan

    def _configure_http_client(self, app_config: AppConfig) -> None:
        http_client = self.config.http_client
        if http_client is None:
            return
        self._propagate_http_client(http_client)
        if self._http_client_lifespan is None:
            self._http_client_lifespan = self._closing_lifespan(
                (http_client.aclose,), error_message="Shared HTTP client shutdown failed"
            )
        self._append_lifespan(app_config, self._http_client_lifespan)

    @classmethod
    def _bind_http_client_target(
        cls,
        target: object,
        transport: "HTTPTransport",
        binder: Callable[[object, "HTTPTransport"], None],
        seen: set[int],
    ) -> None:
        if target is None or id(target) in seen:
            return
        seen.add(id(target))
        binder(target, transport)
        for attr in ("jwks", "verifier", "_verifier"):
            nested = getattr(target, attr, None)
            if nested is not None:
                cls._bind_http_client_target(nested, transport, binder, seen)
        slots = getattr(target, "slots", None)
        if isinstance(slots, Sequence) and not isinstance(slots, (str, bytes)):
            for slot in cast("Sequence[object]", slots):
                cls._bind_http_client_target(slot, transport, binder, seen)

    def _propagate_http_client(self, transport: "HTTPTransport") -> None:
        from litestar_security.providers._http import _bind_default_transport  # noqa: PLC0415

        seen: set[int] = set()
        oauth = self._active_oauth()
        if oauth is not None:
            for reg in oauth.providers:
                self._bind_http_client_target(reg.provider, transport, _bind_default_transport, seen)
            oauth_service = oauth.oauth_service
            registrations = getattr(oauth_service, "_registrations", None) if oauth_service is not None else None
            if isinstance(registrations, Mapping):
                for entry_reg in cast("Mapping[object, object]", registrations).values():
                    self._bind_http_client_target(
                        getattr(entry_reg, "provider", None), transport, _bind_default_transport, seen
                    )
        for jwks_provider in self.config.jwks_providers:
            self._bind_http_client_target(jwks_provider, transport, _bind_default_transport, seen)
        for entry in self.config.bearer_sources:
            source: object = entry[0] if isinstance(entry, tuple) and len(entry) == 2 else entry  # noqa: PLR2004
            self._bind_http_client_target(source, transport, _bind_default_transport, seen)

    def _bind_runtime_resources(self, app_config: AppConfig) -> None:
        needs_store = (
            self.config.store is not None
            or self.config.local_auth is not None
            or self.config.mfa is not None
            or self.config.passkeys is not None
            or self.config.oauth is not None
            or (
                self.config.websocket != WebSocketSecurityConfig() and self.config.websocket.connect_token_store is None
            )
            or self._has_route_rate_limits(app_config)
        )
        if needs_store and self._store_adapter is None:
            self._store_adapter = resolve_security_store(self.config.store)
        store_adapter = self._store_adapter
        if store_adapter is not None and not store_adapter.is_bound:
            if self._store_lifespan_handler is None:
                self._store_lifespan_handler = self._store_lifespan(store_adapter)
            self._append_lifespan(app_config, self._store_lifespan_handler)
        if self._websocket_config is None:
            self._websocket_config = (
                replace(self.config.websocket, connect_token_store=store_adapter)
                if store_adapter is not None and self.config.websocket.connect_token_store is None
                else self.config.websocket
            )
        local_auth = self._bind_local_auth(store_adapter)
        shared_credentials = (
            self.config.credentials if self.config.credentials is not None else getattr(local_auth, "credentials", None)
        )
        shared_accounts = (
            self.config.accounts if self.config.accounts is not None else getattr(local_auth, "accounts", None)
        )
        shared_sessions = (
            self.config.sessions if self.config.sessions is not None else getattr(local_auth, "sessions", None)
        )
        shared_secret = self._shared_secret(local_auth)
        shared_events = getattr(local_auth, "events", None) if local_auth is not None else None
        if self.config.mfa is not None and self._mfa is None:
            mfa = self.config.mfa
            is_require_active = mfa.require_at_login is True or mfa.require_at_login == "enrolled"
            needs_mfa_bind = (
                mfa.mfa_service is None
                or mfa.step_up_service is None
                or ((mfa.register_routes or is_require_active) and not mfa.recovery_peppers)
            )
            self._mfa = (
                mfa.bind_runtime(
                    credentials=shared_credentials, store=store_adapter, secret=shared_secret, events=shared_events
                )
                if needs_mfa_bind
                else mfa
            )
        if self.config.passkeys is not None and self._passkeys is None:
            passkeys = self.config.passkeys
            needs_passkey_bind = passkeys.passkey_service is None or passkeys.step_up_service is None
            self._passkeys = (
                passkeys.bind_runtime(credentials=shared_credentials, store=store_adapter, events=shared_events)
                if needs_passkey_bind
                else passkeys
            )
        if self.config.oauth is not None and self._oauth is None:
            self._oauth = self._bind_oauth(
                oauth=self.config.oauth,
                secret=shared_secret,
                store=store_adapter,
                accounts=shared_accounts,
                credentials=shared_credentials,
                sessions=shared_sessions,
                local_auth=local_auth,
                mfa=self._mfa,
                passkeys=self._passkeys,
            )

    def _shared_secret(self, local_auth: "LocalAuthConfig[UserT] | None") -> "SecretKeyRing | None":
        raw_secret: object = (
            self.config.secret
            if self.config.secret is not None
            else (getattr(local_auth, "secret", None) if local_auth is not None else None)
        )
        if raw_secret is None:
            return None
        from litestar_security._crypto import SecretKeyRing  # noqa: PLC0415

        if isinstance(raw_secret, SecretKeyRing):
            return raw_secret
        if isinstance(raw_secret, bytes):
            return SecretKeyRing.from_secret(raw_secret)
        return None

    def _bind_local_auth(self, store: _SecurityStore | None) -> "LocalAuthConfig[UserT] | None":
        if self.config.local_auth is None:
            return None
        if self._local_auth is not None:
            return self._local_auth
        local_auth = self.config.local_auth
        self._validate_local_auth(local_auth)
        hook_overrides: dict[str, object] = {}
        for name in ("on_notify", "on_login", "on_register"):
            top_level = getattr(self.config, name)
            if getattr(local_auth, name) is None and top_level is not None:
                hook_overrides[name] = top_level
        if hook_overrides:
            local_auth = replace(local_auth, **cast("Any", hook_overrides))
        needs_runtime_bind = getattr(local_auth, "local_auth_service", None) is None or (
            getattr(local_auth, "invitations", None) is None and self.config.invitations is not None
        )
        if needs_runtime_bind:
            local_auth = local_auth.bind_runtime(
                accounts=self.config.accounts,
                credentials=self.config.credentials,
                sessions=self.config.sessions,
                refresh_tokens=self.config.refresh_tokens,
                invitations=self.config.invitations,
                store=store,
                secret=self.config.secret,
            )
        self._local_auth = local_auth
        return local_auth

    def _bind_oauth(
        self,
        *,
        oauth: "OAuthConfig",
        secret: "SecretKeyRing | None",
        store: _SecurityStore | None,
        accounts: "AccountStore[UserT] | None",
        credentials: "CredentialStore | None",
        sessions: "SessionStore[UserT] | None",
        local_auth: "LocalAuthConfig[UserT] | None",
        mfa: MFAConfig | None,
        passkeys: PasskeyConfig | None,
    ) -> "OAuthConfig":
        if oauth.oauth_service is not None:
            return oauth
        if secret is None:
            message = "Declarative OAuthConfig requires SecurityConfig.secret"
            raise ImproperlyConfiguredException(detail=message)
        if store is None or accounts is None or credentials is None:
            message = "Declarative OAuthConfig requires store, accounts, and credentials stores"
            raise ImproperlyConfiguredException(detail=message)
        target_oauth = oauth
        if oauth.on_oauth_link is None and self.config.on_oauth_link is not None:
            from litestar_security.providers.oauth import OAuthConfig  # noqa: PLC0415

            transport: Literal["session", "tokens"] | None = (
                "session" if oauth.transport == "session" else "tokens" if oauth.transport == "tokens" else None
            )
            target_oauth = OAuthConfig(
                providers=oauth.providers,
                oidc_logout_verifiers=oauth.oidc_logout_verifiers,
                allowed_return_to=oauth.allowed_return_to,
                redirects=oauth.redirects,
                provision_unknown=oauth.provision_unknown,
                transport=transport,
                on_oauth_link=self.config.on_oauth_link,
                route_prefix=oauth.route_prefix,
                register_routes=oauth.register_routes,
                callback_redirect=oauth.callback_redirect,
                failure_redirect=oauth.failure_redirect,
                response_mode=oauth.response_modes,
                docs=oauth.docs,
            )
        step_up = (
            mfa.step_up_service
            if mfa is not None and mfa.step_up_service is not None
            else passkeys.step_up_service
            if passkeys is not None
            else None
        )
        return target_oauth.bind_runtime(
            secret=secret,
            store=store,
            accounts=accounts,
            credentials=credentials,
            sessions=sessions,
            local_auth=getattr(local_auth, "local_auth_service", None) if local_auth is not None else None,
            step_up=cast("StepUpService | None", step_up),
            rate_limits=getattr(local_auth, "rate_limits", None) if local_auth is not None else None,
        )

    def _get_runtime(
        self,
        *,
        native_csrf: CSRFConfig | None = None,
        session_cookie: str | None = None,
        csrf_extra_cookies: frozenset[str] = frozenset(),
    ) -> tuple[SecurityRuntimeConfig[UserT], ASGIMiddleware]:
        if self._runtime_config is None:
            slots = list(self.config.slots)
            mechanisms = list(self.config.mechanisms)
            provider_slots, provider_mechanisms = self._build_configured_providers()
            slots.extend(provider_slots)
            mechanisms.extend(provider_mechanisms)
            local_auth = self._active_local_auth()
            bearer_entries: list[Any] = list(self.config.bearer_sources)
            if local_auth is not None and local_auth.bearer_slot is not None:
                bearer_resolver = local_auth.bearer_resolver
                if bearer_resolver is None:  # pragma: no cover - LocalAuthConfig invariant
                    message = "Local token authentication resolver is unavailable"
                    raise ImproperlyConfiguredException(detail=message)
                bearer_entries.append((local_auth.bearer_slot, bearer_resolver))
            if bearer_entries:
                if any(slot.name == "authorization.bearer" for slot in slots) or any(
                    mechanism.authenticator.slot == "authorization.bearer" for mechanism in mechanisms
                ):
                    message = (
                        "Competing manual 'authorization.bearer' slot or mechanism conflicts with "
                        "SecurityConfig.bearer or local token authentication"
                    )
                    raise ImproperlyConfiguredException(detail=message)
                from litestar_security.providers.jwt import compose_bearer_sources  # noqa: PLC0415

                bearer_slot, bearer_mechanism = compose_bearer_sources(
                    bearer_entries, mechanism_name="bearer", scheme_name="bearer"
                )
                slots.append(bearer_slot)
                mechanisms.append(cast("AuthenticationMechanism[Any, Any, UserT]", bearer_mechanism))
            if local_auth is not None and local_auth.session_auth is not None:
                session_auth = local_auth.session_auth
                slots.append(session_auth)
                mechanisms.append(
                    AuthenticationMechanism(
                        authenticator=session_auth,
                        resolver=session_auth,
                        scheme_name="LocalSession",
                        security_scheme=SecurityScheme(
                            type="apiKey",
                            name=session_auth.binding.cookie_name,
                            security_scheme_in="cookie",
                            description="Litestar native session plus independent binding cookie.",
                        ),
                        session_capable=True,
                    )
                )
            registry = AuthenticationRegistry(
                slots=slots,
                mechanisms=mechanisms,
                authorization_resolver=self.config.authorization_resolver,
                require_default=self.config.require_default,
            )
            protected_resource = self.config.protected_resource
            resource_metadata_url = (
                protected_resource.metadata_url
                if protected_resource is not None and protected_resource.advertise_resource_metadata
                else None
            )
            self._runtime_config = SecurityRuntimeConfig(
                registry=registry,
                resource_metadata_url=resource_metadata_url,
                websocket=self._active_websocket(),
                plan_lookup=self._lookup_runtime_plan,
                native_csrf=native_csrf,
                csrf_session_cookie=session_cookie,
                csrf_extra_cookies=csrf_extra_cookies,
                store=self._store_adapter,
            )
            self._middleware = SecurityMiddlewareWrapper(config=self._runtime_config)
        elif (
            self._runtime_config.native_csrf,
            self._runtime_config.csrf_session_cookie,
            self._runtime_config.csrf_extra_cookies,
        ) != (native_csrf, session_cookie, csrf_extra_cookies):
            message = "SecurityPlugin cannot share different native CSRF or session cookie configurations"
            raise ImproperlyConfiguredException(detail=message)
        return self._runtime_config, cast("ASGIMiddleware", self._middleware)

    def _build_configured_providers(
        self,
    ) -> tuple[list[CredentialSlot[Any]], list[AuthenticationMechanism[Any, Any, UserT]]]:
        slots: list[CredentialSlot[Any]] = []
        mechanisms: list[AuthenticationMechanism[Any, Any, UserT]] = []
        if self.config.api_key is not None:
            api_key_slot, api_key_mechanism, api_key_service = cast(
                "tuple[CredentialSlot[Any], AuthenticationMechanism[Any, Any, UserT], object]",
                self.config.api_key.build(),
            )
            slots.append(api_key_slot)
            mechanisms.append(api_key_mechanism)
            self._api_key_service = api_key_service
        for iap_config in self.config.iap_configs:
            iap_slot, iap_mechanism = iap_config.build()
            slots.append(iap_slot)
            mechanisms.append(iap_mechanism)
        return slots, mechanisms

    def _build_websocket_connect_tokens(self, app: Litestar) -> WebSocketConnectTokenIssuer:
        websocket_config = self._active_websocket()
        connect_token_store = websocket_config.connect_token_store
        if connect_token_store is None:
            message = (
                "WebSocket connect token minting requires SecurityConfig.websocket.connect_token_store to be configured"
            )
            raise ImproperlyConfiguredException(detail=message)
        return WebSocketConnectTokenIssuer(
            app=app,
            store=connect_token_store,
            clock=websocket_config.clock,
            ttl=websocket_config.connect_token_ttl,
            allowed_native_origins=websocket_config.allowed_native_origins,
        )

    def _provide_websocket_connect_tokens(self, scope: Scope) -> WebSocketConnectTokenIssuer:
        """Provide the configured issuer for one-time WebSocket connect tokens on Litestar 2."""
        return self._build_websocket_connect_tokens(Litestar.from_scope(scope))

    def _provide_websocket_connect_tokens_connection(
        self, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> WebSocketConnectTokenIssuer:
        """Provide the configured issuer for one-time WebSocket connect tokens on Litestar 3."""
        return self._build_websocket_connect_tokens(connection.app)

    @staticmethod
    def _closing_lifespan(
        closers: Sequence[Callable[[], Awaitable[None]]],
        *,
        error_message: str | None = None,
        on_enter: Callable[[], Awaitable[None]] | None = None,
    ) -> Callable[[Litestar], AbstractAsyncContextManager[None]]:
        active = 0

        @asynccontextmanager
        async def lifespan(_app: Litestar) -> AsyncGenerator[None, None]:
            nonlocal active
            try:
                active += 1
                if active == 1 and on_enter is not None:
                    await on_enter()
                yield
            finally:
                active -= 1
                if active == 0:
                    primary_error = sys.exc_info()[1]
                    results = await asyncio.gather(*(close() for close in closers), return_exceptions=True)
                    failures = [result for result in results if isinstance(result, BaseException)]
                    if failures:
                        if primary_error is not None:
                            _LOGGER.warning(
                                "%s while handling %s",
                                error_message or "Security resource shutdown failed",
                                type(primary_error).__name__,
                                exc_info=(type(failures[0]), failures[0], failures[0].__traceback__),
                            )
                        elif error_message is not None:
                            raise ImproperlyConfiguredException(detail=error_message) from failures[0]
                        else:
                            raise failures[0]

        return lifespan

    def _configure_api_key_lifespan(self, app_config: AppConfig) -> None:
        api_key_service = self._api_key_service
        if api_key_service is None:
            return
        if self._api_key_lifespan is None:
            self._api_key_lifespan = self._closing_lifespan((cast("Any", api_key_service).close,))
        self._append_lifespan(app_config, self._api_key_lifespan)

    def _configure_bearer_lifespan(self, app_config: AppConfig, registry: AuthenticationRegistry[UserT]) -> None:
        bearer_mechanism = registry.get_mechanism_for_slot("authorization.bearer")
        if bearer_mechanism is None or not getattr(bearer_mechanism.authenticator, "has_closable_verifiers", False):
            return
        if self._bearer_lifespan is None:
            self._bearer_lifespan = self._closing_lifespan(
                (cast("Any", bearer_mechanism.authenticator).aclose,), error_message="Bearer verifier shutdown failed"
            )
        self._append_lifespan(app_config, self._bearer_lifespan)

    @staticmethod
    def _converts_to_problem_details(app_config: AppConfig) -> bool:
        """Report whether the application converts every HTTP exception to problem details.

        Presence of the plugin is not the trigger. ``ProblemDetailsConfig``
        leaves ``enable_for_all_http_exceptions`` off, and a plugin in that
        default state registers one handler for ``ProblemDetailsException``
        alone - which the generated routes never raise, so nothing they send
        changes. Rewriting the document on presence would publish a shape no
        response actually takes.

        The match is on the class rather than on a name string, so a Litestar
        reorganization fails at import instead of silently detecting nothing.
        A configuration converting only selected exception types is left
        undetected: which statuses it reaches depends on the exact types the
        generated routes raise on each path, which no per-route specification
        can state.

        Args:
            app_config: The application configuration being extended.

        Returns:
            Whether raised denials reach the wire as problem details.
        """
        from litestar.plugins.problem_details import ProblemDetailsPlugin  # noqa: PLC0415

        return any(
            plugin.config.enable_for_all_http_exceptions
            for plugin in app_config.plugins
            if isinstance(plugin, ProblemDetailsPlugin)
        )

    def _configure_exclusion_report(self, app_config: AppConfig) -> None:
        """Warn at startup when configured exclusion patterns match no registered route.

        All routes are compiled once application startup runs, and warning rather
        than raising matches Litestar's own posture so environment-specific or
        optional-plugin route patterns stay valid while surfacing accidental typos.
        """
        if not self.config.exclude:
            return
        if self._exclusion_lifespan is None:
            compiler = cast("RouteCompiler[UserT]", self._route_compiler)

            @asynccontextmanager
            async def exclusion_lifespan(_app: Litestar) -> AsyncGenerator[None, None]:
                unmatched = compiler.unmatched_exclusions()
                if unmatched:
                    message = f"Litestar Security exclusion patterns match no registered route: {', '.join(unmatched)}"
                    warn(message, category=LitestarWarning, stacklevel=1)
                yield

            self._exclusion_lifespan = exclusion_lifespan
        self._append_lifespan(app_config, self._exclusion_lifespan)

    @staticmethod
    def _iter_route_security_configs(app_config: AppConfig) -> Iterator[RouteSecurity]:
        seen: set[int] = set()
        roots: list[object] = [app_config]
        openapi_router = (
            getattr(app_config.openapi_config, "openapi_router", None)
            if app_config.openapi_config is not None
            else None
        )
        if openapi_router is not None:
            roots.append(openapi_router)
        roots.extend(app_config.route_handlers)
        for root in roots:
            layers = (root,) if root is app_config else iter_handler_layers(root)
            for layer in layers:
                if id(layer) in seen:
                    continue
                seen.add(id(layer))
                configs = layer_attr(layer, "plugin_configs")
                if not isinstance(configs, Sequence) or isinstance(configs, (str, bytes)):
                    continue
                for item in cast("Sequence[object]", configs):
                    if isinstance(item, RouteSecurity):
                        yield item

    @classmethod
    def _has_route_headers(cls, app_config: AppConfig) -> bool:
        return any(cfg.headers is not None for cfg in cls._iter_route_security_configs(app_config))

    @classmethod
    def _has_route_rate_limits(cls, app_config: AppConfig) -> bool:
        return any(
            isinstance(cfg.rate_limits, tuple) and bool(cfg.rate_limits)
            for cfg in cls._iter_route_security_configs(app_config)
        )

    def _has_csp_nonces(self, app_config: AppConfig) -> bool:
        headers = self.config.headers
        if headers is not None and headers.csp is not None and bool(headers.csp.nonce_directives):
            return True
        return any(
            isinstance(cfg.headers, SecurityHeadersConfig)
            and cfg.headers.csp is not None
            and bool(cfg.headers.csp.nonce_directives)
            for cfg in self._iter_route_security_configs(app_config)
        )

    def _validate_dependency_map(
        self, dependencies: object, owner: str, *, csp_nonce_provider: object | None = None
    ) -> None:
        if dependencies is None:
            return
        expected: dict[object, object] = {}
        expected.update(self._providers.items())
        expected.update(self._type_providers.items())
        if csp_nonce_provider is not None:
            expected["csp_nonce"] = csp_nonce_provider
        for key, provider in iter_dependency_entries(dependencies):
            if key in expected and provider is not expected[key]:
                message = f"Reserved security dependency {key!r} collides at the {owner} ownership level"
                raise ImproperlyConfiguredException(detail=message)

    @staticmethod
    def _validate_native_security(app_config: AppConfig) -> None:
        if app_config.security:
            message = "Application config contains competing native Litestar security declarations"
            raise ImproperlyConfiguredException(detail=message)
        if app_config.openapi_config is not None and app_config.openapi_config.security:
            message = "OpenAPI config contains competing root native security declarations"
            raise ImproperlyConfiguredException(detail=message)
        for route_handler in app_config.route_handlers:
            for layer in iter_handler_layers(route_handler):
                native_security = layer_attr(layer, "security")
                layer_opt = layer_attr(layer, "opt")
                if (
                    isinstance(native_security, Sequence)
                    and not isinstance(native_security, str)
                    and native_security
                    and not (isinstance(layer_opt, Mapping) and OPENAPI_SECURITY_OPT_KEY in layer_opt)
                ):
                    owner = SecurityPlugin._owner_name(layer).title()
                    message = f"{owner} contains competing native Litestar security declarations"
                    raise ImproperlyConfiguredException(detail=message)

    def _csrf_runtime_cookies(
        self, app_config: AppConfig, native_sessions: Sequence[tuple[int, object]]
    ) -> tuple[CSRFConfig | None, str | None, frozenset[str]]:
        native_csrf = app_config.csrf_config if self.config.csrf_exempt_header_credentials else None
        if native_csrf is None:
            return None, None, frozenset()
        session_cookie: str | None = None
        if native_sessions:
            backend = self._native_session_backend(native_sessions[0][1])
            session_cookie = getattr(getattr(backend, "config", None), "key", None)
        extra_cookies: frozenset[str] = frozenset()
        if self._active_oauth() is not None:
            from litestar_security.providers.oauth import OAUTH_BINDING_COOKIE_NAME  # noqa: PLC0415

            extra_cookies = frozenset({OAUTH_BINDING_COOKIE_NAME})
        return native_csrf, session_cookie, extra_cookies

    def _configure_csrf(self, app_config: AppConfig) -> None:
        existing = app_config.csrf_config
        if existing is not None:
            self._validate_csrf_config(existing)
        if existing is not None and self.config.external_csrf is not None:
            message = "Security configuration cannot combine native and external CSRF enforcement"
            raise ImproperlyConfiguredException(detail=message)
        if existing is None and self.config.csrf_exempt_header_credentials:
            message = "Header credential CSRF exemption requires native Litestar CSRF"
            raise ImproperlyConfiguredException(detail=message)

    @staticmethod
    def _validate_csrf_config(config: object) -> None:
        if not isinstance(config, CSRFConfig):
            message = "Native CSRF configuration must be a Litestar CSRFConfig"
            raise ImproperlyConfiguredException(detail=message)
        if config.exclude is not None or getattr(config, "exclude_path_pattern", None) is not None:
            message = (
                "Native CSRF path exclusions are forbidden; use compiled route policy (`auth=`) or csrf_required=True"
            )
            raise ImproperlyConfiguredException(detail=message)
        try:
            safe_methods = frozenset(config.safe_methods)
        except TypeError as exc:
            message = "Native CSRF safe methods must contain only safe HTTP methods"
            raise ImproperlyConfiguredException(detail=message) from exc
        unsafe_methods = safe_methods.difference(SAFE_HTTP_METHODS)
        if unsafe_methods:
            message = "Native CSRF safe methods cannot include unsafe HTTP methods"
            raise ImproperlyConfiguredException(detail=message)
        if not _REQUIRED_CSRF_SAFE_METHODS.issubset(safe_methods):
            message = "Native CSRF safe methods must include GET, HEAD, and OPTIONS"
            raise ImproperlyConfiguredException(detail=message)
        if not strict_text(config.exclude_from_csrf_key):
            message = "Native CSRF route exclusion opt key must be non-empty text"
            raise ImproperlyConfiguredException(detail=message)

    def _configure_local_auth_rate_limits(self, app_config: AppConfig) -> None:
        """Validate local authentication and bind its named rate-limit store at startup.

        The bundled limiter references a store name rather than holding an instance
        so applications can map that name onto a shared backend in ``app.stores``
        once the application is built.
        """
        local_auth = self._active_local_auth()
        if local_auth is None:
            return
        self._validate_local_auth(local_auth)
        if self._rate_limit_lifespan is None:

            @asynccontextmanager
            async def rate_limit_lifespan(app: Litestar) -> AsyncGenerator[None, None]:
                local_auth.bind_rate_limit_store(app.stores)
                yield

            self._rate_limit_lifespan = rate_limit_lifespan
        self._append_lifespan(app_config, self._rate_limit_lifespan)

    def _configure_local_auth_routes(self, app_config: AppConfig) -> None:
        local_auth = self._active_local_auth()
        if local_auth is None or not local_auth.register_routes:
            return
        cache_key = (self.config.wire_policy(), app_dependency_scope(app_config))
        route_handlers = self._local_auth_route_handlers.get(cache_key)
        if route_handlers is None:
            route_handlers = local_auth.build_route_handlers(wire=cache_key[0], dependency_scope=cache_key[1])
            self._local_auth_route_handlers[cache_key] = route_handlers
        self._append_route_handlers(app_config, "local_auth", route_handlers)

    def _configure_mfa_login(self) -> None:
        """Bind MFA-login challenges independently of generated MFA management routes."""
        mfa = self._active_mfa()
        if mfa is None or not mfa.require_at_login:
            return
        local_auth = self._active_local_auth()
        if local_auth is None:
            message = "MFA login requires local authentication"
            raise ImproperlyConfiguredException(detail=message)
        self._validate_local_auth(local_auth)
        local_auth.bind_mfa_login(mfa)

    @staticmethod
    def _shared_factor_docs(mfa: MFAConfig | None, passkeys: PasskeyConfig | None) -> RouteDocs:
        """Return the one documentation configuration the shared factor router is built with.

        MFA and passkey routes are one router, and the step-up group belongs to
        both, so two disagreeing configurations cannot both apply.

        Args:
            mfa: The MFA configuration, when it generates routes.
            passkeys: The passkey configuration, when it generates routes.

        Returns:
            The agreed documentation metadata.

        Raises:
            ImproperlyConfiguredException: If both features are configured with
                different documentation metadata.
        """
        configured = [config.docs for config in (mfa, passkeys) if config is not None]
        if any(docs != configured[0] for docs in configured):
            message = "Generated MFA and passkey routes must share one documentation configuration"
            raise ImproperlyConfiguredException(detail=message)
        return configured[0]

    def _generated_openapi_tags(self) -> tuple[Tag, ...]:
        """Return the effective tag groups every configured generated route is filed under."""
        sources: list[tuple[frozenset[str], RouteDocs]] = []
        local_auth = self._active_local_auth()
        if local_auth is not None and local_auth.register_routes:
            sources.append((LOCAL_TAG_KEYS, local_auth.docs))
        mfa = self._active_mfa()
        if mfa is not None and mfa.register_routes:
            sources.append((frozenset({"mfa", "step_up"}), mfa.docs))
        passkeys = self._active_passkeys()
        if passkeys is not None and passkeys.register_routes:
            sources.append((frozenset({"passkeys", "step_up"}), passkeys.docs))
        oauth = self._active_oauth()
        if oauth is not None and oauth.register_routes:
            oauth_keys = {"oauth.providers"} if oauth.oidc_service is None else {"oauth.providers", "oidc.logout"}
            sources.append((frozenset(oauth_keys), oauth.docs))
        return merge_route_tags(sources)

    def _configure_mfa_routes(self, app_config: AppConfig) -> None:
        mfa_config = self._active_mfa()
        passkey_config = self._active_passkeys()
        enabled_mfa = mfa_config if mfa_config is not None and mfa_config.register_routes else None
        enabled_passkeys = passkey_config if passkey_config is not None and passkey_config.register_routes else None
        if enabled_mfa is None and enabled_passkeys is None:
            return
        local_auth = self._active_local_auth()
        if local_auth is None:
            message = "Generated MFA and passkey routes require local authentication for epoch validation"
            raise ImproperlyConfiguredException(detail=message)
        prefixes = {config.route_prefix for config in (enabled_mfa, enabled_passkeys) if config is not None}
        if len(prefixes) != 1:
            message = "Generated MFA and passkey routes must share one route prefix"
            raise ImproperlyConfiguredException(detail=message)
        docs = self._shared_factor_docs(enabled_mfa, enabled_passkeys)
        step_up = (
            enabled_mfa.step_up_service
            if enabled_mfa is not None and enabled_mfa.step_up_service is not None
            else enabled_passkeys.step_up_service
            if enabled_passkeys is not None
            else None
        )
        if step_up is None:
            message = "Generated MFA and passkey routes require an atomic StepUpStore"
            raise ImproperlyConfiguredException(detail=message)
        cache_key = (self.config.wire_policy(), app_dependency_scope(app_config))
        route_handlers = self._mfa_route_handlers.get(cache_key)
        if route_handlers is None:
            from litestar_security.accounts import MFAService, PasskeyService, StepUpService, build_mfa_routes  # noqa: PLC0415

            if not isinstance(step_up, StepUpService):
                message = "Generated MFA and passkey routes require a StepUpService"
                raise ImproperlyConfiguredException(detail=message)
            if local_auth.accounts is None:
                message = "Generated MFA and passkey routes require a bound AccountStore"
                raise ImproperlyConfiguredException(detail=message)
            router = build_mfa_routes(
                step_up=step_up,
                epochs=local_auth.accounts,
                mfa=(
                    enabled_mfa.mfa_service
                    if enabled_mfa is not None and isinstance(enabled_mfa.mfa_service, MFAService)
                    else None
                ),
                passkeys=(
                    enabled_passkeys.passkey_service
                    if enabled_passkeys is not None and isinstance(enabled_passkeys.passkey_service, PasskeyService)
                    else None
                ),
                rate_limits=local_auth.rate_limits,
                client_key=local_auth.local_auth_service.client_key_for,
                local_auth=local_auth.local_auth_service,
                step_up_factors=enabled_mfa.step_up_factors if enabled_mfa is not None else FrozenDict(),
                step_up_purposes=enabled_mfa.step_up_purposes if enabled_mfa is not None else FrozenDict(),
                session_capable=local_auth.session_auth is not None,
                token_capable=local_auth.local_auth_service.refresh_tokens is not None,
                route_prefix=prefixes.pop(),
                docs=docs,
                wire=cache_key[0],
                dependency_scope=cache_key[1],
            )
            route_handlers = (router,)
            self._mfa_route_handlers[cache_key] = route_handlers
        self._append_route_handlers(app_config, "mfa", route_handlers)

    def _configure_oauth_routes(self, app_config: AppConfig) -> None:
        oauth = self._active_oauth()
        if oauth is None or not oauth.register_routes:
            return
        cache_key = (self.config.wire_policy(), app_dependency_scope(app_config))
        route_handlers = self._oauth_route_handlers.get(cache_key)
        if route_handlers is None:
            route_handlers = oauth.build_route_handlers(wire=cache_key[0], dependency_scope=cache_key[1])
            self._oauth_route_handlers[cache_key] = route_handlers
        self._append_route_handlers(app_config, "oauth", route_handlers)

    def _configure_oauth_lifespan(self, app_config: AppConfig) -> None:
        oauth = self._active_oauth()
        if oauth is None:
            return
        service = oauth.oauth_service
        close = getattr(service, "aclose", None)
        if not callable(close):
            return
        closer = cast("Callable[[], Awaitable[None]]", close)
        if self._oauth_lifespan is None:
            self._oauth_lifespan = self._closing_lifespan((closer,), error_message="OAuth provider shutdown failed")
        self._append_lifespan(app_config, self._oauth_lifespan)

    def _validate_local_session_backend(
        self, app_config: AppConfig, native_sessions: Sequence[tuple[int, object]]
    ) -> None:
        local_auth = self._active_local_auth()
        if local_auth is None or local_auth.session_auth is None:
            return
        backend = self._native_session_backend(native_sessions[0][1]) if native_sessions else None
        if backend is None:
            message = "Session local authentication requires one native Litestar session middleware"
            raise ImproperlyConfiguredException(detail=message)
        if app_config.csrf_config is None and self.config.external_csrf is None:
            message = "Session local authentication requires exactly one native or external CSRF implementation"
            raise ImproperlyConfiguredException(detail=message)
        backend_config = getattr(backend, "config", None)
        scopes = getattr(backend_config, "scopes", ())
        if not {ScopeType.HTTP, ScopeType.WEBSOCKET}.issubset(scopes):
            message = "Session local authentication requires native HTTP and WebSocket session scopes"
            raise ImproperlyConfiguredException(detail=message)
        native_cookie = getattr(backend_config, "key", None)
        csrf_cookie = app_config.csrf_config.cookie_name if app_config.csrf_config is not None else None
        binding = local_auth.session_auth.binding
        cookie_names = tuple(name for name in (native_cookie, csrf_cookie, binding.cookie_name) if name is not None)
        if len(cookie_names) != len(frozenset(cookie_names)):
            message = "Native session, CSRF, and binding cookie names must be distinct"
            raise ImproperlyConfiguredException(detail=message)
        backend_max_age = getattr(backend_config, "max_age", None)
        if not exact_int(backend_max_age) or binding.max_age > backend_max_age:
            message = "Session binding lifetime cannot exceed the native session lifetime"
            raise ImproperlyConfiguredException(detail=message)
        native_secure = getattr(backend_config, "secure", None)
        if native_secure is not True and not binding.allow_insecure:
            message = "Production native session cookies must be Secure"
            raise ImproperlyConfiguredException(detail=message)
        if getattr(backend_config, "httponly", None) is not True:
            message = "Native session cookies used for authentication must be HttpOnly"
            raise ImproperlyConfiguredException(detail=message)
        if getattr(backend_config, "samesite", None) == "none" and native_secure is not True:
            message = "Native session SameSite=None requires Secure"
            raise ImproperlyConfiguredException(detail=message)

    def _configure_local_jwks(self, app_config: AppConfig) -> None:
        if self.config.local_jwks is None:
            return
        if self._local_jwks_handler is None:
            from litestar_security.providers.jwt import build_local_jwks_handler  # noqa: PLC0415

            self._local_jwks_handler = build_local_jwks_handler(self.config.local_jwks)
        self._append_route_handlers(app_config, "local_jwks", (self._local_jwks_handler,))

    def _configure_protected_resource(self, app_config: AppConfig) -> None:
        """Register the RFC 9728 protected-resource route when route ownership is enabled.

        ``register_route=False`` keeps bearer challenge advertisement active while
        another co-installed plugin serves ``/.well-known/oauth-protected-resource``.
        """
        if self.config.protected_resource is None or not self.config.protected_resource.register_route:
            return
        if self._protected_resource_handler is None:
            from litestar_security.providers.oauth import build_protected_resource_handler  # noqa: PLC0415

            self._protected_resource_handler = build_protected_resource_handler(self.config.protected_resource)
        self._append_route_handlers(app_config, "protected_resource", (self._protected_resource_handler,))

    def _configure_jwks_lifespan(self, app_config: AppConfig) -> None:
        if not self.config.jwks_providers:
            return
        from litestar_security.providers.jwks import JWKSProvider  # noqa: PLC0415

        provider_values = cast("tuple[object, ...]", self.config.jwks_providers)
        if not all(isinstance(provider, JWKSProvider) for provider in provider_values):
            message = "JWKS lifespan providers must implement JWKSProvider"
            raise ImproperlyConfiguredException(detail=message)
        if self._jwks_lifespan is None:
            providers = tuple(self.config.jwks_providers)
            failure_mode = self.config.jwks_warmup_failure

            async def warmup() -> None:
                for provider in providers:
                    outcome = await provider.warmup(now=datetime.now(timezone.utc))
                    if isinstance(outcome, VerificationUnavailable) and failure_mode == "fail_startup":
                        message = "JWKS warmup failed during application startup"
                        raise ImproperlyConfiguredException(detail=message)

            self._jwks_lifespan = self._closing_lifespan(
                tuple(provider.aclose for provider in providers),
                error_message="JWKS provider shutdown failed",
                on_enter=warmup,
            )
        self._append_lifespan(app_config, self._jwks_lifespan)

    @staticmethod
    def _append_lifespan(
        app_config: AppConfig, handler: Callable[[Litestar], AbstractAsyncContextManager[None]]
    ) -> None:
        lifespan_handlers = cast("list[Callable[[Litestar], AbstractAsyncContextManager[None]]]", app_config.lifespan)
        if handler not in lifespan_handlers:
            lifespan_handlers.append(handler)

    def _append_route_handlers(
        self, app_config: AppConfig, feature: str, route_handlers: Sequence[Router | HTTPRouteHandler]
    ) -> None:
        token = f"{self._plugin_id}:{feature}"
        for existing in app_config.route_handlers:
            existing_opt = layer_attr(existing, "opt")
            if (
                isinstance(existing_opt, Mapping)
                and cast("Mapping[str, object]", existing_opt).get(OWNED_ROUTE_OPT_KEY) == token
            ):
                return
        for route_handler in route_handlers:
            current_opt = layer_attr(route_handler, "opt")
            updated_opt = dict(cast("Mapping[str, Any]", current_opt)) if isinstance(current_opt, Mapping) else {}
            if updated_opt.get(OWNED_ROUTE_OPT_KEY) != token:
                updated_opt[OWNED_ROUTE_OPT_KEY] = token
                route_handler.opt = updated_opt
            app_config.route_handlers.append(route_handler)

    @staticmethod
    def _is_native_session_middleware(middleware: object) -> bool:
        if isinstance(middleware, SessionMiddleware):
            return True
        candidate = middleware.middleware if isinstance(middleware, DefineMiddleware) else middleware
        return isinstance(candidate, type) and issubclass(candidate, SessionMiddleware)

    @staticmethod
    def _native_session_backend(middleware: object) -> object | None:
        if isinstance(middleware, SessionMiddleware):
            return getattr(cast("object", middleware), "backend", None)
        if isinstance(middleware, DefineMiddleware):
            return middleware.kwargs.get("backend")
        return None

    @staticmethod
    def _iter_owned_dependency_maps(app_config: AppConfig) -> Iterator[tuple[object, str]]:
        seen: set[int] = set()
        for route_handler in app_config.route_handlers:
            for layer in iter_handler_layers(route_handler):
                if id(layer) in seen:
                    continue
                seen.add(id(layer))
                yield (layer_attr(layer, "dependencies"), SecurityPlugin._owner_name(layer))

    @staticmethod
    def _provide_principal(scope: Scope) -> Principal[Any]:
        return cast("Principal[Any]", scope["user"])

    @staticmethod
    def _provide_principal_connection(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal[Any]:
        return cast("Principal[Any]", connection.scope["user"])

    @staticmethod
    def _provide_security_context(scope: Scope) -> SecurityContext:
        return cast("SecurityContext", scope["auth"])

    @staticmethod
    def _provide_security_context_connection(connection: ASGIConnection[Any, Any, Any, Any]) -> SecurityContext:
        return cast("SecurityContext", connection.scope["auth"])

    @staticmethod
    def _provide_current_user(scope: Scope) -> object:
        return cast("Principal[object]", scope["user"]).require_user()

    @staticmethod
    def _provide_current_user_connection(connection: ASGIConnection[Any, Any, Any, Any]) -> object:
        return cast("Principal[object]", connection.scope["user"]).require_user()

    @staticmethod
    def _owner_name(layer: object) -> str:
        if isinstance(layer, Router):
            return "router"
        if isinstance(layer, Controller) or (isinstance(layer, type) and issubclass(layer, Controller)):
            return "controller"
        return "handler"

    @staticmethod
    def _validate_local_auth(value: object) -> None:
        from litestar_security.accounts import LocalAuthConfig  # noqa: PLC0415

        if not isinstance(value, LocalAuthConfig):
            message = "Security local authentication must be a LocalAuthConfig"
            raise ImproperlyConfiguredException(detail=message)


RouteSecurity.plugin_class = SecurityPlugin
