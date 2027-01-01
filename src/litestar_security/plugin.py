"""Litestar Security plugin integration."""

import asyncio
import logging
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeAlias, TypeVar, cast
from warnings import warn

from litestar import Litestar
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.connection import ASGIConnection
from litestar.controller import Controller
from litestar.di import NamedDependency
from litestar.enums import ScopeType
from litestar.exceptions import ImproperlyConfiguredException, LitestarWarning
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
)
from litestar_security._docs import LOCAL_TAG_KEYS, RouteDocs, merge_route_tags
from litestar_security._internal import SAFE_HTTP_METHODS, exact_int, strict_text
from litestar_security._openapi import (
    OPENAPI_SECURITY_OPT_KEY,
    OpenAPISchemeSet,
    RouteCompiler,
    merge_openapi_tags,
    prepare_openapi_config,
)
from litestar_security.authentication import (
    AuthenticationMechanism,
    AuthenticationPolicy,
    AuthenticationRegistry,
    CredentialSlot,
    SecurityMiddlewareWrapper,
    SecurityRuntimeConfig,
    SecurityRuntimePlan,
    VerificationUnavailable,
)
from litestar_security.config import MFAConfig, PasskeyConfig, SecurityConfig
from litestar_security.context import Principal, SecurityContext
from litestar_security.headers import CSPHook, configure_security_headers
from litestar_security.websocket import WebSocketConnectTokenIssuer

if TYPE_CHECKING:
    from click import Group as ClickGroup

__all__ = ("CurrentUser", "SecurityPlugin", "SecurityRouteConfig")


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


@dataclass(frozen=True, slots=True)
class SecurityRouteConfig(PluginConfigBase):
    """Per-layer route policy configuration for :class:`SecurityPlugin` on Litestar 3.

    Attach via ``plugin_configs=[SecurityRouteConfig(...)]`` on ``Litestar``,
    ``Router``, ``Controller``, or route decorators. Closest layer wins when
    Litestar merges layers, while ``csrf_required=True`` is valid only on
    individual HTTP route handlers.
    """

    plugin_class: ClassVar[type[Any]]
    auth: AuthenticationPolicy | None = None
    exclude_from_auth: bool | None = None
    csrf_required: bool | None = None
    _csrf_from_outer: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate policy, exclusion, and CSRF override values eagerly."""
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

    @property
    def has_outer_csrf(self) -> bool:
        """Return whether an outer merged layer declared ``csrf_required``."""
        return self._csrf_from_outer

    def merge(self, outer: object) -> "SecurityRouteConfig":
        """Merge an outer layer's security config with this inner layer's config.

        The closest layer declaring ``auth`` or ``exclude_from_auth`` wins. If
        this layer declares only ``csrf_required``, it inherits the outer
        layer's ``auth`` and ``exclude_from_auth``.
        """
        if not isinstance(outer, SecurityRouteConfig):
            return self
        has_inner_policy = self.auth is not None or self.exclude_from_auth is not None
        auth = self.auth if has_inner_policy else outer.auth
        exclude_from_auth = self.exclude_from_auth if has_inner_policy else outer.exclude_from_auth
        csrf_required = self.csrf_required if self.csrf_required is not None else outer.csrf_required
        merged = SecurityRouteConfig(auth=auth, exclude_from_auth=exclude_from_auth, csrf_required=csrf_required)
        if outer.csrf_required is not None or outer.has_outer_csrf:
            object.__setattr__(merged, "_csrf_from_outer", True)
        return merged

    def alters_schema(self, mode: str) -> bool:
        """Security route configuration does not alter decoded or encoded JSON schemas."""
        del mode
        return False


class SecurityPlugin(
    InitPlugin, ReceiveRoutePlugin, CLIPlugin, ConfigurablePluginBase["SecurityRouteConfig"], Generic[UserT]
):
    """Expose the Litestar Security configuration and CLI integration points."""

    __slots__ = (
        "_api_key_lifespan",
        "_api_key_service",
        "_bearer_lifespan",
        "_exclusion_lifespan",
        "_headers_hooks",
        "_jwks_lifespan",
        "_local_auth_route_handlers",
        "_mfa_route_handlers",
        "_middleware",
        "_oauth_lifespan",
        "_oauth_route_handlers",
        "_prepared_route_entries",
        "_providers",
        "_rate_limit_lifespan",
        "_route_compiler",
        "_runtime_config",
        "_type_providers",
        "config",
    )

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
        self._api_key_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._api_key_service: object | None = None
        self._bearer_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._local_auth_route_handlers: tuple[Router, ...] | None = None
        self._mfa_route_handlers: tuple[Router, ...] | None = None
        self._oauth_route_handlers: tuple[Router, ...] | None = None
        self._prepared_route_entries: dict[int, object] = {}
        self._oauth_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._rate_limit_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None
        self._exclusion_lifespan: Callable[[Litestar], AbstractAsyncContextManager[None]] | None = None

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
        self._configure_local_auth_rate_limits(app_config)
        self._configure_mfa_login()
        self._configure_local_auth_routes(app_config)
        self._configure_mfa_routes(app_config)
        self._configure_oauth_routes(app_config)
        self._configure_oauth_lifespan(app_config)
        self._configure_local_jwks(app_config)
        self._configure_protected_resource(app_config)
        self._configure_jwks_lifespan(app_config)
        self._validate_dependency_map(app_config.dependencies, "application")
        self._validate_native_security(app_config)
        csp_nonce_provider = app_config.dependencies.get("csp_nonce") if self._has_csp_nonces() else None
        for dependencies, owner in self._iter_owned_dependency_maps(app_config):
            self._validate_dependency_map(dependencies, owner, csp_nonce_provider=csp_nonce_provider)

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
                websocket_config=self.config.websocket,
                exclude=self.config.exclude,
                exclude_opt_key=self.config.exclude_opt_key,
                converts_to_problem_details=self._converts_to_problem_details(app_config),
                raised_error_schema=self.config.raised_error_schema,
                schemes=schemes,
                route_config_type=SecurityRouteConfig,
            )
        self._prepared_route_entries.update(self._route_compiler.prepare_app_config(app_config))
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
            app_dependencies = cast("dict[Any, Any]", app_config.dependencies)
            for key, provider in self._type_providers.items():
                app_dependencies.setdefault(key, provider)
        for name, value in _SIGNATURE_NAMESPACE.items():
            app_config.signature_namespace.setdefault(name, value)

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

    def on_cli_init(self, cli: "ClickGroup") -> None:
        """Attach the security command group to the Litestar CLI.

        Args:
            cli: The root Litestar CLI group.
        """
        from litestar_security._cli import register  # noqa: PLC0415 - the CLI registrar loads only when the CLI runs

        register(cli)

    def _configure_headers(self, app_config: AppConfig) -> None:
        headers = self.config.headers
        if headers is not None:
            self._headers_hooks = configure_security_headers(app_config, headers, self._headers_hooks)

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
            local_auth = self.config.local_auth
            if local_auth is not None and local_auth.bearer_slot is not None:
                from litestar_security.providers.jwt import CompositeBearerConfig, extend_composite_bearer  # noqa: PLC0415 - deferred to break an import cycle

                bearer_resolver = local_auth.bearer_resolver
                if bearer_resolver is None:  # pragma: no cover - LocalAuthConfig invariant
                    message = "Local token authentication resolver is unavailable"
                    raise ImproperlyConfiguredException(detail=message)
                physical_slots = tuple(slot for slot in slots if slot.name == "authorization.bearer")
                bearer_mechanisms = tuple(
                    mechanism for mechanism in mechanisms if mechanism.authenticator.slot == "authorization.bearer"
                )
                if not physical_slots and not bearer_mechanisms:
                    bearer_slot, bearer_mechanism = CompositeBearerConfig(
                        mechanism_name="bearer", slots=(local_auth.bearer_slot,)
                    ).build(bearer_resolver, scheme_name="bearer")
                    slots.append(bearer_slot)
                    mechanisms.append(bearer_mechanism)
                elif len(physical_slots) == len(bearer_mechanisms) == 1:
                    existing = bearer_mechanisms[0]
                    if local_auth.register_routes and existing.authenticator.name != "bearer":
                        message = (
                            "Generated local token routes require the composite bearer mechanism to be named 'bearer'"
                        )
                        raise ImproperlyConfiguredException(detail=message)
                    try:
                        extended = extend_composite_bearer(existing, local_auth.bearer_slot, bearer_resolver)
                    except ImproperlyConfiguredException as exc:
                        message = "Local token authentication requires the application's sole composite bearer owner"
                        raise ImproperlyConfiguredException(detail=message) from exc
                    mechanisms[mechanisms.index(existing)] = extended
                else:
                    message = "Local token authentication requires exactly one composite bearer owner"
                    raise ImproperlyConfiguredException(detail=message)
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
                websocket=self.config.websocket,
                plan_lookup=self._lookup_runtime_plan,
                native_csrf=native_csrf,
                csrf_session_cookie=session_cookie,
                csrf_extra_cookies=csrf_extra_cookies,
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
        if self.config.service_token is not None:
            service_slot, service_mechanism = self.config.service_token.build()
            slots.append(service_slot)
            mechanisms.append(cast("AuthenticationMechanism[Any, Any, UserT]", service_mechanism))
        return slots, mechanisms

    def _build_websocket_connect_tokens(self, app: Litestar) -> WebSocketConnectTokenIssuer:
        websocket_config = self.config.websocket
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
        @asynccontextmanager
        async def lifespan(_app: Litestar) -> AsyncGenerator[None, None]:
            try:
                if on_enter is not None:
                    await on_enter()
                yield
            finally:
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
        from litestar.plugins.problem_details import ProblemDetailsPlugin  # noqa: PLC0415 - the problem-details tree loads only when detected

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

    def _has_csp_nonces(self) -> bool:
        headers = self.config.headers
        return headers is not None and headers.csp is not None and bool(headers.csp.nonce_directives)

    def _validate_dependency_map(
        self, dependencies: object, owner: str, *, csp_nonce_provider: object | None = None
    ) -> None:
        if dependencies is None:
            return
        expected: dict[object, object] = dict(self._providers.items())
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
        if self.config.oauth is not None:
            from litestar_security.providers.oauth import OAUTH_BINDING_COOKIE_NAME  # noqa: PLC0415 - the OAuth tree loads only when configured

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
        local_auth = self.config.local_auth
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
        local_auth = self.config.local_auth
        if local_auth is None or not local_auth.register_routes:
            return
        route_handlers = self._local_auth_route_handlers
        if route_handlers is None:
            route_handlers = local_auth.build_route_handlers(
                wire=self.config.wire_policy(), dependency_scope=app_dependency_scope(app_config)
            )
            self._local_auth_route_handlers = route_handlers
        self._append_route_handlers(app_config, route_handlers)

    def _configure_mfa_login(self) -> None:
        """Bind MFA-login challenges independently of generated MFA management routes."""
        mfa = self.config.mfa
        if mfa is None or not mfa.require_at_login:
            return
        local_auth = self.config.local_auth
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
        local_auth = self.config.local_auth
        if local_auth is not None and local_auth.register_routes:
            sources.append((LOCAL_TAG_KEYS, local_auth.docs))
        mfa = self.config.mfa
        if mfa is not None and mfa.register_routes:
            sources.append((frozenset({"mfa", "step_up"}), mfa.docs))
        passkeys = self.config.passkeys
        if passkeys is not None and passkeys.register_routes:
            sources.append((frozenset({"passkeys", "step_up"}), passkeys.docs))
        oauth = self.config.oauth
        if oauth is not None and oauth.register_routes:
            oauth_keys = {"oauth.providers"} if oauth.oidc_service is None else {"oauth.providers", "oidc.logout"}
            sources.append((frozenset(oauth_keys), oauth.docs))
        return merge_route_tags(sources)

    def _configure_mfa_routes(self, app_config: AppConfig) -> None:
        mfa_config = self.config.mfa
        passkey_config = self.config.passkeys
        enabled_mfa = mfa_config if mfa_config is not None and mfa_config.register_routes else None
        enabled_passkeys = passkey_config if passkey_config is not None and passkey_config.register_routes else None
        if enabled_mfa is None and enabled_passkeys is None:
            return
        local_auth = self.config.local_auth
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
        route_handlers = self._mfa_route_handlers
        if route_handlers is None:
            from litestar_security.accounts import MFAService, PasskeyService, StepUpService, build_mfa_routes  # noqa: PLC0415 - route imports remain feature-local

            if not isinstance(step_up, StepUpService):
                message = "Generated MFA and passkey routes require a StepUpService"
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
                session_capable=local_auth.session_auth is not None,
                token_capable=local_auth.local_auth_service.refresh_tokens is not None,
                route_prefix=prefixes.pop(),
                docs=docs,
                wire=self.config.wire_policy(),
                dependency_scope=app_dependency_scope(app_config),
            )
            route_handlers = (router,)
            self._mfa_route_handlers = route_handlers
        self._append_route_handlers(app_config, route_handlers)

    def _configure_oauth_routes(self, app_config: AppConfig) -> None:
        oauth = self.config.oauth
        if oauth is None or not oauth.register_routes:
            return
        route_handlers = self._oauth_route_handlers
        if route_handlers is None:
            route_handlers = oauth.build_route_handlers(
                wire=self.config.wire_policy(), dependency_scope=app_dependency_scope(app_config)
            )
            self._oauth_route_handlers = route_handlers
        self._append_route_handlers(app_config, route_handlers)

    def _configure_oauth_lifespan(self, app_config: AppConfig) -> None:
        oauth = self.config.oauth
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
        local_auth = self.config.local_auth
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
        from litestar_security.providers.jwt import build_local_jwks_handler  # noqa: PLC0415 - breaks an import cycle

        app_config.route_handlers.append(build_local_jwks_handler(self.config.local_jwks))

    def _configure_protected_resource(self, app_config: AppConfig) -> None:
        """Register the RFC 9728 protected-resource route when route ownership is enabled.

        ``register_route=False`` keeps bearer challenge advertisement active while
        another co-installed plugin serves ``/.well-known/oauth-protected-resource``.
        """
        if self.config.protected_resource is None or not self.config.protected_resource.register_route:
            return
        from litestar_security.providers.oauth import build_protected_resource_handler  # noqa: PLC0415 - the OAuth tree loads only when configured

        app_config.route_handlers.append(build_protected_resource_handler(self.config.protected_resource))

    def _configure_jwks_lifespan(self, app_config: AppConfig) -> None:
        if not self.config.jwks_providers:
            return
        from litestar_security.providers.jwks import JWKSProvider  # noqa: PLC0415 - deferred to break an import cycle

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
        lifespan_handlers = cast(
            "list[Callable[[Litestar], AbstractAsyncContextManager[None]]]",
            app_config.lifespan,  # pyright: ignore[reportUnknownMemberType] - third-party callable is untyped
        )
        if handler not in lifespan_handlers:
            lifespan_handlers.append(handler)

    def _append_route_handlers(self, app_config: AppConfig, route_handlers: Sequence[Router]) -> None:
        for route_handler in route_handlers:
            prepared = self._prepared_route_entries.get(id(route_handler))
            if not any(
                existing is route_handler or (prepared is not None and existing is prepared)
                for existing in app_config.route_handlers
            ):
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
        from litestar_security.accounts import LocalAuthConfig  # noqa: PLC0415 - account services load only when configured

        if not isinstance(value, LocalAuthConfig):
            message = "Security local authentication must be a LocalAuthConfig"
            raise ImproperlyConfiguredException(detail=message)


SecurityRouteConfig.plugin_class = SecurityPlugin
