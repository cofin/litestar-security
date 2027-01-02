"""Compile route security policy for runtime and native OpenAPI projection.

Acts as the sole package-internal consumer of the closed authentication policy AST.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from inspect import iscoroutine
from itertools import combinations, product
from math import comb
from re import Pattern
from re import compile as recompile
from typing import TYPE_CHECKING, Any, Generic, NoReturn, TypeVar, cast
from warnings import warn

from litestar import Response
from litestar.exceptions import ImproperlyConfiguredException, LitestarWarning
from litestar.handlers.base import BaseRouteHandler
from litestar.handlers.http_handlers import HTTPRouteHandler
from litestar.openapi.config import OpenAPIConfig
from litestar.openapi.spec import Components, Reference, SecurityRequirement, SecurityScheme, Tag
from litestar.routes import ASGIRoute, BaseRoute, HTTPRoute, WebSocketRoute

from litestar_security._compat import (
    handler_ownership_layers,
    iter_handler_layers,
    layer_attr,
    openapi_handler_modules,
    prepare_route_entry,
    replace_openapi_config,
    reset_resolved_security,
    resolve_response_class,
    resolve_security,
    route_scope_type,
)
from litestar_security._docs import converted_denial, describes_raised_denial, restated_denial
from litestar_security._internal import (
    CSRF_INTERNAL_EXCLUDE_KEY,
    GENERATED_ROUTE_OPT_KEY,
    RUNTIME_PLAN_OPT_KEY,
    SAFE_HTTP_METHODS,
    FrozenDict,
)
from litestar_security.authentication import (
    AUTH_POLICY_OPT_KEY,
    CSRF_REQUIRED_OPT_KEY,
    AuthenticationPolicy,
    AuthenticationRegistry,
    ExcludePolicy,
    MechanismPolicy,
    MechanismRequirement,
    OptionalPolicy,
    PublicPolicy,
    SecurityRuntimePlan,
    exclude,
    is_generated_options_handler,
    mechanism,
    public,
    required,
)
from litestar_security.config import ExternalCSRF, RaisedErrorSchema
from litestar_security.websocket import WebSocketSecurityConfig

if TYPE_CHECKING:
    from litestar.config.app import AppConfig

__all__ = ()

UserT = TypeVar("UserT")
OPENAPI_SECURITY_OPT_KEY = "litestar_security_openapi_security"
OWNED_ROUTE_OPT_KEY = "litestar_security_owned_route"
_CSRF_COVERAGE_OPT_KEY = "litestar_security_csrf"
_PREPARED_OPT_KEY = "litestar_security_prepared"
_OPENAPI_HANDLER_MODULES = openapi_handler_modules()
_RESERVED_OPT_KEYS = frozenset({
    AUTH_POLICY_OPT_KEY,
    CSRF_REQUIRED_OPT_KEY,
    CSRF_INTERNAL_EXCLUDE_KEY,
    _CSRF_COVERAGE_OPT_KEY,
    OPENAPI_SECURITY_OPT_KEY,
    OWNED_ROUTE_OPT_KEY,
    _PREPARED_OPT_KEY,
    GENERATED_ROUTE_OPT_KEY,
    RUNTIME_PLAN_OPT_KEY,
})
_EXCLUDE_FROM_AUTH_OPT_KEY = "exclude_from_auth"
_MISSING = object()
_GREEDY_EXCLUDE_PROBE = "/982c7064-6ac7-44b7-9be5-07a2ff6d8a92"


def _compile_exclude_pattern(exclude_patterns: Sequence[str] | str | None) -> Pattern[str] | None:
    """Compile configured route exclusion patterns into one combined regex."""
    if exclude_patterns is None:
        return None
    expression = exclude_patterns if isinstance(exclude_patterns, str) else "|".join(exclude_patterns)
    try:
        pattern = recompile(expression)
    except re.error as exc:
        message = (
            "Unable to compile exclude patterns for security policy. "
            "Please make sure you passed a valid regular expression."
        )
        raise ImproperlyConfiguredException(detail=message) from exc
    if pattern.match("/") and pattern.match(_GREEDY_EXCLUDE_PROBE):
        message = (
            f"Security exclude pattern {pattern.pattern!r} greedily matches all paths including '/' and random paths; "
            "anchor patterns explicitly if you did not intend to exclude the entire application."
        )
        warn(message, category=LitestarWarning, stacklevel=2)
    return pattern


@dataclass(slots=True)
class PolicyCompiler(Generic[UserT]):
    """Compile and cache policy plans for one immutable mechanism registry."""

    registry: AuthenticationRegistry[UserT]
    max_openapi_combinations: int = 32
    _cache: dict[tuple[AuthenticationPolicy, bool | None], SecurityRuntimePlan] = field(
        init=False, default_factory=dict[tuple[AuthenticationPolicy, bool | None], SecurityRuntimePlan], repr=False
    )
    _canonical_plans: dict[SecurityRuntimePlan, SecurityRuntimePlan] = field(
        init=False, default_factory=dict[SecurityRuntimePlan, SecurityRuntimePlan], repr=False
    )

    def compile(self, policy: AuthenticationPolicy, *, csrf_required: bool | None = None) -> SecurityRuntimePlan:
        """Return the identity-stable plan for a normalized policy.

        Args:
            policy: The policy to compile.
            csrf_required: Override CSRF coverage, or ``None`` to derive it.

        Returns:
            The compiled plan. Equal policies share one object, so route lookup
            can compare plans by identity.
        """
        key = (policy, csrf_required)
        if cached := self._cache.get(key):
            return cached
        plan = self._compile(policy, csrf_required=csrf_required)
        plan = self._canonical_plans.setdefault(plan, plan)
        self._cache[key] = plan
        return plan

    def _compile(self, policy: AuthenticationPolicy, *, csrf_required: bool | None) -> SecurityRuntimePlan:
        if isinstance(policy, PublicPolicy):
            return SecurityRuntimePlan(authenticate=False, csrf_required=csrf_required)
        if isinstance(policy, ExcludePolicy):
            return SecurityRuntimePlan(authenticate=False, bypass_authentication=True, csrf_required=csrf_required)
        if isinstance(policy, OptionalPolicy):
            allow_anonymous = True
            expression = policy.policy
        else:
            allow_anonymous = False
            expression = policy
        if not isinstance(expression, MechanismPolicy):
            message = "Authentication policy must be created by a Litestar Security policy helper"
            raise ImproperlyConfiguredException(detail=message)
        requirements = self._requirements(expression)
        alternatives: tuple[tuple[MechanismRequirement, ...], ...]
        if expression.operator == "any_of":
            alternatives = tuple((requirement,) for requirement in requirements)
        elif expression.operator == "all_of":
            alternatives = (requirements,)
        else:
            count = cast("int", expression.count)
            combination_count = comb(len(requirements), count)
            if combination_count > self.max_openapi_combinations:
                message = (
                    f"at_least({count}) over {len(requirements)} participants expands to {combination_count} "
                    f"OpenAPI combinations, exceeding cap {self.max_openapi_combinations}"
                )
                raise ImproperlyConfiguredException(detail=message)
            alternatives = tuple(combinations(requirements, count))
        return SecurityRuntimePlan(
            authenticate=True,
            required=not allow_anonymous,
            alternatives=alternatives,
            allow_anonymous=allow_anonymous,
            csrf_required=csrf_required,
        )

    def _requirements(self, policy: MechanismPolicy) -> tuple[MechanismRequirement, ...]:
        if policy.implicit:
            if not self.registry.default_mechanism_names:
                message = "Implicit required authentication needs at least one default-participating mechanism"
                raise ImproperlyConfiguredException(detail=message)
            return tuple(mechanism(name) for name in self.registry.default_mechanism_names)

        by_name = {requirement.name: requirement for requirement in policy.requirements}
        undefined = tuple(name for name in by_name if name not in self.registry.mechanism_names)
        if undefined:
            message = f"Policy references undefined authentication mechanism: {undefined[0]}"
            raise ImproperlyConfiguredException(detail=message)
        return tuple(by_name[name] for name in self.registry.mechanism_names if name in by_name)


@dataclass(frozen=True, slots=True)
class OpenAPISchemeSet:
    """Validated native OpenAPI schemes indexed by authentication mechanism."""

    by_mechanism: Mapping[str, tuple[str, SecurityScheme]]
    unique_schemes: Mapping[str, SecurityScheme]
    additional_by_mechanism: Mapping[str, tuple[tuple[str, SecurityScheme], ...]] = field(
        default_factory=lambda: FrozenDict({})
    )

    @classmethod
    def from_registry(cls, registry: AuthenticationRegistry[object]) -> "OpenAPISchemeSet":
        """Compile documentable schemes from one authentication registry.

        Args:
            registry: The compiled authentication registry.

        Returns:
            The schemes indexed by mechanism and deduplicated by scheme name.

        Raises:
            ImproperlyConfiguredException: If a mechanism declares no scheme, or
                two mechanisms declare conflicting definitions under one name.
        """
        by_mechanism: dict[str, tuple[str, SecurityScheme]] = {}
        additional_by_mechanism: dict[str, tuple[tuple[str, SecurityScheme], ...]] = {}
        unique_schemes: dict[str, SecurityScheme] = {}
        for mechanism_name in registry.mechanism_names:
            mechanism_value = registry.get_mechanism(mechanism_name)
            scheme_name = mechanism_value.scheme_name
            scheme = mechanism_value.security_scheme
            if scheme_name is None or scheme is None:
                message = f"Authentication mechanism {mechanism_name} has no native OpenAPI security scheme"
                raise ImproperlyConfiguredException(detail=message)
            cls._register_unique_scheme(unique_schemes, scheme_name, scheme)
            by_mechanism[mechanism_name] = (scheme_name, scheme)
            additional_items = tuple(mechanism_value.additional_security_schemes.items())
            for extra_name, extra_scheme in additional_items:
                cls._register_unique_scheme(unique_schemes, extra_name, extra_scheme)
            if additional_items:
                additional_by_mechanism[mechanism_name] = additional_items
        return cls(
            by_mechanism=FrozenDict(by_mechanism),
            unique_schemes=FrozenDict(unique_schemes),
            additional_by_mechanism=FrozenDict(additional_by_mechanism),
        )

    def project(self, plan: SecurityRuntimePlan) -> list[SecurityRequirement]:
        """Project one runtime plan into native OpenAPI requirements.

        Args:
            plan: The compiled runtime plan.

        Returns:
            The security requirements for the operation. An empty requirement
            represents anonymous access.

        Raises:
            ImproperlyConfiguredException: If a scheme is given scopes it cannot
                express, or one requirement assigns conflicting scopes to a scheme.
        """
        if not plan.authenticate:
            return [{}]
        projection: list[SecurityRequirement] = []
        if plan.allow_anonymous:
            projection.append({})
        for alternative in plan.alternatives:
            participant_options: list[tuple[tuple[str, list[str]], ...]] = []
            for participant in alternative:
                primary = self.by_mechanism[participant.name]
                candidates = (primary, *self.additional_by_mechanism.get(participant.name, ()))
                options: list[tuple[str, list[str]]] = []
                for scheme_name, scheme in candidates:
                    if participant.scopes and scheme.type not in {"oauth2", "openIdConnect"}:
                        message = f"OpenAPI security scheme {scheme_name} does not support OAuth or OIDC scopes"
                        raise ImproperlyConfiguredException(detail=message)
                    options.append((scheme_name, list(participant.scopes)))
                participant_options.append(tuple(options))
            for combination in product(*participant_options):
                requirement: SecurityRequirement = {}
                for scheme_name, scopes in combination:
                    if scheme_name in requirement and requirement[scheme_name] != scopes:
                        message = f"OpenAPI security scheme {scheme_name} has conflicting scopes in one requirement"
                        raise ImproperlyConfiguredException(detail=message)
                    requirement[scheme_name] = scopes
                projection.append(requirement)
        return projection

    @staticmethod
    def _register_unique_scheme(
        unique_schemes: dict[str, SecurityScheme], scheme_name: str, scheme: SecurityScheme
    ) -> None:
        if existing := unique_schemes.get(scheme_name):
            if existing != scheme:
                message = f"Conflicting native OpenAPI security scheme: {scheme_name}"
                raise ImproperlyConfiguredException(detail=message)
        else:
            unique_schemes[scheme_name] = scheme


def prepare_openapi_config(config: OpenAPIConfig, schemes: OpenAPISchemeSet) -> OpenAPIConfig:
    """Copy an OpenAPI config with a separate native scheme contribution.

    Args:
        config: The application's OpenAPI configuration.
        schemes: The schemes compiled from the authentication registry.

    Returns:
        The same object when nothing needs adding, otherwise a copy carrying the
        contributed schemes in their own components entry.

    Raises:
        ImproperlyConfiguredException: If the application already declares a
            scheme of the same name with a different definition.
    """
    components = config.components if isinstance(config.components, list) else [config.components]
    contribution: dict[str, SecurityScheme | Reference] = dict(schemes.unique_schemes)
    for existing_components in components:
        for name, existing in (existing_components.security_schemes or {}).items():
            if name not in contribution:
                continue
            if contribution[name] != existing:
                message = f"Conflicting native OpenAPI security scheme: {name}"
                raise ImproperlyConfiguredException(detail=message)
            contribution.pop(name)
    if not contribution:
        return config
    return replace_openapi_config(config, components=[*components, Components(security_schemes=contribution)])


def merge_openapi_tags(config: OpenAPIConfig, tags: Sequence[Tag]) -> OpenAPIConfig:
    """Copy an OpenAPI config with descriptions for undeclared generated-route tag groups.

    A tag description is documentation rather than policy, so a name the application
    already declared keeps the application's version instead of raising: the generated
    routes still land in that group, described the way its owner chose.
    """
    declared = {tag.name for tag in config.tags or ()}
    contribution = [tag for tag in tags if tag.name not in declared]
    if not contribution:
        return config
    return replace_openapi_config(config, tags=[*(config.tags or ()), *contribution])


@dataclass(slots=True)
class RouteCompiler(Generic[UserT]):
    """Compile one effective runtime plan for every registered Litestar handler."""

    registry: AuthenticationRegistry[UserT]
    openapi_config: OpenAPIConfig | None = None
    max_openapi_combinations: int = 32
    csrf_exclude_key: str | None = None
    exclude_opt_key: str = _EXCLUDE_FROM_AUTH_OPT_KEY
    external_csrf: ExternalCSRF | None = None
    csrf_exempt_header_credentials: bool = False
    websocket_config: WebSocketSecurityConfig = field(default_factory=WebSocketSecurityConfig)
    exclude: Sequence[str] | str | None = None
    converts_to_problem_details: bool = False
    raised_error_schema: RaisedErrorSchema | None = None
    schemes: OpenAPISchemeSet | None = field(default=None, repr=False)
    route_config_type: type[Any] | None = field(default=None, repr=False)
    _policy_compiler: PolicyCompiler[UserT] = field(init=False, repr=False)
    _exclude_pattern: Pattern[str] | None = field(init=False, repr=False)
    _reported_exclusions: tuple[tuple[str, Pattern[str]], ...] = field(init=False, repr=False)
    _matched_exclusions: set[str] = field(init=False, repr=False, default_factory=set[str])
    _reported_response_classes: set[type] = field(init=False, repr=False, default_factory=set[type])
    _plans: dict[BaseRouteHandler, SecurityRuntimePlan] = field(
        init=False, repr=False, default_factory=dict[BaseRouteHandler, SecurityRuntimePlan]
    )
    _openapi_router_opt: Mapping[str, object] | None = field(init=False, default=None, repr=False)
    _openapi_router_config: Any = field(init=False, default=None, repr=False)

    def __post_init__(self) -> None:
        """Create the policy compiler, exclusion patterns, and OpenAPI scheme set."""
        if self.csrf_exclude_key in _RESERVED_OPT_KEYS:
            message = "Native CSRF exclusion opt key collides with reserved Litestar Security metadata"
            raise ImproperlyConfiguredException(detail=message)
        if self.exclude_opt_key in _RESERVED_OPT_KEYS:
            message = "Route exclusion opt key collides with reserved Litestar Security metadata"
            raise ImproperlyConfiguredException(detail=message)
        self._exclude_pattern = _compile_exclude_pattern(self.exclude)
        sources = (self.exclude,) if isinstance(self.exclude, str) else tuple(self.exclude or ())
        self._reported_exclusions = tuple((source, recompile(source)) for source in sources)
        self._policy_compiler = PolicyCompiler(self.registry, max_openapi_combinations=self.max_openapi_combinations)
        if self.openapi_config is None:
            self.schemes = None
        elif self.schemes is None:
            self.schemes = OpenAPISchemeSet.from_registry(cast("AuthenticationRegistry[object]", self.registry))

    def plan_for(self, route_handler: object) -> SecurityRuntimePlan | None:
        """Return the compiled runtime plan recorded for one registered handler."""
        if isinstance(route_handler, BaseRouteHandler):
            return self._plans.get(route_handler)
        return None

    def has_compiled_rate_limits(self, app_config: "AppConfig | None" = None) -> bool:
        """Return whether any compiled route plan carries non-empty rate limits."""
        if any(isinstance(plan.rate_limits, tuple) and bool(plan.rate_limits) for plan in self._plans.values()):
            return True
        if app_config is None:
            return False
        roots: list[object] = list(app_config.route_handlers)
        openapi_router = (
            getattr(app_config.openapi_config, "openapi_router", None)
            if app_config.openapi_config is not None
            else None
        )
        if openapi_router is not None:
            roots.append(openapi_router)
        for root in roots:
            for layer in iter_handler_layers(root):
                layer_opt = layer_attr(layer, "opt")
                if not isinstance(layer_opt, Mapping):
                    continue
                plan = cast("Mapping[str, object]", layer_opt).get(RUNTIME_PLAN_OPT_KEY)
                if (
                    isinstance(plan, SecurityRuntimePlan)
                    and isinstance(plan.rate_limits, tuple)
                    and bool(plan.rate_limits)
                ):
                    return True
        return False

    def prepare_app_config(self, app_config: "AppConfig") -> None:
        """Compile unmerged route trees before registration without mutating shared handlers.

        All handler-level metadata required before Litestar builds routes
        (restated generated error responses, native CSRF exclusions, projected
        OpenAPI security requirements, and layer-resolved runtime plans) is
        attached to cloned handlers here so ``receive_route`` never mutates
        prepared handlers.
        """
        app_prefix = getattr(app_config, "path", "") or ""
        openapi_config = app_config.openapi_config
        openapi_router = getattr(openapi_config, "openapi_router", None) if openapi_config is not None else None
        if openapi_router is not None:
            router_opt = layer_attr(openapi_router, "opt")
            self._openapi_router_opt = (
                dict(cast("Mapping[str, object]", router_opt)) if isinstance(router_opt, Mapping) else None
            )
            self._openapi_router_config = self._layer_route_config(openapi_router)
            prepared_router = prepare_route_entry(
                openapi_router, prefix=app_prefix, ancestor_layers=(app_config,), prepare_handler=self._prepare_handler
            )
            if prepared_router is not openapi_router and openapi_config is not None:
                app_config.openapi_config = replace_openapi_config(openapi_config, openapi_router=prepared_router)

        replaced = False
        updated_entries: list[object] = []
        for entry in app_config.route_handlers:
            prepared_entry = prepare_route_entry(
                entry, prefix=app_prefix, ancestor_layers=(app_config,), prepare_handler=self._prepare_handler
            )
            if prepared_entry is not entry:
                replaced = True
            updated_entries.append(prepared_entry)
        if replaced:
            app_config.route_handlers = cast("list[Any]", updated_entries)

    def receive_route(self, route: BaseRoute) -> None:
        """Record compiled runtime plans for one registered native route.

        Handlers already prepared during :meth:`prepare_app_config` are left
        untouched. Unprepared late HTTP routes (such as OpenAPI schema routes
        or sibling-plugin routes registered after ``SecurityPlugin``) receive
        compiled native CSRF opt keys and projected OpenAPI security
        requirements while leaving ``responses`` untouched.

        Args:
            route: The route to compile or verify.

        Raises:
            ImproperlyConfiguredException: If the route declares invalid policy
                metadata, competes with a native security declaration, or requires
                CSRF coverage the application has not configured.
        """
        if isinstance(route, HTTPRoute):
            for route_handler in route.route_handlers:
                self._receive_http_handler(route, route_handler)
            return
        if isinstance(route, WebSocketRoute):
            self._receive_non_http_handler(route, route.route_handler, is_websocket=True)
            return
        asgi_route = cast("ASGIRoute", route)
        self._receive_non_http_handler(asgi_route, asgi_route.route_handler, is_websocket=False)

    def unmatched_exclusions(self) -> tuple[str, ...]:
        """Report configured exclusion patterns that no compiled route has matched.

        Returns:
            The configured patterns, in declaration order, whose own expression
            matched no route path seen so far.
        """
        return tuple(source for source, _ in self._reported_exclusions if source not in self._matched_exclusions)

    def _prepare_handler(
        self, route_handler: Any, path: str, scope_type: str, layers: tuple[object, ...]
    ) -> dict[str, Any]:
        if isinstance(route_handler, HTTPRouteHandler):
            if is_generated_options_handler(route_handler.fn):
                return {}
            return self._prepare_http_handler(route_handler, path, scope_type, layers)
        is_websocket = scope_type == "websocket"
        self._reject_csrf_metadata(path, scope_type, route_handler, layers)
        policy = self._resolve_route_policy(path, scope_type, route_handler, layers)
        if isinstance(policy, PublicPolicy) and policy.issue_csrf_cookie:
            self._raise_handler_error(
                path, scope_type, route_handler, "Public CSRF cookie issuance is supported only on safe HTTP routes"
            )
        plan = self._compile_policy(path, scope_type, route_handler, policy)
        merged_cfg = self._resolve_merged_route_security(layers, route_handler)
        plan = self._attach_route_security(plan, merged_cfg)
        if (
            is_websocket
            and not (self.websocket_config.allowed_origins or self.websocket_config.allowed_native_origins)
            and any(self.registry.get_mechanism(name).session_capable for name in plan.participant_names or ())
        ):
            self._raise_handler_error(
                path, scope_type, route_handler, "Session-capable security requires a trusted WebSocket Origin"
            )
        return self._prepared_opt_changes(route_handler, plan=plan)

    def _prepare_http_handler(
        self, route_handler: HTTPRouteHandler, path: str, scope_type: str, layers: tuple[object, ...]
    ) -> dict[str, Any]:
        changes: dict[str, Any] = {}
        restated = self._restated_denial_responses(route_handler, layers)
        if restated is not None:
            changes["responses"] = restated
        policy = self._resolve_route_policy(path, scope_type, route_handler, layers)
        csrf_override = self._http_csrf_override(path, scope_type, route_handler, layers)
        plan = self._compile_http_policy(path, scope_type, route_handler, policy, csrf_override=csrf_override)
        merged_cfg = self._resolve_merged_route_security(layers, route_handler)
        plan = self._attach_route_security(plan, merged_cfg)
        plan, csrf_opt_updates = self._compute_csrf_enforcement(path, scope_type, route_handler, policy, plan)
        opt_updates: dict[str, Any] = {**csrf_opt_updates}
        if self.schemes is not None:
            projection, canonical = self._compute_openapi_security(path, scope_type, route_handler, layers, plan)
            if (
                list(cast("Sequence[SecurityRequirement]", getattr(route_handler, "security", None) or ()))
                != projection
                or route_handler.opt.get(OPENAPI_SECURITY_OPT_KEY) != canonical
            ):
                changes["security"] = projection
                opt_updates[OPENAPI_SECURITY_OPT_KEY] = canonical
        changes.update(self._prepared_opt_changes(route_handler, plan=plan, extra_opt=opt_updates))
        return changes

    def _prepared_opt_changes(
        self, route_handler: Any, *, plan: SecurityRuntimePlan, extra_opt: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        current_opt = self._layer_opt_map(route_handler)
        updates: dict[str, Any] = dict(extra_opt or ())
        updates[RUNTIME_PLAN_OPT_KEY] = plan
        updates[_PREPARED_OPT_KEY] = True
        if all(key in current_opt and current_opt[key] == value for key, value in updates.items()):
            return {}
        return {"opt": {**current_opt, **updates}}

    def _receive_http_handler(self, route: HTTPRoute, route_handler: HTTPRouteHandler) -> None:
        self._report_customized_response_class(route, route_handler)
        if self._record_prepared_plan(route, route_handler):
            return
        scope_type = route_scope_type(route)
        layers = self._runtime_layers(route_handler)
        policy = self._resolve_route_policy(route.path, scope_type, route_handler, layers, layers_merged=True)
        csrf_override = (
            False
            if not isinstance(policy, ExcludePolicy) and is_generated_options_handler(route_handler.fn)
            else self._http_csrf_override(route.path, scope_type, route_handler, layers)
        )
        plan = self._compile_http_policy(route.path, scope_type, route_handler, policy, csrf_override=csrf_override)
        merged_cfg = self._resolve_merged_route_security(layers, route_handler, layers_merged=True)
        plan = self._attach_route_security(plan, merged_cfg)
        plan, csrf_opt_updates = self._compute_csrf_enforcement(route.path, scope_type, route_handler, policy, plan)
        if csrf_opt_updates:
            route_handler.opt.update(csrf_opt_updates)
        if self.schemes is not None:
            projection, canonical = self._compute_openapi_security(route.path, scope_type, route_handler, layers, plan)
            route_handler.security = projection
            reset_resolved_security(route_handler)
            route_handler.opt[OPENAPI_SECURITY_OPT_KEY] = canonical
        self._record_plan(route, route_handler, plan)

    def _receive_non_http_handler(
        self, route: BaseRoute, route_handler: BaseRouteHandler, *, is_websocket: bool
    ) -> None:
        if self._record_prepared_plan(route, route_handler):
            return
        scope_type = route_scope_type(route)
        layers = self._runtime_layers(route_handler)
        self._reject_csrf_metadata(route.path, scope_type, route_handler, layers)
        policy = self._resolve_route_policy(route.path, scope_type, route_handler, layers, layers_merged=True)
        if isinstance(policy, PublicPolicy) and policy.issue_csrf_cookie:
            self._raise_handler_error(
                route.path,
                scope_type,
                route_handler,
                "Public CSRF cookie issuance is supported only on safe HTTP routes",
            )
        plan = self._compile_policy(route.path, scope_type, route_handler, policy)
        merged_cfg = self._resolve_merged_route_security(layers, route_handler, layers_merged=True)
        plan = self._attach_route_security(plan, merged_cfg)
        if (
            is_websocket
            and not (self.websocket_config.allowed_origins or self.websocket_config.allowed_native_origins)
            and any(self.registry.get_mechanism(name).session_capable for name in plan.participant_names or ())
        ):
            self._raise_handler_error(
                route.path, scope_type, route_handler, "Session-capable security requires a trusted WebSocket Origin"
            )
        self._record_plan(route, route_handler, plan)

    def _record_prepared_plan(self, route: BaseRoute, route_handler: BaseRouteHandler) -> bool:
        if route_handler.opt.get(_PREPARED_OPT_KEY) is not True:
            return False
        scope_type = route_scope_type(route)
        self._is_excluded(route.path)
        prepared = route_handler.opt.get(RUNTIME_PLAN_OPT_KEY)
        if not isinstance(prepared, SecurityRuntimePlan):
            self._raise_handler_error(
                route.path, scope_type, route_handler, "Conflicting compiled security runtime plan"
            )
        if isinstance(route_handler, HTTPRouteHandler) and not (
            prepared.bypass_authentication and prepared.csrf_required is not True
        ):
            desired_exclusion = not bool(prepared.csrf_required)
            native_exclusion = desired_exclusion or prepared.csrf_header_exemption
            self._validate_csrf_metadata(
                route.path,
                scope_type,
                route_handler,
                desired_exclusion=desired_exclusion,
                native_exclusion=native_exclusion,
            )
        self._record_plan(route, route_handler, prepared)
        return True

    def _record_plan(self, route: BaseRoute, route_handler: BaseRouteHandler, plan: SecurityRuntimePlan) -> None:
        scope_type = route_scope_type(route)
        existing_in_map = self._plans.get(route_handler)
        if existing_in_map is not None and existing_in_map != plan:
            self._raise_handler_error(
                route.path, scope_type, route_handler, "Conflicting compiled security runtime plan"
            )
        existing_in_opt = route_handler.opt.get(RUNTIME_PLAN_OPT_KEY)
        if existing_in_opt is not None and existing_in_opt != plan:
            self._raise_handler_error(
                route.path, scope_type, route_handler, "Conflicting compiled security runtime plan"
            )
        self._plans[route_handler] = existing_in_map if existing_in_map is not None else plan

    def _runtime_layers(self, route_handler: BaseRouteHandler) -> tuple[object, ...] | None:
        return handler_ownership_layers(route_handler)

    def _report_customized_response_class(self, route: HTTPRoute, route_handler: HTTPRouteHandler) -> None:
        """Report once that a generated route no longer renders through Litestar's own response."""
        if not route_handler.opt.get(GENERATED_ROUTE_OPT_KEY) or is_generated_options_handler(route_handler.fn):
            return
        resolved = resolve_response_class(route_handler)
        if resolved is Response or resolved in self._reported_response_classes or self.raised_error_schema is not None:
            return
        self._reported_response_classes.add(resolved)
        message = (
            f"Generated Litestar Security routes resolve the response class {resolved.__qualname__!r} "
            f"rather than Litestar's own, first at {route.path}. The documented response schemas describe "
            "what the handlers return, so a response class that reshapes the body makes them inaccurate."
        )
        warn(message, category=LitestarWarning, stacklevel=1)

    def _restated_denial_responses(
        self, route_handler: HTTPRouteHandler, layers: tuple[object, ...]
    ) -> dict[int, Any] | None:
        """Build restated error responses for generated routes when problem details or custom schema applies."""
        is_generated = any(
            isinstance(layer_opt := layer_attr(layer, "opt"), Mapping)
            and cast("Mapping[str, object]", layer_opt).get(GENERATED_ROUTE_OPT_KEY)
            for layer in layers
        )
        if not is_generated:
            return None
        declaration = self.raised_error_schema
        if declaration is None and not self.converts_to_problem_details:
            return None
        responses = route_handler.responses
        if not responses or not any(describes_raised_denial(spec) for spec in responses.values()):
            return None
        return {
            status: (
                restated_denial(declaration.schema, declaration.media_type, spec.description)
                if declaration is not None and describes_raised_denial(spec)
                else converted_denial(spec.description)
                if describes_raised_denial(spec)
                else spec
            )
            for status, spec in responses.items()
        }

    def _compile_http_policy(
        self,
        path: str,
        scope_type: str,
        route_handler: HTTPRouteHandler,
        policy: AuthenticationPolicy,
        *,
        csrf_override: bool | None,
    ) -> SecurityRuntimePlan:
        """Compile an HTTP policy with derived or handler-overridden CSRF semantics."""
        base_plan = self._compile_policy(path, scope_type, route_handler, policy)
        derived = not isinstance(policy, ExcludePolicy) and any(
            self.registry.get_mechanism(name).session_capable
            for name in self.registry.mechanism_names
            if any(requirement.name == name for alternative in base_plan.alternatives for requirement in alternative)
        )
        effective = derived if csrf_override is None else csrf_override
        if isinstance(policy, PublicPolicy) and policy.issue_csrf_cookie and csrf_override is not False:
            if self.csrf_exclude_key is None or not route_handler.http_methods <= SAFE_HTTP_METHODS:
                self._raise_handler_error(
                    path,
                    scope_type,
                    route_handler,
                    "Public CSRF cookie issuance requires native CSRF and a safe HTTP handler",
                )
            effective = True
        plan = self._compile_policy(path, scope_type, route_handler, policy, csrf_required=effective)
        header_only_alternative = any(
            bool(alternative)
            and all(self.registry.get_mechanism(requirement.name).header_credential for requirement in alternative)
            for alternative in base_plan.alternatives
        )
        if (
            derived
            and csrf_override is None
            and self.csrf_exempt_header_credentials
            and header_only_alternative
            and not (route_handler.http_methods <= SAFE_HTTP_METHODS)
        ):
            return replace(plan, csrf_header_exemption=True)
        return plan

    def _compute_csrf_enforcement(
        self,
        path: str,
        scope_type: str,
        route_handler: HTTPRouteHandler,
        policy: AuthenticationPolicy,
        plan: SecurityRuntimePlan,
    ) -> tuple[SecurityRuntimePlan, dict[str, Any]]:
        """Validate CSRF coverage and return the compiled plan plus any native exclusion opt updates."""
        native = self.csrf_exclude_key is not None
        if isinstance(policy, ExcludePolicy) and plan.csrf_required is not True:
            return plan, {}
        desired_exclusion = not bool(plan.csrf_required)
        native_exclusion = desired_exclusion or plan.csrf_header_exemption
        self._validate_csrf_metadata(
            path, scope_type, route_handler, desired_exclusion=desired_exclusion, native_exclusion=native_exclusion
        )
        enforcement = self._resolve_csrf_enforcement(path, scope_type, route_handler, plan, native=native)
        compiled = replace(plan, csrf_enforcement=enforcement)
        existing_plan = route_handler.opt.get(RUNTIME_PLAN_OPT_KEY)
        if existing_plan == compiled:
            return cast("SecurityRuntimePlan", existing_plan), {}
        if enforcement not in {None, "native"}:
            self._validate_external_csrf(path, scope_type, route_handler, policy)
        opt_updates: dict[str, Any] = {}
        if native:
            if native_exclusion:
                opt_updates[cast("str", self.csrf_exclude_key)] = True
            opt_updates[_CSRF_COVERAGE_OPT_KEY] = desired_exclusion
        return compiled, opt_updates

    def _validate_csrf_metadata(
        self,
        path: str,
        scope_type: str,
        route_handler: HTTPRouteHandler,
        *,
        desired_exclusion: bool,
        native_exclusion: bool,
    ) -> None:
        if CSRF_INTERNAL_EXCLUDE_KEY in route_handler.opt:
            self._raise_handler_error(path, scope_type, route_handler, "Internal CSRF exclusion metadata is reserved")
        marker = route_handler.opt.get(_CSRF_COVERAGE_OPT_KEY)
        existing = (
            route_handler.opt.get(self.csrf_exclude_key, _MISSING) if self.csrf_exclude_key is not None else _MISSING
        )
        if marker is None and existing is not _MISSING:
            if existing is not True:
                self._raise_handler_error(
                    path, scope_type, route_handler, "Native CSRF exclusions must be exactly True"
                )
            if not desired_exclusion:
                self._raise_handler_error(
                    path, scope_type, route_handler, "Session-capable routes cannot exclude native CSRF"
                )
        elif marker is not None and (
            marker != desired_exclusion
            or (native_exclusion and existing is not True)
            or (not native_exclusion and existing is not _MISSING)
        ):
            self._raise_handler_error(path, scope_type, route_handler, "Conflicting compiled native CSRF coverage")

    def _resolve_csrf_enforcement(
        self, path: str, scope_type: str, route_handler: HTTPRouteHandler, plan: SecurityRuntimePlan, *, native: bool
    ) -> str | None:
        if plan.csrf_required:
            if native:
                return "native"
            if self.external_csrf is not None:
                return self.external_csrf.name
            self._raise_handler_error(
                path, scope_type, route_handler, "Route requires native CSRF or a named ExternalCSRF"
            )
        return None

    def _validate_external_csrf(
        self, path: str, scope_type: str, route_handler: HTTPRouteHandler, policy: AuthenticationPolicy
    ) -> None:
        external = cast("ExternalCSRF", self.external_csrf)
        for method in sorted(route_handler.http_methods):
            result = cast("object", external.validate(path, method, policy))
            if iscoroutine(result):
                result.close()
            if result is not True:
                self._raise_handler_error(
                    path,
                    scope_type,
                    route_handler,
                    f"External CSRF integration {external.name} rejected coverage for {method}",
                )

    @staticmethod
    def _layer_opt_map(layer: object) -> Mapping[str, object]:
        raw = layer_attr(layer, "opt")
        return cast("Mapping[str, object]", raw) if isinstance(raw, Mapping) else {}

    def _resolve_route_policy(
        self,
        path: str,
        scope_type: str,
        route_handler: Any,
        layers: tuple[object, ...] | None,
        *,
        layers_merged: bool = False,
    ) -> AuthenticationPolicy:
        """Resolve the effective route policy across path exclusions, framework routes, and defaults."""
        resolved_policy = self._resolve_effective_policy(
            path, scope_type, route_handler, layers, layers_merged=layers_merged
        )
        if self._is_excluded(path):
            if resolved_policy is not None and not isinstance(resolved_policy, ExcludePolicy):
                self._raise_handler_error(
                    path, scope_type, route_handler, "Route declares auth but matches a security exclusion pattern"
                )
            return exclude()
        if isinstance(route_handler, HTTPRouteHandler) and is_generated_options_handler(route_handler.fn):
            return public()
        if isinstance(route_handler, HTTPRouteHandler) and self._is_openapi_handler(route_handler):
            return self._nearest_non_application_policy(path, scope_type, route_handler, layers) or public()
        if resolved_policy is not None:
            return resolved_policy
        return required() if self.registry.mechanism_names else public()

    def _is_excluded(self, path: str) -> bool:
        if self._exclude_pattern is None or not self._exclude_pattern.match(path):
            return False
        self._matched_exclusions.update(source for source, pattern in self._reported_exclusions if pattern.match(path))
        return True

    def _compile_policy(
        self,
        path: str,
        scope_type: str,
        route_handler: BaseRouteHandler,
        policy: AuthenticationPolicy,
        *,
        csrf_required: bool | None = None,
    ) -> SecurityRuntimePlan:
        try:
            return self._policy_compiler.compile(policy, csrf_required=csrf_required)
        except ImproperlyConfiguredException as exc:
            self._raise_handler_error(path, scope_type, route_handler, exc.detail)

    def _resolve_effective_policy(
        self,
        path: str,
        scope_type: str,
        route_handler: BaseRouteHandler,
        layers: tuple[object, ...] | None,
        *,
        layers_merged: bool = False,
    ) -> AuthenticationPolicy | None:
        """Resolve effective auth policy or exclusion innermost-first across layers.

        When ``layers`` is unavailable (a late or dynamic route on Litestar 3),
        merged handler ``opt`` is inspected and an ambiguous combination of both
        ``auth`` and truthy ``exclude_from_auth`` fails closed.
        """
        if layers is None:
            return self._resolve_flat_opt_policy(path, scope_type, route_handler)
        return self._resolve_layered_opt_policy(path, scope_type, route_handler, layers, layers_merged=layers_merged)

    def _layer_route_config(self, layer: object) -> Any:
        if self.route_config_type is None:
            return None
        configs = layer_attr(layer, "plugin_configs")
        if not isinstance(configs, Sequence) or isinstance(configs, (str, bytes)):
            return None
        matched: list[Any] = [
            item for item in cast("Sequence[object]", configs) if isinstance(item, self.route_config_type)
        ]
        if not matched:
            return None
        merged: Any = matched[0]
        for item in matched[1:]:
            merged = item.merge(merged)
        return merged

    @staticmethod
    def _opt_drops_outer_require(
        layer_opt: Mapping[str, object],
        exclude_opt_key: str,
        *,
        is_merged_inner: bool,
        owner_policies: Sequence[object],
        owner_excludes: Sequence[object],
    ) -> bool:
        opt_policy = layer_opt.get(AUTH_POLICY_OPT_KEY)
        opt_excluded = layer_opt.get(exclude_opt_key, _MISSING)
        if is_merged_inner:
            if any(existing is opt_policy for existing in owner_policies):
                opt_policy = None
            if opt_excluded is not _MISSING and owner_excludes and owner_excludes[-1] == opt_excluded:
                opt_excluded = _MISSING
        return isinstance(opt_policy, (PublicPolicy, ExcludePolicy)) or bool(
            opt_excluded is not _MISSING and opt_excluded
        )

    def _resolve_merged_route_security(
        self, layers: tuple[object, ...] | None, route_handler: BaseRouteHandler, *, layers_merged: bool = False
    ) -> Any:
        if layers is None:
            return self._layer_route_config(route_handler)
        merged: Any = None
        owner_policies: list[object] = []
        owner_excludes: list[object] = []
        last_index = len(layers) - 1
        for index, layer in enumerate(layers):
            is_inner_handler = index == last_index
            layer_cfg = self._layer_route_config(layer)
            layer_opt = self._layer_opt_map(layer)
            if layer_cfg is not None:
                merged = layer_cfg if merged is None else layer_cfg.merge(merged)
            if merged is not None:
                drops_via_opt = self._opt_drops_outer_require(
                    layer_opt,
                    self.exclude_opt_key,
                    is_merged_inner=is_inner_handler and layers_merged,
                    owner_policies=owner_policies,
                    owner_excludes=owner_excludes,
                )
                cfg_has_require = layer_cfg is not None and bool(getattr(layer_cfg, "require", ()))
                if drops_via_opt and not cfg_has_require:
                    had_outer_csrf = bool(getattr(merged, "has_outer_csrf", False))
                    merged = replace(merged, require=())
                    if had_outer_csrf:
                        object.__setattr__(merged, "_csrf_from_outer", True)
            if not is_inner_handler:
                if AUTH_POLICY_OPT_KEY in layer_opt:
                    owner_policies.append(layer_opt[AUTH_POLICY_OPT_KEY])
                if self.exclude_opt_key in layer_opt:
                    owner_excludes.append(layer_opt[self.exclude_opt_key])
        return merged

    @staticmethod
    def _attach_route_security(plan: SecurityRuntimePlan, cfg: object) -> SecurityRuntimePlan:
        if cfg is None:
            return plan
        return replace(
            plan,
            require=cast("tuple[Any, ...]", getattr(cfg, "require", ())),
            headers=cast("Any", getattr(cfg, "headers", None)),
            rate_limits=cast("Any", getattr(cfg, "rate_limits", None)),
        )

    @staticmethod
    def _policy_from_route_config(cfg: object) -> AuthenticationPolicy | None:
        if cfg is None:
            return None
        if getattr(cfg, "exclude_from_auth", None) is True:
            return exclude()
        auth = getattr(cfg, "auth", None)
        return cast("AuthenticationPolicy", auth) if auth is not None else None

    def _validate_layer_sources(
        self,
        path: str,
        scope_type: str,
        route_handler: BaseRouteHandler,
        opt_state: tuple[AuthenticationPolicy | None, bool | None, bool],
        cfg: object,
    ) -> tuple[AuthenticationPolicy | None, bool | None]:
        opt_policy, opt_excluded, has_opt_policy_key = opt_state
        cfg_policy = cast("AuthenticationPolicy | None", getattr(cfg, "auth", None)) if cfg is not None else None
        cfg_excluded = cast("bool | None", getattr(cfg, "exclude_from_auth", None)) if cfg is not None else None
        cfg_csrf = cast("bool | None", getattr(cfg, "csrf_required", None)) if cfg is not None else None
        has_cfg_policy_key = cfg_policy is not None or cfg_excluded is not None or cfg_csrf is not None
        if (has_opt_policy_key or opt_policy is not None or opt_excluded is not None) and has_cfg_policy_key:
            self._raise_handler_error(
                path, scope_type, route_handler, "Route mixes opt and RouteSecurity policy keys on the same layer"
            )
        if (opt_excluded is True or cfg_excluded is True) and (opt_policy is not None or cfg_policy is not None):
            self._raise_handler_error(path, scope_type, route_handler, "Route declares both auth and exclude_from_auth")
        return (cfg_policy if cfg_policy is not None else opt_policy, cfg_excluded)

    def _opt_has_policy_key(self, opt_map: Mapping[str, object]) -> bool:
        return AUTH_POLICY_OPT_KEY in opt_map or self.exclude_opt_key in opt_map or CSRF_REQUIRED_OPT_KEY in opt_map

    def _resolve_flat_opt_policy(self, path: str, scope_type: str, route_handler: Any) -> AuthenticationPolicy | None:
        opt_map = self._layer_opt_map(route_handler)
        cfg = self._layer_route_config(route_handler)
        opt_excluded = bool(opt_map[self.exclude_opt_key]) if self.exclude_opt_key in opt_map else None
        handler_policy = self._policy_from_opt(path, scope_type, route_handler, opt_map)
        effective_policy, cfg_excluded = self._validate_layer_sources(
            path, scope_type, route_handler, (handler_policy, opt_excluded, self._opt_has_policy_key(opt_map)), cfg
        )
        if cfg_excluded is True:
            return exclude()
        if effective_policy is not None:
            return effective_policy
        if cfg_excluded is False:
            return None
        return exclude() if opt_excluded else None

    def _collect_owner_policies(
        self, path: str, scope_type: str, route_handler: BaseRouteHandler, layers: tuple[object, ...]
    ) -> tuple[
        dict[str, object], list[tuple[AuthenticationPolicy | None, bool | None, bool]], list[Mapping[str, object]]
    ]:
        merged_opt: dict[str, object] = {}
        owners: list[tuple[AuthenticationPolicy | None, bool | None, bool]] = []
        owner_opt_maps: list[Mapping[str, object]] = []
        for layer in layers[:-1]:
            opt_map = self._layer_opt_map(layer)
            owner_opt_maps.append(opt_map)
            if opt_map:
                merged_opt.update(opt_map)
            opt_excluded = bool(opt_map[self.exclude_opt_key]) if self.exclude_opt_key in opt_map else None
            opt_policy = self._policy_from_opt(path, scope_type, route_handler, opt_map)
            cfg = self._layer_route_config(layer)
            layer_policy, cfg_excluded = self._validate_layer_sources(
                path, scope_type, route_handler, (opt_policy, opt_excluded, self._opt_has_policy_key(opt_map)), cfg
            )
            layer_excluded = cfg_excluded if cfg_excluded is not None else opt_excluded
            owners.append((layer_policy, layer_excluded, cfg_excluded is not None))
        return merged_opt, owners, owner_opt_maps

    @staticmethod
    def _resolve_owner_fallback(
        owners: Sequence[tuple[AuthenticationPolicy | None, bool | None, bool]],
        *,
        excluded: bool,
        handler_policy: AuthenticationPolicy | None,
    ) -> AuthenticationPolicy | None:
        for owner_policy, owner_excluded, from_cfg in reversed(owners):
            if owner_policy is not None:
                return owner_policy
            if owner_excluded is False:
                return None
            if owner_excluded is True and (from_cfg or excluded):
                return exclude()
        return exclude() if excluded else handler_policy

    def _resolve_layered_opt_policy(
        self, path: str, scope_type: str, route_handler: Any, layers: tuple[object, ...], *, layers_merged: bool = False
    ) -> AuthenticationPolicy | None:
        merged_opt, owners, owner_opt_maps = self._collect_owner_policies(path, scope_type, route_handler, layers)
        handler_opt = self._layer_opt_map(route_handler)
        merged_opt.update(handler_opt)
        excluded = bool(merged_opt.get(self.exclude_opt_key))
        handler_cfg = self._layer_route_config(route_handler)
        handler_policy = self._policy_from_opt(path, scope_type, route_handler, handler_opt)
        handler_declared_exclude = bool(handler_opt.get(self.exclude_opt_key)) and not any(
            owner_excluded is True for _, owner_excluded, _ in owners
        )
        handler_declared_policy = handler_policy is not None and all(
            owner_policy is not handler_policy for owner_policy, _, _ in owners
        )
        if layers_merged:
            owner_exclude_values = [
                owner_opt[self.exclude_opt_key] for owner_opt in owner_opt_maps if self.exclude_opt_key in owner_opt
            ]
            handler_has_opt_policy_key = (
                (
                    AUTH_POLICY_OPT_KEY in handler_opt
                    and all(
                        owner_opt.get(AUTH_POLICY_OPT_KEY, _MISSING) is not handler_opt[AUTH_POLICY_OPT_KEY]
                        for owner_opt in owner_opt_maps
                    )
                )
                or (
                    self.exclude_opt_key in handler_opt
                    and (not owner_exclude_values or owner_exclude_values[-1] != handler_opt[self.exclude_opt_key])
                )
                or (
                    CSRF_REQUIRED_OPT_KEY in handler_opt
                    and not any(CSRF_REQUIRED_OPT_KEY in owner_opt for owner_opt in owner_opt_maps)
                )
            )
        else:
            handler_has_opt_policy_key = self._opt_has_policy_key(handler_opt)
        effective_handler_policy, cfg_excluded = self._validate_layer_sources(
            path,
            scope_type,
            route_handler,
            (
                handler_policy if handler_declared_policy else None,
                True if handler_declared_exclude else None,
                handler_has_opt_policy_key,
            ),
            handler_cfg,
        )
        if handler_declared_exclude or cfg_excluded is True:
            return exclude()
        if effective_handler_policy is not None:
            return effective_handler_policy
        if cfg_excluded is False:
            return None
        return self._resolve_owner_fallback(owners, excluded=excluded, handler_policy=handler_policy)

    def _policy_from_openapi_layer(
        self,
        path: str,
        scope_type: str,
        route_handler: HTTPRouteHandler,
        opt_map: Mapping[str, object] | None,
        cfg: object,
    ) -> AuthenticationPolicy | None:
        policy = self._policy_from_route_config(cfg)
        if policy is not None or opt_map is None:
            return policy
        opt_policy = self._policy_from_opt(path, scope_type, route_handler, opt_map)
        if opt_policy is not None:
            return opt_policy
        return exclude() if opt_map.get(self.exclude_opt_key) else None

    def _nearest_non_application_policy(
        self, path: str, scope_type: str, route_handler: HTTPRouteHandler, layers: tuple[object, ...] | None
    ) -> AuthenticationPolicy | None:
        """Resolve the policy an owning layer declares for a Litestar OpenAPI handler."""
        if layers is None:
            return self._policy_from_openapi_layer(
                path, scope_type, route_handler, self._openapi_router_opt, self._openapi_router_config
            )
        for layer in reversed(layers[1:-1]):
            layer_opt = layer_attr(layer, "opt")
            opt_map = cast("Mapping[str, object]", layer_opt) if isinstance(layer_opt, Mapping) else None
            policy = self._policy_from_openapi_layer(
                path, scope_type, route_handler, opt_map, self._layer_route_config(layer)
            )
            if policy is not None:
                return policy
        return None

    def _policy_from_opt(
        self, path: str, scope_type: str, route_handler: BaseRouteHandler, opt: Mapping[str, object]
    ) -> AuthenticationPolicy | None:
        if AUTH_POLICY_OPT_KEY not in opt:
            return None
        value = opt[AUTH_POLICY_OPT_KEY]
        if not isinstance(value, AuthenticationPolicy):
            self._raise_handler_error(path, scope_type, route_handler, "Invalid Litestar Security auth policy")
        return value

    def _http_csrf_override(
        self, path: str, scope_type: str, route_handler: HTTPRouteHandler, layers: tuple[object, ...] | None
    ) -> bool | None:
        if layers is not None:
            for layer in layers[:-1]:
                layer_opt = layer_attr(layer, "opt")
                layer_cfg = self._layer_route_config(layer)
                if (isinstance(layer_opt, Mapping) and CSRF_REQUIRED_OPT_KEY in layer_opt) or (
                    layer_cfg is not None and layer_cfg.csrf_required is not None
                ):
                    self._raise_handler_error(
                        path,
                        scope_type,
                        route_handler,
                        "csrf_required is supported only on individual HTTP route handlers",
                    )
        handler_cfg = self._layer_route_config(route_handler)
        if handler_cfg is not None and handler_cfg.has_outer_csrf:
            self._raise_handler_error(
                path, scope_type, route_handler, "csrf_required is supported only on individual HTTP route handlers"
            )
        if CSRF_REQUIRED_OPT_KEY in route_handler.opt:
            if route_handler.opt[CSRF_REQUIRED_OPT_KEY] is not True:
                self._raise_handler_error(
                    path, scope_type, route_handler, "csrf_required must be exactly True when present"
                )
            return True
        if handler_cfg is not None and handler_cfg.csrf_required is True:
            return True
        return None

    def _reject_csrf_metadata(
        self, path: str, scope_type: str, route_handler: BaseRouteHandler, layers: tuple[object, ...] | None
    ) -> None:
        check_layers = layers if layers is not None else (route_handler,)
        for layer in check_layers:
            layer_opt = layer_attr(layer, "opt")
            layer_cfg = self._layer_route_config(layer)
            if (isinstance(layer_opt, Mapping) and CSRF_REQUIRED_OPT_KEY in layer_opt) or (
                layer_cfg is not None and (layer_cfg.csrf_required is not None or layer_cfg.has_outer_csrf)
            ):
                self._raise_handler_error(
                    path, scope_type, route_handler, "csrf_required is supported only on HTTP routes"
                )

    def _is_openapi_handler(self, route_handler: HTTPRouteHandler) -> bool:
        """Report whether a handler is one Litestar generated to serve the schema."""
        if self.openapi_config is None:
            return False
        return getattr(route_handler.fn, "__module__", None) in _OPENAPI_HANDLER_MODULES

    def _compute_openapi_security(
        self,
        path: str,
        scope_type: str,
        route_handler: HTTPRouteHandler,
        layers: tuple[object, ...] | None,
        plan: SecurityRuntimePlan,
    ) -> tuple[list[SecurityRequirement], tuple[tuple[tuple[str, tuple[str, ...]], ...], ...]]:
        """Validate competing native security declarations and return projected requirements."""
        schemes = cast("OpenAPISchemeSet", self.schemes)
        try:
            projection = schemes.project(plan)
        except ImproperlyConfiguredException as exc:
            self._raise_handler_error(path, scope_type, route_handler, exc.detail)
        canonical = tuple(tuple((name, tuple(scopes)) for name, scopes in item.items()) for item in projection)
        existing_canonical = route_handler.opt.get(OPENAPI_SECURITY_OPT_KEY)
        if layers is not None:
            for layer in layers:
                native_security = layer_attr(layer, "security")
                if not isinstance(native_security, Sequence) or isinstance(native_security, str) or not native_security:
                    continue
                if (
                    layer is route_handler
                    and existing_canonical == canonical
                    and list(cast("Sequence[SecurityRequirement]", native_security)) == projection
                ):
                    continue
                self._raise_handler_error(
                    path, scope_type, route_handler, "Competing native Litestar security declaration"
                )
        else:
            native_security = resolve_security(route_handler)
            if native_security and not (
                existing_canonical == canonical
                and list(cast("Sequence[SecurityRequirement]", native_security)) == projection
            ):
                self._raise_handler_error(
                    path, scope_type, route_handler, "Competing native Litestar security declaration"
                )
        return projection, canonical

    @staticmethod
    def _raise_handler_error(path: str, scope_type: str, route_handler: BaseRouteHandler, detail: str) -> NoReturn:
        methods = getattr(route_handler, "http_methods", None)
        method = ",".join(sorted(methods)) if methods else scope_type
        message = f"{detail} for {method} {path}"
        raise ImproperlyConfiguredException(detail=message)
