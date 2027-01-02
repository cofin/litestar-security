"""Unit tests for pure OpenAPI configuration projection."""

import warnings
from datetime import timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, cast

import pytest
from litestar import Controller, Router, get
from litestar.config.app import AppConfig
from litestar.exceptions import ImproperlyConfiguredException, LitestarDeprecationWarning
from litestar.handlers import WebsocketListener
from litestar.openapi.config import OpenAPIConfig
from litestar.openapi.spec import Components, SecurityScheme, Tag
from litestar.routes import HTTPRoute

from litestar_security._compat import iter_handler_layers
from litestar_security._internal import RUNTIME_PLAN_OPT_KEY
from litestar_security._openapi import (
    _PREPARED_OPT_KEY,
    OPENAPI_SECURITY_OPT_KEY,
    OWNED_ROUTE_OPT_KEY,
    OpenAPISchemeSet,
    RouteCompiler,
    merge_openapi_tags,
    prepare_openapi_config,
)
from litestar_security.authentication import (
    CSRF_REQUIRED_OPT_KEY,
    AuthenticationMechanism,
    AuthenticationRegistry,
    MechanismRequirement,
    NoCredentials,
    RateLimitRule,
    SecurityRuntimePlan,
    public,
    required,
)
from litestar_security.context import Principal
from litestar_security.guards import requires_role, requires_scope
from litestar_security.headers import SecurityHeadersConfig
from litestar_security.plugin import RouteSecurity

if TYPE_CHECKING:
    from litestar.handlers.http_handlers import HTTPRouteHandler


def _scheme_set(*, scheme: SecurityScheme | None = None) -> OpenAPISchemeSet:
    scheme = scheme or SecurityScheme(type="http", scheme="bearer")
    return OpenAPISchemeSet(
        by_mechanism=MappingProxyType({"token": ("Token", scheme)}), unique_schemes=MappingProxyType({"Token": scheme})
    )


def test_openapi_scheme_projection_preserves_public_optional_and_required_shapes() -> None:
    schemes = _scheme_set()

    assert schemes.project(SecurityRuntimePlan(authenticate=False)) == [{}]
    required = SecurityRuntimePlan(
        authenticate=True, required=True, alternatives=((MechanismRequirement(name="token"),),)
    )
    optional = SecurityRuntimePlan(authenticate=True, alternatives=required.alternatives, allow_anonymous=True)
    assert schemes.project(required) == [{"Token": []}]
    assert schemes.project(optional) == [{}, {"Token": []}]


def test_openapi_scheme_projection_rejects_scopes_for_non_oauth_scheme() -> None:
    plan = SecurityRuntimePlan(
        authenticate=True,
        required=True,
        alternatives=((MechanismRequirement(name="token", scopes=frozenset({"read"})),),),
    )

    with pytest.raises(ImproperlyConfiguredException, match="does not support OAuth or OIDC scopes"):
        _scheme_set().project(plan)


def test_prepare_openapi_config_adds_only_missing_compatible_schemes() -> None:
    config = OpenAPIConfig(title="Example", version="1.0")
    prepared = prepare_openapi_config(config, _scheme_set())

    assert prepared is not config
    assert prepared.components[-1].security_schemes == {"Token": SecurityScheme(type="http", scheme="bearer")}
    assert prepare_openapi_config(prepared, _scheme_set()) is prepared


def test_prepare_openapi_config_rejects_conflicting_scheme() -> None:
    config = OpenAPIConfig(
        title="Example",
        version="1.0",
        components=[
            Components(
                security_schemes={"Token": SecurityScheme(type="apiKey", name="token", security_scheme_in="header")}
            )
        ],
    )

    with pytest.raises(ImproperlyConfiguredException, match="Conflicting native OpenAPI security scheme"):
        prepare_openapi_config(config, _scheme_set())


def test_merge_openapi_tags_preserves_declared_tags_and_stably_deduplicates() -> None:
    owned = Tag(name="accounts", description="Application wording")
    config = OpenAPIConfig(title="Example", version="1.0", tags=[owned])

    merged = merge_openapi_tags(
        config,
        [Tag(name="accounts", description="Generated wording"), Tag(name="security", description="Security routes")],
    )

    assert merged.tags == [owned, Tag(name="security", description="Security routes")]
    assert merge_openapi_tags(merged, [Tag(name="accounts"), Tag(name="security")]) is merged


class _OpenAPISlot:
    def __init__(self, name: str) -> None:
        self.name = name

    def extract(self, _connection: object) -> NoCredentials:
        return NoCredentials()


class _OpenAPIAuthenticator:
    def __init__(self, name: str, slot: str) -> None:
        self.name = name
        self.slot = slot
        self.participates_by_default = True

    async def authenticate(self, _credential: str, _connection: object) -> NoCredentials:
        return NoCredentials()


class _OpenAPIResolver:
    async def resolve(self, claims: str) -> Principal[object]:
        return Principal(id=claims)


def test_openapi_scheme_set_projects_additional_security_schemes_and_rejects_conflicts() -> None:
    header_scheme = SecurityScheme(type="apiKey", name="X-API-Key", security_scheme_in="header")
    bearer_scheme = SecurityScheme(type="http", scheme="bearer", bearer_format="lsk_<key_id>_<secret>")
    api_key_mechanism = AuthenticationMechanism(
        authenticator=_OpenAPIAuthenticator("api-key", "api-key"),  # type: ignore[arg-type]
        resolver=_OpenAPIResolver(),
        scheme_name="APIKey",
        security_scheme=header_scheme,
        additional_security_schemes={"APIKeyBearer": bearer_scheme},
    )
    registry = AuthenticationRegistry(slots=(_OpenAPISlot("api-key"),), mechanisms=(api_key_mechanism,))  # type: ignore[arg-type]
    schemes = OpenAPISchemeSet.from_registry(registry)

    assert schemes.unique_schemes == {"APIKey": header_scheme, "APIKeyBearer": bearer_scheme}
    required_plan = SecurityRuntimePlan(
        authenticate=True, required=True, alternatives=((MechanismRequirement(name="api-key"),),)
    )
    optional_plan = SecurityRuntimePlan(
        authenticate=True, alternatives=required_plan.alternatives, allow_anonymous=True
    )
    assert schemes.project(required_plan) == [{"APIKey": []}, {"APIKeyBearer": []}]
    assert schemes.project(optional_plan) == [{}, {"APIKey": []}, {"APIKeyBearer": []}]

    conflicting_mechanism = AuthenticationMechanism(
        authenticator=_OpenAPIAuthenticator("bearer", "bearer"),  # type: ignore[arg-type]
        resolver=_OpenAPIResolver(),
        scheme_name="APIKeyBearer",
        security_scheme=SecurityScheme(type="http", scheme="bearer", bearer_format="JWT"),
    )
    conflicting_registry = AuthenticationRegistry(
        slots=(_OpenAPISlot("api-key"), _OpenAPISlot("bearer")),
        mechanisms=(api_key_mechanism, conflicting_mechanism),  # type: ignore[arg-type]
    )
    with pytest.raises(ImproperlyConfiguredException, match="Conflicting native OpenAPI security scheme: APIKeyBearer"):
        OpenAPISchemeSet.from_registry(conflicting_registry)


def test_route_compiler_normalizes_schemes_from_openapi_config_and_caller_input() -> None:
    registry = AuthenticationRegistry(
        slots=(_OpenAPISlot("token"),),
        mechanisms=(
            AuthenticationMechanism(
                authenticator=_OpenAPIAuthenticator("token", "token"),  # type: ignore[arg-type]
                resolver=_OpenAPIResolver(),
                scheme_name="Token",
                security_scheme=SecurityScheme(type="http", scheme="bearer"),
            ),
        ),
    )
    precomputed = _scheme_set()
    disabled = RouteCompiler(registry, openapi_config=None, schemes=precomputed)
    assert disabled.schemes is None

    reused = RouteCompiler(registry, openapi_config=OpenAPIConfig(title="T", version="1.0"), schemes=precomputed)
    assert reused.schemes is precomputed

    built = RouteCompiler(registry, openapi_config=OpenAPIConfig(title="T", version="1.0"))
    assert built.schemes == OpenAPISchemeSet.from_registry(registry)


def test_prepare_and_merge_openapi_emit_no_litestar_deprecation_warning() -> None:
    config = OpenAPIConfig(title="NoWarn", version="1.0")

    with warnings.catch_warnings():
        warnings.simplefilter("error", LitestarDeprecationWarning)
        with_schemes = prepare_openapi_config(config, _scheme_set())
        with_tags = merge_openapi_tags(with_schemes, [Tag(name="auth", description="Auth")])

    assert with_tags.tags == [Tag(name="auth", description="Auth")]


def _token_registry() -> AuthenticationRegistry[object]:
    return AuthenticationRegistry(
        slots=(_OpenAPISlot("token"),),
        mechanisms=(
            AuthenticationMechanism(
                authenticator=_OpenAPIAuthenticator("token", "token"),  # type: ignore[arg-type]
                resolver=_OpenAPIResolver(),
                scheme_name="Token",
                security_scheme=SecurityScheme(type="http", scheme="bearer"),
            ),
        ),
    )


def test_receive_route_never_mutates_prepared_handler() -> None:
    @get("/prepared", sync_to_thread=False)
    def prepared_endpoint() -> str:
        return "ok"

    compiler = RouteCompiler(_token_registry(), openapi_config=OpenAPIConfig(title="T", version="1.0"))
    app_config = AppConfig(route_handlers=[prepared_endpoint])
    compiler.prepare_app_config(app_config)
    prepared_handler = cast("HTTPRouteHandler", app_config.route_handlers[0])
    route = HTTPRoute(path="/prepared", route_handlers=[prepared_handler])
    handler = route.route_handlers[0]
    original_opt = dict(handler.opt)
    original_security = handler.security
    original_responses = handler.responses

    compiler.receive_route(route)

    assert handler.opt == original_opt
    assert handler.security == original_security
    assert handler.responses == original_responses
    plan = compiler.plan_for(handler)
    assert plan is not None
    assert plan.participant_names == frozenset({"token"})


def test_receive_route_updates_late_unprepared_http_handler() -> None:
    @get("/late", sync_to_thread=False)
    def late() -> str:
        return "ok"

    compiler = RouteCompiler(
        _token_registry(), openapi_config=OpenAPIConfig(title="T", version="1.0"), csrf_exclude_key="exclude_from_csrf"
    )
    route = HTTPRoute(path="/late", route_handlers=[late])
    handler = route.route_handlers[0]
    original_responses = handler.responses

    compiler.receive_route(route)

    assert handler.opt["exclude_from_csrf"] is True
    assert handler.opt[OPENAPI_SECURITY_OPT_KEY] == ((("Token", ()),),)
    assert handler.security == [{"Token": []}]
    assert handler.responses == original_responses
    plan = compiler.plan_for(handler)
    assert plan is not None
    assert plan.participant_names == frozenset({"token"})


def test_prepare_app_config_forwards_app_path_prefix() -> None:
    @get("/public", sync_to_thread=False)
    def public_endpoint() -> str:
        return "ok"

    compiler = RouteCompiler(
        _token_registry(), openapi_config=OpenAPIConfig(title="T", version="1.0"), exclude=("^/api/public",)
    )
    app_config = AppConfig(path="/api", route_handlers=[public_endpoint])

    compiler.prepare_app_config(app_config)

    prepared_handler = cast("HTTPRouteHandler", app_config.route_handlers[0])
    assert compiler.unmatched_exclusions() == ()
    assert prepared_handler.opt[RUNTIME_PLAN_OPT_KEY].bypass_authentication is True

    @get("/public", auth=required("token"), sync_to_thread=False)
    def conflicting_endpoint() -> str:
        return "nope"

    conflict_config = AppConfig(path="/api", route_handlers=[conflicting_endpoint])
    with pytest.raises(ImproperlyConfiguredException, match=r"GET /api/public"):
        compiler.prepare_app_config(conflict_config)


def test_prepare_app_config_handles_websocket_listener_without_opt_or_fn() -> None:
    class EchoListener(WebsocketListener):
        path = "/ws-listener"
        opt = None

        async def on_receive(self, data: str) -> str:
            return data

    assert EchoListener.opt is None
    assert not hasattr(EchoListener, "fn")

    compiler = RouteCompiler(_token_registry(), openapi_config=OpenAPIConfig(title="T", version="1.0"))
    app_config = AppConfig(route_handlers=[EchoListener])

    compiler.prepare_app_config(app_config)

    prepared_listener = cast("type[WebsocketListener]", app_config.route_handlers[0])
    assert prepared_listener is not EchoListener
    assert EchoListener.opt is None
    assert prepared_listener.opt is not None
    assert prepared_listener.opt[_PREPARED_OPT_KEY] is True
    assert prepared_listener.opt[RUNTIME_PLAN_OPT_KEY].participant_names == frozenset({"token"})


@pytest.mark.parametrize("option_name", ["exclude_opt_key", "csrf_exclude_key"])
def test_route_compiler_reserves_owned_route_opt_key(option_name: str) -> None:
    kwargs: dict[str, object] = {option_name: OWNED_ROUTE_OPT_KEY}
    with pytest.raises(ImproperlyConfiguredException, match="reserved"):
        RouteCompiler(_token_registry(), openapi_config=None, **cast("dict[str, str]", kwargs))


def test_route_compiler_attaches_merged_route_security_before_csrf_and_is_idempotent() -> None:
    admin = requires_role("admin")
    reader = requires_scope("read")
    headers = SecurityHeadersConfig(static={"X-Route": "1"})
    limit = RateLimitRule(limit=3, window=timedelta(seconds=30))

    class _GuardedController(Controller):
        path = "/api"
        plugin_configs = (RouteSecurity.required("token", require=(admin,), headers=headers, rate_limits=(limit,)),)

        @get("/items", sync_to_thread=False)
        def items(self) -> str:
            return "ok"

        @get("/open", sync_to_thread=False)
        def open_items(self) -> str:
            return "open"

        @get("/unthrottled", sync_to_thread=False)
        def unthrottled(self) -> str:
            return "ok"

    cast("Any", _GuardedController.items).plugin_configs = [RouteSecurity(require=(reader,))]
    cast("Any", _GuardedController.open_items).plugin_configs = [RouteSecurity.public()]
    cast("Any", _GuardedController.unthrottled).plugin_configs = [RouteSecurity(rate_limits=False)]

    compiler = RouteCompiler(
        _token_registry(),
        openapi_config=OpenAPIConfig(title="T", version="1.0"),
        csrf_exclude_key="exclude_from_csrf",
        route_config_type=RouteSecurity,
    )
    app_config = AppConfig(route_handlers=[_GuardedController])

    compiler.prepare_app_config(app_config)
    prepared_handlers = {
        frozenset(handler.paths): handler
        for layer in iter_handler_layers(app_config.route_handlers[0])
        for handler in ([layer] if hasattr(layer, "paths") else ())
    }
    items_plan = prepared_handlers[frozenset({"/items"})].opt[RUNTIME_PLAN_OPT_KEY]
    open_plan = prepared_handlers[frozenset({"/open"})].opt[RUNTIME_PLAN_OPT_KEY]
    unthrottled_plan = prepared_handlers[frozenset({"/unthrottled"})].opt[RUNTIME_PLAN_OPT_KEY]

    assert items_plan.require == (admin, reader)
    assert items_plan.headers == headers
    assert items_plan.rate_limits == (limit,)
    assert open_plan.require == ()
    assert unthrottled_plan.rate_limits is False
    assert compiler.has_compiled_rate_limits(app_config) is True

    snapshot = {path: dict(handler.opt) for path, handler in prepared_handlers.items()}
    compiler.prepare_app_config(app_config)
    again_handlers = {
        frozenset(handler.paths): handler
        for layer in iter_handler_layers(app_config.route_handlers[0])
        for handler in ([layer] if hasattr(layer, "paths") else ())
    }
    assert {path: dict(handler.opt) for path, handler in again_handlers.items()} == snapshot


def test_route_compiler_allows_rate_limits_false_override_and_clears_require_for_inner_opt() -> None:
    admin = requires_role("admin")
    limit = RateLimitRule(limit=3, window=timedelta(seconds=30))

    class _RateLimitedController(Controller):
        path = "/api"
        plugin_configs = (RouteSecurity.required("token", require=(admin,), rate_limits=(limit,)),)

        @get("/open", auth=public(), sync_to_thread=False)
        def open_items(self) -> str:
            return "open"

    cast("Any", _RateLimitedController.open_items).plugin_configs = [RouteSecurity(rate_limits=False)]
    compiler = RouteCompiler(_token_registry(), openapi_config=None, route_config_type=RouteSecurity)
    app_config = AppConfig(route_handlers=[_RateLimitedController])

    compiler.prepare_app_config(app_config)
    prepared_handler = next(
        cast("HTTPRouteHandler", layer)
        for layer in iter_handler_layers(app_config.route_handlers[0])
        if hasattr(layer, "paths")
    )
    plan = prepared_handler.opt[RUNTIME_PLAN_OPT_KEY]

    assert plan.authenticate is False
    assert plan.require == ()
    assert plan.rate_limits is False
    assert compiler.has_compiled_rate_limits(app_config) is False


@pytest.mark.parametrize(
    ("opt", "cfg"),
    [
        ({"auth": public()}, RouteSecurity.required("token")),
        ({"exclude_from_auth": True}, RouteSecurity.required("token")),
        ({"exclude_from_auth": False}, RouteSecurity.required("token")),
        ({CSRF_REQUIRED_OPT_KEY: True}, RouteSecurity.required("token")),
    ],
    ids=["auth", "exclude-true", "exclude-false", "csrf-required"],
)
def test_route_compiler_rejects_same_layer_opt_and_route_security_mixing(
    opt: dict[str, object], cfg: RouteSecurity
) -> None:
    @get("/mix", opt=opt, sync_to_thread=False)
    def mixed() -> str:
        return "no"

    cast("Any", mixed).plugin_configs = [cfg]
    compiler = RouteCompiler(_token_registry(), openapi_config=None, route_config_type=RouteSecurity)
    with pytest.raises(
        ImproperlyConfiguredException, match="mixes opt and RouteSecurity policy keys on the same layer"
    ):
        compiler.prepare_app_config(AppConfig(route_handlers=[mixed]))


def test_route_compiler_allows_opt_on_outer_layer_with_route_security_on_child() -> None:
    @get("/child", sync_to_thread=False)
    def child() -> str:
        return "ok"

    cast("Any", child).plugin_configs = [RouteSecurity.required("token")]
    router = Router(path="/outer", route_handlers=[child], opt={"exclude_from_auth": False})
    compiler = RouteCompiler(_token_registry(), openapi_config=None, route_config_type=RouteSecurity)
    app_config = AppConfig(route_handlers=[router])

    compiler.prepare_app_config(app_config)
    prepared_handler = next(
        cast("HTTPRouteHandler", layer)
        for layer in iter_handler_layers(app_config.route_handlers[0])
        if hasattr(layer, "paths")
    )
    plan = prepared_handler.opt[RUNTIME_PLAN_OPT_KEY]
    assert plan.required is True
    assert plan.participant_names == frozenset({"token"})
