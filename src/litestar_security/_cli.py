"""CLI commands for Litestar Security."""

from typing import TYPE_CHECKING, Any, cast

from litestar.routes import HTTPRoute

from litestar_security.__metadata__ import __project__, __version__
from litestar_security._compat import (
    iter_http_handlers,
    load_cli_renderer,
    load_click_primitives,
    load_litestar_cli_primitives,
    resolve_guards,
    route_scope_type,
    unwrap_guard_callable,
)
from litestar_security._internal import SAFE_HTTP_METHODS, resolve_handler_plan
from litestar_security.authentication import is_generated_options_handler
from litestar_security.guards import AuthorizationPredicate

if TYPE_CHECKING:
    from collections.abc import Sequence

    from click import Command, Group
    from litestar import Litestar
    from litestar.handlers.base import BaseRouteHandler
    from litestar.routes import BaseRoute

    from litestar_security.authentication import SecurityRuntimePlan

    security_group: Group
    routes_command: Command

__all__ = ("build_cli_app", "register", "routes_command", "security_group")

_COLUMNS = ("Path", "Method", "Policy", "Auth", "CSRF", "Guards")
_CLI_OBJECTS: dict[str, tuple[Any, Any]] = {}


def _policy_name(plan: "SecurityRuntimePlan | None") -> str:
    if plan is None:
        return "unknown"
    if plan.bypass_authentication:
        return "exclude"
    if not plan.authenticate:
        return "public"
    return "optional" if plan.allow_anonymous else "required"


def _inherited_guards(route_handler: "BaseRouteHandler", plan: "SecurityRuntimePlan | None" = None) -> tuple[str, ...]:
    """Name every guard the handler inherits, unwrapping ``AsyncCallable`` and deduplicating.

    Security predicates are frozen dataclasses whose ``repr`` names the grant
    checked, keeping the reported guard column actionable.
    """
    seen: list[str] = []
    seen_ids: set[int] = set()
    raw_guards: list[object] = list(resolve_guards(route_handler))
    if plan is not None:
        raw_guards.extend(cast("tuple[object, ...]", getattr(plan, "require", ())))
    for raw_guard in raw_guards:
        guard = unwrap_guard_callable(raw_guard)
        guard_id = id(guard)
        if guard_id in seen_ids:
            continue
        seen_ids.add(guard_id)
        label = (
            repr(guard)
            if isinstance(guard, AuthorizationPredicate)
            else getattr(guard, "__name__", type(guard).__name__)
        )
        seen.append(label)
    return tuple(seen)


def _handlers(route: "BaseRoute") -> "list[tuple[str, BaseRouteHandler]]":
    """Pair each route with its handlers, keyed by method or scope type.

    ``route.route_handlers`` ordering is not stable, so HTTP handlers are read
    through the method map instead of by index. Auto-generated Litestar
    ``OPTIONS`` handlers are omitted because they are unauthenticated framework
    plumbing rather than application-declared routes.
    """
    if isinstance(route, HTTPRoute):
        return [
            (method, handler)
            for method, handler in iter_http_handlers(route)
            if not is_generated_options_handler(handler.fn)
        ]
    handler = getattr(route, "route_handler", None)
    return [(route_scope_type(route), cast("BaseRouteHandler", handler))] if handler is not None else []


def _plan_for(app: "Litestar", route_handler: "BaseRouteHandler") -> "SecurityRuntimePlan | None":
    return cast("SecurityRuntimePlan | None", resolve_handler_plan(app, route_handler))


def _render_output(rows: "Sequence[tuple[str, ...]]", summary: str, warning: str | None) -> None:
    console, table_cls = load_cli_renderer(load_click_primitives().echo)
    table = table_cls(title="Litestar Security route posture", header_style="bold")
    for column in _COLUMNS:
        table.add_column(column)
    for row in rows:
        table.add_row(*row)
    console.print(table)
    console.print(summary)
    if warning is not None:
        console.print(warning)


def _routes_command(app: "Litestar") -> None:
    rows: list[tuple[str, ...]] = []
    excluded = 0
    excluded_with_guards = 0
    total = 0
    for route in sorted(app.routes, key=lambda value: value.path):
        for method, route_handler in _handlers(route):
            total += 1
            plan = _plan_for(app, route_handler)
            policy = _policy_name(plan)
            guards = _inherited_guards(route_handler, plan)
            if policy == "exclude":
                excluded += 1
                if guards:
                    excluded_with_guards += 1
            guard_text = (
                f"{len(guards)} inherited (still denied)"
                if policy == "exclude" and guards
                else (", ".join(guards) if guards else "-")
            )
            csrf_text = (
                f"{plan.csrf_enforcement} (header-exempt)"
                if plan is not None
                and plan.csrf_enforcement
                and plan.csrf_header_exemption
                and method not in SAFE_HTTP_METHODS
                else (plan.csrf_enforcement if plan is not None and plan.csrf_enforcement else "-")
            )
            rows.append((
                route.path,
                method,
                policy,
                "yes" if plan is not None and plan.authenticate else "no",
                csrf_text,
                guard_text,
            ))

    summary = f"{total} routes, {excluded} excluded"
    warning = (
        f"{excluded_with_guards} excluded route{'s' if excluded_with_guards != 1 else ''} "
        "carries inherited guards that still deny it. Guards are cumulative in Litestar and no layer can "
        "un-inherit one; scope them to the routers that need them."
        if excluded_with_guards
        else None
    )
    _render_output(rows, summary, warning)


def build_cli_app() -> Any:
    """Lazily build and cache the ``security`` CLI group and its commands.

    Importing ``litestar.cli`` can trigger ``litestar.commands`` entry-point
    discovery and re-enter ``build_cli_app``; re-checking ``_CLI_OBJECTS`` after
    loading primitives guarantees a single cached command group object.
    """
    cached = _CLI_OBJECTS.get("app")
    if cached is not None:
        return cached[0]
    litestar_cli = load_litestar_cli_primitives()
    cached = _CLI_OBJECTS.get("app")
    if cached is not None:
        return cached[0]
    click_mod = litestar_cli.click.module

    def _security_group() -> None:
        """Manage Litestar Security integrations."""

    def _routes(app: "Litestar") -> None:
        """Display the compiled security posture of every registered route.

        ``app`` is supplied by Litestar. Using ``LitestarGroup`` ensures the
        application is injected both through entry-point discovery and through
        ``SecurityPlugin.on_cli_init``.
        """
        _routes_command(app)

    group = click_mod.group(
        name="security", cls=litestar_cli.group, help="Litestar Security operations.", no_args_is_help=True
    )(click_mod.version_option(version=__version__, prog_name=__project__)(_security_group))
    routes = group.command(name="routes")(_routes)
    _CLI_OBJECTS["app"] = (group, routes)
    return group


def __getattr__(name: str) -> Any:
    """Lazily build and expose ``security_group`` and ``routes_command``."""
    if name in {"security_group", "routes_command"}:
        build_cli_app()
        cached = _CLI_OBJECTS.get("app")
        if cached is not None:
            return cached[0] if name == "security_group" else cached[1]
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)


def __dir__() -> list[str]:
    """Include lazy CLI attributes in module introspection."""
    return sorted({*globals(), *__all__})


def register(cli: "Group") -> None:
    """Attach the security command group to a Click group once.

    Args:
        cli: The Click group to attach to. Calling this repeatedly is safe.
    """
    group = build_cli_app()
    if group.name not in cli.commands:
        cli.add_command(group)
