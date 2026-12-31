"""CLI commands for Litestar Security."""

from typing import TYPE_CHECKING, Any, cast

from litestar.routes import HTTPRoute

from litestar_security.__metadata__ import __project__, __version__
from litestar_security._compat import get_cli_console, iter_http_handlers, resolve_guards, unwrap_guard_callable
from litestar_security._internal import RUNTIME_PLAN_OPT_KEY, SAFE_HTTP_METHODS
from litestar_security._typing import MissingDependencyError
from litestar_security.authentication import is_generated_options_handler
from litestar_security.guards import AuthorizationPredicate

try:
    import click
except ImportError as exc:  # pragma: no cover - verified by isolated missing-click test
    package = "click"
    raise MissingDependencyError(package) from exc

if TYPE_CHECKING:
    from collections.abc import Sequence

    from click import Group
    from litestar import Litestar
    from litestar.handlers.base import BaseRouteHandler
    from litestar.routes import BaseRoute

    from litestar_security.authentication import SecurityRuntimePlan

__all__ = ("register", "routes_command", "security_group")

_COLUMNS = ("Path", "Method", "Policy", "Auth", "CSRF", "Guards")


@click.group(name="security", help="Litestar Security operations.", no_args_is_help=True)
@click.version_option(version=__version__, prog_name=__project__)
def security_group() -> None:
    """Manage Litestar Security integrations."""


def _policy_name(plan: "SecurityRuntimePlan | None") -> str:
    if plan is None:
        return "unknown"
    if plan.bypass_authentication:
        return "exclude"
    if not plan.authenticate:
        return "public"
    return "optional" if plan.allow_anonymous else "required"


def _inherited_guards(route_handler: "BaseRouteHandler") -> tuple[str, ...]:
    """Name every guard the handler inherits, unwrapping ``AsyncCallable`` and deduplicating.

    Security predicates are frozen dataclasses whose ``repr`` names the grant
    checked, keeping the reported guard column actionable.
    """
    seen: list[str] = []
    seen_ids: set[int] = set()
    for raw_guard in resolve_guards(route_handler):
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
    return [(route.scope_type.value, cast("BaseRouteHandler", handler))] if handler is not None else []


def _plan_for(app: "Litestar", route_handler: "BaseRouteHandler") -> "SecurityRuntimePlan | None":
    plugins = getattr(app, "plugins", None)
    if plugins is not None and hasattr(plugins, "get"):
        try:
            plugin = plugins.get("SecurityPlugin")
        except KeyError:
            plugin = None
        plan_lookup = getattr(plugin, "plan_for", None)
        if callable(plan_lookup):
            resolved = cast("SecurityRuntimePlan | None", plan_lookup(route_handler))
            if resolved is not None:
                return resolved
    return cast("SecurityRuntimePlan | None", route_handler.opt.get(RUNTIME_PLAN_OPT_KEY))


def _render_plain(rows: "Sequence[tuple[str, ...]]", summary: str, warning: str | None) -> None:
    widths = [
        max(len(column), *(len(row[index]) for row in rows)) if rows else len(column)
        for index, column in enumerate(_COLUMNS)
    ]
    click.echo("Litestar Security route posture")
    header = "  ".join(column.ljust(widths[index]) for index, column in enumerate(_COLUMNS))
    click.echo(header)
    click.echo("  ".join("-" * width for width in widths))
    for row in rows:
        click.echo("  ".join(value.ljust(widths[index]) for index, value in enumerate(row)))
    click.echo(summary)
    if warning is not None:
        click.echo(warning)


def _rich_table_cls() -> Any:  # noqa: ANN401 - optional rich.table.Table class
    try:
        from rich.table import Table  # noqa: PLC0415 - rich is an optional renderer loaded only when available
    except ImportError:
        return None
    return Table


def _render_output(rows: "Sequence[tuple[str, ...]]", summary: str, warning: str | None) -> None:
    console = get_cli_console()
    table_cls = _rich_table_cls()
    if console is None or table_cls is None:
        _render_plain(rows, summary, warning)
        return
    table = table_cls(title="Litestar Security route posture", header_style="bold")
    for column in _COLUMNS:
        table.add_column(column)
    for row in rows:
        table.add_row(*row)
    console.print(table)
    console.print(summary)
    if warning is not None:
        console.print(warning)


@security_group.command(name="routes")
def routes_command(app: "Litestar") -> None:
    """Display the compiled security posture of every registered route.

    ``app`` is supplied by Litestar. This group is published as a
    ``litestar.commands`` entry point, so the root CLI group wraps its
    subcommands and injects the application.
    """
    rows: list[tuple[str, ...]] = []
    excluded = 0
    excluded_with_guards = 0
    total = 0
    for route in sorted(app.routes, key=lambda value: value.path):
        for method, route_handler in _handlers(route):
            total += 1
            plan = _plan_for(app, route_handler)
            policy = _policy_name(plan)
            guards = _inherited_guards(route_handler)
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


def register(cli: "Group") -> None:
    """Attach the security command group to a Click group once.

    Args:
        cli: The Click group to attach to. Calling this repeatedly is safe.
    """
    if security_group.name not in cli.commands:
        cli.add_command(security_group)
