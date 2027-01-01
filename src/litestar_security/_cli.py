"""CLI commands for Litestar Security."""

from importlib import import_module
from typing import TYPE_CHECKING, Any, cast

from litestar.routes import HTTPRoute

from litestar_security.__metadata__ import __project__, __version__
from litestar_security._compat import iter_http_handlers, resolve_guards, route_scope_type, unwrap_guard_callable
from litestar_security._internal import SAFE_HTTP_METHODS, resolve_handler_plan
from litestar_security._typing import MissingDependencyError
from litestar_security.authentication import is_generated_options_handler
from litestar_security.guards import AuthorizationPredicate


def _load_click() -> Any:  # noqa: ANN401 - returns rich_click or click module dynamically
    """Load ``rich_click`` when installed, falling back to plain ``click``."""
    try:
        return import_module("rich_click")
    except ImportError:
        pass
    try:
        return import_module("click")
    except ImportError as exc:
        package = "click"
        raise MissingDependencyError(package) from exc


if TYPE_CHECKING:
    from collections.abc import Sequence

    import click
    from click import Group
    from litestar import Litestar
    from litestar.handlers.base import BaseRouteHandler
    from litestar.routes import BaseRoute

    from litestar_security.authentication import SecurityRuntimePlan

    _GROUP_CLASS: type[Group] = Group
else:
    click = _load_click()
    _GROUP_CLASS = getattr(click, "RichGroup", click.Group)

__all__ = ("register", "routes_command", "security_group")

_COLUMNS = ("Path", "Method", "Policy", "Auth", "CSRF", "Guards")


@click.group(name="security", cls=_GROUP_CLASS, help="Litestar Security operations.", no_args_is_help=True)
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
    return [(route_scope_type(route), cast("BaseRouteHandler", handler))] if handler is not None else []


def _plan_for(app: "Litestar", route_handler: "BaseRouteHandler") -> "SecurityRuntimePlan | None":
    return cast("SecurityRuntimePlan | None", resolve_handler_plan(app, route_handler))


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


def _rich_renderer() -> tuple[Any, Any] | None:
    try:
        from rich import get_console  # noqa: PLC0415 - rich is an optional renderer loaded only when available
        from rich.table import Table  # noqa: PLC0415 - rich is an optional renderer loaded only when available
    except ImportError:
        return None
    return get_console(), Table


def _render_output(rows: "Sequence[tuple[str, ...]]", summary: str, warning: str | None) -> None:
    renderer = _rich_renderer()
    if renderer is None:
        _render_plain(rows, summary, warning)
        return
    console, table_cls = renderer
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
