"""Integration contracts for the security CLI command group."""

import builtins
import sys
from pathlib import Path
from subprocess import run
from typing import Any, cast

import pytest
from click.testing import CliRunner
from litestar import Litestar, Router, get, post, route
from litestar.cli._utils import LitestarEnv, LitestarGroup
from litestar.cli.main import litestar_group
from litestar.config.csrf import CSRFConfig
from litestar.openapi.spec import SecurityScheme

from litestar_security import SecurityConfig, SecurityPlugin, any_of
from litestar_security._cli import build_cli_app, routes_command, security_group
from litestar_security._compat import FallbackTable, PlainConsole, load_cli_renderer, strip_rich_markup
from litestar_security.authentication import AuthenticationMechanism, NoCredentials, public
from litestar_security.guards import requires_role
from litestar_security.typing import MissingDependencyError
from tests.fixtures.auth_stubs import HeaderAuthenticator, HeaderResolver, HeaderSlot


def _config(**kwargs: Any) -> SecurityConfig[object]:
    return SecurityConfig(
        slots=(HeaderSlot(header="x-api-key", require_non_empty=True),),  # type: ignore[arg-type]
        mechanisms=(
            AuthenticationMechanism(
                authenticator=HeaderAuthenticator(),
                resolver=HeaderResolver(),
                scheme_name="api-key",
                security_scheme=SecurityScheme(type="http", scheme="bearer"),
            ),
        ),
        **kwargs,
    )


@get("/api/me", sync_to_thread=False)
def _protected() -> str:
    return "me"


@get("/login", auth=public(), sync_to_thread=False)
def _public_route() -> str:
    return "login"


@get("/assets/app.css", opt={"exclude_from_auth": True}, sync_to_thread=False)
def _asset() -> str:
    return "css"


@get("/guarded/asset.css", opt={"exclude_from_auth": True}, sync_to_thread=False)
def _guarded_asset() -> str:
    return "css"


def _app(**kwargs: Any) -> Litestar:
    return Litestar(
        route_handlers=[
            _protected,
            _public_route,
            _asset,
            Router(path="/guarded", route_handlers=[_guarded_asset], guards=[requires_role("admin")]),
        ],
        openapi_config=None,
        plugins=[SecurityPlugin(_config(**kwargs))],
    )


_CURRENT_APP: Litestar | None = None


def _current_app() -> Litestar:
    if _CURRENT_APP is None:  # pragma: no cover - test helper invariant
        msg = "Active CLI test application was not set"
        raise RuntimeError(msg)
    return _CURRENT_APP


def _run(app: Litestar, *args: str) -> Any:
    global _CURRENT_APP  # noqa: PLW0603
    runner = CliRunner()
    _CURRENT_APP = app
    try:
        return runner.invoke(litestar_group, ["--app", f"{__name__}:_current_app", "security", *args])
    finally:
        _CURRENT_APP = None


def test_routes_command_reports_compiled_posture_for_every_route() -> None:
    result = _run(_app(), "routes")

    assert result.exit_code == 0, result.output
    assert "/api/me" in result.output
    assert "required" in result.output
    assert "/login" in result.output
    assert "public" in result.output
    assert "/assets/app.css" in result.output
    assert "exclude" in result.output


def test_routes_command_flags_an_excluded_route_that_inherits_guards() -> None:
    """Guards are cumulative, so an excluded route under a guard is still denied."""
    result = _run(_app(), "routes")

    assert result.exit_code == 0, result.output
    assert "1 excluded route carries inherited guards" in result.output


def test_routes_command_summary_counts_routes_and_exclusions() -> None:
    result = _run(_app(), "routes")

    assert result.exit_code == 0, result.output
    assert "2 excluded" in result.output


def test_routes_command_runs_without_configured_mechanisms() -> None:
    app = Litestar(route_handlers=[_protected], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig())])

    result = _run(app, "routes")

    assert result.exit_code == 0, result.output
    assert "public" in result.output


def test_routes_command_receives_the_application_from_the_root_cli_group() -> None:
    """The group is a `litestar.commands` entry point, so Litestar injects `app`."""
    app = _app()

    result = _run(app, "routes")

    assert result.exit_code == 0, result.output
    assert "/api/me" in result.output


def test_routes_command_marks_header_exempt_csrf_routes() -> None:
    class _SessionSlot:
        name = "slot-session"

        def extract(self, connection: Any) -> object:
            del connection
            return NoCredentials()

    class _SessionAuth(HeaderAuthenticator):
        def __init__(self) -> None:
            super().__init__(name="session", slot="slot-session")

    @post("/hybrid", auth=any_of("api-key", "session"))
    async def hybrid() -> None:
        return None

    @route("/multi", http_method=["GET", "POST"], auth=any_of("api-key", "session"))
    async def multi() -> None:
        return None

    app = Litestar(
        route_handlers=[hybrid, multi],
        csrf_config=CSRFConfig(secret="s" * 32),
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    slots=(HeaderSlot(header="x-api-key", require_non_empty=True), _SessionSlot()),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=HeaderAuthenticator(), resolver=HeaderResolver(), header_credential=True
                        ),
                        AuthenticationMechanism(
                            authenticator=_SessionAuth(), resolver=HeaderResolver(), session_capable=True
                        ),
                    ),
                    csrf_exempt_header_credentials=True,
                )
            )
        ],
    )

    result = _run(app, "routes")

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    hybrid_line = next(line for line in lines if "/hybrid" in line)
    multi_get_line = next(line for line in lines if "/multi" in line and "GET" in line)
    multi_post_line = next(line for line in lines if "/multi" in line and "POST" in line)
    assert "native (header-exempt)" in hybrid_line
    assert "native (header-exempt)" in multi_post_line
    assert "native" in multi_get_line
    assert "header-exempt" not in multi_get_line


def test_routes_command_falls_back_to_plain_text_when_rich_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def blocked_rich_import(
        name: str,
        globals_: dict[str, Any] | None = None,
        locals_: dict[str, Any] | None = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> Any:
        if name == "rich" or name.startswith("rich."):
            raise ImportError(name)
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", blocked_rich_import)

    result = _run(_app(), "routes")

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert "Litestar Security route posture" in result.output
    header_index = next(index for index, line in enumerate(lines) if "Path" in line and "Method" in line)
    divider_line = lines[header_index + 1]
    assert "---" in divider_line
    assert set(divider_line).issubset({"-", " "})
    assert "/api/me" in result.output
    assert "/guarded/asset.css" in result.output
    assert "1 excluded route carries inherited guards" in result.output
    assert not any(char in result.output for char in "┏┓┗┛┃━╭╮╰╯│─┌┐└┘")
    assert "[bold]" not in result.output


def test_routes_command_unwraps_sync_guards_and_deduplicates_inherited_guards() -> None:
    def custom_guard(_connection: Any, _handler: Any) -> None:
        return None

    @get("/deduped", guards=[custom_guard], sync_to_thread=False)
    def deduped() -> str:
        return "ok"

    app = Litestar(
        route_handlers=[Router(path="/scoped", route_handlers=[deduped], guards=[custom_guard])],
        openapi_config=None,
        plugins=[SecurityPlugin(_config())],
    )

    result = _run(app, "routes")

    assert result.exit_code == 0, result.output
    line = next(entry for entry in result.output.splitlines() if "/scoped/deduped" in entry)
    assert "custom_guard" in line
    assert line.count("custom_guard") == 1
    assert "AsyncCallable" not in line


def test_plugin_builds_app_without_click_or_rich_and_cli_import_names_cli_extra() -> None:
    script = """
import sys

sys.modules["click"] = None
sys.modules["rich_click"] = None
sys.modules["rich"] = None
sys.modules["rich.console"] = None
sys.modules["rich.table"] = None

from litestar import Litestar, get
from litestar_security import SecurityConfig, SecurityPlugin
from litestar_security.typing import MissingDependencyError

@get("/health", sync_to_thread=False)
def health() -> str:
    return "ok"

app = Litestar(route_handlers=[health], openapi_config=None, plugins=[SecurityPlugin(SecurityConfig())])
assert len(app.routes) == 1
assert "litestar_security._cli" not in sys.modules

import litestar_security._cli as cli_module

assert sys.modules["click"] is None
assert sys.modules["rich_click"] is None
assert sys.modules["rich"] is None
assert "litestar.cli" not in sys.modules
assert "security_group" in dir(cli_module)
assert "routes_command" in dir(cli_module)

for attr in ("security_group", "routes_command", "build_cli_app"):
    try:
        value = getattr(cli_module, attr)
        if attr == "build_cli_app":
            value()
    except MissingDependencyError as error:
        assert "litestar-security[cli]" in str(error), str(error)
    else:
        raise AssertionError(f"expected MissingDependencyError for {attr} when click is unavailable")

try:
    cli_module.register(object())
except MissingDependencyError as error:
    assert "litestar-security[cli]" in str(error), str(error)
else:
    raise AssertionError("expected MissingDependencyError for register when click is unavailable")

try:
    _ = cli_module.nonexistent_cli_attr
except AttributeError:
    pass
else:
    raise AssertionError("expected AttributeError for unknown attribute")
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


def test_cli_falls_back_to_plain_click_when_rich_click_is_unavailable() -> None:
    script = """
import sys

sys.modules["rich_click"] = None

import click
from litestar_security._cli import security_group

assert isinstance(security_group, click.Group)
assert security_group.name == "security"
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


def test_cli_first_import_shares_security_group_identity_across_entry_point_discovery() -> None:
    script = """
import sys
import litestar_security._cli as cli_module

assert "litestar.cli" not in sys.modules
group = cli_module.security_group
import litestar.cli.main as cli_main

assert group is cli_main.litestar_group.commands["security"]
assert cli_module.build_cli_app() is group
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("kwargs", "expected_fragment"),
    [
        (
            {"package": "litestar.cli", "install_hint": "Install it with 'pip install litestar[cli]'."},
            (
                "Package 'litestar.cli' is not installed but is required for this feature. "
                "Install it with 'pip install litestar[cli]'."
            ),
        ),
        ({"package": "click"}, "pip install litestar-security[cli]"),
        ({"package": "custom_pkg", "install_package": "custom-dist"}, "Install it with 'pip install custom-dist'."),
        ({"package": "custom_pkg", "extra": "custom"}, "pip install litestar-security[custom]"),
    ],
)
def test_missing_dependency_error_formats_install_hint_and_preserves_defaults(
    kwargs: dict[str, Any], expected_fragment: str
) -> None:
    error = MissingDependencyError(**kwargs)
    assert expected_fragment in str(error)


def test_load_litestar_cli_primitives_reports_litestar_cli_hint_when_unavailable() -> None:
    script = """
import sys
import click

sys.modules["litestar.cli"] = None
sys.modules["litestar.cli._utils"] = None

from litestar_security._compat import load_litestar_cli_primitives
from litestar_security.typing import MissingDependencyError

assert click is not None
try:
    load_litestar_cli_primitives()
except MissingDependencyError as error:
    assert "litestar.cli" in str(error), str(error)
    assert "pip install litestar[cli]" in str(error), str(error)
else:
    raise AssertionError("expected MissingDependencyError when litestar.cli is unavailable")
"""
    result = run([sys.executable, "-c", script], check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("[bold]Title[/bold]", "Title"),
        ("[cyan]/api/me[/cyan]", "/api/me"),
        ("[bold red]warn[/]", "warn"),
        (r"\[keep]", "[keep]"),
        (r"[bold]\[keep][/bold]", "[keep]"),
        (r"\[/bold]", "[/bold]"),
    ],
)
def test_strip_rich_markup_strips_tags_and_unescapes_brackets(raw: str, expected: str) -> None:
    assert strip_rich_markup(raw) == expected


def test_plain_console_fallback_table_and_load_cli_renderer(monkeypatch: pytest.MonkeyPatch) -> None:
    table = FallbackTable(title="[bold]Posture[/bold]", header_style="bold")
    table.add_column("[cyan]Path[/cyan]")
    table.add_column("Note")
    table.add_row("/api/me", r"[bold]\[keep][/bold]")
    table.add_row("/short")

    rendered = str(table)
    lines = rendered.splitlines()
    assert lines[0] == "Posture"
    assert lines[1] == "Path     Note  "
    assert lines[2] == "-------  ------"
    assert lines[3] == "/api/me  [keep]"
    assert lines[4] == "/short         "
    assert not any(char in rendered for char in "┏┓┗┛┃━╭╮╰╯│─┌┐└┘")

    empty_table = FallbackTable()
    assert empty_table.render() == ""

    emitted: list[str] = []
    console = PlainConsole(echo=emitted.append)
    console.print(table)
    console.print("[bold]summary[/bold]", r"\[ok]", sep=" | ")
    assert emitted == [rendered, "summary | [ok]"]

    default_console, rich_table_cls = load_cli_renderer()
    assert hasattr(default_console, "print")
    assert rich_table_cls is not FallbackTable

    real_import = builtins.__import__

    def blocked_rich_import(
        name: str,
        globals_: dict[str, Any] | None = None,
        locals_: dict[str, Any] | None = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> Any:
        if name == "rich" or name.startswith("rich."):
            raise ImportError(name)
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", blocked_rich_import)
    fallback_console, fallback_table_cls = load_cli_renderer(echo=emitted.append)
    assert isinstance(fallback_console, PlainConsole)
    assert fallback_table_cls is FallbackTable


def test_plugin_on_cli_init_registers_litestar_group_and_injects_app() -> None:
    custom_cli = LitestarGroup(name="custom")
    SecurityPlugin().on_cli_init(custom_cli)

    custom_commands = cast("dict[str, Any]", cast("Any", custom_cli).commands)
    group_commands = cast("dict[str, Any]", security_group.commands)
    assert custom_commands["security"] is security_group
    assert isinstance(security_group, LitestarGroup)
    assert group_commands["routes"] is routes_command
    assert build_cli_app() is security_group

    env = LitestarEnv(app_path=f"{__name__}:_current_app", app=_app(), cwd=Path.cwd())
    result = CliRunner().invoke(custom_cli, ["security", "routes"], obj=env)

    assert result.exit_code == 0, result.output
    assert "/api/me" in result.output
