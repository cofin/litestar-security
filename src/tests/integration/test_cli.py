"""Integration contracts for the security CLI command group."""

import builtins
import sys
from subprocess import run
from typing import Any

import pytest
from click.testing import CliRunner
from litestar import Litestar, Router, get, post, route
from litestar.cli.main import litestar_group
from litestar.config.csrf import CSRFConfig
from litestar.openapi.spec import SecurityScheme

from litestar_security import SecurityConfig, SecurityPlugin, any_of
from litestar_security.authentication import AuthenticationMechanism, NoCredentials, public
from litestar_security.guards import requires_role
from tests.fixtures.auth_stubs import HeaderAuthenticator, HeaderResolver, HeaderSlot


def _config(**kwargs: Any) -> SecurityConfig[object]:
    return SecurityConfig(
        slots=(HeaderSlot(header="x-api-key", require_non_empty=True),),  # type: ignore[arg-type]
        mechanisms=(
            AuthenticationMechanism(
                authenticator=HeaderAuthenticator(),  # type: ignore[arg-type]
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
    global _CURRENT_APP  # noqa: PLW0603 - bridges Click's --app factory path to the active test app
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
                            authenticator=HeaderAuthenticator(),  # type: ignore[arg-type]
                            resolver=HeaderResolver(),
                            header_credential=True,
                        ),
                        AuthenticationMechanism(
                            authenticator=_SessionAuth(),  # type: ignore[arg-type]
                            resolver=HeaderResolver(),
                            session_capable=True,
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
    assert "Litestar Security route posture" in result.output
    assert "/api/me" in result.output
    assert "/guarded/asset.css" in result.output
    assert "1 excluded route carries inherited guards" in result.output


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

try:
    import litestar_security._cli  # noqa: F401
except MissingDependencyError as error:
    assert "litestar-security[cli]" in str(error), str(error)
else:
    raise AssertionError("expected MissingDependencyError when click is unavailable")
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
