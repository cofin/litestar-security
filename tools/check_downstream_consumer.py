"""Build and verify the isolated downstream-consumer fixture.

``FORBIDDEN_DEPENDENCIES`` is derived from the adapter roots listed under
``[tool.ruff.lint.flake8-tidy-imports.banned-api]`` in ``pyproject.toml`` in
distribution spelling so they never enter the built wheel's ``Requires-Dist``.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "src" / "tests" / "fixtures" / "downstream_consumer"


def _load_forbidden_dependencies() -> tuple[str, ...]:
    """Derive forbidden adapter distribution prefixes from ``pyproject.toml``."""
    with (ROOT / "pyproject.toml").open("rb") as handle:
        data = tomllib.load(handle)
    banned_api = data["tool"]["ruff"]["lint"]["flake8-tidy-imports"]["banned-api"]
    return tuple(
        sorted(
            key.replace(".", "-").replace("_", "-").lower() for key in banned_api if key != "litestar_security.testing"
        )
    )


FORBIDDEN_DEPENDENCIES = _load_forbidden_dependencies()


def run(*command: str, cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    """Run one checked downstream verification command."""
    subprocess.run(command, cwd=cwd, env=env, check=True)  # noqa: S603


def main() -> None:
    """Build the wheel and test the consumer without repository source imports."""
    with tempfile.TemporaryDirectory(prefix="litestar-security-downstream-") as temporary:
        workspace = Path(temporary)
        distributions = workspace / "dist"
        environment = workspace / ".venv"
        run("uv", "build", "--wheel", "--out-dir", str(distributions))
        wheel = next(distributions.glob("litestar_security-*.whl"))
        run("uv", "venv", "--python", os.environ.get("PYTHON_VERSION", "3.10"), str(environment))
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        run(
            "uv",
            "pip",
            "install",
            "--python",
            str(python),
            f"{wheel}[argon2,httpx,mfa,passkeys]",
            "pytest",
            "mypy",
            "zuban",
        )
        run("uv", "pip", "install", "--python", str(python), "--no-deps", str(FIXTURE))
        clean_environment = dict(os.environ)
        clean_environment.pop("PYTHONPATH", None)
        clean_environment["VIRTUAL_ENV"] = str(environment)
        run(str(python), "-m", "pytest", cwd=FIXTURE, env=clean_environment)
        run(str(python), "-m", "mypy", cwd=FIXTURE, env=clean_environment)
        zuban = environment / ("Scripts/zuban.exe" if os.name == "nt" else "bin/zuban")
        run(str(zuban), "check", "--python-executable", str(python), cwd=FIXTURE, env=clean_environment)
        metadata_check = (
            "from importlib.metadata import distributions, metadata;"
            "d=[x.metadata['Name'] for x in distributions() "
            "if x.metadata['Name'].lower().startswith('litestar-security')];"
            "assert d == ['litestar-security'], d;"
            "r=metadata('litestar-security').get_all('Requires-Dist') or [];"
            f"assert not any(x.lower().startswith({FORBIDDEN_DEPENDENCIES!r}) for x in r), r"
        )
        run(str(python), "-I", "-c", metadata_check, cwd=workspace, env=clean_environment)


if __name__ == "__main__":
    main()
