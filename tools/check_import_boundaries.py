"""Enforce the import boundaries ruff cannot express.

Ruff owns the flat rules: no runtime module imports ``litestar_security.testing``
or any storage adapter (``[tool.ruff.lint.flake8-tidy-imports.banned-api]``), and
no relative import can route around them (``ban-relative-imports``). Two rules are
left over:

R4  Runtime source carries no per-call awaitability branch. Expressible in ruff,
    but ``banned-api`` has no per-key ``per-file-ignores``, so the single
    exemption below would un-ban every other entry for that file.
R5  ``import litestar_security`` plus walking public subpackages and
    instantiating ``SecurityPlugin(SecurityConfig())`` loads neither the test
    kit nor its exports, nor optional CLI/HTTPX2 dependencies, nor ``_v2`` on
    Litestar 3. A runtime property of the import graph; no linter can observe it.

Run by ``make import-boundaries``, which ``make lint`` depends on. ``--self-test``
proves both checks fail on a deliberate violation. ``AWAITABILITY_EXEMPTIONS`` maps
paths relative to ``PACKAGE_ROOT`` to their rationale; an empty dictionary enforces
zero runtime exemptions.
"""

import ast
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

PACKAGE_ROOT = Path(__file__).parents[1] / "src" / "litestar_security"

AWAITABILITY_EXEMPTIONS: dict[str, str] = {}

R5_SCRIPT = (
    "import importlib\n"
    "import pkgutil\n"
    "import sys\n"
    "import litestar_security\n"
    "for _module in pkgutil.walk_packages(litestar_security.__path__, 'litestar_security.'):\n"
    "    _parts = _module.name.split('.')\n"
    "    if (\n"
    "        _module.name == 'litestar_security.testing'\n"
    "        or _module.name.startswith('litestar_security.testing.')\n"
    "        or any(_part.startswith('_') for _part in _parts)\n"
    "    ):\n"
    "        continue\n"
    "    importlib.import_module(_module.name)\n"
    "if hasattr(litestar_security, 'SecurityPlugin') and hasattr(litestar_security, 'SecurityConfig'):\n"
    "    litestar_security.SecurityPlugin(litestar_security.SecurityConfig())\n"
    "assert 'litestar_security.testing' not in sys.modules\n"
    "assert not hasattr(litestar_security, 'InMemorySecurityBackend')\n"
    "assert 'click' not in sys.modules\n"
    "assert 'rich' not in sys.modules\n"
    "assert 'rich_click' not in sys.modules\n"
    "assert 'httpx2' not in sys.modules\n"
    "import litestar_security._compat as _compat\n"
    "assert _compat.HAS_OWNERSHIP_LAYERS or 'litestar_security._v2' not in sys.modules\n"
)


def _inspect_aliases(tree: ast.Module) -> tuple[frozenset[str], frozenset[str]]:
    """Collect the names an ``inspect`` import binds in one module.

    Args:
        tree: Parsed module to scan.

    Returns:
        Names bound to the ``inspect`` module, and names bound straight to
        ``inspect.isawaitable`` by a from-import, whatever they were renamed to.
    """
    modules: set[str] = set()
    directs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.asname or alias.name for alias in node.names if alias.name == "inspect")
        elif isinstance(node, ast.ImportFrom) and node.module == "inspect":
            directs.update(alias.asname or alias.name for alias in node.names if alias.name == "isawaitable")
    return frozenset(modules), frozenset(directs)


def _module_violations(source: Path, label: str) -> list[str]:
    """Find every per-call awaitability reference in one module.

    Args:
        source: Module to parse.
        label: Path to name the module by in a violation message.

    Returns:
        One ``path:line`` string per reference, ordered by line.
    """
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    modules, directs = _inspect_aliases(tree)
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "inspect":
            lines.update(node.lineno for alias in node.names if alias.name == "isawaitable")
        elif isinstance(node, ast.Attribute) and node.attr == "isawaitable":
            if isinstance(node.value, ast.Name) and node.value.id in modules:
                lines.add(node.lineno)
        elif isinstance(node, ast.Name) and node.id in directs and isinstance(node.ctx, ast.Load):
            lines.add(node.lineno)
    return [f"{label}:{line}" for line in sorted(lines)]


def awaitability_violations(root: Path, exemptions: Mapping[str, str]) -> list[str]:
    """Check R4 across a package tree.

    Args:
        root: Package directory to walk.
        exemptions: Reason per exempted path, relative to ``root``.

    Returns:
        One ``path:line`` string per unexempted reference.
    """
    violations: list[str] = []
    for source in sorted(root.rglob("*.py")):
        label = source.relative_to(root).as_posix()
        if label in exemptions:
            continue
        violations.extend(_module_violations(source, label))
    return violations


def eager_import_failure(prelude: str = "") -> str:
    """Check R5 in an interpreter that carries nothing from this shell.

    Args:
        prelude: Statements to run before the check, used by ``--self-test`` to
            put a stub package on the path that ``-I`` would otherwise exclude.

    Returns:
        The child's diagnostic output, or an empty string when R5 holds.
    """
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", prelude + R5_SCRIPT], check=False, capture_output=True, text=True
    )
    return "" if result.returncode == 0 else (result.stderr or "R5 check failed without output")


def _write(path: Path, body: str) -> None:
    """Write one module, creating its parent directories.

    Args:
        path: File to write.
        body: Source text to write into it.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def _self_test_r4(workspace: Path) -> list[str]:
    """Prove R4 catches both spellings and honours an exemption.

    Args:
        workspace: Temporary directory to build the fixture packages in.

    Returns:
        One message per deliberate violation that went undetected.
    """
    failures: list[str] = []
    package = workspace / "both_spellings"
    _write(package / "from_import.py", "from inspect import isawaitable as maybe\n\n\ndef f(x):\n    return maybe(x)\n")
    _write(package / "attribute.py", "import inspect\n\n\ndef f(x):\n    return inspect.isawaitable(x)\n")
    _write(package / "clean.py", "def f(x):\n    return x\n")

    found = awaitability_violations(package, {})
    failures.extend(
        f"R4 missed the {spelling} spelling; reported {found}"
        for spelling in ("from_import.py", "attribute.py")
        if not any(violation.startswith(spelling) for violation in found)
    )
    if any(violation.startswith("clean.py") for violation in found):
        failures.append(f"R4 flagged a clean module; reported {found}")
    print(f"  R4 both spellings: {found}")

    exempted = workspace / "exempted"
    _write(exempted / "providers" / "jwks" / "_provider.py", "from inspect import isawaitable\n")
    still_found = awaitability_violations(exempted, {"providers/jwks/_provider.py": "self-test"})
    if still_found:
        failures.append(f"R4 ignored its exemption table; reported {still_found}")
    print(f"  R4 exemption honoured: {still_found == []}")
    return failures


_STUB_PLUGIN_INIT = (
    "class SecurityConfig:\n"
    "    pass\n\n\n"
    "class SecurityPlugin:\n"
    "    def __init__(self, config):\n"
    "        self.config = config\n\n\n"
    "__all__ = ('SecurityConfig', 'SecurityPlugin')\n"
)


def _run_r5_stub(workspace: Path, name: str, files: Mapping[str, str], description: str) -> str | None:
    """Write one R5 violation stub and report a failure if R5 misses it."""
    stub_root = workspace / name
    for relative_path, body in files.items():
        _write(stub_root / relative_path, body)
    failure = eager_import_failure(f"import sys; sys.path.insert(0, {str(stub_root)!r}); ")
    print(f"  R5 catches {description}: {bool(failure)}")
    return None if failure else f"R5 passed against {name}"


def _self_test_r5(workspace: Path) -> list[str]:
    """Prove R5 fails against stubs that eagerly import testing, CLI, httpx2, or v2 modules.

    Args:
        workspace: Temporary directory to build the stub packages in.

    Returns:
        One message per deliberate violation that went undetected.
    """
    testing_init = "from litestar_security.testing import InMemorySecurityBackend\n\n" + _STUB_PLUGIN_INIT.replace(
        "('SecurityConfig', 'SecurityPlugin')", "('InMemorySecurityBackend', 'SecurityConfig', 'SecurityPlugin')"
    )
    cases: tuple[tuple[str, dict[str, str], str], ...] = (
        (
            "stub_testing",
            {
                "litestar_security/testing.py": "InMemorySecurityBackend = object\n",
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = True\n",
                "litestar_security/__init__.py": testing_init,
            },
            "an eager test-kit import",
        ),
        (
            "stub_cli",
            {
                "click.py": "Group = object\n",
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = True\n",
                "litestar_security/__init__.py": "import click\n\n" + _STUB_PLUGIN_INIT,
            },
            "an eager click import",
        ),
        (
            "stub_httpx2",
            {
                "httpx2.py": "Client = object\n",
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = True\n",
                "litestar_security/__init__.py": "import httpx2\n\n" + _STUB_PLUGIN_INIT,
            },
            "an eager httpx2 import",
        ),
        (
            "stub_v2",
            {
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = False\n",
                "litestar_security/_v2.py": "SENTINEL = True\n",
                "litestar_security/__init__.py": "import litestar_security._v2\n\n" + _STUB_PLUGIN_INIT,
            },
            "an eager _v2 import on v3",
        ),
        (
            "stub_subpkg_testing",
            {
                "litestar_security/testing.py": "InMemorySecurityBackend = object\n",
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = True\n",
                "litestar_security/__init__.py": _STUB_PLUGIN_INIT,
                "litestar_security/subpkg/__init__.py": "import litestar_security.testing\n",
            },
            "a subpackage eager test-kit import",
        ),
        (
            "stub_subpkg_v2",
            {
                "litestar_security/_compat.py": "HAS_OWNERSHIP_LAYERS = False\n",
                "litestar_security/_v2.py": "SENTINEL = True\n",
                "litestar_security/__init__.py": _STUB_PLUGIN_INIT,
                "litestar_security/subpkg/__init__.py": "import litestar_security._v2\n",
            },
            "a subpackage eager _v2 import on v3",
        ),
    )
    return [
        failure for name, files, description in cases if (failure := _run_r5_stub(workspace, name, files, description))
    ]


def self_test() -> int:
    """Prove every check fails on a deliberate violation.

    Returns:
        ``0`` when all deliberate violations were caught, ``1`` otherwise.
    """
    print("Self-test: each case below is a deliberate violation that must be caught.")
    with tempfile.TemporaryDirectory(prefix="litestar-security-boundaries-") as temporary:
        failures = _self_test_r4(Path(temporary)) + _self_test_r5(Path(temporary))
    if failures:
        sys.stderr.write("Self-test FAILED - a deliberate violation was not caught:\n")
        for failure in failures:
            sys.stderr.write(f" - {failure}\n")
        return 1
    print("Self-test passed: 8 deliberate violations caught.")
    return 0


def main(argv: list[str]) -> int:
    """Run the import-boundary checks ruff cannot express.

    Args:
        argv: Process arguments; ``--self-test`` runs the deliberate-violation
            suite instead of checking the repository.

    Returns:
        ``0`` when every boundary holds, ``1`` otherwise.
    """
    if "--self-test" in argv[1:]:
        return self_test()

    for path, reason in sorted(AWAITABILITY_EXEMPTIONS.items()):
        print(f"INFO: R4 exempts {path}: {reason}")

    failed = False
    violations = awaitability_violations(PACKAGE_ROOT, AWAITABILITY_EXEMPTIONS)
    if violations:
        failed = True
        sys.stderr.write("R4: runtime source must carry no per-call awaitability branch. Found:\n")
        for violation in violations:
            sys.stderr.write(f" - {violation}\n")

    failure = eager_import_failure()
    if failure:
        failed = True
        sys.stderr.write("R5: `import litestar_security` must not load the test kit or its exports:\n")
        sys.stderr.write(f"{failure}\n")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
