"""Architecture boundary enforcement tests (`ADR-0014`, `tasks.md` T2.1).

Verifies:
1. `src/hackbot/core/` imports nothing from `surfaces/`, `gateway/`, or `runtime/`.
2. `src/hackbot/gateway/` and `src/hackbot/runtime/` have ZERO static imports
   of `hackbot.surfaces.code` or `hackbot.surfaces.web` (all dispatch goes
   through `hackbot.surfaces.registry` / `SurfaceDriver`).
3. `surfaces/code/` and `surfaces/web/` have ZERO cross-imports between them.
4. No legacy `hackbot.surfaces.code` or `hackbot.surfaces.web` packages or imports remain.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "hackbot"


def _iter_imports(py_file: Path) -> list[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


def test_no_legacy_top_level_code_or_web_packages() -> None:
    assert not (SRC_ROOT / "code").exists()
    assert not (SRC_ROOT / "web").exists()
    violations: list[str] = []
    for py in SRC_ROOT.rglob("*.py"):
        for mod in _iter_imports(py):
            if mod == "hackbot.code" or mod.startswith("hackbot.code.") or mod == "hackbot.web" or mod.startswith("hackbot.web."):
                violations.append(f"{py.relative_to(SRC_ROOT)} imports legacy {mod}")
    assert not violations, "\n".join(violations)


def test_core_is_surface_and_layer_agnostic() -> None:
    violations: list[str] = []
    for py in (SRC_ROOT / "core").rglob("*.py"):
        for mod in _iter_imports(py):
            if mod.startswith(("hackbot.surfaces", "hackbot.gateway", "hackbot.runtime")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_kernel_never_statically_imports_surface_implementations() -> None:
    violations: list[str] = []
    for layer in ("gateway", "runtime"):
        for py in (SRC_ROOT / layer).rglob("*.py"):
            for mod in _iter_imports(py):
                if mod.startswith(("hackbot.surfaces.code", "hackbot.surfaces.web", "hackbot.surfaces.mobile")):
                    violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_surfaces_never_cross_import_each_other() -> None:
    violations: list[str] = []
    for py in (SRC_ROOT / "surfaces" / "code").rglob("*.py"):
        for mod in _iter_imports(py):
            if mod.startswith(("hackbot.surfaces.web", "hackbot.surfaces.mobile")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    for py in (SRC_ROOT / "surfaces" / "web").rglob("*.py"):
        for mod in _iter_imports(py):
            if mod.startswith(("hackbot.surfaces.code", "hackbot.surfaces.mobile")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_surface_registry_registers_code_web3_and_web_drivers() -> None:
    from hackbot.surfaces.registry import driver_for

    assert driver_for("code").surface_types == ("code", "web3")
    assert driver_for("web3").surface_types == ("code", "web3")
    assert driver_for("web").surface_types == ("web",)
