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
            if mod.startswith(("hackbot.surfaces", "hackbot.gateway", "hackbot.runtime", "hackbot.variants")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_kernel_never_statically_imports_surface_implementations() -> None:
    violations: list[str] = []
    for layer in ("gateway", "runtime"):
        for py in (SRC_ROOT / layer).rglob("*.py"):
            for mod in _iter_imports(py):
                if mod.startswith(("hackbot.surfaces.code", "hackbot.surfaces.web", "hackbot.surfaces.mobile", "hackbot.variants")):
                    violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_surfaces_never_cross_import_each_other() -> None:
    violations: list[str] = []
    for py in (SRC_ROOT / "surfaces" / "code").rglob("*.py"):
        for mod in _iter_imports(py):
            if mod.startswith(("hackbot.surfaces.web", "hackbot.surfaces.mobile", "hackbot.variants")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    for py in (SRC_ROOT / "surfaces" / "web").rglob("*.py"):
        for mod in _iter_imports(py):
            if mod.startswith(("hackbot.surfaces.code", "hackbot.surfaces.mobile")):
                violations.append(f"{py.relative_to(SRC_ROOT)} -> {mod}")
    assert not violations, "\n".join(violations)


def test_surface_registry_registers_code_web3_and_web_drivers() -> None:
    from hackbot.runtime import hq
    from hackbot.surfaces import registry
    from hackbot.surfaces.registry import all_drivers, driver_for, has_driver

    assert not hasattr(registry, "load_surface_module")
    assert has_driver("code")
    assert has_driver("web3")
    assert has_driver("web")
    assert not has_driver("mobile")
    assert driver_for("code").surface_types == ("code", "web3")
    assert driver_for("web3").surface_types == ("code", "web3")
    assert driver_for("web").surface_types == ("web",)
    assert set(hq.SURFACES) == set(all_drivers())
    assert "mobile" not in hq.SURFACES
    assert "jury" not in hq.ROLES


def test_runtime_has_no_dynamic_surface_loader_or_surface_tuple_branching() -> None:
    banned_names = {"load_surface_module", "WEB_SURFACES", "SOURCE_SURFACES"}
    banned_tuples = {("web", "mobile"), ("mobile", "web"), ("code", "web3"), ("web3", "code")}
    violations: list[str] = []
    for py in (SRC_ROOT / "runtime").rglob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        rel = py.relative_to(SRC_ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in banned_names:
                violations.append(f"{rel}:{node.lineno} references {node.id}")
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name in banned_names:
                        violations.append(f"{rel}:{node.lineno} imports {alias.name}")
            elif isinstance(node, ast.Tuple) and len(node.elts) == 2:
                vals = tuple(
                    e.value for e in node.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                )
                if vals in banned_tuples:
                    violations.append(f"{rel}:{node.lineno} hardcodes surface tuple {vals!r}")
    assert not violations, "\n".join(violations)


def test_no_retired_variant_modules_or_registry_refs() -> None:
    """Enforce that `src/hackbot/variants/`, `template-1`, `var-08-relay`, `relay_state`, `wave_epoch`,
    and `VARIANT_REGISTRY` remain completely deleted from `src/hackbot/`."""
    import re

    assert not (SRC_ROOT / "variants").exists(), "Retired src/hackbot/variants/ package must not exist"
    retired_pattern = re.compile(
        r"\b(?:template-1|var-08-relay|relay_state|wave_epoch|VARIANT_REGISTRY)\b"
    )
    violations: list[str] = []
    for py in sorted(SRC_ROOT.rglob("*.py")):
        for mod in _iter_imports(py):
            if mod == "hackbot.variants" or mod.startswith("hackbot.variants."):
                violations.append(f"{py.relative_to(SRC_ROOT)} imports retired {mod}")
        for lineno, line in enumerate(py.read_text(encoding="utf-8").splitlines(), start=1):
            m = retired_pattern.search(line)
            if m:
                violations.append(f"{py.relative_to(SRC_ROOT)}:{lineno}: retired ref {m.group(0)}")
    assert not violations, "Retired variant/relay refs remain in src/hackbot:\n" + "\n".join(violations)


RETIRED_ENV_VARS: tuple[str, ...] = (
    "HACKBOT_SOCK",
    "HACKBOT_SOCKET",
    "ZERON_ENGINE_PORT",
)


def test_no_retired_legacy_env_vars_in_src() -> None:
    """Enforce zero legacy socket/IPC environment fallbacks (`HB_SOCKET` and `ZERON_IPC_PORT` only)."""
    import re

    pattern = re.compile(r"\b(?:" + "|".join(re.escape(v) for v in RETIRED_ENV_VARS) + r")\b")
    violations: list[str] = []
    for py in sorted(SRC_ROOT.rglob("*.py")):
        for lineno, line in enumerate(py.read_text(encoding="utf-8").splitlines(), start=1):
            m = pattern.search(line)
            if m:
                violations.append(f"{py.relative_to(SRC_ROOT)}:{lineno}: retired env var {m.group(0)}")
    assert not violations, "Retired legacy env vars remain in src/hackbot:\n" + "\n".join(violations)
