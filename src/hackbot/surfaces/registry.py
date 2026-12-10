"""Surface driver registry — the sole seam through which kernel modules dispatch to surfaces (ADR-0014)."""

from __future__ import annotations

import importlib
import threading
from typing import Any

from hackbot.surfaces.base import SurfaceDriver

_DRIVERS: dict[str, SurfaceDriver] = {}
_BOOTSTRAPPED = False
_BOOTSTRAP_LOCK = threading.Lock()


def register_driver(driver: SurfaceDriver) -> None:
    for st in driver.surface_types:
        _DRIVERS[st] = driver


def _bootstrap() -> None:
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED:
        return
    with _BOOTSTRAP_LOCK:
        if _BOOTSTRAPPED:
            return
        for mod_path, cls_name in (
            ("hackbot.surfaces.code.driver", "CodeSurfaceDriver"),
            ("hackbot.surfaces.web.driver", "WebSurfaceDriver"),
        ):
            try:
                mod = importlib.import_module(mod_path)
                cls = getattr(mod, cls_name, None)
                if cls is not None:
                    register_driver(cls())
            except Exception:
                continue
        if "mobile" not in _DRIVERS and "web" in _DRIVERS:
            _DRIVERS["mobile"] = _DRIVERS["web"]
        _BOOTSTRAPPED = True


def driver_for(surface_type: str) -> SurfaceDriver:
    _bootstrap()
    key = str(surface_type or "code").strip().lower()
    if key not in _DRIVERS:
        raise KeyError(f"unsupported surface_type: {surface_type!r}")
    return _DRIVERS[key]


def all_drivers() -> dict[str, SurfaceDriver]:
    _bootstrap()
    return dict(_DRIVERS)


def load_surface_module(surface: str, submodule: str) -> Any:
    """Dynamic surface module loader so kernel modules never hold static cross-surface imports."""
    return importlib.import_module(f"hackbot.surfaces.{surface}.{submodule}")
