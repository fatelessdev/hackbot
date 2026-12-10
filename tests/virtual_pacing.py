"""Suite plugin (wired from `tests/conftest.py`): virtual monotonic clock for Hackbot's polite-pacing sleeps.

Hackbot's live rate limiter (max_rps_per_host=0.8 -> 1.25 s/request) is designed for real
bug-bounty targets; against loopback fixtures it dominates suite wall time (~79 s of an 80 s
test was pacing sleep, 0.4 s was HTTP). This plugin keeps the limiter's logic fully live but
makes time advance instead of blocking:

  - ``time.sleep(x)``   -> offset += x   (instant)
  - ``time.monotonic()`` -> real monotonic + offset   (strictly non-decreasing)

Only the modules whose sole ``time.sleep`` calls are pacing waits are patched, so no real
event-wait loop can spin. Everything else (time.time, perf_counter, ...) is the real module.
Under xdist every worker imports `tests/conftest.py`, so each worker process patches its own modules.
"""

from __future__ import annotations

import threading
import time as _real_time
from pathlib import Path
from types import ModuleType

PACED_MODULES = ("hackbot.gateway.server", "hackbot.surfaces.web.stage0", "hackbot.surfaces.web.crawl")


class VirtualTime(ModuleType):
    """`monotonic`/`sleep` are stored as *instance attributes* (stable function objects): the source
    gates pacing on `guard.clock is time.monotonic`, and a bound method would be a fresh object on every
    access, making that identity check always False and silently skipping pacing (counterexample #2)."""

    def __init__(self) -> None:
        super().__init__("time")
        lock = threading.Lock()
        state = {"offset": 0.0}
        self.slept_s = 0.0
        self.sleep_calls = 0

        def monotonic() -> float:
            with lock:
                return _real_time.monotonic() + state["offset"]

        def sleep(secs: float) -> None:
            if secs < 0:
                raise ValueError("sleep length must be non-negative")
            with lock:
                state["offset"] += float(secs)
                self.slept_s += float(secs)
                self.sleep_calls += 1

        self.monotonic = monotonic
        self.sleep = sleep

    def __getattr__(self, name: str):  # only reached for names not set on the instance
        return getattr(_real_time, name)


VT = VirtualTime()


def _assert_all_clock_identity_sites_patched() -> None:
    """Invariant: every module gating a sleep on `clock is time.monotonic` must share VT, or pacing
    silently stops (counterexample found: crawl.py stopped after '/' when only server.py was patched)."""
    import hackbot

    root = Path(hackbot.__file__).parent
    offenders = []
    for f in root.rglob("*.py"):
        if "clock is time.monotonic" in f.read_text(encoding="utf-8", errors="replace"):
            mod = "hackbot." + ".".join(f.relative_to(root).with_suffix("").parts)
            if mod not in PACED_MODULES:
                offenders.append(mod)
    if offenders:
        raise RuntimeError(f"hb_virtual_pacing: unpatched clock-identity pacing modules: {offenders}")


def pytest_configure(config) -> None:  # noqa: ANN001
    import importlib

    _assert_all_clock_identity_sites_patched()

    for name in PACED_MODULES:
        mod = importlib.import_module(name)
        assert getattr(mod, "time") is _real_time, f"{name}.time already patched or not the time module"
        mod.time = VT
    assert VT.monotonic is VT.monotonic, "VT.monotonic identity must be stable"


def pytest_terminal_summary(terminalreporter) -> None:  # noqa: ANN001
    terminalreporter.write_line(
        f"[hb_virtual_pacing] virtualized {VT.sleep_calls} pacing sleeps = {VT.slept_s:.1f}s of wall time "
        f"(this process)"
    )
