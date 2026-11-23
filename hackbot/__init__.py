"""Hackbot Phase 1 core package.

Modules:
    config   -- HackbotConfig (env + YAML)
    models   -- wire/data dataclasses
    store    -- HuntStore (SQLite WAL + FTS5, 16 tables)
    scope    -- ScopeEngine (scope policy, SSRF guard, rate limiter, panic)
    gateway  -- Unix-socket JSON-RPC gateway + Browser A forward proxy
    ipc      -- Daemon Engine WebSocket IPC client + ResourcePool
    pack     -- deterministic claim bundle packager + redactor
    hb       -- importable client helpers + pure-JSON CLI

Domain modules added separately (lazy-imported, optional):
    intake, browse, gate
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
