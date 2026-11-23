"""HuntStore: SQLite (WAL + FTS5) persistence for Hackbot.

Exactly 16 tables plus the ``target_facts_fts`` FTS5 index kept in sync by
AFTER INSERT/UPDATE/DELETE triggers.

Conventions:
    * All writes go through :meth:`HuntStore.write_tx` (``BEGIN IMMEDIATE``).
    * Columns ending in ``_json`` are JSON-encoded on write and decoded on read
      (the key name is kept, the value becomes a Python object).
    * IDs are prefixed ULIDs (see :mod:`hackbot.util`).
"""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from .util import dumps, loads_or, new_id, now_iso

IS_POSIX = os.name == "posix"
SCHEMA_VERSION = 1

TABLES: tuple[str, ...] = (
    "programs",
    "targets",
    "runs",
    "claims",
    "executive_decisions",
    "observations",
    "denials",
    "js_artifacts",
    "client_symbols",
    "endpoint_graph",
    "actor_objects",
    "sessions",
    "target_facts",
    "hypotheses",
    "dead_ends",
    "model_telemetry",
)

PRIMARY_KEYS: dict[str, str] = {
    "programs": "program_id",
    "targets": "target_id",
    "runs": "run_id",
    "claims": "claim_id",
    "executive_decisions": "decision_id",
    "observations": "flow_id",
    "denials": "denial_id",
    "js_artifacts": "artifact_id",
    "client_symbols": "symbol_id",
    "endpoint_graph": "endpoint_id",
    "actor_objects": "obj_id",
    "sessions": "session_id",
    "target_facts": "fact_id",
    "hypotheses": "hyp_id",
    "dead_ends": "dead_end_id",
    "model_telemetry": "run_id",
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS programs(
    program_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    handle TEXT NOT NULL,
    huntdeck_etag TEXT,
    anti_ai_verdict TEXT,
    auth_gate_type TEXT,
    shared_code_family TEXT,
    required_headers_json TEXT DEFAULT '{}',
    payout_ceiling_usd REAL,
    approved_scope_hash TEXT,
    approved_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets(
    target_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    campaign_mode TEXT NOT NULL DEFAULT 'signal_bootstrap',
    freshness_tier TEXT,
    exec_mode TEXT,
    workstream_session_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    ev_score REAL DEFAULT 0.0,
    structural_flags_json TEXT DEFAULT '{}',
    budget_reqs INTEGER DEFAULT 500,
    spent_reqs INTEGER DEFAULT 0,
    kill_at TEXT,
    pool_rotation_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS runs(
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    task_kind TEXT NOT NULL,
    resource_class TEXT NOT NULL DEFAULT 'light_io',
    harness TEXT,
    model_id TEXT,
    model_family TEXT,
    chat_id TEXT,
    assigned_hyp_ids_json TEXT DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'running',
    stall_strikes INTEGER DEFAULT 0,
    retry_count INTEGER DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS claims(
    claim_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    hyp_id TEXT,
    builder_run_id TEXT,
    builder_family TEXT,
    severity_est TEXT,
    cvss_vector TEXT,
    cwe TEXT,
    root_cause_hash TEXT,
    precommitted_bar TEXT,
    repro_cmd TEXT,
    bundle_dir TEXT,
    bundle_sha256 TEXT,
    mech_gate_status TEXT DEFAULT 'pending',
    mech_gate_json TEXT DEFAULT '{}',
    falsifier_verdict TEXT,
    rebuttal_count INTEGER DEFAULT 0,
    jury_json TEXT DEFAULT '{}',
    human_status TEXT DEFAULT 'pending',
    human_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executive_decisions(
    decision_id TEXT PRIMARY KEY,
    target_id TEXT,
    run_id TEXT,
    kind TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT,
    flow_refs_json TEXT DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations(
    flow_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    program_id TEXT,
    target_id TEXT,
    actor_profile TEXT,
    host TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    method TEXT NOT NULL,
    path_shape TEXT NOT NULL,
    status INTEGER,
    content_type TEXT,
    body_hash TEXT,
    body_len INTEGER,
    body_ref TEXT,
    scope_status TEXT NOT NULL,
    unreliable INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS denials(
    denial_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    target_id TEXT,
    host TEXT,
    port INTEGER,
    hook TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS js_artifacts(
    artifact_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    url TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    extracted_routes_json TEXT DEFAULT '[]',
    permissions_json TEXT DEFAULT '[]',
    graphql_ops_json TEXT DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_symbols(
    symbol_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    bundle_sha TEXT NOT NULL,
    kind TEXT NOT NULL,
    symbol_name TEXT NOT NULL,
    ast_hash TEXT NOT NULL,
    raw_ast TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_graph(
    endpoint_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path_shape TEXT NOT NULL,
    auth_scheme TEXT,
    required_roles_json TEXT DEFAULT '[]',
    input_schema_json TEXT DEFAULT '{}',
    foreign_key_fields_json TEXT DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS actor_objects(
    obj_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    field_name TEXT NOT NULL,
    value TEXT NOT NULL,
    parent_org_id TEXT,
    read_verify_flow_id TEXT,
    canary_token TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions(
    session_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    actor_profile TEXT NOT NULL,
    cookies_json TEXT DEFAULT '{}',
    headers_json TEXT DEFAULT '{}',
    jwt_raw TEXT,
    expires_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_facts(
    fact_id TEXT PRIMARY KEY,
    program_id TEXT,
    target_id TEXT NOT NULL,
    commit_sha TEXT,
    fact_kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    proof_flow_id TEXT,
    superseded_by TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypotheses(
    hyp_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    source TEXT NOT NULL,
    domain_skill TEXT,
    endpoint_or_commit TEXT,
    boundary TEXT,
    title TEXT NOT NULL,
    precommitted_bar TEXT,
    assigned_run_id TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    proof_flow_id TEXT,
    code_ref TEXT,
    created_by_model TEXT
);

CREATE TABLE IF NOT EXISTS dead_ends(
    dead_end_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    signature_hash TEXT NOT NULL,
    surface_class TEXT,
    boundary TEXT,
    proof_flow_id TEXT,
    conditions_tested TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_telemetry(
    run_id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    domain TEXT,
    task_kind TEXT NOT NULL,
    tokens_in INTEGER DEFAULT 0,
    tokens_out INTEGER DEFAULT 0,
    duration_sec REAL DEFAULT 0.0,
    outcome TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

-- FTS5 index over target_facts (contentful; keyed by fact_id so VACUUM-safe).
CREATE VIRTUAL TABLE IF NOT EXISTS target_facts_fts USING fts5(
    fact_id UNINDEXED,
    target_id UNINDEXED,
    fact_kind,
    summary,
    commit_sha UNINDEXED,
    tokenize = 'porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS target_facts_ai AFTER INSERT ON target_facts BEGIN
    INSERT INTO target_facts_fts(fact_id, target_id, fact_kind, summary, commit_sha)
    VALUES (new.fact_id, new.target_id, new.fact_kind, new.summary, new.commit_sha);
END;

CREATE TRIGGER IF NOT EXISTS target_facts_au AFTER UPDATE ON target_facts BEGIN
    DELETE FROM target_facts_fts WHERE fact_id = old.fact_id;
    INSERT INTO target_facts_fts(fact_id, target_id, fact_kind, summary, commit_sha)
    VALUES (new.fact_id, new.target_id, new.fact_kind, new.summary, new.commit_sha);
END;

CREATE TRIGGER IF NOT EXISTS target_facts_ad AFTER DELETE ON target_facts BEGIN
    DELETE FROM target_facts_fts WHERE fact_id = old.fact_id;
END;

CREATE INDEX IF NOT EXISTS idx_targets_program ON targets(program_id);
CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_id, status);
CREATE INDEX IF NOT EXISTS idx_claims_target ON claims(target_id, created_at);
CREATE INDEX IF NOT EXISTS idx_decisions_target ON executive_decisions(target_id, created_at);
CREATE INDEX IF NOT EXISTS idx_obs_target_ts ON observations(target_id, ts);
CREATE INDEX IF NOT EXISTS idx_obs_shape ON observations(target_id, method, path_shape);
CREATE INDEX IF NOT EXISTS idx_denials_target_ts ON denials(target_id, ts);
CREATE INDEX IF NOT EXISTS idx_js_target ON js_artifacts(target_id, bundle_sha256);
CREATE INDEX IF NOT EXISTS idx_symbols_program ON client_symbols(program_id, kind, symbol_name, ast_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_endpoint ON endpoint_graph(program_id, method, path_shape);
CREATE INDEX IF NOT EXISTS idx_objects_target ON actor_objects(target_id, actor);
CREATE UNIQUE INDEX IF NOT EXISTS uq_session_actor ON sessions(target_id, actor_profile);
CREATE INDEX IF NOT EXISTS idx_facts_target ON target_facts(target_id, created_at);
CREATE INDEX IF NOT EXISTS idx_hyp_target ON hypotheses(target_id, status);
CREATE INDEX IF NOT EXISTS idx_dead_target ON dead_ends(target_id, signature_hash);
"""


class StoreError(Exception):
    """Generic store failure."""


class NotFound(StoreError):
    pass


class ScopeViolation(StoreError):
    """Raised when a run-scoped caller touches data outside its target."""


@dataclass(frozen=True)
class CallerContext:
    """Who is calling the store through the socket.

    ``operator`` callers (holding the operator token) may touch any target.
    Run-scoped callers are bound to exactly one target via their ``run_id``.
    """

    operator: bool
    run_id: str | None = None
    target_id: str | None = None
    program_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator": self.operator,
            "run_id": self.run_id,
            "target_id": self.target_id,
            "program_id": self.program_id,
        }


DICT_JSON_COLUMNS: frozenset[str] = frozenset(
    {
        "required_headers_json",
        "structural_flags_json",
        "mech_gate_json",
        "jury_json",
        "input_schema_json",
        "cookies_json",
        "headers_json",
    }
)

# Tables a socket caller may never write directly (gateway-internal only).
SOCKET_FORBIDDEN_WRITES: frozenset[str] = frozenset({"observations", "denials", "model_telemetry"})


def _secure_file(path: Path) -> None:
    if not IS_POSIX:
        return
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        if p.exists():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


class HuntStore:
    """Thread-safe repository over the Hackbot hunt database."""

    def __init__(self, db_path: str | os.PathLike[str], *, create: bool = True) -> None:
        self.db_path = Path(db_path).expanduser()
        self._lock = threading.RLock()
        self._tx_depth = 0
        if create:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            if IS_POSIX:
                try:
                    os.chmod(self.db_path.parent, 0o700)
                except OSError:
                    pass
                if not self.db_path.exists():
                    fd = os.open(self.db_path, os.O_CREAT | os.O_WRONLY, 0o600)
                    os.close(fd)
        self.conn = sqlite3.connect(
            str(self.db_path),
            isolation_level=None,  # autocommit; we manage transactions explicitly
            check_same_thread=False,
            timeout=5.0,
        )
        self.conn.row_factory = sqlite3.Row
        self._configure()
        if create:
            self.init_schema()
        _secure_file(self.db_path)
        self._columns: dict[str, tuple[str, ...]] = self._load_columns()

    # ------------------------------------------------------------------ setup
    def _configure(self) -> None:
        cur = self.conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=NORMAL;")
        cur.execute("PRAGMA busy_timeout=5000;")
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.close()

    def init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(SCHEMA_SQL)
            self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION};")

    def _load_columns(self) -> dict[str, tuple[str, ...]]:
        cols: dict[str, tuple[str, ...]] = {}
        for t in TABLES:
            rows = self.conn.execute(f"PRAGMA table_info({t})").fetchall()
            cols[t] = tuple(r["name"] for r in rows)
        return cols

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def __enter__(self) -> "HuntStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ tx
    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """Serialised write transaction using ``BEGIN IMMEDIATE``. Re-entrant."""
        with self._lock:
            if self._tx_depth > 0:
                self._tx_depth += 1
                try:
                    yield self.conn
                finally:
                    self._tx_depth -= 1
                return
            self.conn.execute("BEGIN IMMEDIATE")
            self._tx_depth = 1
            try:
                yield self.conn
            except BaseException:
                self._tx_depth = 0
                self.conn.execute("ROLLBACK")
                raise
            else:
                self._tx_depth = 0
                self.conn.execute("COMMIT")

    # ------------------------------------------------------------------ generic helpers
    def _check_table(self, table: str) -> None:
        if table not in PRIMARY_KEYS:
            raise StoreError(f"unknown table {table!r}")

    def _encode(self, table: str, row: dict[str, Any]) -> dict[str, Any]:
        cols = self._columns[table]
        out: dict[str, Any] = {}
        for k, v in row.items():
            if k not in cols:
                raise StoreError(f"unknown column {table}.{k}")
            if k.endswith("_json") and not isinstance(v, str) and v is not None:
                v = dumps(v)
            elif isinstance(v, bool):
                v = int(v)
            out[k] = v
        return out

    @staticmethod
    def _decode(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        for k, v in list(d.items()):
            if k.endswith("_json"):
                d[k] = loads_or(v, {} if k in DICT_JSON_COLUMNS else [])
        return d

    def _insert(self, table: str, row: dict[str, Any], *, replace: bool = False) -> dict[str, Any]:
        self._check_table(table)
        enc = self._encode(table, row)
        cols = ", ".join(enc)
        qs = ", ".join("?" for _ in enc)
        verb = "INSERT OR REPLACE" if replace else "INSERT"
        with self.write_tx() as c:
            c.execute(f"{verb} INTO {table} ({cols}) VALUES ({qs})", tuple(enc.values()))
        return row

    def _update(self, table: str, pk_val: str, fields_: dict[str, Any]) -> int:
        self._check_table(table)
        if not fields_:
            return 0
        enc = self._encode(table, fields_)
        pk = PRIMARY_KEYS[table]
        sets = ", ".join(f"{k} = ?" for k in enc)
        with self.write_tx() as c:
            cur = c.execute(f"UPDATE {table} SET {sets} WHERE {pk} = ?", (*enc.values(), pk_val))
            return cur.rowcount

    def _get(self, table: str, pk_val: str) -> dict[str, Any] | None:
        self._check_table(table)
        pk = PRIMARY_KEYS[table]
        with self._lock:
            row = self.conn.execute(f"SELECT * FROM {table} WHERE {pk} = ?", (pk_val,)).fetchone()
        return self._decode(row)

    def _list(
        self,
        table: str,
        where: dict[str, Any] | None = None,
        *,
        order_by: str | None = None,
        limit: int | None = 200,
        offset: int = 0,
        extra_sql: str = "",
        extra_params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        self._check_table(table)
        cols = self._columns[table]
        clauses: list[str] = []
        params: list[Any] = []
        for k, v in (where or {}).items():
            if v is None:
                continue
            if k not in cols:
                raise StoreError(f"unknown column {table}.{k}")
            clauses.append(f"{k} = ?")
            params.append(v)
        if extra_sql:
            clauses.append(extra_sql)
            params.extend(extra_params)
        sql = f"SELECT * FROM {table}"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        if order_by:
            col, _, direction = order_by.partition(" ")
            if col not in cols or direction.upper() not in ("", "ASC", "DESC"):
                raise StoreError(f"bad order_by {order_by!r}")
            sql += f" ORDER BY {col} {direction.upper()}"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), int(offset)])
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [self._decode(r) for r in rows]  # type: ignore[misc]

    def _delete(self, table: str, pk_val: str) -> int:
        self._check_table(table)
        pk = PRIMARY_KEYS[table]
        with self.write_tx() as c:
            return c.execute(f"DELETE FROM {table} WHERE {pk} = ?", (pk_val,)).rowcount

    # ------------------------------------------------------------------ caller scoping
    def resolve_caller(self, *, operator: bool, run_id: str | None) -> CallerContext:
        """Build a CallerContext. Non-operators must present a live run_id."""
        if operator:
            if run_id:
                run = self.get_run(run_id)
                if run:
                    tgt = self.get_target(run["target_id"]) or {}
                    return CallerContext(True, run_id, run["target_id"], tgt.get("program_id"))
            return CallerContext(True, run_id)
        if not run_id:
            raise ScopeViolation("run_id required for non-operator socket callers")
        run = self.get_run(run_id)
        if run is None:
            raise ScopeViolation(f"unknown run_id {run_id}")
        if run["status"] not in ("running", "stalled", "awaiting"):
            raise ScopeViolation(f"run {run_id} is not active (status={run['status']})")
        tgt = self.get_target(run["target_id"]) or {}
        return CallerContext(False, run_id, run["target_id"], tgt.get("program_id"))

    def authorize(
        self,
        caller: CallerContext,
        *,
        target_id: str | None = None,
        table: str | None = None,
        write: bool = False,
    ) -> str | None:
        """Enforce run scoping. Returns the effective target_id.

        * Socket callers can never write gateway-internal tables.
        * Run-scoped callers only see/mutate their own target; a missing
          ``target_id`` defaults to the run's target.
        """
        if write and table in SOCKET_FORBIDDEN_WRITES:
            raise ScopeViolation(f"socket callers may not write {table}")
        if caller.operator:
            return target_id or caller.target_id
        if target_id is None:
            return caller.target_id
        if target_id != caller.target_id:
            raise ScopeViolation(f"run {caller.run_id} is bound to {caller.target_id}, not {target_id}")
        return target_id

    def authorize_row(self, caller: CallerContext, row: dict[str, Any] | None) -> dict[str, Any] | None:
        """Hide rows whose target differs from a run-scoped caller's target."""
        if row is None or caller.operator:
            return row
        if row.get("target_id") not in (None, caller.target_id):
            raise ScopeViolation("row belongs to another target")
        return row

    # ================================================================== programs
    def upsert_program(self, program_id: str | None = None, *, platform: str, handle: str, **fields_: Any) -> dict[str, Any]:
        program_id = program_id or new_id("program")
        existing = self.get_program(program_id)
        fields_["updated_at"] = now_iso()
        if existing:
            self._update("programs", program_id, {"platform": platform, "handle": handle, **fields_})
        else:
            self._insert("programs", {"program_id": program_id, "platform": platform, "handle": handle, **fields_})
        return self.get_program(program_id)  # type: ignore[return-value]

    def get_program(self, program_id: str) -> dict[str, Any] | None:
        return self._get("programs", program_id)

    def list_programs(self, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("programs", {"status": status}, order_by="updated_at DESC", limit=limit)

    def set_program_scope(
        self,
        program_id: str,
        *,
        scope_hash: str,
        approved_by: str | None = None,
        required_headers: dict[str, str] | None = None,
        status: str | None = None,
    ) -> int:
        f: dict[str, Any] = {"approved_scope_hash": scope_hash, "updated_at": now_iso()}
        if approved_by is not None:
            f["approved_by"] = approved_by
        if required_headers is not None:
            f["required_headers_json"] = required_headers
        if status is not None:
            f["status"] = status
        return self._update("programs", program_id, f)

    def get_required_headers(self, program_id: str | None) -> dict[str, str]:
        if not program_id:
            return {}
        p = self.get_program(program_id)
        return dict((p or {}).get("required_headers_json") or {})

    # ================================================================== targets
    def create_target(self, program_id: str, target_id: str | None = None, **fields_: Any) -> dict[str, Any]:
        target_id = target_id or new_id("target")
        self._insert("targets", {"target_id": target_id, "program_id": program_id, **fields_})
        return self.get_target(target_id)  # type: ignore[return-value]

    def get_target(self, target_id: str) -> dict[str, Any] | None:
        return self._get("targets", target_id)

    def list_targets(self, program_id: str | None = None, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("targets", {"program_id": program_id, "status": status}, order_by="ev_score DESC", limit=limit)

    def update_target(self, target_id: str, **fields_: Any) -> int:
        return self._update("targets", target_id, fields_)

    def increment_target_reqs(self, target_id: str, n: int = 1) -> dict[str, int]:
        """Atomically bump spent_reqs; returns {spent_reqs, budget_reqs, remaining}."""
        with self.write_tx() as c:
            c.execute("UPDATE targets SET spent_reqs = COALESCE(spent_reqs,0) + ? WHERE target_id = ?", (int(n), target_id))
            row = c.execute("SELECT spent_reqs, budget_reqs FROM targets WHERE target_id = ?", (target_id,)).fetchone()
        if row is None:
            raise NotFound(f"target {target_id}")
        spent, budget = int(row["spent_reqs"] or 0), int(row["budget_reqs"] or 0)
        return {"spent_reqs": spent, "budget_reqs": budget, "remaining": max(0, budget - spent)}

    def budget_remaining(self, target_id: str) -> int:
        t = self.get_target(target_id)
        if t is None:
            raise NotFound(f"target {target_id}")
        return max(0, int(t.get("budget_reqs") or 0) - int(t.get("spent_reqs") or 0))

    def get_target_stats(self, target_id: str) -> dict[str, Any]:
        t = self.get_target(target_id)
        if t is None:
            raise NotFound(f"target {target_id}")
        with self._lock:
            q = self.conn.execute

            def scalar(sql: str, *p: Any) -> int:
                r = q(sql, p).fetchone()
                return int(r[0] or 0) if r else 0

            stats = {
                "target_id": target_id,
                "program_id": t["program_id"],
                "status": t["status"],
                "campaign_mode": t["campaign_mode"],
                "ev_score": t["ev_score"],
                "budget_reqs": t["budget_reqs"],
                "spent_reqs": t["spent_reqs"],
                "remaining_reqs": max(0, int(t["budget_reqs"] or 0) - int(t["spent_reqs"] or 0)),
                "observations": scalar("SELECT COUNT(*) FROM observations WHERE target_id=?", target_id),
                "unreliable_observations": scalar("SELECT COUNT(*) FROM observations WHERE target_id=? AND unreliable=1", target_id),
                "denials": scalar("SELECT COUNT(*) FROM denials WHERE target_id=?", target_id),
                "facts": scalar("SELECT COUNT(*) FROM target_facts WHERE target_id=? AND superseded_by IS NULL", target_id),
                "open_hypotheses": scalar("SELECT COUNT(*) FROM hypotheses WHERE target_id=? AND status='open'", target_id),
                "dead_ends": scalar("SELECT COUNT(*) FROM dead_ends WHERE target_id=?", target_id),
                "claims": scalar("SELECT COUNT(*) FROM claims WHERE target_id=?", target_id),
                "sessions": scalar("SELECT COUNT(*) FROM sessions WHERE target_id=?", target_id),
                "runs_active": scalar("SELECT COUNT(*) FROM runs WHERE target_id=? AND status='running'", target_id),
            }
            status_rows = q(
                "SELECT status, COUNT(*) AS n FROM observations WHERE target_id=? GROUP BY status", (target_id,)
            ).fetchall()
        stats["status_histogram"] = {str(r["status"]): int(r["n"]) for r in status_rows}
        return stats

    # ================================================================== runs
    def create_run(self, target_id: str, task_kind: str, run_id: str | None = None, **fields_: Any) -> dict[str, Any]:
        run_id = run_id or new_id("run")
        fields_.setdefault("started_at", now_iso())
        self._insert("runs", {"run_id": run_id, "target_id": target_id, "task_kind": task_kind, **fields_})
        return self.get_run(run_id)  # type: ignore[return-value]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self._get("runs", run_id)

    def update_run(self, run_id: str, **fields_: Any) -> int:
        return self._update("runs", run_id, fields_)

    def end_run(self, run_id: str, status: str = "done") -> int:
        return self._update("runs", run_id, {"status": status, "ended_at": now_iso()})

    def list_runs(self, target_id: str | None = None, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("runs", {"target_id": target_id, "status": status}, order_by="started_at DESC", limit=limit)

    # ================================================================== claims
    def insert_claim(self, target_id: str, claim_id: str | None = None, **fields_: Any) -> dict[str, Any]:
        claim_id = claim_id or new_id("claim")
        fields_.setdefault("created_at", now_iso())
        self._insert("claims", {"claim_id": claim_id, "target_id": target_id, **fields_})
        return self.get_claim(claim_id)  # type: ignore[return-value]

    def update_claim(self, claim_id: str, **fields_: Any) -> int:
        return self._update("claims", claim_id, fields_)

    def get_claim(self, claim_id: str) -> dict[str, Any] | None:
        return self._get("claims", claim_id)

    def list_claims(self, target_id: str | None = None, human_status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("claims", {"target_id": target_id, "human_status": human_status}, order_by="created_at DESC", limit=limit)

    # ================================================================== executive decisions
    def record_decision(
        self,
        kind: str,
        decided_by: str,
        action: str,
        *,
        target_id: str | None = None,
        run_id: str | None = None,
        reason: str | None = None,
        flow_refs: Iterable[str] = (),
    ) -> dict[str, Any]:
        decision_id = new_id("decision")
        row = {
            "decision_id": decision_id,
            "target_id": target_id,
            "run_id": run_id,
            "kind": kind,
            "decided_by": decided_by,
            "action": action,
            "reason": reason,
            "flow_refs_json": list(flow_refs),
            "created_at": now_iso(),
        }
        self._insert("executive_decisions", row)
        return self._get("executive_decisions", decision_id)  # type: ignore[return-value]

    def list_decisions(self, target_id: str | None = None, kind: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("executive_decisions", {"target_id": target_id, "kind": kind}, order_by="created_at DESC", limit=limit)

    # ================================================================== observations
    def record_observation(
        self,
        *,
        host: str,
        url_hash: str,
        method: str,
        path_shape: str,
        scope_status: str,
        flow_id: str | None = None,
        program_id: str | None = None,
        target_id: str | None = None,
        actor_profile: str | None = None,
        status: int | None = None,
        content_type: str | None = None,
        body_hash: str | None = None,
        body_len: int | None = None,
        body_ref: str | None = None,
        unreliable: bool = False,
        ts: str | None = None,
    ) -> dict[str, Any]:
        flow_id = flow_id or new_id("flow")
        row = {
            "flow_id": flow_id,
            "ts": ts or now_iso(),
            "program_id": program_id,
            "target_id": target_id,
            "actor_profile": actor_profile,
            "host": host,
            "url_hash": url_hash,
            "method": method.upper(),
            "path_shape": path_shape,
            "status": status,
            "content_type": content_type,
            "body_hash": body_hash,
            "body_len": body_len,
            "body_ref": body_ref,
            "scope_status": scope_status,
            "unreliable": 1 if unreliable else 0,
        }
        self._insert("observations", row)
        return row

    def get_observation(self, flow_id: str) -> dict[str, Any] | None:
        return self._get("observations", flow_id)

    def list_observations(
        self,
        target_id: str | None = None,
        *,
        host: str | None = None,
        method: str | None = None,
        status: int | None = None,
        actor_profile: str | None = None,
        path_shape: str | None = None,
        since: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        extra, params = "", []
        if since:
            extra, params = "ts >= ?", [since]
        return self._list(
            "observations",
            {
                "target_id": target_id,
                "host": host,
                "method": method.upper() if method else None,
                "status": status,
                "actor_profile": actor_profile,
                "path_shape": path_shape,
            },
            order_by="ts DESC",
            limit=limit,
            offset=offset,
            extra_sql=extra,
            extra_params=params,
        )

    # ================================================================== denials
    def record_denial(
        self,
        *,
        hook: str,
        reason: str,
        target_id: str | None = None,
        host: str | None = None,
        port: int | None = None,
        detail: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "denial_id": new_id("denial"),
            "ts": now_iso(),
            "target_id": target_id,
            "host": host,
            "port": port,
            "hook": hook,
            "reason": reason,
            "detail": detail,
        }
        self._insert("denials", row)
        return row

    def list_denials(self, target_id: str | None = None, hook: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("denials", {"target_id": target_id, "hook": hook}, order_by="ts DESC", limit=limit)

    # ================================================================== js artifacts
    def upsert_js_artifact(
        self,
        target_id: str,
        url: str,
        bundle_sha256: str,
        *,
        extracted_routes: list[Any] | None = None,
        permissions: list[Any] | None = None,
        graphql_ops: list[Any] | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        with self.write_tx() as c:
            row = c.execute(
                "SELECT artifact_id FROM js_artifacts WHERE target_id=? AND bundle_sha256=? AND url=?",
                (target_id, bundle_sha256, url),
            ).fetchone()
            if row:
                aid = row["artifact_id"]
                upd: dict[str, Any] = {"last_seen": now}
                if extracted_routes is not None:
                    upd["extracted_routes_json"] = extracted_routes
                if permissions is not None:
                    upd["permissions_json"] = permissions
                if graphql_ops is not None:
                    upd["graphql_ops_json"] = graphql_ops
                self._update("js_artifacts", aid, upd)
            else:
                aid = new_id("artifact")
                self._insert(
                    "js_artifacts",
                    {
                        "artifact_id": aid,
                        "target_id": target_id,
                        "url": url,
                        "bundle_sha256": bundle_sha256,
                        "extracted_routes_json": extracted_routes or [],
                        "permissions_json": permissions or [],
                        "graphql_ops_json": graphql_ops or [],
                        "first_seen": now,
                        "last_seen": now,
                    },
                )
        return self._get("js_artifacts", aid)  # type: ignore[return-value]

    def list_js_artifacts(self, target_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("js_artifacts", {"target_id": target_id}, order_by="last_seen DESC", limit=limit)

    # ================================================================== client symbols
    def diff_client_symbols(
        self,
        program_id: str,
        new_symbols: Sequence[dict[str, Any]],
        *,
        persist: bool = False,
        bundle_sha: str | None = None,
    ) -> dict[str, Any]:
        """Exact AST set-diff: ``new_symbols EXCEPT client_symbols`` on (kind, symbol_name, ast_hash).

        Each returned symbol carries ``change`` = ``new`` (name never seen) or
        ``modified`` (name seen with a different ast_hash). With ``persist=True``
        the new set is upserted afterwards.
        """
        rows = [
            (str(s["kind"]), str(s["symbol_name"]), str(s["ast_hash"]))
            for s in new_symbols
        ]
        by_key = {(str(s["kind"]), str(s["symbol_name"]), str(s["ast_hash"])): s for s in new_symbols}
        with self.write_tx() as c:
            c.execute("CREATE TEMP TABLE IF NOT EXISTS _sym_in(kind TEXT, symbol_name TEXT, ast_hash TEXT)")
            c.execute("DELETE FROM _sym_in")
            c.executemany("INSERT INTO _sym_in(kind, symbol_name, ast_hash) VALUES (?,?,?)", rows)
            added = c.execute(
                """
                SELECT kind, symbol_name, ast_hash FROM _sym_in
                EXCEPT
                SELECT kind, symbol_name, ast_hash FROM client_symbols WHERE program_id = ?
                """,
                (program_id,),
            ).fetchall()
            known_names = {
                (r["kind"], r["symbol_name"])
                for r in c.execute(
                    "SELECT DISTINCT kind, symbol_name FROM client_symbols WHERE program_id = ?", (program_id,)
                ).fetchall()
            }
            c.execute("DELETE FROM _sym_in")
        result: list[dict[str, Any]] = []
        for r in added:
            key = (r["kind"], r["symbol_name"], r["ast_hash"])
            src = by_key.get(key, {})
            result.append(
                {
                    "kind": r["kind"],
                    "symbol_name": r["symbol_name"],
                    "ast_hash": r["ast_hash"],
                    "bundle_sha": src.get("bundle_sha", bundle_sha),
                    "change": "modified" if (r["kind"], r["symbol_name"]) in known_names else "new",
                }
            )
        result.sort(key=lambda x: (x["kind"], x["symbol_name"], x["ast_hash"]))
        if persist:
            self.upsert_client_symbols(program_id, new_symbols, bundle_sha=bundle_sha)
        return {
            "program_id": program_id,
            "input_count": len(set(rows)),
            "added_count": len(result),
            "new_count": sum(1 for x in result if x["change"] == "new"),
            "modified_count": sum(1 for x in result if x["change"] == "modified"),
            "added": result,
        }

    def upsert_client_symbols(
        self, program_id: str, symbols: Sequence[dict[str, Any]], *, bundle_sha: str | None = None
    ) -> int:
        now = now_iso()
        n = 0
        with self.write_tx() as c:
            for s in symbols:
                bsha = s.get("bundle_sha") or bundle_sha or ""
                existing = c.execute(
                    "SELECT symbol_id FROM client_symbols WHERE program_id=? AND kind=? AND symbol_name=? AND ast_hash=?",
                    (program_id, s["kind"], s["symbol_name"], s["ast_hash"]),
                ).fetchone()
                if existing:
                    c.execute(
                        "UPDATE client_symbols SET last_seen=?, bundle_sha=? WHERE symbol_id=?",
                        (now, bsha, existing["symbol_id"]),
                    )
                else:
                    c.execute(
                        "INSERT INTO client_symbols(symbol_id, program_id, bundle_sha, kind, symbol_name, ast_hash, raw_ast, first_seen, last_seen)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_id("symbol"), program_id, bsha, s["kind"], s["symbol_name"], s["ast_hash"], s.get("raw_ast"), now, now),
                    )
                n += 1
        return n

    def list_client_symbols(self, program_id: str, kind: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
        return self._list("client_symbols", {"program_id": program_id, "kind": kind}, order_by="symbol_name ASC", limit=limit)

    # ================================================================== endpoint graph
    def upsert_endpoint(
        self,
        program_id: str,
        method: str,
        path_shape: str,
        *,
        auth_scheme: str | None = None,
        required_roles: list[str] | None = None,
        input_schema: dict[str, Any] | None = None,
        foreign_key_fields: list[str] | None = None,
    ) -> dict[str, Any]:
        method = method.upper()
        now = now_iso()
        with self.write_tx() as c:
            row = c.execute(
                "SELECT endpoint_id FROM endpoint_graph WHERE program_id=? AND method=? AND path_shape=?",
                (program_id, method, path_shape),
            ).fetchone()
            f: dict[str, Any] = {"updated_at": now}
            if auth_scheme is not None:
                f["auth_scheme"] = auth_scheme
            if required_roles is not None:
                f["required_roles_json"] = required_roles
            if input_schema is not None:
                f["input_schema_json"] = input_schema
            if foreign_key_fields is not None:
                f["foreign_key_fields_json"] = foreign_key_fields
            if row:
                eid = row["endpoint_id"]
                self._update("endpoint_graph", eid, f)
            else:
                eid = new_id("endpoint")
                self._insert(
                    "endpoint_graph",
                    {"endpoint_id": eid, "program_id": program_id, "method": method, "path_shape": path_shape, **f},
                )
        return self._get("endpoint_graph", eid)  # type: ignore[return-value]

    def list_endpoints(self, program_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        return self._list("endpoint_graph", {"program_id": program_id}, order_by="path_shape ASC", limit=limit)

    # ================================================================== actor objects
    def add_actor_object(
        self,
        target_id: str,
        actor: str,
        entity_type: str,
        field_name: str,
        value: str,
        *,
        parent_org_id: str | None = None,
        read_verify_flow_id: str | None = None,
        canary_token: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "obj_id": new_id("object"),
            "target_id": target_id,
            "actor": actor,
            "entity_type": entity_type,
            "field_name": field_name,
            "value": str(value),
            "parent_org_id": parent_org_id,
            "read_verify_flow_id": read_verify_flow_id,
            "canary_token": canary_token,
            "created_at": now_iso(),
        }
        self._insert("actor_objects", row)
        return row

    def list_actor_objects(
        self, target_id: str, actor: str | None = None, entity_type: str | None = None, limit: int = 500
    ) -> list[dict[str, Any]]:
        return self._list(
            "actor_objects", {"target_id": target_id, "actor": actor, "entity_type": entity_type}, order_by="created_at DESC", limit=limit
        )

    # ================================================================== sessions
    def upsert_session(
        self,
        target_id: str,
        actor_profile: str,
        *,
        cookies: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        jwt_raw: str | None = None,
        expires_at: str | None = None,
        merge: bool = True,
    ) -> dict[str, Any]:
        """Insert or update the (target_id, actor_profile) session. Merges cookies/headers by default."""
        now = now_iso()
        with self.write_tx():
            existing = self.get_session(target_id, actor_profile)
            if existing:
                new_cookies = dict(existing["cookies_json"] or {}) if merge else {}
                new_headers = dict(existing["headers_json"] or {}) if merge else {}
                new_cookies.update(cookies or {})
                new_headers.update(headers or {})
                f: dict[str, Any] = {"cookies_json": new_cookies, "headers_json": new_headers, "updated_at": now}
                if jwt_raw is not None or not merge:
                    f["jwt_raw"] = jwt_raw
                if expires_at is not None or not merge:
                    f["expires_at"] = expires_at
                self._update("sessions", existing["session_id"], f)
            else:
                self._insert(
                    "sessions",
                    {
                        "session_id": new_id("session"),
                        "target_id": target_id,
                        "actor_profile": actor_profile,
                        "cookies_json": cookies or {},
                        "headers_json": headers or {},
                        "jwt_raw": jwt_raw,
                        "expires_at": expires_at,
                        "updated_at": now,
                    },
                )
        return self.get_session(target_id, actor_profile)  # type: ignore[return-value]

    def get_session(self, target_id: str, actor_profile: str) -> dict[str, Any] | None:
        rows = self._list("sessions", {"target_id": target_id, "actor_profile": actor_profile}, limit=1)
        return rows[0] if rows else None

    def get_session_by_id(self, session_id: str) -> dict[str, Any] | None:
        return self._get("sessions", session_id)

    def list_sessions(self, target_id: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._list("sessions", {"target_id": target_id}, order_by="actor_profile ASC", limit=limit)

    def delete_session(self, target_id: str, actor_profile: str) -> int:
        with self.write_tx() as c:
            return c.execute(
                "DELETE FROM sessions WHERE target_id=? AND actor_profile=?", (target_id, actor_profile)
            ).rowcount

    # ================================================================== target facts
    def add_fact(
        self,
        target_id: str,
        fact_kind: str,
        summary: str,
        *,
        program_id: str | None = None,
        commit_sha: str | None = None,
        proof_flow_id: str | None = None,
        supersedes: str | None = None,
    ) -> dict[str, Any]:
        if program_id is None:
            t = self.get_target(target_id)
            program_id = t["program_id"] if t else None
        fact_id = new_id("fact")
        row = {
            "fact_id": fact_id,
            "program_id": program_id,
            "target_id": target_id,
            "commit_sha": commit_sha,
            "fact_kind": fact_kind,
            "summary": summary,
            "proof_flow_id": proof_flow_id,
            "superseded_by": None,
            "created_at": now_iso(),
        }
        with self.write_tx():
            self._insert("target_facts", row)
            if supersedes:
                self._update("target_facts", supersedes, {"superseded_by": fact_id})
        return row

    def supersede_fact(self, old_fact_id: str, new_fact_id: str) -> int:
        return self._update("target_facts", old_fact_id, {"superseded_by": new_fact_id})

    def get_fact(self, fact_id: str) -> dict[str, Any] | None:
        return self._get("target_facts", fact_id)

    def list_facts(
        self, target_id: str, *, include_superseded: bool = False, fact_kind: str | None = None, limit: int = 500
    ) -> list[dict[str, Any]]:
        extra = "" if include_superseded else "superseded_by IS NULL"
        return self._list(
            "target_facts", {"target_id": target_id, "fact_kind": fact_kind}, order_by="created_at DESC", limit=limit, extra_sql=extra
        )

    def search_facts_fts(
        self, query: str, *, target_id: str | None = None, include_superseded: bool = False, limit: int = 50
    ) -> list[dict[str, Any]]:
        """FTS5 MATCH over fact summaries/kinds, ranked by bm25."""
        sql = (
            "SELECT f.*, bm25(target_facts_fts) AS rank, snippet(target_facts_fts, 3, '[', ']', '…', 12) AS snippet "
            "FROM target_facts_fts JOIN target_facts f ON f.fact_id = target_facts_fts.fact_id "
            "WHERE target_facts_fts MATCH ?"
        )
        params: list[Any] = [query]
        if target_id:
            sql += " AND f.target_id = ?"
            params.append(target_id)
        if not include_superseded:
            sql += " AND f.superseded_by IS NULL"
        sql += " ORDER BY rank LIMIT ?"
        params.append(int(limit))
        with self._lock:
            try:
                rows = self.conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError:
                # Malformed FTS syntax: retry as a quoted phrase.
                params[0] = '"' + query.replace('"', '""') + '"'
                rows = self.conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    # ================================================================== hypotheses
    def upsert_hypothesis(
        self,
        target_id: str,
        title: str,
        source: str,
        *,
        hyp_id: str | None = None,
        **fields_: Any,
    ) -> dict[str, Any]:
        if hyp_id and self._get("hypotheses", hyp_id):
            self._update("hypotheses", hyp_id, {"title": title, "source": source, **fields_})
        else:
            hyp_id = hyp_id or new_id("hypothesis")
            self._insert("hypotheses", {"hyp_id": hyp_id, "target_id": target_id, "title": title, "source": source, **fields_})
        return self._get("hypotheses", hyp_id)  # type: ignore[return-value]

    def get_hypothesis(self, hyp_id: str) -> dict[str, Any] | None:
        return self._get("hypotheses", hyp_id)

    def close_hypothesis(
        self,
        hyp_id: str,
        status: str = "closed",
        *,
        proof_flow_id: str | None = None,
        code_ref: str | None = None,
        dead_end: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Close a hypothesis (status e.g. confirmed|refuted|closed|dead_end).

        If ``dead_end`` is given (signature_hash, surface_class, conditions_tested...)
        a matching dead_ends row is recorded in the same transaction.
        """
        hyp = self._get("hypotheses", hyp_id)
        if hyp is None:
            raise NotFound(f"hypothesis {hyp_id}")
        f: dict[str, Any] = {"status": status}
        if proof_flow_id is not None:
            f["proof_flow_id"] = proof_flow_id
        if code_ref is not None:
            f["code_ref"] = code_ref
        with self.write_tx():
            self._update("hypotheses", hyp_id, f)
            if dead_end:
                self.add_dead_end(
                    hyp["target_id"],
                    dead_end["signature_hash"],
                    surface_class=dead_end.get("surface_class"),
                    boundary=dead_end.get("boundary", hyp.get("boundary")),
                    proof_flow_id=dead_end.get("proof_flow_id", proof_flow_id),
                    conditions_tested=dead_end.get("conditions_tested"),
                )
        return self._get("hypotheses", hyp_id)  # type: ignore[return-value]

    def list_open_hypotheses(self, target_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("hypotheses", {"target_id": target_id, "status": "open"}, order_by="hyp_id ASC", limit=limit)

    def list_hypotheses(self, target_id: str, status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        return self._list("hypotheses", {"target_id": target_id, "status": status}, order_by="hyp_id ASC", limit=limit)

    # ================================================================== dead ends
    def add_dead_end(
        self,
        target_id: str,
        signature_hash: str,
        *,
        surface_class: str | None = None,
        boundary: str | None = None,
        proof_flow_id: str | None = None,
        conditions_tested: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "dead_end_id": new_id("dead_end"),
            "target_id": target_id,
            "signature_hash": signature_hash,
            "surface_class": surface_class,
            "boundary": boundary,
            "proof_flow_id": proof_flow_id,
            "conditions_tested": conditions_tested,
            "created_at": now_iso(),
        }
        self._insert("dead_ends", row)
        return row

    def is_dead_end(self, target_id: str, signature_hash: str) -> bool:
        return bool(self._list("dead_ends", {"target_id": target_id, "signature_hash": signature_hash}, limit=1))

    def list_dead_ends(self, target_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._list("dead_ends", {"target_id": target_id}, order_by="created_at DESC", limit=limit)

    # ================================================================== model telemetry
    def record_telemetry(
        self,
        run_id: str,
        model_id: str,
        model_family: str,
        task_kind: str,
        outcome: str,
        *,
        domain: str | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        duration_sec: float = 0.0,
    ) -> dict[str, Any]:
        row = {
            "run_id": run_id,
            "model_id": model_id,
            "model_family": model_family,
            "domain": domain,
            "task_kind": task_kind,
            "tokens_in": int(tokens_in),
            "tokens_out": int(tokens_out),
            "duration_sec": float(duration_sec),
            "outcome": outcome,
            "recorded_at": now_iso(),
        }
        self._insert("model_telemetry", row, replace=True)
        return row

    def list_telemetry(self, model_family: str | None = None, task_kind: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        return self._list(
            "model_telemetry", {"model_family": model_family, "task_kind": task_kind}, order_by="recorded_at DESC", limit=limit
        )

    # ================================================================== target brief
    def render_target_brief(self, target_id: str, max_lines: int = 50) -> str:
        """Dated, commit- and flow_id-cited Target Brief, hard-capped at ``max_lines``."""
        t = self.get_target(target_id)
        if t is None:
            raise NotFound(f"target {target_id}")
        prog = self.get_program(t["program_id"]) or {}
        lines: list[str] = [
            f"# Target Brief {target_id} — {now_iso()[:10]}",
            (
                f"program={t['program_id']} ({prog.get('platform', '?')}/{prog.get('handle', '?')}) "
                f"status={t['status']} mode={t['campaign_mode']} ev={t['ev_score']} "
                f"reqs={t['spent_reqs']}/{t['budget_reqs']} scope_hash={(prog.get('approved_scope_hash') or '-')[:12]}"
            ),
        ]

        def cite(row: dict[str, Any]) -> str:
            bits = []
            if row.get("commit_sha"):
                bits.append(f"commit {str(row['commit_sha'])[:10]}")
            if row.get("proof_flow_id"):
                bits.append(f"flow {row['proof_flow_id']}")
            return f" [{'; '.join(bits)}]" if bits else ""

        facts = self.list_facts(target_id, limit=max_lines)
        if facts:
            lines.append("## Facts")
            for f in facts:
                summary = " ".join(str(f["summary"]).split())
                lines.append(f"- {f['created_at'][:10]} ({f['fact_kind']}) {summary}{cite(f)}")
        hyps = self.list_open_hypotheses(target_id, limit=max_lines)
        if hyps:
            lines.append("## Open hypotheses")
            for h in hyps:
                bar = f" bar: {h['precommitted_bar']}" if h.get("precommitted_bar") else ""
                where = f" @ {h['endpoint_or_commit']}" if h.get("endpoint_or_commit") else ""
                lines.append(f"- {h['hyp_id']} [{h.get('boundary') or '-'}] {h['title']}{where}{bar}")
        deads = self.list_dead_ends(target_id, limit=max_lines)
        if deads:
            lines.append("## Dead ends (do not retry)")
            for d in deads:
                cond = f" — {d['conditions_tested']}" if d.get("conditions_tested") else ""
                lines.append(
                    f"- {d['created_at'][:10]} {d.get('surface_class') or '-'}/{d.get('boundary') or '-'} "
                    f"sig={d['signature_hash'][:12]}{cond}{cite(d)}"
                )
        sessions = self.list_sessions(target_id)
        if sessions:
            lines.append("## Actors")
            for s in sessions:
                lines.append(f"- {s['actor_profile']} (updated {s['updated_at'][:10]}, expires {s.get('expires_at') or '?'})")
        claims = self.list_claims(target_id, limit=10)
        if claims:
            lines.append("## Claims")
            for c in claims:
                lines.append(
                    f"- {c['created_at'][:10]} {c['claim_id']} {c.get('severity_est') or '?'} {c.get('cwe') or ''} "
                    f"gate={c.get('mech_gate_status')} human={c.get('human_status')}"
                )

        max_lines = max(3, int(max_lines))
        if len(lines) > max_lines:
            dropped = len(lines) - (max_lines - 1)
            lines = lines[: max_lines - 1] + [f"… {dropped} more lines truncated (hb fact search for more)"]
        return "\n".join(lines)
