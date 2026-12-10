"""Thread-safe SQLite WAL store for Hackbot v8, `facts_fts`, the target brief, and sidecars."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from hackbot.core.config import HackbotConfig, get_config, normalize_web_variant
from hackbot.core.flows import extract_fts_fields, extract_fts_trigram_terms, load_raw_flow
from hackbot.core.models import (
    CLOSURE_FACT_KINDS,
    WAVE_ISOLATED_FACT_KINDS,
    ActorObject,
    Fact,
    Observation,
    Program,
    ProjectionContext,
    Run,
    SessionRecord,
    Target,
)
from hackbot.core.paths import droid_session_slug_dir, find_droid_session_file
from hackbot.core.util import new_ulid, parse_iso_ts, safe_json_dumps, safe_json_loads, utc_now_iso

TWIN_KINDS: tuple[str, ...] = ("routes", "graphql_ops", "flags", "sinks", "hosts")
SCHEMA_VERSION = 9
POLICY_ONLY_FACT_ROLES: frozenset[str] = frozenset({"final_gate", "verifier"})

ROLES: tuple[str, ...] = (
    "scout_lead", "scout_sub", "prover", "checker", "tiebreaker",
    "cartographer", "web_broad", "web_deep", "verifier", "chainer", "final_gate",
)
FINAL_STATUSES: tuple[str, ...] = ("closed", "reported", "held", "unproved")
ACTOR_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,47}$")
RESERVED_ACTOR_PROFILES: frozenset[str] = frozenset({"direct", "unauth"})
SESSION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{1,127}\Z")
_HUNTER_STEER_ROLES: frozenset[str] = frozenset({"web_deep", "web_broad", "scout_lead"})
_COMPOUND_TAG_RE = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
_FLOW_ID_RE = re.compile(r"\bflow_[A-Za-z0-9_-]+\b")
_VERIFIED_FLOW_RE = re.compile(r"VERIFIED\(([^)]+)\)")
_AUTOMATED_TRANSCRIPT_PREFIXES: tuple[str, ...] = (
    "<system-reminder>",
    "[Progress & Pivot Advisory]",
    "[Relay Checkpoint]",
    "Soft web coverage advisory",
    "Conversation history has been compacted",
    "Final Gate requested ONE targeted proof clarification",
    "Verify candidate ",
    "You have gone quiet.",
    "Hackbot runs unattended:",
    "Your subagents have gone quiet.",
)


def is_valid_session_id(session_id: str | None) -> bool:
    """Return True iff *session_id* is a safe 2-128 char identifier (no glob or path metacharacters)."""
    if not isinstance(session_id, str):
        return False
    return bool(SESSION_ID_RE.fullmatch(session_id))


def validate_actor_profile(actor: str) -> str:
    """Validate and normalize a named actor profile slug (1-48 chars, excluding reserved `direct`/`unauth`)."""
    norm = (actor or "").strip().lower()
    if not norm:
        raise ValueError("actor profile must be a non-empty slug (e.g. user_a, user_b, user_c, staff, tenant_b)")
    if norm in RESERVED_ACTOR_PROFILES:
        raise ValueError(
            f"actor {actor!r} is reserved for unauthenticated/direct traffic; choose a named principal (e.g. user_a, user_b, user_c)"
        )
    if not ACTOR_PROFILE_RE.match(norm):
        raise ValueError(
            f"invalid actor profile {actor!r}: use 1-48 lowercase letters, digits, '_', '-', or '.' starting with a letter/digit (e.g. user_c, registrar, org_b)"
        )
    return norm

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL CHECK (platform IN ('hackerone','bugcrowd','intigriti','yeswehack','web3','oss')),
    handle TEXT NOT NULL,
    signal_gated INTEGER NOT NULL DEFAULT 0 CHECK (signal_gated IN (0,1)),
    auto_signup_allowed INTEGER NOT NULL DEFAULT 1 CHECK (auto_signup_allowed IN (0,1)),
    max_rps REAL NOT NULL DEFAULT 0.8 CHECK (max_rps > 0 AND max_rps <= 10.0),
    shared_code_family TEXT,
    required_headers_json TEXT NOT NULL DEFAULT '{}',
    scope_json TEXT NOT NULL,
    approved_scope_hash TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    anti_ai_status TEXT NOT NULL DEFAULT 'unknown' CHECK (anti_ai_status IN ('allowed','restricted','prohibited','unknown')),
    policy_text TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
    freshness_tier TEXT NOT NULL DEFAULT 'normal',
    ev_score REAL NOT NULL DEFAULT 0.0,
    ev_pinned INTEGER NOT NULL DEFAULT 0 CHECK (ev_pinned IN (0,1)),
    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3','mobile')),
    source_path TEXT NOT NULL,
    commit_shas_json TEXT NOT NULL DEFAULT '{}',
    last_audited_shas_json TEXT NOT NULL DEFAULT '{}',
    shared_folder TEXT NOT NULL,
    apk_path TEXT,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','scouting','verifying','chaining','done','paused','archived')),
    paused_from_status TEXT,
    scout_ended_at TEXT,
    coverage_gaps_json TEXT,
    web_variant TEXT,
    hunt_epoch INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    role TEXT NOT NULL CHECK (role IN (
        'scout_lead','scout_sub','prover','checker','tiebreaker',
        'cartographer','web_broad','web_deep','verifier','chainer','final_gate'
    )),
    harness TEXT NOT NULL,
    model_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    chat_id TEXT,
    session_id TEXT,
    session_title TEXT,
    parent_run_id TEXT REFERENCES runs(run_id),
    script_mode TEXT NOT NULL CHECK (script_mode IN ('on','off')),
    cap_token_hash TEXT UNIQUE,
    current_cand_id INTEGER,
    verdicts_seen_at TEXT,
    sent_after_ts TEXT,
    last_seen_turn_ts TEXT,
    queued_row_id INTEGER,
    queued_at TEXT,
    nudge_count INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    context_tokens INTEGER NOT NULL DEFAULT 0,
    retry_after_at TEXT,
    silent_nudge_at TEXT,
    silent_nudge_cand_id INTEGER,
    unattended_count INTEGER,
    unattended_at TEXT,
    nudged_cand_id INTEGER,
    watchdog_state_json TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    hunt_epoch INTEGER NOT NULL DEFAULT 1,
    last_progress_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    wave INTEGER NOT NULL DEFAULT 1,
    wave_epoch INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS relay_state (
    target_id TEXT PRIMARY KEY REFERENCES targets(target_id),
    started_at TEXT NOT NULL,
    current_wave INTEGER NOT NULL DEFAULT 0,
    wave_state TEXT NOT NULL DEFAULT 'idle'
        CHECK (wave_state IN ('idle','running','draining','archived','paused','done')),
    active_run_id TEXT REFERENCES runs(run_id),
    wave_started_at TEXT,
    wave_budget_m REAL NOT NULL DEFAULT 0.0,
    wrapup_sent_for_run TEXT,
    wrapup_sent_at TEXT,
    wrapup_trigger TEXT,
    draining_run_id TEXT,
    draining_reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL CHECK (
        length(trim(actor_profile)) BETWEEN 1 AND 48
        AND lower(actor_profile) NOT IN ('direct', 'unauth')
    ),
    cookies_json TEXT NOT NULL DEFAULT '{}',
    headers_json TEXT NOT NULL DEFAULT '{}',
    jwt_raw TEXT,
    expires_at TEXT,
    status TEXT NOT NULL DEFAULT 'valid',
    updated_at TEXT NOT NULL,
    UNIQUE (program_id, actor_profile)
);

CREATE TABLE IF NOT EXISTS observations (
    flow_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path_shape TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT,
    body_hash TEXT NOT NULL,
    body_len INTEGER NOT NULL,
    flow_file_ref TEXT NOT NULL,
    entities_json TEXT NOT NULL DEFAULT '{}',
    scope_status TEXT NOT NULL,
    unreliable INTEGER NOT NULL DEFAULT 0 CHECK (unreliable IN (0,1)),
    run_id TEXT REFERENCES runs(run_id),
    fts_indexed INTEGER NOT NULL DEFAULT 0 CHECK (fts_indexed IN (0,1))
);

CREATE VIRTUAL TABLE IF NOT EXISTS observations_fts USING fts5(
    flow_id UNINDEXED,
    target_id UNINDEXED,
    req_headers,
    resp_headers,
    req_body,
    resp_body,
    tokenize='trigram'
);

CREATE TABLE IF NOT EXISTS actor_leases (
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL,
    owner_run_id TEXT NOT NULL REFERENCES runs(run_id),
    fencing_token INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (target_id, actor_profile)
);

CREATE TABLE IF NOT EXISTS actor_objects (
    obj_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    field_name TEXT NOT NULL,
    value TEXT NOT NULL,
    parent_org_id TEXT,
    read_verify_flow_id TEXT REFERENCES observations(flow_id),
    canary_token TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT REFERENCES targets(target_id),
    commit_sha TEXT,
    fact_kind TEXT NOT NULL CHECK (length(trim(fact_kind)) BETWEEN 1 AND 32),
    summary TEXT NOT NULL,
    proof_flow_id TEXT REFERENCES observations(flow_id),
    superseded_by TEXT REFERENCES facts(fact_id),
    created_at TEXT NOT NULL,
    run_id TEXT REFERENCES runs(run_id),
    wave INTEGER NOT NULL DEFAULT 1,
    wave_epoch INTEGER NOT NULL DEFAULT 1
);

CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
    fact_id UNINDEXED,
    program_id UNINDEXED,
    target_id UNINDEXED,
    fact_kind,
    summary,
    content='facts',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS facts_ai AFTER INSERT ON facts BEGIN
    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
END;

CREATE TRIGGER IF NOT EXISTS facts_ad AFTER DELETE ON facts BEGIN
    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
END;

CREATE TRIGGER IF NOT EXISTS facts_au AFTER UPDATE ON facts BEGIN
    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
END;

CREATE TABLE IF NOT EXISTS candidates (
    cand_id INTEGER PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    reporter_run_id TEXT NOT NULL REFERENCES runs(run_id),
    reporter_session_id TEXT NOT NULL,
    reporter_title TEXT NOT NULL,
    title TEXT NOT NULL,
    locations_json TEXT NOT NULL,
    shipped_version TEXT NOT NULL,
    repo_commits_json TEXT NOT NULL DEFAULT '{}',
    attacker_story TEXT NOT NULL,
    already_checked TEXT NOT NULL DEFAULT '',
    new_evidence TEXT NOT NULL DEFAULT '',
    chain_of_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued','proving','checking','tiebreak','verifying','final_gate',
        'closed','reported','held','unproved')),
    final_by TEXT CHECK (final_by IN ('checker','tiebreaker','verifier','final_gate')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    verdict_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    role TEXT NOT NULL CHECK (role IN (
        'prover','checker','tiebreaker','web_deep','verifier','chainer','final_gate'
    )),
    verdict TEXT NOT NULL CHECK (verdict IN ('drop','proved','unproved')),
    reason TEXT NOT NULL,
    drop_rule TEXT CHECK (drop_rule IS NULL OR drop_rule IN
        ('bar','drop-list','scope','policy','fixed','intended','guard-holds','duplicate')),
    duplicate_of INTEGER REFERENCES candidates(cand_id),
    exploit_cmd TEXT,
    exploit_cwd TEXT,
    control_cmd TEXT,
    control_cwd TEXT,
    exploit_output_path TEXT,
    control_output_path TEXT,
    change_set_dir TEXT,
    proof_author TEXT CHECK (proof_author IN ('prover','checker','tiebreaker','web_deep','verifier','chainer','final_gate')),
    proof_artifacts_json TEXT,
    primitive_summary TEXT,
    origin_tag TEXT,
    severity TEXT CHECK (severity IN ('low','medium','high','critical')),
    cvss_vector TEXT,
    cwe TEXT,
    same_reason INTEGER CHECK (same_reason IS NULL OR same_reason IN (0,1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS priors (
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    role TEXT NOT NULL CHECK (role IN ('checker','tiebreaker','verifier','final_gate')),
    stance TEXT NOT NULL CHECK (stance IN ('real','drop','unsure')),
    severity TEXT NOT NULL CHECK (severity IN ('none','low','medium','high','critical')),
    view TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (cand_id, run_id)
);

CREATE TABLE IF NOT EXISTS drafts (
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    title TEXT NOT NULL,
    markdown TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (cand_id, run_id)
);

CREATE TABLE IF NOT EXISTS waf_freezes (
    host TEXT PRIMARY KEY,
    frozen_until_epoch REAL NOT NULL,
    target_id TEXT,
    status INTEGER,
    source TEXT NOT NULL DEFAULT 'http',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL UNIQUE REFERENCES candidates(cand_id),
    written_by TEXT NOT NULL CHECK (written_by IN ('checker','tiebreaker','web_deep','verifier','chainer','final_gate')),
    self_proved INTEGER NOT NULL DEFAULT 0 CHECK (self_proved IN (0,1)),
    title TEXT NOT NULL,
    markdown TEXT NOT NULL,
    neon_verdict TEXT CHECK (neon_verdict IN ('SUBMIT_APPROVED','HOLD','REJECT')),
    neon_note TEXT,
    polished_title TEXT,
    polished_markdown TEXT,
    auto_submit_after TEXT,
    operator_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (operator_status IN ('pending','approved','submitted','auto_submitted_neon','held','dismissed','captcha_paused')),
    submission_url TEXT,
    submit_note TEXT,
    operator_note TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oob_probes (
    probe_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    run_id TEXT REFERENCES runs(run_id),
    label TEXT NOT NULL DEFAULT '',
    canary_host TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oob_hits (
    hit_id TEXT PRIMARY KEY,
    probe_id TEXT NOT NULL REFERENCES oob_probes(probe_id),
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    protocol TEXT NOT NULL,
    remote_ip TEXT NOT NULL DEFAULT '',
    raw_request TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    interaction_at TEXT NOT NULL DEFAULT '',
    source_status TEXT NOT NULL DEFAULT 'valid',
    source_reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS workflow_graphs (
    graph_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    name TEXT NOT NULL,
    actors_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oracle_replays (
    replay_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    run_id TEXT REFERENCES runs(run_id),
    cand_id INTEGER REFERENCES candidates(cand_id),
    fact_id TEXT REFERENCES facts(fact_id),
    parent_flow_id TEXT NOT NULL REFERENCES observations(flow_id),
    replay_flow_id TEXT NOT NULL REFERENCES observations(flow_id),
    spec_json TEXT NOT NULL,
    parent_status INTEGER NOT NULL,
    replay_status INTEGER NOT NULL,
    body_diff_json TEXT NOT NULL DEFAULT '{}',
    refuted INTEGER NOT NULL DEFAULT 0 CHECK (refuted IN (0,1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_nodes (
    node_id TEXT PRIMARY KEY,
    graph_id TEXT NOT NULL REFERENCES workflow_graphs(graph_id) ON DELETE CASCADE,
    step_index INTEGER NOT NULL,
    flow_id TEXT NOT NULL,
    actor_profile TEXT NOT NULL,
    method TEXT NOT NULL,
    path_shape TEXT NOT NULL,
    url TEXT NOT NULL,
    request_template_json TEXT NOT NULL,
    readback_hint_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_edges (
    edge_id TEXT PRIMARY KEY,
    graph_id TEXT NOT NULL REFERENCES workflow_graphs(graph_id) ON DELETE CASCADE,
    src_node_id TEXT NOT NULL REFERENCES workflow_nodes(node_id) ON DELETE CASCADE,
    dst_node_id TEXT NOT NULL REFERENCES workflow_nodes(node_id) ON DELETE CASCADE,
    edge_kind TEXT NOT NULL CHECK (edge_kind IN ('dataflow_id','csrf_token','etag_version','cookie_state','role_handoff')),
    artifact_class TEXT NOT NULL,
    src_locator TEXT NOT NULL,
    dst_locator TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_breaks (
    break_id TEXT PRIMARY KEY,
    graph_id TEXT NOT NULL REFERENCES workflow_graphs(graph_id) ON DELETE CASCADE,
    mutation_kind TEXT NOT NULL,
    violated_edge_id TEXT,
    actor_sequence_json TEXT NOT NULL,
    proof_flow_ids_json TEXT NOT NULL,
    readback_before_sig TEXT NOT NULL,
    readback_after_sig TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_lockouts (
    lockout_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    kind TEXT NOT NULL CHECK (kind IN ('paused','waf_freeze','session_expired')),
    scope_key TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    expires_at TEXT,
    cleared_at TEXT,
    cleared_by TEXT
);

CREATE TABLE IF NOT EXISTS handoffs (
    handoff_id TEXT PRIMARY KEY,
    target_id TEXT REFERENCES targets(target_id),
    actor_profile TEXT,
    report_id TEXT REFERENCES reports(report_id),
    browser TEXT NOT NULL CHECK (browser IN ('browser_a','browser_b')),
    url TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'waiting_human'
        CHECK (status IN ('waiting_human','completed','cancelled')),
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS sweep_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    op_kind TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    cursor_index INTEGER NOT NULL DEFAULT 0,
    completed_json TEXT NOT NULL DEFAULT '[]',
    stopped_reason TEXT,
    status TEXT NOT NULL DEFAULT 'incomplete' CHECK (status IN ('incomplete','complete')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(campaign_mode, status);
CREATE INDEX IF NOT EXISTS idx_runs_target_role ON runs(target_id, role, status);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id);
CREATE INDEX IF NOT EXISTS idx_obs_target_actor ON observations(target_id, actor_profile);
CREATE INDEX IF NOT EXISTS idx_obs_target_actor_ts ON observations(target_id, actor_profile, ts DESC);
-- Ascending on purpose: rowid is the implicit last key, so a reverse scan yields `ts DESC, rowid DESC` (insertion
-- order for same-second ts ties) with no temp B-tree.
DROP INDEX IF EXISTS idx_obs_mutation_2xx;  -- superseded by the cross-actor 2xx/3xx window (PR #69)
CREATE INDEX IF NOT EXISTS idx_obs_mutation_2xx_3xx ON observations(target_id, ts)
    WHERE method IN ('POST', 'PUT', 'PATCH', 'DELETE') AND status >= 200 AND status < 400;
CREATE INDEX IF NOT EXISTS idx_obs_target_ts_flow ON observations(target_id, ts DESC, flow_id DESC);
CREATE INDEX IF NOT EXISTS idx_cand_target_status ON candidates(target_id, status);
CREATE INDEX IF NOT EXISTS idx_verdicts_cand ON verdicts(cand_id, created_at);
CREATE INDEX IF NOT EXISTS idx_oob_probes_target ON oob_probes(target_id);
CREATE INDEX IF NOT EXISTS idx_oob_hits_probe ON oob_hits(probe_id);
CREATE INDEX IF NOT EXISTS idx_oracle_replays_target ON oracle_replays(target_id, cand_id, fact_id);
CREATE INDEX IF NOT EXISTS idx_workflow_graphs_target ON workflow_graphs(target_id);
CREATE INDEX IF NOT EXISTS idx_workflow_nodes_graph ON workflow_nodes(graph_id, step_index);
CREATE INDEX IF NOT EXISTS idx_workflow_edges_graph ON workflow_edges(graph_id);
CREATE INDEX IF NOT EXISTS idx_workflow_breaks_graph ON workflow_breaks(graph_id);
CREATE INDEX IF NOT EXISTS idx_lockouts_target_open ON target_lockouts(target_id, kind, cleared_at);
CREATE INDEX IF NOT EXISTS idx_handoffs_status ON handoffs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_sweep_checkpoints_target ON sweep_checkpoints(target_id, op_kind, updated_at);
"""


OPERATOR_NOTE = "NOTE FROM THE OPERATOR: "  # how `hb hq note` marks the facts it adds
OPERATOR_NOTE_MAX = 400


def now_us() -> str:
    """UTC time to the microsecond. Priors, verdicts, questions and drafts all use it: agent 4's history sorts them by
    time as text, and a whole-second stamp sorts after every finer one in the same second."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class _MaterializedCursor:
    """Thread-safe snapshot of a SQLite query result so concurrent threads never share a live C cursor."""

    __slots__ = ("_rows", "_idx", "rowcount", "lastrowid", "description")

    def __init__(self, cur: sqlite3.Cursor) -> None:
        self.rowcount = cur.rowcount
        self.lastrowid = cur.lastrowid
        self.description = cur.description
        self._rows: list[Any] = cur.fetchall() if cur.description is not None else []
        self._idx = 0

    def fetchone(self) -> Any:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[Any]:
        out = self._rows[self._idx :]
        self._idx = len(self._rows)
        return out

    def fetchmany(self, size: int = 1) -> list[Any]:
        end = self._idx + max(0, int(size))
        out = self._rows[self._idx : end]
        self._idx = min(end, len(self._rows))
        return out

    def __iter__(self) -> Any:
        while self._idx < len(self._rows):
            yield self._rows[self._idx]
            self._idx += 1


class _LockedConnection:
    """Serializes all SQLite statements on a shared `sqlite3.Connection` across worker threads."""

    def __init__(self, raw: sqlite3.Connection) -> None:
        self._raw = raw
        self._lock = threading.RLock()
        self._tx_depth = 0

    def __enter__(self) -> "_LockedConnection":
        self._lock.acquire()
        self._tx_depth += 1
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self._tx_depth = max(0, self._tx_depth - 1)
            if self._tx_depth == 0:
                if exc_type is None:
                    self._raw.commit()
                else:
                    self._raw.rollback()
        finally:
            self._lock.release()

    def execute(self, sql: str, parameters: Any = ()) -> _MaterializedCursor:
        with self._lock:
            cur = self._raw.execute(sql, parameters)
            return _MaterializedCursor(cur)

    def executemany(self, sql: str, seq_of_parameters: Any) -> _MaterializedCursor:
        with self._lock:
            cur = self._raw.executemany(sql, seq_of_parameters)
            return _MaterializedCursor(cur)

    def executescript(self, sql_script: str) -> _MaterializedCursor:
        with self._lock:
            cur = self._raw.executescript(sql_script)
            return _MaterializedCursor(cur)

    def commit(self) -> None:
        with self._lock:
            if self._tx_depth == 0:
                self._raw.commit()

    def rollback(self) -> None:
        with self._lock:
            self._raw.rollback()

    def close(self) -> None:
        with self._lock:
            self._raw.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


class HuntStore:
    """Single-host SQLite store plus the flat sidecars."""

    def __init__(self, db_path: Path | str | None = None, *, config: HackbotConfig | None = None) -> None:
        self.config = config or get_config()
        self.db_path = Path(db_path) if db_path is not None else self.config.db_path
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        raw_conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        raw_conn.row_factory = sqlite3.Row
        self.conn: Any = _LockedConnection(raw_conn)
        self.conn.execute("PRAGMA busy_timeout=15000;")
        if str(self.db_path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.executescript(SCHEMA_SQL)
        self._upgrade_targets_status_constraint()
        self._upgrade_sessions_program_scope()
        self._upgrade_actor_objects_program_scope()
        self._upgrade_candidates_status_constraint()
        self._upgrade_reports_status_constraint()
        self._upgrade_drafts_pk()
        self._upgrade_facts_constraint()
        self._add_columns()  # after every table rebuild
        self._ensure_migration_indexes()
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_obs_fts_pending ON observations(target_id, fts_indexed)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_program_actor ON sessions(program_id, actor_profile)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_actor_objects_program_actor ON actor_objects(program_id, actor)")
        self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self.conn.commit()

    def _add_columns(self) -> None:
        """Columns added after databases already held tables (`CREATE TABLE IF NOT EXISTS` skips those)."""
        added: dict[str, list[tuple[str, str]]] = {
            "programs": [
                ("anti_ai_status", "TEXT NOT NULL DEFAULT 'unknown'"),
                ("policy_text", "TEXT NOT NULL DEFAULT ''"),
            ],
            "targets": [
                ("apk_path", "TEXT"),
                ("ev_pinned", "INTEGER NOT NULL DEFAULT 0 CHECK (ev_pinned IN (0,1))"),
                ("paused_from_status", "TEXT"),
                ("last_audited_shas_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("web_variant", "TEXT"),
                ("hunt_epoch", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "runs": [
                ("sent_after_ts", "TEXT"),
                ("last_seen_turn_ts", "TEXT"),
                ("queued_row_id", "INTEGER"),
                ("queued_at", "TEXT"),
                ("nudge_count", "INTEGER NOT NULL DEFAULT 0"),
                ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
                ("context_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("retry_after_at", "TEXT"),
                ("silent_nudge_at", "TEXT"),
                ("silent_nudge_cand_id", "INTEGER"),
                ("unattended_count", "INTEGER"),
                ("unattended_at", "TEXT"),
                ("nudged_cand_id", "INTEGER"),
                ("watchdog_state_json", "TEXT"),
                ("hunt_epoch", "INTEGER NOT NULL DEFAULT 1"),
                ("wave", "INTEGER NOT NULL DEFAULT 1"),
                ("wave_epoch", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "observations": [
                ("run_id", "TEXT"),
            ],
            "observations": [
                ("run_id", "TEXT REFERENCES runs(run_id)"),
                ("fts_indexed", "INTEGER NOT NULL DEFAULT 0"),
            ],
            "facts": [
                ("run_id", "TEXT REFERENCES runs(run_id)"),
                ("wave", "INTEGER NOT NULL DEFAULT 1"),
                ("wave_epoch", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "verdicts": [
                ("same_reason", "INTEGER CHECK (same_reason IS NULL OR same_reason IN (0,1))"),
                ("proof_artifacts_json", "TEXT"),
                ("primitive_summary", "TEXT"),
                ("origin_tag", "TEXT"),
            ],
            "sessions": [
                ("status", "TEXT NOT NULL DEFAULT 'valid'"),
            ],
            "oob_hits": [
                ("interaction_at", "TEXT NOT NULL DEFAULT ''"),
                ("source_status", "TEXT NOT NULL DEFAULT 'valid'"),
                ("source_reason", "TEXT NOT NULL DEFAULT ''"),
            ],
        }
        for table, columns in added.items():
            have = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in columns:
                if name not in have:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def _upgrade_facts_constraint(self) -> None:
        """Rebuild legacy `facts` tables carrying the old 8-value `fact_kind IN (...)` CHECK constraint."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='facts'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        if "fact_kind IN (" not in ddl:
            return
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(facts)")}
        run_id_expr = "run_id" if "run_id" in cols else "NULL"
        wave_expr = "wave" if "wave" in cols else "1"
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                f"""
                BEGIN IMMEDIATE;
                DROP TRIGGER IF EXISTS facts_ai;
                DROP TRIGGER IF EXISTS facts_ad;
                DROP TRIGGER IF EXISTS facts_au;
                CREATE TABLE facts__v8_kinds (
                    fact_id TEXT PRIMARY KEY,
                    program_id TEXT NOT NULL REFERENCES programs(program_id),
                    target_id TEXT REFERENCES targets(target_id),
                    commit_sha TEXT,
                    fact_kind TEXT NOT NULL CHECK (length(trim(fact_kind)) BETWEEN 1 AND 32),
                    summary TEXT NOT NULL,
                    proof_flow_id TEXT REFERENCES observations(flow_id),
                    superseded_by TEXT REFERENCES facts(fact_id),
                    created_at TEXT NOT NULL,
                    run_id TEXT REFERENCES runs(run_id),
                    wave INTEGER NOT NULL DEFAULT 1
                );
                INSERT INTO facts__v8_kinds(
                    fact_id, program_id, target_id, commit_sha, fact_kind, summary,
                    proof_flow_id, superseded_by, created_at, run_id, wave
                )
                SELECT fact_id, program_id, target_id, commit_sha, fact_kind, summary,
                       proof_flow_id, superseded_by, created_at, {run_id_expr}, {wave_expr}
                FROM facts;
                DROP TABLE facts;
                ALTER TABLE facts__v8_kinds RENAME TO facts;
                INSERT INTO facts_fts(facts_fts) VALUES('rebuild');
                CREATE TRIGGER IF NOT EXISTS facts_ai AFTER INSERT ON facts BEGIN
                    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
                    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
                END;
                CREATE TRIGGER IF NOT EXISTS facts_ad AFTER DELETE ON facts BEGIN
                    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
                    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
                END;
                CREATE TRIGGER IF NOT EXISTS facts_au AFTER UPDATE ON facts BEGIN
                    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
                    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
                    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
                    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
                END;
                COMMIT;
                """
            )
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _upgrade_targets_status_constraint(self) -> None:
        """Rebuild legacy `targets` tables missing `'archived'` in the status CHECK constraint."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='targets'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        if "'archived'" in ddl:
            return
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(targets)")}
        freshness_expr = "freshness_tier" if "freshness_tier" in cols else "'normal'"
        ev_score_expr = "ev_score" if "ev_score" in cols else "0.0"
        ev_pinned_expr = "ev_pinned" if "ev_pinned" in cols else "0"
        commit_shas_expr = "commit_shas_json" if "commit_shas_json" in cols else "'{}'"
        last_audited_expr = "last_audited_shas_json" if "last_audited_shas_json" in cols else "'{}'"
        apk_path_expr = "apk_path" if "apk_path" in cols else "NULL"
        paused_from_expr = "paused_from_status" if "paused_from_status" in cols else "NULL"
        scout_ended_expr = "scout_ended_at" if "scout_ended_at" in cols else "NULL"
        coverage_gaps_expr = "coverage_gaps_json" if "coverage_gaps_json" in cols else "NULL"
        web_variant_expr = "web_variant" if "web_variant" in cols else "NULL"
        hunt_epoch_expr = "hunt_epoch" if "hunt_epoch" in cols else "1"
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                f"""
                BEGIN IMMEDIATE;
                CREATE TABLE targets__v8_archived (
                    target_id TEXT PRIMARY KEY,
                    program_id TEXT NOT NULL REFERENCES programs(program_id),
                    campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
                    freshness_tier TEXT NOT NULL DEFAULT 'normal',
                    ev_score REAL NOT NULL DEFAULT 0.0,
                    ev_pinned INTEGER NOT NULL DEFAULT 0 CHECK (ev_pinned IN (0,1)),
                    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3','mobile')),
                    source_path TEXT NOT NULL,
                    commit_shas_json TEXT NOT NULL DEFAULT '{{}}',
                    last_audited_shas_json TEXT NOT NULL DEFAULT '{{}}',
                    shared_folder TEXT NOT NULL,
                    apk_path TEXT,
                    status TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued','scouting','verifying','chaining','done','paused','archived')),
                    paused_from_status TEXT,
                    scout_ended_at TEXT,
                    coverage_gaps_json TEXT,
                    web_variant TEXT,
                    hunt_epoch INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO targets__v8_archived(
                    target_id, program_id, campaign_mode, freshness_tier, ev_score, ev_pinned, surface_type,
                    source_path, commit_shas_json, last_audited_shas_json, shared_folder, apk_path,
                    status, paused_from_status, scout_ended_at, coverage_gaps_json, web_variant, hunt_epoch, updated_at
                )
                SELECT
                    target_id, program_id, campaign_mode, {freshness_expr}, {ev_score_expr}, {ev_pinned_expr}, surface_type,
                    source_path, {commit_shas_expr}, {last_audited_expr}, shared_folder, {apk_path_expr},
                    status, {paused_from_expr}, {scout_ended_expr}, {coverage_gaps_expr}, {web_variant_expr}, {hunt_epoch_expr}, updated_at
                FROM targets;
                DROP TABLE targets;
                ALTER TABLE targets__v8_archived RENAME TO targets;
                CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(campaign_mode, status);
                COMMIT;
                """
            )
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _ensure_migration_indexes(self) -> None:
        """Create indexes on migrated columns after `_add_columns` and table rebuilds."""
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_obs_target_run_ts ON observations(target_id, run_id, ts)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_facts_target_run_ts ON facts(target_id, run_id, created_at)")

    def _upgrade_candidates_status_constraint(self) -> None:
        """Rebuild legacy `candidates` tables missing `'held'` in the status CHECK constraint."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='candidates'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        if "'held'" in ddl:
            return
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE candidates__v8_held (
                    cand_id INTEGER PRIMARY KEY,
                    target_id TEXT NOT NULL REFERENCES targets(target_id),
                    reporter_run_id TEXT NOT NULL REFERENCES runs(run_id),
                    reporter_session_id TEXT NOT NULL,
                    reporter_title TEXT NOT NULL,
                    title TEXT NOT NULL,
                    locations_json TEXT NOT NULL,
                    shipped_version TEXT NOT NULL,
                    repo_commits_json TEXT NOT NULL DEFAULT '{}',
                    attacker_story TEXT NOT NULL,
                    already_checked TEXT NOT NULL DEFAULT '',
                    new_evidence TEXT NOT NULL DEFAULT '',
                    chain_of_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
                        'queued','proving','checking','tiebreak','verifying','final_gate',
                        'closed','reported','held','unproved')),
                    final_by TEXT CHECK (final_by IN ('checker','tiebreaker','verifier','final_gate')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO candidates__v8_held SELECT * FROM candidates;
                DROP TABLE candidates;
                ALTER TABLE candidates__v8_held RENAME TO candidates;
                COMMIT;
                """
            )
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _upgrade_reports_status_constraint(self) -> None:
        """Rebuild legacy `reports` tables missing `'submitted'` and migrate filed `approved` rows."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='reports'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        if "'submitted'" in ddl:
            return
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE reports__v8_submitted (
                    report_id TEXT PRIMARY KEY,
                    cand_id INTEGER NOT NULL UNIQUE REFERENCES candidates(cand_id),
                    written_by TEXT NOT NULL CHECK (written_by IN ('checker','tiebreaker','web_deep','verifier','chainer','final_gate')),
                    self_proved INTEGER NOT NULL DEFAULT 0 CHECK (self_proved IN (0,1)),
                    title TEXT NOT NULL,
                    markdown TEXT NOT NULL,
                    neon_verdict TEXT CHECK (neon_verdict IN ('SUBMIT_APPROVED','HOLD','REJECT')),
                    neon_note TEXT,
                    polished_title TEXT,
                    polished_markdown TEXT,
                    auto_submit_after TEXT,
                    operator_status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (operator_status IN ('pending','approved','submitted','auto_submitted_neon','held','dismissed','captcha_paused')),
                    submission_url TEXT,
                    submit_note TEXT,
                    operator_note TEXT,
                    created_at TEXT NOT NULL
                );
                INSERT INTO reports__v8_submitted(
                    report_id, cand_id, written_by, self_proved, title, markdown,
                    neon_verdict, neon_note, polished_title, polished_markdown,
                    auto_submit_after, operator_status, submission_url, submit_note,
                    operator_note, created_at
                )
                SELECT
                    report_id, cand_id, written_by, self_proved, title, markdown,
                    neon_verdict, neon_note, polished_title, polished_markdown,
                    auto_submit_after,
                    CASE
                        WHEN operator_status = 'approved'
                             AND submission_url IS NOT NULL
                             AND trim(submission_url) != ''
                        THEN 'submitted'
                        ELSE operator_status
                    END,
                    submission_url, submit_note, operator_note, created_at
                FROM reports;
                DROP TABLE reports;
                ALTER TABLE reports__v8_submitted RENAME TO reports;
                COMMIT;
                """
            )
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _upgrade_drafts_pk(self) -> None:
        """Rebuild legacy `drafts` tables with single-column `cand_id` PK so per-role drafts are preserved."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='drafts'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        if "PRIMARY KEY (cand_id, run_id)" in ddl:
            return
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE drafts__v8_hist (
                    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    title TEXT NOT NULL,
                    markdown TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (cand_id, run_id)
                );
                INSERT INTO drafts__v8_hist(cand_id, run_id, title, markdown, created_at)
                SELECT cand_id, run_id, title, markdown, created_at FROM drafts;
                DROP TABLE drafts;
                ALTER TABLE drafts__v8_hist RENAME TO drafts;
                COMMIT;
                """
            )
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _upgrade_sessions_program_scope(self) -> None:
        """Rebuild legacy `sessions` tables (3-actor CHECK or target-scoped UNIQUE) into program-scoped schema."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='sessions'").fetchone()
        if row is None:
            return
        ddl = str(row[0] or "")
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(sessions)")}
        has_legacy_check = (
            "actor_profile IN ('user_a','user_b','admin')" in ddl
            or "actor_profile IN ('user_a', 'user_b', 'admin')" in ddl
        )
        has_program_unique = "UNIQUE (program_id, actor_profile)" in ddl or "UNIQUE(program_id, actor_profile)" in ddl
        if "program_id" in cols and has_program_unique and not has_legacy_check:
            return
        # runs before `_add_columns()`, so a pre-`status` table takes the column's declared default
        status_expr = "s.status" if "status" in cols else "'valid'"
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE sessions__v9_program (
                    session_id TEXT PRIMARY KEY,
                    program_id TEXT NOT NULL REFERENCES programs(program_id),
                    target_id TEXT NOT NULL REFERENCES targets(target_id),
                    actor_profile TEXT NOT NULL CHECK (
                        length(trim(actor_profile)) BETWEEN 1 AND 48
                        AND lower(actor_profile) NOT IN ('direct', 'unauth')
                    ),
                    cookies_json TEXT NOT NULL DEFAULT '{}',
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    jwt_raw TEXT,
                    expires_at TEXT,
                    status TEXT NOT NULL DEFAULT 'valid',
                    updated_at TEXT NOT NULL,
                    UNIQUE (program_id, actor_profile)
                );
                INSERT INTO sessions__v9_program(
                    session_id, program_id, target_id, actor_profile, cookies_json, headers_json,
                    jwt_raw, expires_at, status, updated_at
                )
                SELECT session_id, program_id, target_id, actor_profile, cookies_json, headers_json,
                       jwt_raw, expires_at, status, updated_at
                FROM (
                    SELECT s.session_id,
                           t.program_id AS program_id,
                           s.target_id,
                           lower(trim(s.actor_profile)) AS actor_profile,
                           s.cookies_json,
                           s.headers_json,
                           s.jwt_raw,
                           s.expires_at,
                           __STATUS_EXPR__ AS status,
                           s.updated_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY t.program_id, lower(trim(s.actor_profile))
                               ORDER BY s.updated_at DESC, s.session_id DESC
                           ) AS rn
                    FROM sessions s
                    JOIN targets t ON t.target_id = s.target_id
                )
                WHERE rn = 1;
                DROP TABLE sessions;
                ALTER TABLE sessions__v9_program RENAME TO sessions;
                COMMIT;
                """.replace("__STATUS_EXPR__", status_expr)
            )
        except Exception:
            self.conn.rollback()
            raise
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def _upgrade_actor_objects_program_scope(self) -> None:
        """Rebuild legacy target-only `actor_objects` tables to include `program_id` backfilled from `targets`."""
        row = self.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='actor_objects'").fetchone()
        if row is None:
            return
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(actor_objects)")}
        if "program_id" in cols:
            return
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            self.conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE actor_objects__v9_program (
                    obj_id TEXT PRIMARY KEY,
                    program_id TEXT NOT NULL REFERENCES programs(program_id),
                    target_id TEXT NOT NULL REFERENCES targets(target_id),
                    actor TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    field_name TEXT NOT NULL,
                    value TEXT NOT NULL,
                    parent_org_id TEXT,
                    read_verify_flow_id TEXT REFERENCES observations(flow_id),
                    canary_token TEXT,
                    created_at TEXT NOT NULL
                );
                INSERT INTO actor_objects__v9_program(
                    obj_id, program_id, target_id, actor, entity_type, field_name, value,
                    parent_org_id, read_verify_flow_id, canary_token, created_at
                )
                SELECT a.obj_id, t.program_id, a.target_id, a.actor, a.entity_type, a.field_name, a.value,
                       a.parent_org_id, a.read_verify_flow_id, a.canary_token, a.created_at
                FROM actor_objects a
                JOIN targets t ON t.target_id = a.target_id;
                DROP TABLE actor_objects;
                ALTER TABLE actor_objects__v9_program RENAME TO actor_objects;
                COMMIT;
                """
            )
        except Exception:
            self.conn.rollback()
            raise
        finally:
            self.conn.execute("PRAGMA foreign_keys=ON;")

    def close(self) -> None:
        self.conn.close()

    def _one(self, sql: str, args: tuple | list = ()) -> sqlite3.Row | None:
        return self.conn.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple | list = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, args).fetchall()

    # ----------------------------------------------------------------- programs
    def upsert_program(self, p: Program) -> None:
        self.conn.execute(
            """
            INSERT INTO programs(
                program_id, platform, handle, signal_gated, auto_signup_allowed, max_rps,
                shared_code_family, required_headers_json, scope_json, approved_scope_hash,
                approved_by, anti_ai_status, policy_text, status, updated_at
            ) VALUES (
                :program_id, :platform, :handle, :signal_gated, :auto_signup_allowed, :max_rps,
                :shared_code_family, :required_headers_json, :scope_json, :approved_scope_hash,
                :approved_by, :anti_ai_status, :policy_text, :status, :updated_at
            )
            ON CONFLICT(program_id) DO UPDATE SET
                platform=excluded.platform,
                handle=excluded.handle,
                signal_gated=excluded.signal_gated,
                auto_signup_allowed=excluded.auto_signup_allowed,
                max_rps=excluded.max_rps,
                shared_code_family=excluded.shared_code_family,
                required_headers_json=excluded.required_headers_json,
                scope_json=excluded.scope_json,
                approved_scope_hash=excluded.approved_scope_hash,
                approved_by=excluded.approved_by,
                anti_ai_status=excluded.anti_ai_status,
                policy_text=excluded.policy_text,
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            asdict(p),
        )
        self.conn.commit()

    def get_program(self, program_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM programs WHERE program_id=?", (program_id,))

    def update_program_anti_ai(
        self,
        program_id: str,
        anti_ai_status: str,
        *,
        policy_text: str | None = None,
    ) -> None:
        now = utc_now_iso()
        if policy_text is not None:
            self.conn.execute(
                "UPDATE programs SET anti_ai_status=?, policy_text=?, updated_at=? WHERE program_id=?",
                (anti_ai_status, policy_text, now, program_id),
            )
        else:
            self.conn.execute(
                "UPDATE programs SET anti_ai_status=?, updated_at=? WHERE program_id=?",
                (anti_ai_status, now, program_id),
            )
        self.conn.commit()

    # ------------------------------------------------------------------ targets
    def upsert_target(self, t: Target) -> None:
        self.conn.execute(
            """
            INSERT INTO targets(
                target_id, program_id, campaign_mode, freshness_tier, ev_score, ev_pinned, surface_type,
                source_path, commit_shas_json, last_audited_shas_json, shared_folder, apk_path, status, paused_from_status,
                scout_ended_at, coverage_gaps_json, web_variant, hunt_epoch, updated_at
            ) VALUES (
                :target_id, :program_id, :campaign_mode, :freshness_tier, :ev_score, :ev_pinned, :surface_type,
                :source_path, :commit_shas_json, :last_audited_shas_json, :shared_folder, :apk_path, :status, :paused_from_status,
                :scout_ended_at, :coverage_gaps_json, :web_variant, :hunt_epoch, :updated_at
            )
            ON CONFLICT(target_id) DO UPDATE SET
                campaign_mode=excluded.campaign_mode,
                freshness_tier=excluded.freshness_tier,
                ev_score=excluded.ev_score,
                ev_pinned=excluded.ev_pinned,
                surface_type=excluded.surface_type,
                source_path=excluded.source_path,
                commit_shas_json=excluded.commit_shas_json,
                last_audited_shas_json=excluded.last_audited_shas_json,
                shared_folder=excluded.shared_folder,
                apk_path=excluded.apk_path,
                status=excluded.status,
                paused_from_status=excluded.paused_from_status,
                scout_ended_at=excluded.scout_ended_at,
                coverage_gaps_json=excluded.coverage_gaps_json,
                web_variant=excluded.web_variant,
                hunt_epoch=MAX(targets.hunt_epoch, excluded.hunt_epoch),
                updated_at=excluded.updated_at
            """,
            asdict(t),
        )
        self.conn.commit()

    def get_target(self, target_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM targets WHERE target_id=?", (target_id,))

    def list_targets(
        self,
        *,
        status: str | None = None,
        campaign_mode: str | None = None,
        include_archived: bool = True,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM targets WHERE 1=1"
        args: list[Any] = []
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        elif not include_archived:
            sql += " AND status != 'archived'"
        if campaign_mode is not None:
            sql += " AND campaign_mode=?"
            args.append(campaign_mode)
        return self._all(sql + " ORDER BY ev_score DESC, updated_at DESC", args)

    def set_target_status(self, target_id: str, status: str) -> None:
        self.conn.execute("UPDATE targets SET status=?, updated_at=? WHERE target_id=?", (status, utc_now_iso(), target_id))
        self.conn.commit()

    def update_target_status(self, target_id: str, status: str) -> None:
        self.set_target_status(target_id, status)

    def set_target_variant(self, target_id: str, variant: str | None) -> str | None:
        canonical = normalize_web_variant(variant) if variant is not None else None
        cur = self.conn.execute(
            "UPDATE targets SET web_variant=?, updated_at=? WHERE target_id=?",
            (canonical, utc_now_iso(), target_id),
        )
        self.conn.commit()
        if not cur.rowcount:
            raise KeyError(f"target {target_id} not found")
        return canonical

    def archive_target(self, target_id: str) -> None:
        t = self.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        self.set_target_status(target_id, "archived")

    def unarchive_target(self, target_id: str, *, status: str = "queued") -> None:
        t = self.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        if status == "archived":
            raise ValueError("unarchive_target requires a non-archived status")
        self.set_target_status(target_id, status)

    def delete_target(self, target_id: str) -> dict[str, Any]:
        """Transactionally delete a target and all dependent rows across all child/grandchild tables.

        Also deletes any additional child tables referencing `targets` (such as `target_lockouts`,
        `sweep_checkpoints`, or `waf_freezes`) and removes the linked `programs` row when no other
        target references it.
        """
        t = self.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        program_id = str(t["program_id"])
        deleted_counts: dict[str, int] = {}
        program_deleted = False

        handled_tables = {
            "handoffs",
            "oob_hits",
            "oob_probes",
            "reports",
            "drafts",
            "priors",
            "verdicts",
            "candidates",
            "actor_objects",
            "facts",
            "observations_fts",
            "observations",
            "sessions",
            "workflow_breaks",
            "workflow_edges",
            "workflow_nodes",
            "workflow_graphs",
            "relay_state",
            "target_lockouts",
            "sweep_checkpoints",
            "waf_freezes",
            "runs",
            "targets",
            "programs",
        }

        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            cur = self.conn.execute(
                "DELETE FROM handoffs WHERE target_id=? "
                "OR report_id IN (SELECT report_id FROM reports WHERE cand_id IN (SELECT cand_id FROM candidates WHERE target_id=?))",
                (target_id, target_id),
            )
            deleted_counts["handoffs"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM oob_hits WHERE target_id=? OR probe_id IN (SELECT probe_id FROM oob_probes WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["oob_hits"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM oob_probes WHERE target_id=?", (target_id,))
            deleted_counts["oob_probes"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM reports WHERE cand_id IN (SELECT cand_id FROM candidates WHERE target_id=?)",
                (target_id,),
            )
            deleted_counts["reports"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM drafts WHERE cand_id IN (SELECT cand_id FROM candidates WHERE target_id=?) "
                "OR run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["drafts"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM priors WHERE cand_id IN (SELECT cand_id FROM candidates WHERE target_id=?) "
                "OR run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["priors"] = cur.rowcount

            self.conn.execute(
                "UPDATE verdicts SET duplicate_of=NULL WHERE duplicate_of IN (SELECT cand_id FROM candidates WHERE target_id=?)",
                (target_id,),
            )
            cur = self.conn.execute(
                "DELETE FROM verdicts WHERE cand_id IN (SELECT cand_id FROM candidates WHERE target_id=?) "
                "OR run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["verdicts"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM candidates WHERE target_id=?", (target_id,))
            deleted_counts["candidates"] = cur.rowcount

            self.conn.execute(
                "UPDATE actor_objects SET read_verify_flow_id=NULL "
                "WHERE read_verify_flow_id IN (SELECT flow_id FROM observations WHERE target_id=?)",
                (target_id,),
            )
            cur = self.conn.execute("DELETE FROM actor_objects WHERE target_id=?", (target_id,))
            deleted_counts["actor_objects"] = cur.rowcount

            self.conn.execute(
                "UPDATE facts SET superseded_by=NULL WHERE target_id=? "
                "OR run_id IN (SELECT run_id FROM runs WHERE target_id=?) "
                "OR superseded_by IN (SELECT fact_id FROM facts WHERE target_id=? OR run_id IN (SELECT run_id FROM runs WHERE target_id=?))",
                (target_id, target_id, target_id, target_id),
            )
            cur = self.conn.execute(
                "DELETE FROM facts WHERE target_id=? OR run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["facts"] = cur.rowcount

            self.conn.execute(
                "UPDATE facts SET proof_flow_id=NULL WHERE proof_flow_id IN (SELECT flow_id FROM observations WHERE target_id=?)",
                (target_id,),
            )
            cur = self.conn.execute(
                "DELETE FROM observations_fts WHERE target_id=? "
                "OR flow_id IN (SELECT flow_id FROM observations WHERE target_id=? OR run_id IN (SELECT run_id FROM runs WHERE target_id=?))",
                (target_id, target_id, target_id),
            )
            deleted_counts["observations_fts"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM observations WHERE target_id=? OR run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["observations"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM sessions WHERE target_id=?", (target_id,))
            deleted_counts["sessions"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM workflow_breaks WHERE graph_id IN (SELECT graph_id FROM workflow_graphs WHERE target_id=?)",
                (target_id,),
            )
            deleted_counts["workflow_breaks"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM workflow_edges WHERE graph_id IN (SELECT graph_id FROM workflow_graphs WHERE target_id=?)",
                (target_id,),
            )
            deleted_counts["workflow_edges"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM workflow_nodes WHERE graph_id IN (SELECT graph_id FROM workflow_graphs WHERE target_id=?)",
                (target_id,),
            )
            deleted_counts["workflow_nodes"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM workflow_graphs WHERE target_id=?", (target_id,))
            deleted_counts["workflow_graphs"] = cur.rowcount

            cur = self.conn.execute(
                "DELETE FROM relay_state WHERE target_id=? OR active_run_id IN (SELECT run_id FROM runs WHERE target_id=?)",
                (target_id, target_id),
            )
            deleted_counts["relay_state"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM target_lockouts WHERE target_id=?", (target_id,))
            deleted_counts["target_lockouts"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM sweep_checkpoints WHERE target_id=?", (target_id,))
            deleted_counts["sweep_checkpoints"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM waf_freezes WHERE target_id=?", (target_id,))
            deleted_counts["waf_freezes"] = cur.rowcount

            # Remove rows from any additional child tables referencing `targets` or carrying `target_id`
            # (e.g. future surface child tables).
            extra_tables = [
                str(r[0])
                for r in self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'facts_fts%'"
                )
            ]
            for tbl in extra_tables:
                if tbl in handled_tables:
                    continue
                q_tbl = '"' + tbl.replace('"', '""') + '"'
                cols = {str(r[1]) for r in self.conn.execute(f"PRAGMA table_info({q_tbl})")}
                fk_cols = [
                    str(r[3])
                    for r in self.conn.execute(f"PRAGMA foreign_key_list({q_tbl})")
                    if str(r[2]) == "targets"
                ]
                target_cols = list(dict.fromkeys([*fk_cols, *(["target_id"] if "target_id" in cols else [])]))
                if not target_cols:
                    continue
                where_clause = " OR ".join(f'"{c.replace(chr(34), chr(34) * 2)}"=?' for c in target_cols)
                cur = self.conn.execute(f"DELETE FROM {q_tbl} WHERE {where_clause}", tuple(target_id for _ in target_cols))
                deleted_counts[tbl] = cur.rowcount

            self.conn.execute("UPDATE runs SET parent_run_id=NULL WHERE target_id=?", (target_id,))
            cur = self.conn.execute("DELETE FROM runs WHERE target_id=?", (target_id,))
            deleted_counts["runs"] = cur.rowcount

            cur = self.conn.execute("DELETE FROM targets WHERE target_id=?", (target_id,))
            deleted_counts["targets"] = cur.rowcount

            rem = self.conn.execute("SELECT COUNT(*) AS cnt FROM targets WHERE program_id=?", (program_id,)).fetchone()
            if rem is not None and int(rem["cnt"]) == 0:
                extra_sessions = self.conn.execute("DELETE FROM sessions WHERE program_id=?", (program_id,)).rowcount
                deleted_counts["sessions"] += extra_sessions
                extra_actors = self.conn.execute("DELETE FROM actor_objects WHERE program_id=?", (program_id,)).rowcount
                deleted_counts["actor_objects"] += extra_actors
                self.conn.execute(
                    "UPDATE facts SET superseded_by=NULL WHERE program_id=? "
                    "OR superseded_by IN (SELECT fact_id FROM facts WHERE program_id=?)",
                    (program_id, program_id),
                )
                extra_facts = self.conn.execute("DELETE FROM facts WHERE program_id=?", (program_id,)).rowcount
                deleted_counts["facts"] += extra_facts
                cur = self.conn.execute("DELETE FROM programs WHERE program_id=?", (program_id,))
                deleted_counts["programs"] = cur.rowcount
                program_deleted = cur.rowcount > 0

        return {
            "target_id": target_id,
            "program_id": program_id,
            "program_deleted": program_deleted,
            "deleted_counts": deleted_counts,
        }

    def update_target_ev(
        self,
        target_id: str,
        *,
        ev_score: float,
        freshness_tier: str,
        only_queued_unpinned: bool = True,
    ) -> bool:
        """Update a target's EV score and freshness tier.

        When ``only_queued_unpinned`` is True (default), refuses to modify active
        (``scouting``/``verifying``/``chaining``), paused/done, or operator-pinned targets.
        """
        clamped = round(max(0.0, min(10.0, float(ev_score))), 2)
        tier = str(freshness_tier or "normal").strip().lower()
        now = utc_now_iso()
        if only_queued_unpinned:
            cur = self.conn.execute(
                "UPDATE targets SET ev_score=?, freshness_tier=?, updated_at=? "
                "WHERE target_id=? AND status='queued' AND ev_pinned=0",
                (clamped, tier, now, target_id),
            )
        else:
            cur = self.conn.execute(
                "UPDATE targets SET ev_score=?, freshness_tier=?, updated_at=? WHERE target_id=?",
                (clamped, tier, now, target_id),
            )
        self.conn.commit()
        return int(cur.rowcount or 0) > 0

    # ------------------------------------------------- target lockouts ledger
    def open_lockout(
        self,
        target_id: str,
        kind: str,
        *,
        scope_key: str = "",
        reason: str = "",
        started_at: str | None = None,
        expires_at: str | None = None,
    ) -> str:
        """Open (or extend an active) lockout row in `target_lockouts` for `(target_id, kind, scope_key)`."""
        now_iso = started_at or utc_now_iso()
        now_ts = parse_iso_ts(now_iso).timestamp()
        norm_scope = (scope_key or "").strip().lower()
        with self.conn:
            existing = self._one(
                "SELECT * FROM target_lockouts WHERE target_id=? AND kind=? AND scope_key=? AND cleared_at IS NULL "
                "ORDER BY started_at DESC LIMIT 1",
                (target_id, kind, norm_scope),
            )
            if existing is not None:
                exp = existing["expires_at"]
                if exp is not None and parse_iso_ts(str(exp)).timestamp() <= now_ts:
                    self.conn.execute(
                        "UPDATE target_lockouts SET cleared_at=?, cleared_by=? WHERE lockout_id=?",
                        (str(exp), "expired", str(existing["lockout_id"])),
                    )
                else:
                    self.conn.execute(
                        "UPDATE target_lockouts SET reason=?, expires_at=COALESCE(?, expires_at) WHERE lockout_id=?",
                        (reason or str(existing["reason"]), expires_at, str(existing["lockout_id"])),
                    )
                    return str(existing["lockout_id"])
            lockout_id = new_ulid("lck_")
            self.conn.execute(
                """
                INSERT INTO target_lockouts(
                    lockout_id, target_id, kind, scope_key, reason, started_at, expires_at, cleared_at, cleared_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (lockout_id, target_id, kind, norm_scope, reason, now_iso, expires_at),
            )
            return lockout_id

    def close_lockouts(
        self,
        target_id: str,
        *,
        kind: str | None = None,
        scope_key: str | None = None,
        cleared_by: str = "operator",
        cleared_at: str | None = None,
    ) -> int:
        """Close matching open lockout rows in `target_lockouts`."""
        now_iso = cleared_at or utc_now_iso()
        sql = "UPDATE target_lockouts SET cleared_at=?, cleared_by=? WHERE target_id=? AND cleared_at IS NULL"
        args: list[Any] = [now_iso, cleared_by, target_id]
        if kind is not None:
            sql += " AND kind=?"
            args.append(kind)
        if scope_key is not None:
            sql += " AND scope_key=?"
            args.append(scope_key.strip().lower())
        cur = self.conn.execute(sql, args)
        self.conn.commit()
        return int(cur.rowcount or 0)

    def list_open_lockouts(self, target_id: str | None = None, *, kind: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM target_lockouts WHERE cleared_at IS NULL"
        args: list[Any] = []
        if target_id is not None:
            sql += " AND target_id=?"
            args.append(target_id)
        if kind is not None:
            sql += " AND kind=?"
            args.append(kind)
        return self._all(sql + " ORDER BY started_at DESC", args)

    def pause_target(self, target_id: str, reason: str, *, scope_key: str = "") -> str:
        """Atomically save `paused_from_status`, set status='paused', and open a `paused` lockout row."""
        now_iso = utc_now_iso()
        with self.conn:
            t = self.get_target(target_id)
            if t is not None:
                if str(t["status"]) != "paused":
                    self.conn.execute(
                        "UPDATE targets SET paused_from_status=?, status='paused', updated_at=? WHERE target_id=?",
                        (str(t["status"]), now_iso, target_id),
                    )
                else:
                    self.conn.execute(
                        "UPDATE targets SET updated_at=? WHERE target_id=?",
                        (now_iso, target_id),
                    )
            return self.open_lockout(target_id, "paused", scope_key=scope_key, reason=reason, started_at=now_iso)

    def resume_target_status(self, target_id: str, restored_status: str, *, cleared_by: str = "operator") -> int:
        """Atomically restore a paused target's status, clear `paused_from_status`, and close open `paused` lockouts."""
        now_iso = utc_now_iso()
        with self.conn:
            self.conn.execute(
                "UPDATE targets SET status=?, paused_from_status=NULL, updated_at=? WHERE target_id=?",
                (restored_status, now_iso, target_id),
            )
            cur = self.conn.execute(
                "UPDATE target_lockouts SET cleared_at=?, cleared_by=? "
                "WHERE target_id=? AND kind='paused' AND cleared_at IS NULL",
                (now_iso, cleared_by, target_id),
            )
            return int(cur.rowcount or 0)

    def latest_pause_reason(self, target_id: str) -> str:
        row = self._one(
            "SELECT reason FROM target_lockouts WHERE target_id=? AND kind='paused' AND cleared_at IS NULL "
            "ORDER BY started_at DESC LIMIT 1",
            (target_id,),
        )
        return str(row["reason"]) if row and row["reason"] else ""

    def paused_reasons(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for t in self.list_targets(status="paused"):
            tid = str(t["target_id"])
            out[tid] = self.latest_pause_reason(tid)
        return out

    def total_locked_seconds(self, target_id: str, since_ts: float | str, until_ts: float | str) -> float:
        """Return total merged lockout seconds for `target_id` within `[since_ts, until_ts]`."""
        start_bound = parse_iso_ts(since_ts).timestamp() if isinstance(since_ts, str) else float(since_ts)
        end_bound = parse_iso_ts(until_ts).timestamp() if isinstance(until_ts, str) else float(until_ts)
        if end_bound <= start_bound:
            return 0.0
        rows = self._all(
            "SELECT started_at, expires_at, cleared_at FROM target_lockouts WHERE target_id=?",
            (target_id,),
        )
        intervals: list[tuple[float, float]] = []
        for row in rows:
            s_ts = parse_iso_ts(str(row["started_at"])).timestamp()
            c_raw = row["cleared_at"]
            e_raw = row["expires_at"]
            if c_raw is not None:
                c_ts = parse_iso_ts(str(c_raw)).timestamp()
                if e_raw is not None:
                    e_ts = parse_iso_ts(str(e_raw)).timestamp()
                    eff_end = min(c_ts, e_ts)
                else:
                    eff_end = c_ts
            elif e_raw is not None:
                eff_end = min(end_bound, parse_iso_ts(str(e_raw)).timestamp())
            else:
                eff_end = end_bound
            lo = max(s_ts, start_bound)
            hi = min(eff_end, end_bound)
            if hi > lo:
                intervals.append((lo, hi))
        if not intervals:
            return 0.0
        intervals.sort()
        merged_start, merged_end = intervals[0]
        total = 0.0
        for lo, hi in intervals[1:]:
            if lo <= merged_end:
                merged_end = max(merged_end, hi)
            else:
                total += merged_end - merged_start
                merged_start, merged_end = lo, hi
        total += merged_end - merged_start
        return min(end_bound - start_bound, max(0.0, total))

    def set_scout_ended(self, target_id: str, coverage_gaps: Any) -> None:
        now = utc_now_iso()
        self.conn.execute(
            "UPDATE targets SET scout_ended_at=COALESCE(scout_ended_at, ?), last_audited_shas_json=commit_shas_json, coverage_gaps_json=?, updated_at=? WHERE target_id=?",
            (now, safe_json_dumps(coverage_gaps), now, target_id),
        )
        self.conn.commit()

    def begin_scout(self, target_id: str, commit_shas: dict[str, str]) -> None:
        """A new run over the target (the first or a rerun): the commits it hunts, and no scout end or gaps yet."""
        t = self.get_target(target_id)
        now = utc_now_iso()
        if t is not None and t["scout_ended_at"]:
            prior = dict(safe_json_loads(t["commit_shas_json"], {}))
            if not prior:
                prior = dict(safe_json_loads(t["last_audited_shas_json"], {}))
            self.conn.execute(
                "UPDATE targets SET last_audited_shas_json=?, commit_shas_json=?, scout_ended_at=NULL, coverage_gaps_json=NULL, updated_at=? WHERE target_id=?",
                (safe_json_dumps(prior), safe_json_dumps(commit_shas), now, target_id),
            )
        else:
            self.conn.execute(
                "UPDATE targets SET commit_shas_json=?, scout_ended_at=NULL, coverage_gaps_json=NULL, updated_at=? WHERE target_id=?",
                (safe_json_dumps(commit_shas), now, target_id),
            )
        self.conn.commit()

    def begin_hunt_epoch(self, target_id: str) -> int:
        """Atomically increment `targets.hunt_epoch` for a rerun and return the new epoch."""
        now = utc_now_iso()
        with self.conn:
            cur = self.conn.execute(
                "UPDATE targets SET hunt_epoch=COALESCE(hunt_epoch, 1) + 1, updated_at=? WHERE target_id=?",
                (now, target_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"target {target_id} not found")
            row = self._one("SELECT hunt_epoch FROM targets WHERE target_id=?", (target_id,))
        return int(row["hunt_epoch"]) if row is not None else 1

    def commit_shas(self, target_id: str) -> dict[str, str]:
        t = self.get_target(target_id)
        return dict(safe_json_loads(t["commit_shas_json"], {})) if t else {}

    def last_audited_shas(self, target_id: str) -> dict[str, str]:
        t = self.get_target(target_id)
        if not t:
            return {}
        audited = dict(safe_json_loads(t["last_audited_shas_json"], {}))
        if audited:
            return audited
        if t["scout_ended_at"]:
            return dict(safe_json_loads(t["commit_shas_json"], {}))
        return {}

    def force_full_reaudit(self, target_id: str) -> None:
        """Operator `hb hq hunt <id> --force`: forget audited commits so the next prepare runs a fresh full scout."""
        self.conn.execute(
            "UPDATE targets SET last_audited_shas_json='{}', scout_ended_at=NULL, updated_at=? WHERE target_id=?",
            (utc_now_iso(), target_id),
        )
        self.conn.commit()

    def count_triaged_bootstrap_vdps(self) -> int:
        row = self._one(
            """
            SELECT COUNT(*) AS cnt FROM reports r
            JOIN candidates c ON c.cand_id = r.cand_id
            JOIN targets t ON t.target_id = c.target_id
            WHERE t.campaign_mode = 'signal_bootstrap'
              AND r.operator_status IN ('submitted','auto_submitted_neon')
            """
        )
        return int(row["cnt"]) if row else 0

    # --------------------------------------------------------------------- runs
    def insert_run(self, r: Run) -> None:
        self.conn.execute(
            """
            INSERT INTO runs(
                run_id, target_id, role, harness, model_id, model_family, chat_id, session_id,
                session_title, parent_run_id, script_mode, cap_token_hash, current_cand_id,
                verdicts_seen_at, sent_after_ts, last_seen_turn_ts, queued_row_id, queued_at,
                nudge_count, retry_count, context_tokens, retry_after_at, silent_nudge_at, silent_nudge_cand_id,
                unattended_count, unattended_at, nudged_cand_id, watchdog_state_json,
                status, hunt_epoch, last_progress_at, started_at, ended_at, wave, wave_epoch
            ) VALUES (
                :run_id, :target_id, :role, :harness, :model_id, :model_family, :chat_id, :session_id,
                :session_title, :parent_run_id, :script_mode, :cap_token_hash, :current_cand_id,
                :verdicts_seen_at, :sent_after_ts, :last_seen_turn_ts, :queued_row_id, :queued_at,
                :nudge_count, :retry_count, :context_tokens, :retry_after_at, :silent_nudge_at, :silent_nudge_cand_id,
                :unattended_count, :unattended_at, :nudged_cand_id, :watchdog_state_json,
                :status, :hunt_epoch, :last_progress_at, :started_at, :ended_at, :wave, :wave_epoch
            )
            """,
            asdict(r),
        )
        self.conn.commit()

    def get_relay_state(self, target_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM relay_state WHERE target_id=?", (target_id,))

    def upsert_relay_state(
        self,
        target_id: str,
        *,
        started_at: str | None = None,
        current_wave: int | None = None,
        wave_state: str | None = None,
        active_run_id: str | None = ...,  # type: ignore[assignment]
        wave_started_at: str | None = ...,  # type: ignore[assignment]
        wave_budget_m: float | None = None,
        wrapup_sent_for_run: str | None = ...,  # type: ignore[assignment]
        wrapup_sent_at: str | None = ...,  # type: ignore[assignment]
        wrapup_trigger: str | None = ...,  # type: ignore[assignment]
        draining_run_id: str | None = ...,  # type: ignore[assignment]
        draining_reason: str | None = ...,  # type: ignore[assignment]
    ) -> sqlite3.Row:
        existing = self.get_relay_state(target_id)
        now = utc_now_iso()
        cur = dict(existing) if existing is not None else {
            "target_id": target_id,
            "started_at": started_at or now,
            "current_wave": 0,
            "wave_state": "idle",
            "active_run_id": None,
            "wave_started_at": None,
            "wave_budget_m": 0.0,
            "wrapup_sent_for_run": None,
            "wrapup_sent_at": None,
            "wrapup_trigger": None,
            "draining_run_id": None,
            "draining_reason": None,
            "updated_at": now,
        }
        if started_at is not None:
            cur["started_at"] = started_at
        if current_wave is not None:
            cur["current_wave"] = int(current_wave)
        if wave_state is not None:
            cur["wave_state"] = str(wave_state)
        if active_run_id is not ...:
            cur["active_run_id"] = active_run_id
        if wave_started_at is not ...:
            cur["wave_started_at"] = wave_started_at
        if wave_budget_m is not None:
            cur["wave_budget_m"] = float(wave_budget_m)
        if wrapup_sent_for_run is not ...:
            cur["wrapup_sent_for_run"] = wrapup_sent_for_run
        if wrapup_sent_at is not ...:
            cur["wrapup_sent_at"] = wrapup_sent_at
        if wrapup_trigger is not ...:
            cur["wrapup_trigger"] = wrapup_trigger
        if draining_run_id is not ...:
            cur["draining_run_id"] = draining_run_id
        if draining_reason is not ...:
            cur["draining_reason"] = draining_reason
        cur["updated_at"] = now
        self.conn.execute(
            """
            INSERT INTO relay_state(
                target_id, started_at, current_wave, wave_state, active_run_id,
                wave_started_at, wave_budget_m, wrapup_sent_for_run, wrapup_sent_at,
                wrapup_trigger, draining_run_id, draining_reason, updated_at
            ) VALUES (
                :target_id, :started_at, :current_wave, :wave_state, :active_run_id,
                :wave_started_at, :wave_budget_m, :wrapup_sent_for_run, :wrapup_sent_at,
                :wrapup_trigger, :draining_run_id, :draining_reason, :updated_at
            )
            ON CONFLICT(target_id) DO UPDATE SET
                started_at=excluded.started_at,
                current_wave=excluded.current_wave,
                wave_state=excluded.wave_state,
                active_run_id=excluded.active_run_id,
                wave_started_at=excluded.wave_started_at,
                wave_budget_m=excluded.wave_budget_m,
                wrapup_sent_for_run=excluded.wrapup_sent_for_run,
                wrapup_sent_at=excluded.wrapup_sent_at,
                wrapup_trigger=excluded.wrapup_trigger,
                draining_run_id=excluded.draining_run_id,
                draining_reason=excluded.draining_reason,
                updated_at=excluded.updated_at
            """,
            cur,
        )
        self.conn.commit()
        row = self.get_relay_state(target_id)
        assert row is not None
        return row

    def update_run_sync(
        self,
        run_id: str,
        *,
        sent_after_ts: str | None = None,
        clear_sent_after: bool = False,
        last_seen_turn_ts: str | None = None,
        queued_row_id: int | None = None,
        queued_at: str | None = None,
        nudge_count: int | None = None,
        retry_count: int | None = None,
        context_tokens: int | None = None,
        retry_after_at: str | None = None,
        clear_retry_after: bool = False,
        silent_nudge_at: str | None = None,
        silent_nudge_cand_id: int | None = None,
        clear_silent_nudge: bool = False,
        unattended_count: int | None = None,
        unattended_at: str | None = None,
        clear_unattended: bool = False,
        nudged_cand_id: int | None = None,
        clear_nudged_cand: bool = False,
        watchdog_state_json: str | None = None,
        clear_queued: bool = False,
    ) -> None:
        """Persist orchestrator turn-sync and timer state in SQLite so restarts never trigger false transitions (§3.7 #2)."""
        sets: list[str] = []
        vals: list[Any] = []
        if clear_sent_after:
            sets.append("sent_after_ts=NULL")
        elif sent_after_ts is not None:
            sets.append("sent_after_ts=?")
            vals.append(sent_after_ts)
        if last_seen_turn_ts is not None:
            sets.append("last_seen_turn_ts=?")
            vals.append(last_seen_turn_ts)
        if clear_queued:
            sets.extend(["queued_row_id=NULL", "queued_at=NULL"])
        else:
            if queued_row_id is not None:
                sets.append("queued_row_id=?")
                vals.append(queued_row_id)
            if queued_at is not None:
                sets.append("queued_at=?")
                vals.append(queued_at)
        if nudge_count is not None:
            sets.append("nudge_count=?")
            vals.append(int(nudge_count))
        if retry_count is not None:
            sets.append("retry_count=?")
            vals.append(int(retry_count))
        if context_tokens is not None:
            sets.append("context_tokens=?")
            vals.append(max(0, int(context_tokens)))
        if clear_retry_after:
            sets.append("retry_after_at=NULL")
        elif retry_after_at is not None:
            sets.append("retry_after_at=?")
            vals.append(retry_after_at)
        if clear_silent_nudge:
            sets.extend(["silent_nudge_at=NULL", "silent_nudge_cand_id=NULL"])
        elif silent_nudge_at is not None:
            sets.append("silent_nudge_at=?")
            vals.append(silent_nudge_at)
            sets.append("silent_nudge_cand_id=?")
            vals.append(int(silent_nudge_cand_id) if silent_nudge_cand_id is not None else None)
        elif silent_nudge_cand_id is not None:
            sets.append("silent_nudge_cand_id=?")
            vals.append(int(silent_nudge_cand_id))
        if clear_unattended:
            sets.extend(["unattended_count=NULL", "unattended_at=NULL"])
        else:
            if unattended_count is not None:
                sets.append("unattended_count=?")
                vals.append(int(unattended_count))
            if unattended_at is not None:
                sets.append("unattended_at=?")
                vals.append(unattended_at)
        if clear_nudged_cand:
            sets.append("nudged_cand_id=NULL")
        elif nudged_cand_id is not None:
            sets.append("nudged_cand_id=?")
            vals.append(int(nudged_cand_id))
        if watchdog_state_json is not None:
            sets.append("watchdog_state_json=?")
            vals.append(watchdog_state_json)
        if not sets:
            return
        vals.append(run_id)
        self.conn.execute(f"UPDATE runs SET {', '.join(sets)} WHERE run_id=?", vals)
        self.conn.commit()

    def set_run_watchdog_state(self, run_id: str, state: dict[str, Any]) -> None:
        """Atomically persist the run-scoped watchdog state machine JSON into `runs.watchdog_state_json`."""
        payload = safe_json_dumps(state)
        with self.conn:
            self.conn.execute("UPDATE runs SET watchdog_state_json=? WHERE run_id=?", (payload, run_id))

    # -------------------------------------------------------------- waf_freezes
    def set_waf_freeze(
        self,
        host: str,
        frozen_until_epoch: float,
        *,
        target_id: str | None = None,
        status: int | None = None,
        source: str = "http",
        started_at_epoch: float | None = None,
    ) -> None:
        h = host.strip().lower()
        if not h:
            return
        now_iso = utc_now_iso()
        start_e = time.time() if started_at_epoch is None else float(started_at_epoch)
        until_e = float(frozen_until_epoch)
        src = str(source or "http")
        self.conn.execute(
            """
            INSERT INTO waf_freezes(host, frozen_until_epoch, target_id, status, source, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(host) DO UPDATE SET
                frozen_until_epoch=MAX(waf_freezes.frozen_until_epoch, excluded.frozen_until_epoch),
                target_id=COALESCE(excluded.target_id, waf_freezes.target_id),
                status=COALESCE(excluded.status, waf_freezes.status),
                source=excluded.source,
                updated_at=excluded.updated_at
            """,
            (h, until_e, target_id, status, src, now_iso),
        )
        tid = str(target_id or "").strip()
        if tid and until_e > start_e:
            from datetime import datetime, timezone

            started_iso = datetime.fromtimestamp(start_e, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            expires_iso = datetime.fromtimestamp(until_e, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            reason = f"HTTP {status} WAF freeze on {h} ({src})" if status is not None else f"WAF freeze on {h} ({src})"
            self.open_lockout(
                tid,
                "waf_freeze",
                scope_key=h,
                reason=reason,
                started_at=started_iso,
                expires_at=expires_iso,
            )
        self.conn.commit()

    def clear_waf_freeze(self, host: str | None = None, *, now_epoch: float | None = None) -> list[str]:
        """Delete active/stored SQLite WAF freeze row(s) for *host* (or all hosts if None) and return cleared active hosts."""
        now = time.time() if now_epoch is None else float(now_epoch)
        with self.conn:
            if host is not None and str(host).strip():
                h = str(host).strip().lower()
                row = self._one("SELECT frozen_until_epoch FROM waf_freezes WHERE host=?", (h,))
                self.conn.execute("DELETE FROM waf_freezes WHERE host=?", (h,))
                return [h] if (row is not None and float(row["frozen_until_epoch"]) > now) else []
            rows = self._all("SELECT host FROM waf_freezes WHERE frozen_until_epoch > ? ORDER BY host", (now,))
            self.conn.execute("DELETE FROM waf_freezes")
            return [str(r["host"]) for r in rows]

    def get_waf_freeze(self, host: str, *, now_epoch: float | None = None) -> float | None:
        h = host.strip().lower()
        if not h:
            return None
        now = time.time() if now_epoch is None else float(now_epoch)
        row = self._one("SELECT frozen_until_epoch FROM waf_freezes WHERE host=?", (h,))
        if row is None:
            return None
        until = float(row["frozen_until_epoch"])
        if until <= now:
            self.conn.execute("DELETE FROM waf_freezes WHERE host=? AND frozen_until_epoch <= ?", (h, now))
            self.conn.commit()
            return None
        return until

    def list_active_waf_freezes(self, *, now_epoch: float | None = None) -> dict[str, float]:
        now = time.time() if now_epoch is None else float(now_epoch)
        rows = self._all(
            "SELECT host, frozen_until_epoch FROM waf_freezes WHERE frozen_until_epoch > ? ORDER BY host",
            (now,),
        )
        return {str(r["host"]): round(float(r["frozen_until_epoch"]) - now, 1) for r in rows}

    def get_run(self, run_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM runs WHERE run_id=?", (run_id,))

    def get_run_by_token_hash(self, token_hash: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM runs WHERE cap_token_hash=?", (token_hash,))

    def list_runs(
        self,
        *,
        status: str | None = None,
        target_id: str | None = None,
        role: str | None = None,
        hunt_epoch: int | None = None,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM runs WHERE 1=1"
        args: list[Any] = []
        for col, val in (("status", status), ("target_id", target_id), ("role", role), ("hunt_epoch", hunt_epoch)):
            if val is not None:
                sql += f" AND {col}=?"
                args.append(val)
        return self._all(sql + " ORDER BY started_at DESC", args)

    def live_run(self, target_id: str, role: str) -> sqlite3.Row | None:
        """The role's current session on the target (a replaced one is `rotated`, an ended one `ended`)."""
        return self._one(
            "SELECT * FROM runs WHERE target_id=? AND role=? AND status='running' ORDER BY started_at DESC LIMIT 1",
            (target_id, role),
        )

    def caller_run(self, token_run: sqlite3.Row, session_id: str | None, session_title: str | None) -> sqlite3.Row:
        """Who called: the token's own run, or for a scout lead's token from another session, that scout subagent
        (registered once under the lead). Nothing the caller passes as a flag decides it (spec §3.2)."""
        if (
            token_run["role"] != "scout_lead"
            or not session_id
            or not is_valid_session_id(session_id)
            or session_id == token_run["session_id"]
        ):
            return token_run
        row = self._one(
            "SELECT * FROM runs WHERE parent_run_id=? AND session_id=?", (token_run["run_id"], session_id)
        )
        if row is not None:
            if session_title and session_title != row["session_title"]:
                self.conn.execute("UPDATE runs SET session_title=? WHERE run_id=?", (session_title, row["run_id"]))
                self.conn.commit()
                row = self.get_run(row["run_id"])
            return row
        now = utc_now_iso()
        sub = Run(
            run_id=new_ulid("run_"),
            target_id=token_run["target_id"],
            role="scout_sub",
            harness=token_run["harness"],
            model_id="",  # the lead chose it; Daemon doesn't tell Hackbot
            model_family="",
            script_mode=token_run["script_mode"],
            session_id=session_id,
            session_title=session_title or session_id,
            parent_run_id=token_run["run_id"],
            hunt_epoch=int(token_run["hunt_epoch"]) if token_run["hunt_epoch"] is not None else 1,
            last_progress_at=now,
            started_at=now,
        )
        self.insert_run(sub)
        return self.get_run(sub.run_id)  # type: ignore[return-value]

    def set_run_session(self, run_id: str, *, chat_id: str | None = None, session_id: str | None = None, session_title: str | None = None) -> None:
        self.conn.execute(
            "UPDATE runs SET chat_id=COALESCE(?,chat_id), session_id=COALESCE(?,session_id), session_title=COALESCE(?,session_title) WHERE run_id=?",
            (chat_id, session_id, session_title, run_id),
        )
        self.conn.commit()

    def set_current_cand(self, run_id: str, cand_id: int | None) -> None:
        now = utc_now_iso()
        if cand_id is None:
            self.conn.execute(
                "UPDATE runs SET current_cand_id=NULL, nudged_cand_id=NULL, last_progress_at=? WHERE run_id=?",
                (now, run_id),
            )
        else:
            self.conn.execute(
                "UPDATE runs SET current_cand_id=?, last_progress_at=? WHERE run_id=?",
                (cand_id, now, run_id),
            )
        self.conn.commit()

    def touch_run(self, run_id: str) -> None:
        self.conn.execute("UPDATE runs SET last_progress_at=? WHERE run_id=?", (utc_now_iso(), run_id))
        self.conn.commit()

    def update_run_status(self, run_id: str, status: str, *, ended: bool = False) -> None:
        now = utc_now_iso()
        self.conn.execute(
            "UPDATE runs SET status=?, last_progress_at=?, ended_at=CASE WHEN ? THEN COALESCE(ended_at, ?) ELSE ended_at END WHERE run_id=?",
            (status, now, int(ended), now, run_id),
        )
        self.conn.commit()

    # --------------------------------------------------------------- candidates
    def add_candidate(
        self,
        *,
        target_id: str,
        reporter: sqlite3.Row,
        title: str,
        locations: list[str],
        shipped_version: str,
        attacker_story: str,
        already_checked: str = "",
        new_evidence: str = "",
        chain_of: list[int] | None = None,
    ) -> int:
        now = utc_now_iso()
        cur = self.conn.execute(
            """
            INSERT INTO candidates(
                target_id, reporter_run_id, reporter_session_id, reporter_title, title, locations_json,
                shipped_version, repo_commits_json, attacker_story, already_checked, new_evidence,
                chain_of_json, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                target_id,
                reporter["run_id"],
                reporter["session_id"] or "",
                reporter["session_title"] or reporter["role"],
                title,
                safe_json_dumps(list(locations)),
                shipped_version,
                safe_json_dumps(self.commit_shas(target_id)),
                attacker_story,
                already_checked,
                new_evidence,
                safe_json_dumps(list(chain_of or [])),
                now,
                now,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def get_candidate(self, cand_id: int) -> sqlite3.Row | None:
        return self._one("SELECT * FROM candidates WHERE cand_id=?", (int(cand_id),))

    def list_candidates(
        self,
        target_id: str,
        *,
        status: str | None = None,
        reporter_run_id: str | None = None,
        exclude_target_run: bool = False,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM candidates WHERE target_id=?"
        args: list[Any] = [target_id]
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        if reporter_run_id is not None:
            sql += " AND reporter_run_id=?"
            args.append(reporter_run_id)
        return self._all(sql + " ORDER BY cand_id ASC", args)

    def set_candidate_status(self, cand_id: int, status: str, *, final_by: str | None = None) -> None:
        self.conn.execute(
            "UPDATE candidates SET status=?, final_by=COALESCE(?, final_by), updated_at=? WHERE cand_id=?",
            (status, final_by, utc_now_iso(), int(cand_id)),
        )
        self.conn.commit()

    def amend_candidate(
        self,
        cand_id: int,
        *,
        title: str | None = None,
        locations: list[str] | None = None,
        attacker_story: str | None = None,
        already_checked: str | None = None,
        chain_of: list[int] | None = None,
    ) -> bool:
        """Amend a candidate ONLY while `status == 'queued'` (v8 ACI)."""
        cand = self.get_candidate(cand_id)
        if cand is None or str(cand["status"]) != "queued":
            return False
        sets: list[str] = ["updated_at=?"]
        vals: list[Any] = [utc_now_iso()]
        if title is not None:
            sets.append("title=?")
            vals.append(title)
        if locations is not None:
            sets.append("locations_json=?")
            vals.append(safe_json_dumps(list(locations)))
        if attacker_story is not None:
            sets.append("attacker_story=?")
            vals.append(attacker_story)
        if already_checked is not None:
            sets.append("already_checked=?")
            vals.append(already_checked)
        if chain_of is not None:
            sets.append("chain_of_json=?")
            vals.append(safe_json_dumps(list(chain_of)))
        vals.append(int(cand_id))
        cur = self.conn.execute(f"UPDATE candidates SET {', '.join(sets)} WHERE cand_id=? AND status='queued'", vals)
        self.conn.commit()
        return cur.rowcount == 1

    def open_candidates(self, target_id: str) -> int:
        row = self._one(
            "SELECT COUNT(*) AS c FROM candidates WHERE target_id=? AND status NOT IN ('closed','reported','held','unproved')",
            (target_id,),
        )
        return int(row["c"]) if row else 0

    # ----------------------------------------------------------------- verdicts
    def add_verdict(self, *, cand_id: int, run: sqlite3.Row, verdict: str, reason: str, **fields: Any) -> str:
        allowed = {
            "drop_rule", "duplicate_of", "exploit_cmd", "exploit_cwd", "control_cmd", "control_cwd",
            "exploit_output_path", "control_output_path", "change_set_dir", "proof_author",
            "proof_artifacts_json", "primitive_summary", "origin_tag",
            "severity", "cvss_vector", "cwe", "same_reason",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"unknown verdict fields: {sorted(unknown)}")
        vid = new_ulid("vrd_")
        cols = ["verdict_id", "cand_id", "run_id", "role", "verdict", "reason", "created_at", *fields]
        # Microseconds: a scout's feedback cursor (`verdicts_seen_at`) compares verdict times with `>`, and two
        # verdicts within one second must not hide each other.
        now = now_us()
        vals = [vid, int(cand_id), run["run_id"], run["role"], verdict, reason, now, *fields.values()]
        self.conn.execute(f"INSERT INTO verdicts({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", vals)
        self.conn.commit()
        return vid

    def list_verdicts(self, cand_id: int) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM verdicts WHERE cand_id=? ORDER BY created_at ASC, rowid ASC", (int(cand_id),))

    def latest_verdict(self, cand_id: int, role: str) -> sqlite3.Row | None:
        return self._one(
            "SELECT * FROM verdicts WHERE cand_id=? AND role=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (int(cand_id), role),
        )

    def verdict_feedback(self, run: sqlite3.Row) -> list[sqlite3.Row]:
        """Finalized verdicts on this session's own candidates since its last `hb candidate add`, oldest first; moves its cursor."""
        rows = self._all(
            """
            SELECT v.*, c.title AS cand_title FROM verdicts v JOIN candidates c ON c.cand_id = v.cand_id
            WHERE c.reporter_run_id=? AND c.status IN ('closed','reported','held','unproved')
              AND (? IS NULL OR v.created_at > ?)
            ORDER BY v.created_at ASC, v.rowid ASC
            """,
            (run["run_id"], run["verdicts_seen_at"], run["verdicts_seen_at"]),
        )
        if rows:
            self.conn.execute("UPDATE runs SET verdicts_seen_at=? WHERE run_id=?", (rows[-1]["created_at"], run["run_id"]))
            self.conn.commit()
        return rows

    def list_verdicts_with_models(self, cand_id: int) -> list[sqlite3.Row]:
        """Every verdict on the candidate with the model of the session that gave it, oldest first."""
        return self._all(
            """
            SELECT v.*, r.model_id FROM verdicts v LEFT JOIN runs r ON r.run_id = v.run_id
            WHERE v.cand_id=? ORDER BY v.created_at ASC, v.rowid ASC
            """,
            (int(cand_id),),
        )

    # ------------------------------------------------------------------- priors
    def add_prior(self, *, cand_id: int, run: sqlite3.Row, stance: str, severity: str, view: str) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO priors(cand_id, run_id, role, stance, severity, view, created_at) VALUES (?,?,?,?,?,?,?)",
            (int(cand_id), run["run_id"], run["role"], stance, severity, view, now_us()),
        )
        self.conn.commit()

    def get_prior(self, cand_id: int, run_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM priors WHERE cand_id=? AND run_id=?", (int(cand_id), run_id))

    def list_priors(self, cand_id: int) -> list[sqlite3.Row]:
        return self._all(
            """
            SELECT p.*, r.model_id FROM priors p LEFT JOIN runs r ON r.run_id = p.run_id
            WHERE p.cand_id=? ORDER BY p.created_at ASC, p.rowid ASC
            """,
            (int(cand_id),),
        )

    # ------------------------------------------------------------------- drafts
    def set_draft(self, *, cand_id: int, run_id: str, title: str, markdown: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO drafts(cand_id, run_id, title, markdown, created_at) VALUES (?,?,?,?,?)",
            (int(cand_id), run_id, title, markdown, now_us()),
        )
        self.conn.commit()

    def get_draft(self, cand_id: int) -> sqlite3.Row | None:
        return self._one(
            "SELECT * FROM drafts WHERE cand_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (int(cand_id),),
        )

    def list_drafts(self, cand_id: int) -> list[sqlite3.Row]:
        return self._all(
            """
            SELECT d.*, r.role FROM drafts d LEFT JOIN runs r ON r.run_id = d.run_id
            WHERE d.cand_id=? ORDER BY d.created_at ASC, d.rowid ASC
            """,
            (int(cand_id),),
        )

    # ------------------------------------------------------------------ reports
    def add_report(
        self, *, cand_id: int, written_by: str, title: str, markdown: str, self_proved: bool, auto_submit_after: str | None
    ) -> str:
        existing = self.report_for(cand_id)
        if existing is not None:
            rid = str(existing["report_id"])
            self.conn.execute(
                """
                UPDATE reports
                SET written_by=?, self_proved=?, title=?, markdown=?, auto_submit_after=?
                WHERE report_id=?
                """,
                (written_by, int(bool(self_proved)), title, markdown, auto_submit_after, rid),
            )
            self.conn.commit()
            return rid
        rid = new_ulid("rep_")
        self.conn.execute(
            """
            INSERT INTO reports(report_id, cand_id, written_by, self_proved, title, markdown, auto_submit_after, created_at)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (rid, int(cand_id), written_by, int(bool(self_proved)), title, markdown, auto_submit_after, utc_now_iso()),
        )
        self.conn.commit()
        return rid

    def get_report(self, report_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM reports WHERE report_id=?", (report_id,))

    def report_for(self, cand_id: int) -> sqlite3.Row | None:
        return self._one("SELECT * FROM reports WHERE cand_id=?", (int(cand_id),))

    def list_reports(self, *, target_id: str | None = None, operator_status: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT r.*, c.target_id FROM reports r JOIN candidates c ON c.cand_id = r.cand_id WHERE 1=1"
        args: list[Any] = []
        if target_id is not None:
            sql += " AND c.target_id=?"
            args.append(target_id)
        if operator_status is not None:
            sql += " AND r.operator_status=?"
            args.append(operator_status)
        return self._all(sql + " ORDER BY r.created_at DESC", args)

    def set_final_look(
        self, report_id: str, *, verdict: str, note: str | None, polished_title: str | None, polished_markdown: str | None
    ) -> None:
        self.conn.execute(
            "UPDATE reports SET neon_verdict=?, neon_note=?, polished_title=?, polished_markdown=? WHERE report_id=?",
            (verdict, note, polished_title, polished_markdown, report_id),
        )
        self.conn.commit()

    def set_operator_status(
        self,
        report_id: str,
        status: str,
        *,
        note: str | None = None,
        submission_url: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            UPDATE reports SET operator_status=?, operator_note=COALESCE(?, operator_note),
                submission_url=COALESCE(?, submission_url) WHERE report_id=?
            """,
            (status, note, submission_url, report_id),
        )
        self.conn.commit()

    def claim_for_filing(self, report_id: str, note: str) -> bool:
        """Marks an approved, still pending report as being filed, unless something else already has (another
        filer, or the person holding it in Hackbot HQ meanwhile). True when this caller has it."""
        cur = self.conn.execute(
            """
            UPDATE reports SET submit_note=? WHERE report_id=? AND operator_status='pending'
                AND neon_verdict='SUBMIT_APPROVED' AND (submit_note IS NULL OR submit_note='')
            """,
            (note, report_id),
        )
        self.conn.commit()
        return cur.rowcount == 1

    def set_submit_note(self, report_id: str, note: str) -> None:
        self.conn.execute("UPDATE reports SET submit_note=? WHERE report_id=?", (note, report_id))
        self.conn.commit()

    def reset_for_retry(self, report_id: str, *, auto_submit_after: str | None = None) -> None:
        """Clear a stopped or CAPTCHA-paused filing state so the next orchestrator tick can retry auto-submit."""
        due = auto_submit_after or utc_now_iso()
        self.conn.execute(
            "UPDATE reports SET submit_note='', operator_status='pending', auto_submit_after=? WHERE report_id=?",
            (due, report_id),
        )
        self.conn.commit()

    def clear_auto_submit_after(self, report_id: str) -> None:
        self.conn.execute("UPDATE reports SET auto_submit_after=NULL WHERE report_id=?", (report_id,))
        self.conn.commit()

    def update_report_text(
        self,
        report_id: str,
        *,
        title: str | None = None,
        markdown: str | None = None,
        polished_title: str | None = None,
        polished_markdown: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            UPDATE reports
            SET title=COALESCE(?, title),
                markdown=COALESCE(?, markdown),
                polished_title=COALESCE(?, polished_title),
                polished_markdown=COALESCE(?, polished_markdown)
            WHERE report_id=?
            """,
            (title, markdown, polished_title, polished_markdown, report_id),
        )
        self.conn.commit()

    def supersede_dismissal_facts(self, target_id: str, candidate_title: str) -> int:
        """Mark active operator dismissal facts for a candidate as superseded."""
        prefix = f"Not a bug ({candidate_title}): "
        rows = self._all(
            "SELECT fact_id, summary FROM facts WHERE target_id=? AND fact_kind='architecture' AND superseded_by IS NULL",
            (target_id,),
        )
        matched = [str(r["fact_id"]) for r in rows if str(r["summary"]).startswith(prefix)]
        for fid in matched:
            self.conn.execute(
                "UPDATE facts SET superseded_by=fact_id WHERE fact_id=? AND superseded_by IS NULL",
                (fid,),
            )
        if matched:
            self.conn.commit()
        return len(matched)
    # --------------------------------------------------- v8 OOB probes & hits
    def add_oob_probe(self, *, target_id: str, run_id: str | None, label: str, canary_host: str, probe_id: str | None = None) -> str:
        pid = probe_id or new_ulid("oob_")
        self.conn.execute(
            "INSERT INTO oob_probes(probe_id, target_id, run_id, label, canary_host, created_at) VALUES (?,?,?,?,?,?)",
            (pid, target_id, run_id, label, canary_host, utc_now_iso()),
        )
        self.conn.commit()
        return pid

    def get_oob_probe(self, probe_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM oob_probes WHERE probe_id=?", (probe_id,))

    def list_oob_probes(self, target_id: str) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM oob_probes WHERE target_id=? ORDER BY created_at DESC", (target_id,))

    def add_oob_hit(
        self,
        *,
        probe_id: str,
        target_id: str,
        protocol: str,
        remote_ip: str = "",
        raw_request: str = "",
        hit_id: str | None = None,
        interaction_at: str | None = None,
        source_status: str = "valid",
        source_reason: str = "",
        received_at: str | None = None,
    ) -> str:
        hid = hit_id or new_ulid("ooh_")
        rec_ts = received_at if received_at is not None else utc_now_iso()
        inter_ts = rec_ts if interaction_at is None else str(interaction_at)
        self.conn.execute(
            """
            INSERT INTO oob_hits(
                hit_id, probe_id, target_id, protocol, remote_ip, raw_request,
                received_at, interaction_at, source_status, source_reason
            ) VALUES (?,?,?,?,?,?,?,?,?,?)
            """,
            (
                hid,
                probe_id,
                target_id,
                protocol,
                remote_ip,
                raw_request,
                rec_ts,
                inter_ts,
                str(source_status or "valid"),
                str(source_reason or ""),
            ),
        )
        self.conn.commit()
        return hid

    def has_observation_at_or_before(self, target_id: str, ts_iso: str) -> bool:
        """Return True if at least one gateway observation for *target_id* was recorded at or before *ts_iso*."""
        if not ts_iso:
            return False
        try:
            cutoff = parse_iso_ts(ts_iso)
        except ValueError:
            return False
        for row in self._all("SELECT ts FROM observations WHERE target_id=?", (target_id,)):
            raw = str(row["ts"] or "").strip()
            if not raw:
                continue
            try:
                if parse_iso_ts(raw) <= cutoff:
                    return True
            except ValueError:
                continue
        return False

    def get_oob_hit(self, hit_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM oob_hits WHERE hit_id=?", (hit_id,))

    def list_oob_hits(self, *, probe_id: str | None = None, target_id: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM oob_hits WHERE 1=1"
        args: list[Any] = []
        if probe_id is not None:
            sql += " AND probe_id=?"
            args.append(probe_id)
        if target_id is not None:
            sql += " AND target_id=?"
            args.append(target_id)
        return self._all(sql + " ORDER BY received_at ASC", args)

    # ------------------------------------------------- v8 Workflow Provenance DAGs (Add-On A)
    def upsert_workflow_graph(
        self,
        *,
        target_id: str,
        name: str,
        actors: list[str],
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
        graph_id: str | None = None,
        status: str = "detected",
    ) -> str:
        gid = graph_id or new_ulid("wfg_")
        now = utc_now_iso()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO workflow_graphs(graph_id, target_id, name, actors_json, status, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(graph_id) DO UPDATE SET
                    name=excluded.name,
                    actors_json=excluded.actors_json,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                (gid, target_id, name, safe_json_dumps(actors), status, now, now),
            )
            self.conn.execute("DELETE FROM workflow_edges WHERE graph_id=?", (gid,))
            self.conn.execute("DELETE FROM workflow_nodes WHERE graph_id=?", (gid,))
            for node in nodes:
                self.conn.execute(
                    """
                    INSERT INTO workflow_nodes(
                        node_id, graph_id, step_index, flow_id, actor_profile,
                        method, path_shape, url, request_template_json, readback_hint_json
                    )
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(node["node_id"]),
                        gid,
                        int(node["step_index"]),
                        str(node["flow_id"]),
                        str(node["actor_profile"]),
                        str(node["method"]),
                        str(node["path_shape"]),
                        str(node["url"]),
                        safe_json_dumps(node.get("request_template") or {}),
                        safe_json_dumps(node.get("readback_hint") or {}),
                    ),
                )
            for edge in edges:
                self.conn.execute(
                    """
                    INSERT INTO workflow_edges(
                        edge_id, graph_id, src_node_id, dst_node_id,
                        edge_kind, artifact_class, src_locator, dst_locator
                    )
                    VALUES (?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(edge["edge_id"]),
                        gid,
                        str(edge["src_node_id"]),
                        str(edge["dst_node_id"]),
                        str(edge["edge_kind"]),
                        str(edge["artifact_class"]),
                        str(edge["src_locator"]),
                        str(edge["dst_locator"]),
                    ),
                )
        return gid

    def update_workflow_graph_status(self, graph_id: str, status: str) -> None:
        self.conn.execute(
            "UPDATE workflow_graphs SET status=?, updated_at=? WHERE graph_id=?",
            (status, utc_now_iso(), graph_id),
        )
        self.conn.commit()

    def get_workflow_graph(self, graph_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM workflow_graphs WHERE graph_id=?", (graph_id,))
        if row is None:
            return None
        nodes = [dict(r) for r in self.list_workflow_nodes(graph_id)]
        edges = [dict(r) for r in self.list_workflow_edges(graph_id)]
        breaks = [dict(r) for r in self.list_workflow_breaks(graph_id)]
        out = dict(row)
        out["actors"] = safe_json_loads(row["actors_json"], [])
        out["nodes"] = nodes
        out["edges"] = edges
        out["breaks"] = breaks
        return out

    def list_workflow_graphs(self, target_id: str) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM workflow_graphs WHERE target_id=? ORDER BY updated_at DESC", (target_id,))

    def list_workflow_nodes(self, graph_id: str) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM workflow_nodes WHERE graph_id=? ORDER BY step_index ASC", (graph_id,))

    def list_workflow_edges(self, graph_id: str) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM workflow_edges WHERE graph_id=? ORDER BY rowid ASC", (graph_id,))

    def insert_workflow_break(
        self,
        *,
        graph_id: str,
        mutation_kind: str,
        violated_edge_id: str | None,
        actor_sequence: list[str],
        proof_flow_ids: list[str],
        readback_before_sig: str,
        readback_after_sig: str,
        break_id: str | None = None,
    ) -> str:
        bid = break_id or new_ulid("wfb_")
        self.conn.execute(
            """
            INSERT INTO workflow_breaks(
                break_id, graph_id, mutation_kind, violated_edge_id,
                actor_sequence_json, proof_flow_ids_json,
                readback_before_sig, readback_after_sig, created_at
            )
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                bid,
                graph_id,
                mutation_kind,
                violated_edge_id,
                safe_json_dumps(actor_sequence),
                safe_json_dumps(proof_flow_ids),
                readback_before_sig,
                readback_after_sig,
                utc_now_iso(),
            ),
        )
        self.conn.commit()
        return bid

    def list_workflow_breaks(
        self,
        graph_id: str | None = None,
        *,
        target_id: str | None = None,
    ) -> list[sqlite3.Row]:
        if graph_id is not None:
            return self._all("SELECT * FROM workflow_breaks WHERE graph_id=? ORDER BY created_at ASC", (graph_id,))
        if target_id is not None:
            return self._all(
                """
                SELECT wb.* FROM workflow_breaks wb
                JOIN workflow_graphs wg ON wg.graph_id = wb.graph_id
                WHERE wg.target_id=?
                ORDER BY wb.created_at ASC
                """,
                (target_id,),
            )
        return self._all("SELECT * FROM workflow_breaks ORDER BY created_at ASC")

    def _resolve_caller_wave(self, *, run_id: str | None = None, caller_wave: int | None = None) -> int | None:
        if caller_wave is not None:
            return int(caller_wave)
        if run_id:
            row = self.get_run(str(run_id))
            if row is not None:
                keys = row.keys()
                w = int(row["wave"] or 1) if "wave" in keys else 1
                we = int(row["wave_epoch"] or 1) if "wave_epoch" in keys else 1
                return max(1, w, we)
        return None

    @staticmethod
    def _wave_fact_filter_sql(caller_wave: int | None, *, alias: str = "") -> tuple[str, list[Any]]:
        if caller_wave is None or int(caller_wave) < 2:
            return "", []
        prefix = f"{alias}." if alias else ""
        placeholders = ",".join("?" for _ in WAVE_ISOLATED_FACT_KINDS)
        return (
            f" AND NOT ({prefix}fact_kind IN ({placeholders}) AND MAX(COALESCE({prefix}wave, 1), COALESCE({prefix}wave_epoch, 1)) < ?)",
            [*WAVE_ISOLATED_FACT_KINDS, int(caller_wave)],
        )

    def _resolve_projection(
        self,
        cap: ProjectionContext | None = None,
        *,
        role: str | None = None,
        wave_epoch: int | None = None,
        run_id: str | None = None,
        caller_wave: int | None = None,
    ) -> tuple[str | None, int]:
        eff_role = str(role if role is not None else (cap.role if cap is not None else "") or "").strip() or None
        raw_epoch = wave_epoch if wave_epoch is not None else (caller_wave if caller_wave is not None else (cap.wave_epoch if cap is not None else None))
        if run_id and (eff_role is None or raw_epoch is None):
            row = self.get_run(str(run_id))
            if row is not None:
                if eff_role is None:
                    eff_role = str(row["role"] or "").strip() or None
                if raw_epoch is None:
                    keys = row.keys()
                    w = int(row["wave"] or 1) if "wave" in keys else 1
                    we = int(row["wave_epoch"] or 1) if "wave_epoch" in keys else 1
                    raw_epoch = max(1, w, we)
        eff_epoch = max(1, int(raw_epoch or 1))
        return eff_role, eff_epoch

    def _fact_projection_sql(
        self,
        alias: str = "",
        *,
        cap: ProjectionContext | None = None,
        role: str | None = None,
        wave_epoch: int | None = None,
        run_id: str | None = None,
        caller_wave: int | None = None,
    ) -> tuple[str, list[Any]]:
        eff_role, eff_epoch = self._resolve_projection(
            cap, role=role, wave_epoch=wave_epoch, run_id=run_id, caller_wave=caller_wave
        )
        prefix = f"{alias}." if alias else ""
        if eff_role in POLICY_ONLY_FACT_ROLES:
            return f" AND {prefix}fact_kind = 'policy'", []
        if eff_epoch >= 2:
            return self._wave_fact_filter_sql(eff_epoch, alias=alias)
        return "", []

    def compact_brief(
        self,
        target_id: str,
        *,
        max_lines: int = 55,
        run_id: str | None = None,
        caller_wave: int | None = None,
        transcript_path: str = "",
        cap: ProjectionContext | None = None,
        role: str | None = None,
        wave_epoch: int | None = None,
    ) -> str:
        """<= 55-line durable SQLite state snapshot for Droid `PreCompact` hook (`hb compact-brief`)."""
        eff_role, eff_epoch = self._resolve_projection(
            cap, role=role, wave_epoch=wave_epoch, run_id=run_id, caller_wave=caller_wave
        )
        t = self.get_target(target_id)
        if t is None:
            return f"TARGET: {target_id} (not found)"
        p = self.get_program(str(t["program_id"]))
        lines = [
            f"=== HACKBOT COMPACT BRIEF ({target_id}, surface={t['surface_type']}, status={t['status']}) ===",
        ]
        if p:
            lines.append(f"PROGRAM: {p['handle']} ({p['platform']}) anti_ai={p['anti_ai_status']} max_rps={p['max_rps']}")
        active_runs = self.list_runs(target_id=target_id, status="running")
        if active_runs:
            earliest_iso: str | None = None
            earliest_ts: float | None = None
            for r in active_runs:
                raw_ts = str(r["started_at"] or "")
                try:
                    ts_val = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
                except ValueError:
                    continue
                if earliest_ts is None or ts_val < earliest_ts:
                    earliest_ts = ts_val
                    earliest_iso = raw_ts
            if earliest_iso:
                from hackbot.core.util import compute_run_budget

                lockout_s = (
                    self.total_locked_seconds(target_id, earliest_ts, time.time())
                    if earliest_ts is not None
                    else 0.0
                )
                b = compute_run_budget(self.config, earliest_iso, excluded_seconds=lockout_s)
                if b is not None:
                    lines.append(
                        f"BUDGET: elapsed={b['elapsed_m']:.1f}m / {b['budget_m']:.1f}m (remaining={b['remaining_m']:.1f}m)"
                    )
        sess = self.list_sessions(target_id)
        if sess:
            named = [r for r in sess if not str(r["actor_profile"]).startswith("auth_")]
            inferred_n = len(sess) - len(named)
            parts_s = [
                f"{r['actor_profile']}({r['status']},upd={str(r['updated_at'])[:19]})"
                for r in named
            ]
            if inferred_n:
                parts_s.append(f"+{inferred_n} inferred auth_*")
            if parts_s:
                lines.append("SESSIONS: " + ", ".join(parts_s))
        objs = self.list_actor_objects(target_id)
        if objs:
            lines.append(
                "OBJECTS: "
                + ", ".join(
                    f"{o['actor']}.{o['entity_type']}.{o['field_name']}={o['value']}"
                    + (f"[canary={o['canary_token']}]" if o["canary_token"] else "")
                    for o in objs[:8]
                )
            )
        cands = self.list_candidates(target_id)
        if cands:
            lines.append("CANDIDATES: " + "; ".join(f"#{c['cand_id']}[{c['status']}] {str(c['title'])[:48]}" for c in cands[:10]))
        else:
            lines.append("CANDIDATES: none filed yet (file proved bugs immediately via hb candidate add + hb verdict)")
        wfs = self.list_workflow_graphs(target_id)
        if wfs:
            lines.append("WORKFLOWS: " + ", ".join(f"{w['graph_id']}({w['name']})" for w in wfs[:5]))
        probes = self.list_oob_probes(target_id)
        if probes:
            hits = self.list_oob_hits(target_id=target_id)
            lines.append(f"OOB: {len(probes)} probes, {len(hits)} hits")
        ok_eps = self._all(
            "SELECT method, path_shape, COUNT(*) AS c FROM observations "
            "WHERE target_id=? AND status BETWEEN 200 AND 299 "
            "GROUP BY method, path_shape ORDER BY c ASC, MAX(ts) DESC LIMIT 8",
            (target_id,),
        )
        if ok_eps:
            lines.append("OBSERVED_2XX: " + ", ".join(f"{r['method']} {r['path_shape']}({r['c']}x)" for r in ok_eps))
        sig_rows = self._all(
            "SELECT flow_id, path_shape, entities_json FROM observations "
            "WHERE target_id=? AND entities_json LIKE '%\"signals\"%' ORDER BY ts DESC LIMIT 30",
            (target_id,),
        )
        if sig_rows:
            sig_items: list[str] = []
            seen_sigs: set[str] = set()
            for sr in sig_rows:
                ent = safe_json_loads(sr["entities_json"], {})
                for sg in (ent.get("signals") or []) if isinstance(ent, dict) else []:
                    sgs = str(sg)
                    if sgs and not sgs.startswith("SAME_BODY_AS_OWNER:") and sgs not in seen_sigs:
                        seen_sigs.add(sgs)
                        sig_items.append(f"{sgs}@{sr['path_shape']}({sr['flow_id']})")
                        if len(sig_items) >= 6:
                            break
                if len(sig_items) >= 6:
                    break
            if sig_items:
                lines.append("HIGH_SIGNALS: " + "; ".join(sig_items))
        delta_rows = self._all(
            "SELECT flow_id, path_shape, entities_json FROM observations "
            "WHERE target_id=? AND entities_json LIKE '%\"delta\"%' ORDER BY ts DESC LIMIT 12",
            (target_id,),
        )
        if delta_rows:
            d_items: list[str] = []
            seen_d: set[str] = set()
            for dr in delta_rows:
                ent = safe_json_loads(dr["entities_json"], {})
                delta = ent.get("delta") if isinstance(ent, dict) else None
                if not isinstance(delta, dict):
                    continue
                preview = "; ".join(
                    [*(delta.get("new_links") or [])[:2], *(delta.get("new_lines") or [])[:2]]
                )[:120]
                key = f"{dr['path_shape']}:{preview}"
                if preview and key not in seen_d:
                    seen_d.add(key)
                    d_items.append(f"{dr['path_shape']}({dr['flow_id']}): {preview}")
                    if len(d_items) >= 4:
                        break
            if d_items:
                lines.append("RESPONSE_DELTAS: " + " | ".join(d_items))
        rep_err = self._all(
            "SELECT method, path_shape, status, COUNT(*) AS c FROM observations "
            "WHERE target_id=? AND status IN (401, 403, 405, 422) "
            "GROUP BY method, path_shape, status, body_hash HAVING c >= 15 ORDER BY c DESC LIMIT 5",
            (target_id,),
        )
        if rep_err:
            lines.append(
                "REPEATED_4XX (avoid re-bruting): "
                + ", ".join(f"{r['method']} {r['path_shape']}->{r['status']}({r['c']}x)" for r in rep_err)
            )
        shared_dir = Path(str(t["shared_folder"])) if t["shared_folder"] else None
        fact_proj_sql, fact_proj_args = self._fact_projection_sql(
            "f", cap=cap, role=eff_role, wave_epoch=eff_epoch
        )
        facts = self._all(
            f"""
            SELECT f.fact_kind, f.summary, f.proof_flow_id,
                   o.status AS obs_status, o.method AS obs_method,
                   o.path_shape AS obs_path_shape, o.actor_profile AS obs_actor
            FROM facts f
            LEFT JOIN observations o ON o.flow_id = f.proof_flow_id
            WHERE f.program_id=? AND (f.target_id IS NULL OR f.target_id=?) AND f.superseded_by IS NULL{fact_proj_sql}
            ORDER BY CASE f.fact_kind WHEN 'steering' THEN 0 WHEN 'ruled_out' THEN 1 WHEN 'gate' THEN 2 WHEN 'primitive' THEN 3
                                      WHEN 'policy' THEN 4 WHEN 'waf' THEN 5 ELSE 6 END,
                     f.created_at DESC
            LIMIT 18
            """,
            [t["program_id"], target_id, *fact_proj_args],
        )
        ruled_out_tags: set[str] = set()
        ruled_out_flows: set[str] = set()
        for f in facts:
            if str(f["fact_kind"]) != "ruled_out":
                continue
            summary = str(f["summary"] or "")
            ruled_out_tags.update(t for t in _COMPOUND_TAG_RE.findall(summary) if t != "FLOW_ID")
            ruled_out_flows.update(fid for fid in _FLOW_ID_RE.findall(summary) if fid != "flow_id")
        # Preserve recent operator steering messages from scoped or active hunter session transcript(s) across compaction.
        steer_msgs: list[str] = []
        sess_root = getattr(self.config, "droid_sessions_dir", None)
        if run_id:
            scoped_run = self.get_run(run_id)
            steer_runs = [scoped_run] if (scoped_run is not None and str(scoped_run["target_id"]) == target_id) else []
        else:
            steer_runs = sorted(
                (ar for ar in active_runs if str(ar["role"]) in _HUNTER_STEER_ROLES),
                key=lambda r: str(r["started_at"] or ""),
            )
        if steer_runs and sess_root is not None and Path(sess_root).is_dir():
            seen_steers: set[str] = set()
            for ar in steer_runs:
                if str(ar["role"] or "") == "final_gate":
                    continue
                sid = str(ar["session_id"] or "").strip()
                if not sid or not is_valid_session_id(sid):
                    continue
                hook_tp = Path(transcript_path) if transcript_path else None
                if (
                    hook_tp is not None
                    and hook_tp.name == f"{sid}.jsonl"
                    and hook_tp.is_file()
                    and not hook_tp.is_symlink()
                ):
                    jpath: Path | None = hook_tp
                else:
                    slug_dir = droid_session_slug_dir(self.config, target_id, str(ar["role"]))
                    jpath = find_droid_session_file(Path(sess_root), f"{sid}.jsonl", expected_slug_dir=slug_dir)
                if jpath is None:
                    continue
                try:
                    raw_lines = jpath.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                skipped_initial = False
                for raw_ln in raw_lines:
                    obj = safe_json_loads(raw_ln, None)
                    if not isinstance(obj, dict):
                        continue
                    msg = obj.get("message")
                    if not isinstance(msg, dict) or msg.get("role") != "user":
                        continue
                    content = msg.get("content")
                    if isinstance(content, list):
                        if any(isinstance(c, dict) and c.get("type") == "tool_result" for c in content):
                            continue
                        text = " ".join(
                            str(c.get("text") or "").strip()
                            for c in content
                            if isinstance(c, dict) and c.get("type") == "text"
                        ).strip()
                    elif isinstance(content, str):
                        text = content.strip()
                    else:
                        continue
                    if not text or text.startswith("<system-reminder>"):
                        continue
                    if not skipped_initial:
                        skipped_initial = True
                        continue
                    if text.startswith(_AUTOMATED_TRANSCRIPT_PREFIXES):
                        continue
                    compact_t = " ".join(text.split())[:180]
                    if compact_t and compact_t not in seen_steers:
                        seen_steers.add(compact_t)
                        steer_msgs.append(compact_t)
        for sm in steer_msgs[-3:]:
            if len(lines) < max_lines - 1:
                lines.append("OPERATOR_STEER: " + sm)
        if shared_dir is not None and eff_role not in POLICY_ONLY_FACT_ROLES:
            prim_file = shared_dir / "primitives.md"
            if prim_file.is_file():
                _invalid_markers = ("INVALIDATED", "SUPERSEDED", "DECOY", "RETRACTED", "FALSE_POSITIVE")
                for raw in prim_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = raw.strip()
                    if not ln or ln.startswith("#") or "VERIFIED(" not in ln:
                        continue
                    up = ln.upper()
                    if "~~" in ln or any(mk in up for mk in _invalid_markers):
                        continue
                    # Drop primitives whose compound tag or VERIFIED(flow_id) was later ruled_out in SQLite.
                    line_tags = {tag for tag in _COMPOUND_TAG_RE.findall(ln) if tag != "FLOW_ID"}
                    line_flows = {
                        fid
                        for verified_arg in _VERIFIED_FLOW_RE.findall(ln)
                        for fid in _FLOW_ID_RE.findall(verified_arg)
                    }
                    if (line_tags & ruled_out_tags) or (line_flows & ruled_out_flows):
                        continue
                    if len(lines) < max_lines - 1:
                        lines.append("PRIMITIVE: " + ln.lstrip("-* ").strip()[:140])
        for f in facts:
            if len(lines) >= max_lines - 1:
                break
            lines.append(self._format_fact_brief_line(f, summary_limit=140))
        return "\n".join(lines[:max_lines])

    # ------------------------------------------------- sessions & actor_objects
    def _program_id_for_target(self, target_id: str) -> str | None:
        row = self._one("SELECT program_id FROM targets WHERE target_id=?", (target_id,))
        return str(row["program_id"]) if row is not None else None

    def upsert_session(self, s: SessionRecord) -> None:
        data = asdict(s)
        data["actor_profile"] = validate_actor_profile(str(data["actor_profile"]))
        pid = str(data.get("program_id") or "").strip() or self._program_id_for_target(str(data["target_id"]))
        if not pid:
            raise KeyError(f"target {data['target_id']} not found")
        data["program_id"] = pid
        self.conn.execute(
            """
            INSERT INTO sessions(
                session_id, program_id, target_id, actor_profile, cookies_json, headers_json, jwt_raw, expires_at, status, updated_at
            ) VALUES (
                :session_id, :program_id, :target_id, :actor_profile, :cookies_json, :headers_json, :jwt_raw, :expires_at, :status, :updated_at
            )
            ON CONFLICT(program_id, actor_profile) DO UPDATE SET
                target_id=excluded.target_id,
                cookies_json=excluded.cookies_json,
                headers_json=excluded.headers_json,
                jwt_raw=excluded.jwt_raw,
                expires_at=excluded.expires_at,
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            data,
        )
        self.conn.commit()
        if str(data.get("status") or "").strip().lower() == "valid":
            self.close_lockouts(
                str(data["target_id"]),
                kind="session_expired",
                scope_key=str(data["actor_profile"]),
                cleared_by="session_refresh",
            )

    def save_session(
        self,
        target_id: str,
        actor_profile: str,
        *,
        cookies: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        jwt_raw: str | None = None,
        expires_at: str | None = None,
        status: str = "valid",
        merge: bool = False,
    ) -> None:
        norm_actor = validate_actor_profile(actor_profile)
        pid = self._program_id_for_target(target_id)
        if not pid:
            raise KeyError(f"target {target_id} not found")
        merged_cookies: dict[str, Any] = dict(cookies or {})
        merged_headers: dict[str, Any] = dict(headers or {})
        merged_jwt: str | None = jwt_raw
        merged_expires_at: str | None = expires_at
        if merge:
            existing = self.get_session(target_id, norm_actor)
            if existing is not None:
                prev_cookies = safe_json_loads(existing["cookies_json"], {})
                if isinstance(prev_cookies, dict):
                    merged_cookies = {**prev_cookies, **merged_cookies}
                prev_headers = safe_json_loads(existing["headers_json"], {})
                if isinstance(prev_headers, dict):
                    # Case-insensitive header merge so updating "authorization" replaces "Authorization".
                    combined: dict[str, Any] = dict(prev_headers)
                    low_map = {str(k).lower(): str(k) for k in combined}
                    auth_replaced = False
                    for hk, hv in merged_headers.items():
                        low = str(hk).lower()
                        if low == "authorization":
                            auth_replaced = True
                        if low in low_map and low_map[low] != hk:
                            combined.pop(low_map[low], None)
                        combined[hk] = hv
                        low_map[low] = hk
                    merged_headers = combined
                else:
                    auth_replaced = any(str(k).lower() == "authorization" for k in merged_headers)
                if merged_jwt is None and not auth_replaced:
                    prev_jwt = existing["jwt_raw"]
                    merged_jwt = str(prev_jwt) if prev_jwt else None
                if merged_expires_at is None and not auth_replaced and jwt_raw is None:
                    prev_exp = existing["expires_at"]
                    merged_expires_at = str(prev_exp) if prev_exp else None
        self.upsert_session(
            SessionRecord(
                session_id=new_ulid("sess_"),
                program_id=pid,
                target_id=target_id,
                actor_profile=norm_actor,
                cookies_json=safe_json_dumps(merged_cookies),
                headers_json=safe_json_dumps(merged_headers),
                jwt_raw=merged_jwt,
                expires_at=merged_expires_at,
                status=status,
                updated_at=utc_now_iso(),
            )
        )

    def delete_session(self, target_id: str, actor_profile: str) -> bool:
        pid = self._program_id_for_target(target_id)
        if not pid:
            return False
        norm = (actor_profile or "").strip().lower()
        cur = self.conn.execute(
            "DELETE FROM sessions WHERE program_id=? AND lower(actor_profile)=?",
            (pid, norm),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def get_session(self, target_id: str, actor_profile: str) -> sqlite3.Row | None:
        pid = self._program_id_for_target(target_id)
        if not pid:
            return None
        norm = (actor_profile or "").strip().lower()
        return self._one("SELECT * FROM sessions WHERE program_id=? AND lower(actor_profile)=?", (pid, norm))

    def list_sessions(self, target_id: str | None = None) -> list[sqlite3.Row]:
        if target_id:
            pid = self._program_id_for_target(target_id)
            if not pid:
                return []
            return self._all("SELECT * FROM sessions WHERE program_id=? ORDER BY actor_profile", (pid,))
        return self._all("SELECT * FROM sessions ORDER BY program_id, actor_profile")

    def set_session_status(self, target_id: str, actor_profile: str, status: str) -> None:
        pid = self._program_id_for_target(target_id)
        if not pid:
            return
        norm = (actor_profile or "").strip().lower()
        self.conn.execute(
            "UPDATE sessions SET status=?, updated_at=? WHERE program_id=? AND lower(actor_profile)=?",
            (status, utc_now_iso(), pid, norm),
        )
        self.conn.commit()
        if str(status or "").strip().lower() == "valid":
            self.close_lockouts(
                target_id,
                kind="session_expired",
                scope_key=norm,
                cleared_by="session_refresh",
            )

    def count_target_sessions(self, target_id: str) -> int:
        pid = self._program_id_for_target(target_id)
        if not pid:
            return 0
        row = self._one("SELECT COUNT(*) AS cnt FROM sessions WHERE program_id=?", (pid,))
        return int(row["cnt"]) if row else 0

    def active_session_secrets(self, target_id: str | None = None) -> list[str]:
        """Extract non-empty live credential strings (>= 12 chars, non-trivial) from stored sessions for redaction."""
        from hackbot.core.redact import is_extractable_session_secret, is_sensitive_key

        secrets: set[str] = set()

        def _add(val: Any) -> None:
            s = str(val or "").strip()
            if is_extractable_session_secret(s):
                secrets.add(s)

        for row in self.list_sessions(target_id):
            _add(row["jwt_raw"])
            cookies = safe_json_loads(row["cookies_json"], {})
            if isinstance(cookies, dict):
                for v in cookies.values():
                    _add(v)
            headers = safe_json_loads(row["headers_json"], {})
            if isinstance(headers, dict):
                for k, v in headers.items():
                    sv = str(v or "").strip()
                    if not sv:
                        continue
                    kl = str(k).lower()
                    if kl in ("authorization", "proxy-authorization"):
                        parts = sv.split(None, 1)
                        if len(parts) == 2:
                            _add(parts[1])
                        _add(sv)
                    elif kl in ("cookie", "set-cookie"):
                        for seg in sv.split(";"):
                            _n, eq, val = seg.strip().partition("=")
                            if eq:
                                _add(val)
                    elif is_sensitive_key(str(k)):
                        _add(sv)
        return sorted(secrets, key=len, reverse=True)

    # ------------------------------------------------- actor leases
    def get_actor_lease(self, target_id: str, actor_profile: str) -> sqlite3.Row | None:
        norm = validate_actor_profile(actor_profile)
        return self._one(
            "SELECT * FROM actor_leases WHERE target_id=? AND lower(actor_profile)=?",
            (target_id, norm),
        )

    def acquire_actor_lease(
        self,
        target_id: str,
        actor_profile: str,
        owner_run_id: str,
        *,
        ttl_seconds: int = 3600,
    ) -> dict[str, Any]:
        """Acquire or renew a per-run exclusive lease on `(target_id, actor_profile)`.

        Succeeds if unleased, expired, owned by *owner_run_id*, or previously held by an inactive run.
        Refuses with `ok=False` if another active run holds an unexpired lease.
        """
        norm = validate_actor_profile(actor_profile)
        now = utc_now_iso()
        now_dt = parse_iso_ts(now)
        expires_at = utc_now_iso(max(1, int(ttl_seconds)))
        with self.conn:
            cur = self._one(
                "SELECT * FROM actor_leases WHERE target_id=? AND lower(actor_profile)=?",
                (target_id, norm),
            )
            if cur is not None:
                cur_owner = str(cur["owner_run_id"])
                cur_exp = str(cur["expires_at"])
                cur_token = int(cur["fencing_token"] or 1)
                if cur_owner == owner_run_id:
                    new_token = cur_token + 1
                    self.conn.execute(
                        "UPDATE actor_leases SET fencing_token=?, expires_at=? WHERE target_id=? AND lower(actor_profile)=?",
                        (new_token, expires_at, target_id, norm),
                    )
                    return {
                        "ok": True,
                        "target_id": target_id,
                        "actor_profile": norm,
                        "owner_run_id": owner_run_id,
                        "fencing_token": new_token,
                        "expires_at": expires_at,
                    }
                owner_row = self.get_run(cur_owner)
                owner_active = owner_row is not None and str(owner_row["status"]) in ("queued", "running")
                try:
                    expired = parse_iso_ts(cur_exp) <= now_dt
                except ValueError:
                    expired = True
                if owner_active and not expired:
                    return {
                        "ok": False,
                        "error": f"actor_lease_denied: actor {norm!r} is leased by {cur_owner} until {cur_exp}",
                        "owner_run_id": cur_owner,
                        "fencing_token": cur_token,
                        "expires_at": cur_exp,
                    }
                new_token = cur_token + 1
                self.conn.execute(
                    "UPDATE actor_leases SET owner_run_id=?, fencing_token=?, expires_at=? WHERE target_id=? AND lower(actor_profile)=?",
                    (owner_run_id, new_token, expires_at, target_id, norm),
                )
                return {
                    "ok": True,
                    "target_id": target_id,
                    "actor_profile": norm,
                    "owner_run_id": owner_run_id,
                    "fencing_token": new_token,
                    "expires_at": expires_at,
                }
            self.conn.execute(
                "INSERT INTO actor_leases(target_id, actor_profile, owner_run_id, fencing_token, expires_at) VALUES (?,?,?,?,?)",
                (target_id, norm, owner_run_id, 1, expires_at),
            )
            return {
                "ok": True,
                "target_id": target_id,
                "actor_profile": norm,
                "owner_run_id": owner_run_id,
                "fencing_token": 1,
                "expires_at": expires_at,
            }

    def release_actor_lease(self, target_id: str, actor_profile: str, owner_run_id: str) -> bool:
        norm = validate_actor_profile(actor_profile)
        cur = self.conn.execute(
            "DELETE FROM actor_leases WHERE target_id=? AND lower(actor_profile)=? AND owner_run_id=?",
            (target_id, norm, owner_run_id),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def release_run_leases(self, owner_run_id: str) -> int:
        cur = self.conn.execute("DELETE FROM actor_leases WHERE owner_run_id=?", (owner_run_id,))
        self.conn.commit()
        return int(cur.rowcount or 0)

    # ------------------------------------------------- oracle replays
    def insert_oracle_replay(
        self,
        *,
        replay_id: str,
        target_id: str,
        run_id: str | None,
        cand_id: int | None,
        fact_id: str | None,
        parent_flow_id: str,
        replay_flow_id: str,
        spec_json: str,
        parent_status: int,
        replay_status: int,
        body_diff_json: str,
        refuted: bool = False,
        created_at: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO oracle_replays(
                replay_id, target_id, run_id, cand_id, fact_id, parent_flow_id, replay_flow_id,
                spec_json, parent_status, replay_status, body_diff_json, refuted, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                replay_id,
                target_id,
                run_id,
                cand_id,
                fact_id,
                parent_flow_id,
                replay_flow_id,
                spec_json,
                int(parent_status),
                int(replay_status),
                body_diff_json,
                1 if refuted else 0,
                created_at or utc_now_iso(),
            ),
        )
        self.conn.commit()

    def count_oracle_replays(
        self,
        target_id: str,
        *,
        cand_id: int | None = None,
        fact_id: str | None = None,
        run_id: str | None = None,
    ) -> int:
        sql = "SELECT COUNT(*) AS cnt FROM oracle_replays WHERE target_id=?"
        args: list[Any] = [target_id]
        if cand_id is not None:
            sql += " AND cand_id=?"
            args.append(int(cand_id))
        elif fact_id is not None:
            sql += " AND fact_id=?"
            args.append(fact_id)
        elif run_id is not None:
            sql += " AND run_id=?"
            args.append(run_id)
        row = self._one(sql, args)
        return int(row["cnt"]) if row else 0

    def list_oracle_replays(
        self,
        target_id: str,
        *,
        cand_id: int | None = None,
        fact_id: str | None = None,
        run_id: str | None = None,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM oracle_replays WHERE target_id=?"
        args: list[Any] = [target_id]
        if cand_id is not None:
            sql += " AND cand_id=?"
            args.append(int(cand_id))
        if fact_id is not None:
            sql += " AND fact_id=?"
            args.append(fact_id)
        if run_id is not None:
            sql += " AND run_id=?"
            args.append(run_id)
        return self._all(sql + " ORDER BY created_at ASC", args)

    def insert_observation(self, obs: Observation) -> None:
        fts_indexed = 0
        fts_fields: tuple[str, str, str, str] | None = None
        if not obs.flow_file_ref:
            fts_indexed = 1
        else:
            raw_flow = load_raw_flow(obs.flow_file_ref)
            if raw_flow:
                fts_fields = extract_fts_fields(raw_flow, content_type=obs.content_type)
                fts_indexed = 1
        params = {**asdict(obs), "method": str(obs.method or "").upper(), "fts_indexed": fts_indexed}
        self.conn.execute(
            """
            INSERT INTO observations(
                flow_id, ts, target_id, actor_profile, host, method, path_shape,
                status, content_type, body_hash, body_len, flow_file_ref,
                entities_json, scope_status, unreliable, run_id, fts_indexed
            ) VALUES (
                :flow_id, :ts, :target_id, :actor_profile, :host, :method, :path_shape,
                :status, :content_type, :body_hash, :body_len, :flow_file_ref,
                :entities_json, :scope_status, :unreliable, :run_id, :fts_indexed
            )
            """,
            params,
        )
        if fts_fields is not None:
            self.conn.execute(
                """
                INSERT INTO observations_fts(flow_id, target_id, req_headers, resp_headers, req_body, resp_body)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (obs.flow_id, obs.target_id, *fts_fields),
            )
        self.conn.commit()

    def backfill_observations_fts(self, target_id: str | None = None) -> int:
        """Lazily index any unindexed observations into `observations_fts` from their `flows/*.json.gz` files."""
        if target_id is not None:
            pending = self._all(
                "SELECT flow_id, target_id, content_type, flow_file_ref FROM observations WHERE target_id=? AND fts_indexed=0",
                (target_id,),
            )
        else:
            pending = self._all(
                "SELECT flow_id, target_id, content_type, flow_file_ref FROM observations WHERE fts_indexed=0"
            )
        if not pending:
            return 0
        indexed = 0
        for row in pending:
            fid = str(row["flow_id"])
            tid = str(row["target_id"])
            ref = str(row["flow_file_ref"] or "")
            raw_flow = load_raw_flow(ref) if ref else {}
            if raw_flow:
                req_h, resp_h, req_b, resp_b = extract_fts_fields(raw_flow, content_type=row["content_type"])
                self.conn.execute("DELETE FROM observations_fts WHERE flow_id=?", (fid,))
                self.conn.execute(
                    """
                    INSERT INTO observations_fts(flow_id, target_id, req_headers, resp_headers, req_body, resp_body)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (fid, tid, req_h, resp_h, req_b, resp_b),
                )
            self.conn.execute("UPDATE observations SET fts_indexed=1 WHERE flow_id=?", (fid,))
            indexed += 1
        self.conn.commit()
        return indexed

    def search_observations_fts(
        self,
        target_id: str,
        *,
        header_query: str | None = None,
        body_query: str | None = None,
    ) -> set[str] | None:
        """Return candidate `flow_id`s from `observations_fts` matching trigram terms, or None if full scan is needed."""
        self.backfill_observations_fts(target_id)
        clauses: list[str] = []
        if header_query:
            for term in extract_fts_trigram_terms(header_query):
                esc = term.replace('"', '""')
                clauses.append(f'{{req_headers resp_headers}} : "{esc}"')
        if body_query:
            for term in extract_fts_trigram_terms(body_query):
                esc = term.replace('"', '""')
                clauses.append(f'{{req_body resp_body}} : "{esc}"')
        if not clauses:
            return None
        match_expr = " AND ".join(clauses)
        try:
            rows = self._all(
                "SELECT flow_id FROM observations_fts WHERE target_id=? AND observations_fts MATCH ?",
                (target_id, match_expr),
            )
            return {str(r["flow_id"]) for r in rows}
        except sqlite3.OperationalError:
            return None

    def get_observation_fts(self, flow_id: str) -> sqlite3.Row | None:
        return self._one(
            "SELECT req_headers, resp_headers, req_body, resp_body FROM observations_fts WHERE flow_id=?",
            (flow_id,),
        )

    def iter_observations_by_ids(self, target_id: str, flow_ids: set[str]):
        """Yield observations for *target_id* whose `flow_id` is in *flow_ids*, ordered newest-first."""
        if not flow_ids:
            return
        ids_list = list(flow_ids)
        rows: list[sqlite3.Row] = []
        for i in range(0, len(ids_list), 500):
            chunk = ids_list[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(
                self._all(
                    f"SELECT * FROM observations WHERE target_id=? AND flow_id IN ({placeholders})",
                    (target_id, *chunk),
                )
            )
        rows.sort(key=lambda r: str(r["ts"] or ""), reverse=True)
        yield from rows

    def get_observation(self, flow_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM observations WHERE flow_id=?", (flow_id,))

    def list_observations(self, target_id: str, *, limit: int = 100) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM observations WHERE target_id=? ORDER BY ts DESC LIMIT ?", (target_id, limit))

    def iter_observations(self, target_id: str):
        """Stream all observations for *target_id* newest-first (no 500-row truncation for `--filter`)."""
        cur = self.conn.execute("SELECT * FROM observations WHERE target_id=? ORDER BY ts DESC", (target_id,))
        while True:
            batch = cur.fetchmany(256)
            if not batch:
                break
            yield from batch

    def count_observations(self, target_id: str) -> int:
        row = self._one("SELECT COUNT(*) AS cnt FROM observations WHERE target_id=?", (target_id,))
        return int(row["cnt"]) if row else 0

    def page_observation_summaries(self, target_id: str, *, offset: int = 0, limit: int = 25) -> list[sqlite3.Row]:
        return self._all(
            "SELECT flow_id, actor_profile, method, host, path_shape, status, body_len "
            "FROM observations WHERE target_id=? ORDER BY ts DESC, flow_id DESC LIMIT ? OFFSET ?",
            (target_id, int(limit), int(offset)),
        )

    def _filter_projected_rows(
        self,
        sql: str,
        args: tuple[Any, ...],
        formatter: Callable[[sqlite3.Row], str],
        matcher: Callable[[str], bool],
        *,
        offset: int = 0,
        limit: int = 25,
        count_only: bool = False,
    ) -> tuple[int, list[str]]:
        total = 0
        page: list[str] = []
        end = offset + limit
        if hasattr(self.conn, "_lock") and hasattr(self.conn, "_raw"):
            with self.conn._lock:
                cur = self.conn._raw.execute(sql, args)
                while True:
                    batch = cur.fetchmany(256)
                    if not batch:
                        break
                    for row in batch:
                        text = formatter(row)
                        if matcher(text):
                            if not count_only and offset <= total < end:
                                page.append(text)
                            total += 1
        else:
            cur = self.conn.execute(sql, args)
            while True:
                batch = cur.fetchmany(256)
                if not batch:
                    break
                for row in batch:
                    text = formatter(row)
                    if matcher(text):
                        if not count_only and offset <= total < end:
                            page.append(text)
                        total += 1
        return total, page

    def filter_observation_summaries(
        self,
        target_id: str,
        formatter: Callable[[sqlite3.Row], str],
        matcher: Callable[[str], bool],
        *,
        offset: int = 0,
        limit: int = 25,
        count_only: bool = False,
    ) -> tuple[int, list[str]]:
        return self._filter_projected_rows(
            "SELECT flow_id, actor_profile, method, host, path_shape, status, body_len "
            "FROM observations WHERE target_id=? ORDER BY ts DESC, flow_id DESC",
            (target_id,),
            formatter,
            matcher,
            offset=offset,
            limit=limit,
            count_only=count_only,
        )

    def insert_actor_object(self, obj: ActorObject) -> None:
        data = asdict(obj)
        pid = str(data.get("program_id") or "").strip() or self._program_id_for_target(str(data["target_id"]))
        if not pid:
            raise KeyError(f"target {data['target_id']} not found")
        data["program_id"] = pid
        self.conn.execute(
            """
            INSERT INTO actor_objects(
                obj_id, program_id, target_id, actor, entity_type, field_name, value,
                parent_org_id, read_verify_flow_id, canary_token, created_at
            ) VALUES (
                :obj_id, :program_id, :target_id, :actor, :entity_type, :field_name, :value,
                :parent_org_id, :read_verify_flow_id, :canary_token, :created_at
            )
            """,
            data,
        )
        self.conn.commit()

    def list_actor_objects(self, target_id: str, *, actor: str | None = None) -> list[sqlite3.Row]:
        pid = self._program_id_for_target(target_id)
        if not pid:
            return []
        if actor is not None:
            return self._all(
                "SELECT * FROM actor_objects WHERE program_id=? AND actor=? ORDER BY created_at ASC", (pid, actor)
            )
        return self._all("SELECT * FROM actor_objects WHERE program_id=? ORDER BY created_at ASC", (pid,))

    def count_actor_objects(self, target_id: str, *, program_id: str | None = None) -> int:
        pid = program_id or self._program_id_for_target(target_id)
        if not pid:
            return 0
        row = self._one("SELECT COUNT(*) AS cnt FROM actor_objects WHERE program_id=?", (pid,))
        return int(row["cnt"]) if row else 0

    def page_actor_object_summaries(
        self, target_id: str, *, offset: int = 0, limit: int = 25, program_id: str | None = None
    ) -> list[sqlite3.Row]:
        pid = program_id or self._program_id_for_target(target_id)
        if not pid:
            return []
        return self._all(
            "SELECT actor, entity_type, field_name, value "
            "FROM actor_objects WHERE program_id=? ORDER BY created_at ASC, rowid ASC LIMIT ? OFFSET ?",
            (pid, int(limit), int(offset)),
        )

    def filter_actor_object_summaries(
        self,
        target_id: str,
        formatter: Callable[[sqlite3.Row], str],
        matcher: Callable[[str], bool],
        *,
        offset: int = 0,
        limit: int = 25,
        count_only: bool = False,
        program_id: str | None = None,
    ) -> tuple[int, list[str]]:
        pid = program_id or self._program_id_for_target(target_id)
        if not pid:
            return 0, []
        return self._filter_projected_rows(
            "SELECT actor, entity_type, field_name, value "
            "FROM actor_objects WHERE program_id=? ORDER BY created_at ASC, rowid ASC",
            (pid,),
            formatter,
            matcher,
            offset=offset,
            limit=limit,
            count_only=count_only,
        )

    # ------------------------------------------------------------ facts & brief
    def insert_fact(self, fact: Fact) -> None:
        self.conn.execute(
            """
            INSERT INTO facts(
                fact_id, program_id, target_id, commit_sha, fact_kind, summary,
                proof_flow_id, superseded_by, created_at, run_id, wave, wave_epoch
            ) VALUES (
                :fact_id, :program_id, :target_id, :commit_sha, :fact_kind, :summary,
                :proof_flow_id, :superseded_by, :created_at, :run_id, :wave, :wave_epoch
            )
            """,
            asdict(fact),
        )
        self.conn.commit()

    def search_facts(
        self,
        query: str,
        *,
        program_id: str | None = None,
        limit: int = 20,
        cap: ProjectionContext | None = None,
        role: str | None = None,
        wave_epoch: int | None = None,
        run_id: str | None = None,
        caller_wave: int | None = None,
    ) -> list[sqlite3.Row]:
        q = (query or "").strip()
        if not q or q == "*":
            proj_sql, proj_args = self._fact_projection_sql(
                cap=cap, role=role, wave_epoch=wave_epoch, run_id=run_id, caller_wave=caller_wave
            )
            sql = "SELECT * FROM facts WHERE superseded_by IS NULL"
            args: list[Any] = []
            if program_id is not None:
                sql += " AND program_id=?"
                args.append(program_id)
            sql += proj_sql
            args.extend(proj_args)
            sql += " ORDER BY created_at DESC LIMIT ?"
            args.append(limit)
            return self._all(sql, args)

        tokens: list[str] = []
        for tok in q.split():
            if tok in ("AND", "OR", "NOT") or (tok.startswith('"') and tok.endswith('"')):
                tokens.append(tok)
            elif re.search(r"[^A-Za-z0-9_]", tok):
                escaped = tok.replace('"', '""')
                tokens.append(f'"{escaped}"')
            else:
                tokens.append(tok)
        fts_q = " ".join(tokens)

        proj_sql, proj_args = self._fact_projection_sql(
            "f", cap=cap, role=role, wave_epoch=wave_epoch, run_id=run_id, caller_wave=caller_wave
        )
        sql = """
            SELECT f.* FROM facts_fts fts
            JOIN facts f ON f.fact_id = fts.fact_id
            WHERE facts_fts MATCH ? AND f.superseded_by IS NULL
        """
        args = [fts_q]
        if program_id is not None:
            sql += " AND f.program_id=?"
            args.append(program_id)
        sql += proj_sql
        args.extend(proj_args)
        sql += " ORDER BY bm25(facts_fts), f.created_at DESC LIMIT ?"
        args.append(limit)
        try:
            return self._all(sql, args)
        except sqlite3.OperationalError:
            fallback_args = ['"' + q.replace('"', '""') + '"', *args[1:]]
            return self._all(sql, fallback_args)

    @staticmethod
    def _format_fact_brief_line(row: sqlite3.Row, *, summary_limit: int) -> str:
        kind = str(row["fact_kind"])
        summary = " ".join(str(row["summary"]).split())
        proof_prefix = ""
        proof_flow_id = str(row["proof_flow_id"] or "").strip()
        if kind in CLOSURE_FACT_KINDS and proof_flow_id:
            obs_status = row["obs_status"]
            obs_method = row["obs_method"]
            if obs_status is not None or obs_method is not None:
                st = obs_status if obs_status is not None else "?"
                meth = str(obs_method or "?")
                pshape = str(row["obs_path_shape"] or "?")
                actor = str(row["obs_actor"] or "?")
                proof_prefix = f"[{proof_flow_id} {st} {meth} {pshape} {actor}] "
            else:
                proof_prefix = f"[{proof_flow_id}] "
        return f"{kind.upper()}: {proof_prefix}{summary[:summary_limit]}"

    def compile_target_brief(
        self,
        target_id: str,
        *,
        max_lines: int = 50,
        cap: ProjectionContext | None = None,
        role: str | None = None,
        wave_epoch: int | None = None,
        run_id: str | None = None,
        caller_wave: int | None = None,
    ) -> list[str]:
        """Active facts, the twin summary and the candidate counts, in at most 50 lines."""
        t = self.get_target(target_id)
        if not t:
            return []
        p = self.get_program(t["program_id"])
        lines: list[str] = []
        if p:
            lines.append(
                f"PROGRAM: {p['handle']} (platform={p['platform']}, signal_gated={p['signal_gated']}, "
                f"surface={t['surface_type']}, campaign={t['campaign_mode']})"
            )
        shas = safe_json_loads(t["commit_shas_json"], {})
        if shas:
            lines.append("REPOS: " + ", ".join(f"{repo or '.'}@{str(sha)[:7]}" for repo, sha in sorted(shas.items())))
        proj_sql, proj_args = self._fact_projection_sql(
            "f", cap=cap, role=role, wave_epoch=wave_epoch, run_id=run_id, caller_wave=caller_wave
        )
        rows = self._all(
            f"""
            SELECT f.fact_kind, f.summary, f.proof_flow_id,
                   o.status AS obs_status, o.method AS obs_method,
                   o.path_shape AS obs_path_shape, o.actor_profile AS obs_actor
            FROM facts f
            LEFT JOIN observations o ON o.flow_id = f.proof_flow_id
            WHERE f.program_id=? AND (f.target_id IS NULL OR f.target_id=?) AND f.superseded_by IS NULL{proj_sql}
            ORDER BY CASE f.fact_kind WHEN 'policy' THEN 0 WHEN 'auth' THEN 1 WHEN 'waf' THEN 2
                                      WHEN 'architecture' THEN 3 WHEN 'sibling' THEN 4 ELSE 5 END,
                     f.created_at DESC
            LIMIT 30
            """,
            [t["program_id"], target_id, *proj_args],
        )
        for r in rows:
            if len(lines) >= max_lines - 4:
                break
            summary = " ".join(str(r["summary"]).split())
            # The Operator's own notes (scope, rules) are shown whole; other facts are cut to keep the brief short.
            cut = len(OPERATOR_NOTE) + OPERATOR_NOTE_MAX if summary.startswith(OPERATOR_NOTE) else 180
            lines.append(self._format_fact_brief_line(r, summary_limit=cut))
        if p:
            program_id = str(p["program_id"])
            key = self.twin_key(program_id)
            counts = [f"{k}={len(self.read_twin_sidecar(program_id, k))}" for k in TWIN_KINDS]
            lines.append(f"TWIN ({key}): {', '.join(counts)} (query via hb evidence-index / hb fact)")
        by_status = {r["status"]: r["n"] for r in self._all("SELECT status, COUNT(*) AS n FROM candidates WHERE target_id=? GROUP BY status", (target_id,))}
        if by_status:
            lines.append("CANDIDATES: " + ", ".join(f"{k}={v}" for k, v in sorted(by_status.items())))
        return lines[:max_lines]

    # --------------------------------------------------------------- handoffs
    def create_handoff(
        self,
        *,
        browser: str,
        url: str = "",
        message: str = "",
        target_id: str | None = None,
        actor_profile: str | None = None,
        report_id: str | None = None,
        status: str = "waiting_human",
        handoff_id: str | None = None,
    ) -> dict[str, Any]:
        if browser not in ("browser_a", "browser_b"):
            raise ValueError(f"invalid handoff browser {browser!r}; expected 'browser_a' or 'browser_b'")
        if status not in ("waiting_human", "completed", "cancelled"):
            raise ValueError(f"invalid handoff status {status!r}")
        hid = handoff_id or new_ulid("hoff_")
        now = utc_now_iso()
        resolved_at = now if status != "waiting_human" else None
        self.conn.execute(
            """
            INSERT INTO handoffs(
                handoff_id, target_id, actor_profile, report_id, browser,
                url, message, status, created_at, resolved_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?)
            """,
            (
                hid,
                target_id,
                actor_profile,
                report_id,
                browser,
                str(url or ""),
                str(message or ""),
                status,
                now,
                resolved_at,
            ),
        )
        self.conn.commit()
        return {
            "handoff_id": hid,
            "target_id": target_id,
            "actor_profile": actor_profile,
            "report_id": report_id,
            "browser": browser,
            "url": str(url or ""),
            "message": str(message or ""),
            "status": status,
            "created_at": now,
            "resolved_at": resolved_at,
        }

    def get_handoff(self, handoff_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM handoffs WHERE handoff_id=?", (handoff_id,))

    def list_handoffs(
        self,
        *,
        status: str | None = None,
        target_id: str | None = None,
        browser: str | None = None,
        report_id: str | None = None,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status=?")
            params.append(status)
        if target_id is not None:
            clauses.append("target_id=?")
            params.append(target_id)
        if browser is not None:
            clauses.append("browser=?")
            params.append(browser)
        if report_id is not None:
            clauses.append("report_id=?")
            params.append(report_id)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return self._all(f"SELECT * FROM handoffs{where} ORDER BY created_at DESC", tuple(params))

    def resolve_handoff(self, handoff_id: str, *, status: str = "completed") -> sqlite3.Row:
        if status not in ("completed", "cancelled"):
            raise ValueError(f"invalid resolved handoff status {status!r}")
        now = utc_now_iso()
        cur = self.conn.execute(
            "UPDATE handoffs SET status=?, resolved_at=? WHERE handoff_id=?",
            (status, now, handoff_id),
        )
        self.conn.commit()
        if not cur.rowcount:
            raise KeyError(f"handoff {handoff_id} not found")
        row = self.get_handoff(handoff_id)
        assert row is not None
        return row

    # --------------------------------------------------------------- sidecars
    def append_event(self, event_kind: str, payload: dict[str, Any]) -> None:
        path = self.config.events_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": utc_now_iso(), "kind": event_kind, **payload}
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")

    def count_frontier_restarts(self, target_id: str, role: str, cand_id: int | None = None) -> int:
        """Count prior `frontier_restarted` events matching `(target_id, role)` and optional `cand_id`."""
        path = self.config.events_log_path
        if not path.is_file():
            return 0
        count = 0
        want_cand = int(cand_id) if cand_id is not None else None
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line:
                continue
            ev = safe_json_loads(line, None)
            if not isinstance(ev, dict):
                continue
            if ev.get("kind") != "frontier_restarted":
                continue
            if str(ev.get("target_id") or "") != target_id or str(ev.get("role") or "") != role:
                continue
            if want_cand is not None:
                raw_cid = ev.get("cand_id")
                if raw_cid is None:
                    continue
                try:
                    if int(raw_cid) != want_cand:
                        continue
                except (TypeError, ValueError):
                    continue
            count += 1
        return count

    def candidate_dir(self, cand_id: int) -> Path:
        """`var/candidates/<cand_id>/`: change sets, build output, reports."""
        return self.config.var_dir / "candidates" / str(int(cand_id))

    @staticmethod
    def twin_key(program_id: str) -> str:
        """Path-safe per-program twin folder derived strictly from `program_id` (no `shared_code_family` sharing).

        The readable sanitized prefix is lossy (`a/b` and `a_b` both become `a_b`), so a sha256[:8] of the raw
        `program_id` keeps distinct programs in distinct folders."""
        raw = str(program_id)
        readable = re.sub(r"[^A-Za-z0-9._-]", "_", raw).lstrip(".")[:64] or "_"
        return f"{readable}-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"

    def twin_key_for_program(self, program: sqlite3.Row | dict[str, Any]) -> str:
        return self.twin_key(str(program["program_id"]))

    def write_twin_sidecar(self, program_id: str, kind: str, lines: list[str]) -> Path:
        if kind not in TWIN_KINDS:
            raise ValueError(f"invalid twin kind: {kind!r}")
        pdir = self.config.twins_dir / self.twin_key(program_id)
        pdir.mkdir(parents=True, exist_ok=True)
        out = pdir / f"{kind}.txt"
        cleaned = sorted({line.strip() for line in lines if line.strip()})
        out.write_text("\n".join(cleaned) + ("\n" if cleaned else ""), encoding="utf-8")
        return out

    def read_twin_sidecar(self, program_id: str, kind: str, *, twin_key: str | None = None) -> list[str]:
        tkey = twin_key if twin_key is not None else self.twin_key(program_id)
        out = self.config.twins_dir / tkey / f"{kind}.txt"
        if not out.exists():
            return []
        return [l for l in out.read_text(encoding="utf-8").splitlines() if l.strip()]

    def count_twin_sidecar(self, program_id: str, kind: str, *, twin_key: str | None = None) -> int:
        tkey = twin_key if twin_key is not None else self.twin_key(program_id)
        out = self.config.twins_dir / tkey / f"{kind}.txt"
        if not out.exists():
            return 0
        with out.open("r", encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())

    def page_twin_sidecar(
        self,
        program_id: str,
        kind: str,
        *,
        offset: int = 0,
        limit: int = 25,
        twin_key: str | None = None,
        matcher: Callable[[str], bool] | None = None,
        count_only: bool = False,
    ) -> tuple[int, list[str]]:
        tkey = twin_key if twin_key is not None else self.twin_key(program_id)
        out = self.config.twins_dir / tkey / f"{kind}.txt"
        if not out.exists():
            return 0, []
        total = 0
        page: list[str] = []
        end = offset + limit
        with out.open("r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.rstrip("\n")
                if not line.strip():
                    continue
                if matcher is not None and not matcher(line):
                    continue
                if not count_only and offset <= total < end:
                    page.append(line)
                total += 1
        return total, page

    def merge_twin_sidecar(self, program_id: str, kind: str, lines: list[str]) -> Path:
        """Union *lines* into an existing twin sidecar instead of replacing it."""
        return self.write_twin_sidecar(program_id, kind, self.read_twin_sidecar(program_id, kind) + list(lines))

    # --------------------------------------------------------------- sweep checkpoints
    def save_sweep_checkpoint(
        self,
        *,
        target_id: str,
        op_kind: str,
        params_hash: str,
        cursor_index: int,
        completed_json: str,
        stopped_reason: str | None = None,
        status: str = "incomplete",
        checkpoint_id: str | None = None,
    ) -> str:
        cid = checkpoint_id or new_ulid("chk_")
        now = utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO sweep_checkpoints (
                checkpoint_id, target_id, op_kind, params_hash,
                cursor_index, completed_json, stopped_reason, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(checkpoint_id) DO UPDATE SET
                cursor_index=excluded.cursor_index,
                completed_json=excluded.completed_json,
                stopped_reason=excluded.stopped_reason,
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            (
                cid,
                target_id,
                op_kind,
                params_hash,
                int(cursor_index),
                completed_json,
                stopped_reason,
                status,
                now,
                now,
            ),
        )
        self.conn.commit()
        return cid

    def get_sweep_checkpoint(self, checkpoint_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM sweep_checkpoints WHERE checkpoint_id=?", (checkpoint_id,))

    def complete_sweep_checkpoint(
        self,
        checkpoint_id: str,
        *,
        cursor_index: int,
        completed_json: str,
    ) -> None:
        self.conn.execute(
            """
            UPDATE sweep_checkpoints
               SET cursor_index=?, completed_json=?, stopped_reason=NULL, status='complete', updated_at=?
             WHERE checkpoint_id=?
            """,
            (int(cursor_index), completed_json, utc_now_iso(), checkpoint_id),
        )
        self.conn.commit()

    def list_sweep_checkpoints(self, target_id: str, *, op_kind: str | None = None) -> list[sqlite3.Row]:
        if op_kind:
            return self._all(
                "SELECT * FROM sweep_checkpoints WHERE target_id=? AND op_kind=? ORDER BY updated_at DESC",
                (target_id, op_kind),
            )
        return self._all(
            "SELECT * FROM sweep_checkpoints WHERE target_id=? ORDER BY updated_at DESC",
            (target_id,),
        )
