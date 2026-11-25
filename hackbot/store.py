"""Canonical 9-table + FTS5 SQLite store and 3 flat sidecars for Hackbot v6 Final."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from hackbot.config import HackbotConfig, get_config
from hackbot.models import (
    ActorObject,
    Claim,
    Fact,
    Hypothesis,
    Observation,
    PatternRule,
    Program,
    Run,
    SessionRecord,
    Target,
)
from hackbot.util import safe_json_dumps, safe_json_loads, utc_now_iso

TWIN_KINDS: tuple[str, ...] = ("routes", "graphql_ops", "flags", "sinks", "hosts")

SCHEMA_SQL = """
-- 1. Authorized programs imported by IntakeAdapter
CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL CHECK (platform IN ('hackerone','bugcrowd','intigriti','web3','oss')),
    handle TEXT NOT NULL,
    signal_gated INTEGER NOT NULL DEFAULT 0 CHECK (signal_gated IN (0,1)),
    auto_signup_allowed INTEGER NOT NULL DEFAULT 1 CHECK (auto_signup_allowed IN (0,1)),
    max_rps REAL NOT NULL DEFAULT 0.8 CHECK (max_rps > 0 AND max_rps <= 10.0),
    shared_code_family TEXT,
    required_headers_json TEXT NOT NULL DEFAULT '{}',
    scope_json TEXT NOT NULL,
    approved_scope_hash TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
);

-- 2. Scoped targets & active campaign execution state
CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
    freshness_tier TEXT NOT NULL DEFAULT 'normal',
    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3')),
    exec_mode TEXT NOT NULL CHECK (exec_mode IN ('fast_pass','fast_strike','conveyor','deep_hunt','deep_swarm')),
    workstream_session_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    ev_score REAL NOT NULL DEFAULT 0.0,
    budget_reqs INTEGER NOT NULL DEFAULT 5000,
    spent_reqs INTEGER NOT NULL DEFAULT 0,
    kill_at TEXT,
    updated_at TEXT NOT NULL
);

-- 3. Individual tracked agent invocations + capability token hashes
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    task_kind TEXT NOT NULL,
    resource_class TEXT NOT NULL CHECK (resource_class IN ('light_io','browser','heavy_compute','deep_swarm')),
    harness TEXT NOT NULL CHECK (harness IN ('acp.daemon-droid','agy','opencode')),
    model_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    chat_id TEXT,
    script_mode TEXT NOT NULL CHECK (script_mode IN ('on','off')),
    allow_subagents INTEGER NOT NULL DEFAULT 0 CHECK (allow_subagents IN (0,1)),
    assigned_hyp_ids_json TEXT NOT NULL DEFAULT '[]',
    cap_token_hash TEXT NOT NULL UNIQUE,
    token_scope TEXT NOT NULL CHECK (token_scope IN ('hunter','falsifier')),
    scoped_claim_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    last_progress_at TEXT NOT NULL,
    loop_strike_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

-- 4. Multi-actor authentication sessions (user_a, user_b, admin)
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL CHECK (actor_profile IN ('user_a','user_b','admin')),
    cookies_json TEXT NOT NULL DEFAULT '{}',
    headers_json TEXT NOT NULL DEFAULT '{}',
    jwt_raw TEXT,
    expires_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (target_id, actor_profile)
);

-- 5. Observed HTTP/GraphQL/UI transactions captured on host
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
    unreliable INTEGER NOT NULL DEFAULT 0 CHECK (unreliable IN (0,1))
);

-- 6. Actor-owned identifiers for horizontal/vertical authorization checks
CREATE TABLE IF NOT EXISTS actor_objects (
    obj_id TEXT PRIMARY KEY,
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

-- 7. Append-only target knowledge + FTS5 brief engine
CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT REFERENCES targets(target_id),
    commit_sha TEXT,
    fact_kind TEXT NOT NULL CHECK (fact_kind IN ('policy','waf','patched','sibling','architecture','auth')),
    summary TEXT NOT NULL,
    proof_flow_id TEXT REFERENCES observations(flow_id),
    superseded_by TEXT REFERENCES facts(fact_id),
    created_at TEXT NOT NULL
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

-- 8. Queued/active investigative hypotheses
CREATE TABLE IF NOT EXISTS hypotheses (
    hyp_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    source TEXT NOT NULL CHECK (source IN ('slice','sweep','sweep_id_swap','twin_diff','recon','watcher','post_run_review','pattern')),
    domain_skill TEXT NOT NULL,
    endpoint_or_commit TEXT NOT NULL,
    boundary TEXT NOT NULL,
    title TEXT NOT NULL,
    slice_spec_json TEXT NOT NULL,
    precommitted_bar TEXT NOT NULL,
    attempt_hashes_json TEXT NOT NULL DEFAULT '[]',
    fast_pass_done INTEGER NOT NULL DEFAULT 0 CHECK (fast_pass_done IN (0,1)),
    assigned_run_id TEXT REFERENCES runs(run_id),
    status TEXT NOT NULL CHECK (status IN ('queued','running','claimed','dead_end','blocked')),
    blocker_reason TEXT,
    proof_flow_id TEXT REFERENCES observations(flow_id),
    code_ref TEXT,
    updated_at TEXT NOT NULL
);

-- 9. Candidate findings verified by the 3-Brake pipeline
CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    hyp_id TEXT NOT NULL REFERENCES hypotheses(hyp_id),
    builder_run_id TEXT NOT NULL REFERENCES runs(run_id),
    builder_family TEXT NOT NULL,
    authored_by TEXT NOT NULL CHECK (authored_by IN ('workhorse','neon','opus')),
    severity_est TEXT NOT NULL CHECK (severity_est IN ('low','medium','high','critical')),
    cvss_vector TEXT NOT NULL,
    cwe TEXT NOT NULL,
    root_cause_hash TEXT NOT NULL,
    dedup_fingerprint TEXT NOT NULL UNIQUE,
    precommitted_bar TEXT NOT NULL,
    repro_cmd TEXT NOT NULL,
    neg_control_cmd TEXT NOT NULL,
    bundle_dir TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    mech_gate_status TEXT NOT NULL DEFAULT 'pending',
    mech_gate_json TEXT NOT NULL DEFAULT '{}',
    falsifier_model TEXT,
    falsifier_verdict TEXT NOT NULL DEFAULT 'pending'
        CHECK (falsifier_verdict IN ('pending','needs_clarification','stage','reject')),
    clarification_q TEXT,
    clarification_a TEXT,
    ratchet_note TEXT,
    finding_chat_id TEXT,
    auto_submit_after TEXT,
    neon_submit_gate_verdict TEXT
        CHECK (neon_submit_gate_verdict IS NULL OR neon_submit_gate_verdict IN ('submit_approved','hold','reject')),
    submission_url TEXT,
    human_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (human_status IN ('pending','approved','auto_submitted_neon','held','dismissed','captcha_paused')),
    human_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_mode_status ON targets(campaign_mode, status);
CREATE INDEX IF NOT EXISTS idx_hyp_target_status ON hypotheses(target_id, status, fast_pass_done);
CREATE INDEX IF NOT EXISTS idx_obs_target_actor ON observations(target_id, actor_profile);
CREATE INDEX IF NOT EXISTS idx_claims_status ON claims(mech_gate_status, falsifier_verdict, human_status);
"""


class HuntStore:
    """Thread-safe / single-host SQLite store + flat sidecar manager."""

    def __init__(self, db_path: Path | str | None = None, *, config: HackbotConfig | None = None) -> None:
        self.config = config or get_config()
        self.db_path = Path(db_path) if db_path is not None else self.config.db_path
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if str(self.db_path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.executescript(SCHEMA_SQL)
        have = {r[1] for r in self.conn.execute("PRAGMA table_info(claims)")}
        # title, summary: what the finding says, in plain words. submit_note: why it wasn't filed.
        for column in ("title", "summary", "submit_note"):
            if column not in have:
                self.conn.execute(f"ALTER TABLE claims ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ----------------------------------------------------------------- programs
    def upsert_program(self, p: Program) -> None:
        self.conn.execute(
            """
            INSERT INTO programs(
                program_id, platform, handle, signal_gated, auto_signup_allowed, max_rps,
                shared_code_family, required_headers_json, scope_json, approved_scope_hash,
                approved_by, status, updated_at
            ) VALUES (
                :program_id, :platform, :handle, :signal_gated, :auto_signup_allowed, :max_rps,
                :shared_code_family, :required_headers_json, :scope_json, :approved_scope_hash,
                :approved_by, :status, :updated_at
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
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            asdict(p),
        )
        self.conn.commit()

    def get_program(self, program_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM programs WHERE program_id=?", (program_id,)).fetchone()

    def list_programs(self, *, signal_gated: int | None = None, platform: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM programs WHERE 1=1"
        args: list[Any] = []
        if signal_gated is not None:
            sql += " AND signal_gated=?"
            args.append(int(signal_gated))
        if platform is not None:
            sql += " AND platform=?"
            args.append(platform)
        sql += " ORDER BY updated_at DESC"
        return self.conn.execute(sql, args).fetchall()

    # ------------------------------------------------------------------ targets
    def upsert_target(self, t: Target) -> None:
        self.conn.execute(
            """
            INSERT INTO targets(
                target_id, program_id, campaign_mode, freshness_tier, surface_type,
                exec_mode, workstream_session_id, status, ev_score, budget_reqs,
                spent_reqs, kill_at, updated_at
            ) VALUES (
                :target_id, :program_id, :campaign_mode, :freshness_tier, :surface_type,
                :exec_mode, :workstream_session_id, :status, :ev_score, :budget_reqs,
                :spent_reqs, :kill_at, :updated_at
            )
            ON CONFLICT(target_id) DO UPDATE SET
                campaign_mode=excluded.campaign_mode,
                freshness_tier=excluded.freshness_tier,
                surface_type=excluded.surface_type,
                exec_mode=excluded.exec_mode,
                workstream_session_id=excluded.workstream_session_id,
                status=excluded.status,
                ev_score=excluded.ev_score,
                budget_reqs=excluded.budget_reqs,
                spent_reqs=excluded.spent_reqs,
                kill_at=excluded.kill_at,
                updated_at=excluded.updated_at
            """,
            asdict(t),
        )
        self.conn.commit()

    def get_target(self, target_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM targets WHERE target_id=?", (target_id,)).fetchone()

    def list_targets(self, *, status: str | None = None, campaign_mode: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM targets WHERE 1=1"
        args: list[Any] = []
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        if campaign_mode is not None:
            sql += " AND campaign_mode=?"
            args.append(campaign_mode)
        sql += " ORDER BY ev_score DESC, updated_at DESC"
        return self.conn.execute(sql, args).fetchall()

    def increment_spent_reqs(self, target_id: str, count: int = 1) -> int:
        self.conn.execute(
            "UPDATE targets SET spent_reqs = spent_reqs + ?, updated_at=? WHERE target_id=?",
            (count, utc_now_iso(), target_id),
        )
        self.conn.commit()
        row = self.get_target(target_id)
        return int(row["spent_reqs"]) if row else 0

    def count_triaged_bootstrap_vdps(self) -> int:
        row = self.conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM claims c
            JOIN targets t ON t.target_id = c.target_id
            WHERE t.campaign_mode = 'signal_bootstrap'
              AND c.human_status IN ('approved','auto_submitted_neon')
            """
        ).fetchone()
        return int(row["cnt"]) if row else 0

    # --------------------------------------------------------------------- runs
    def insert_run(self, r: Run) -> None:
        self.conn.execute(
            """
            INSERT INTO runs(
                run_id, target_id, task_kind, resource_class, harness, model_id,
                model_family, chat_id, script_mode, allow_subagents, assigned_hyp_ids_json,
                cap_token_hash, token_scope, scoped_claim_id, status, last_progress_at,
                loop_strike_count, started_at, ended_at
            ) VALUES (
                :run_id, :target_id, :task_kind, :resource_class, :harness, :model_id,
                :model_family, :chat_id, :script_mode, :allow_subagents, :assigned_hyp_ids_json,
                :cap_token_hash, :token_scope, :scoped_claim_id, :status, :last_progress_at,
                :loop_strike_count, :started_at, :ended_at
            )
            """,
            asdict(r),
        )
        self.conn.commit()

    def get_run(self, run_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()

    def get_run_by_token_hash(self, token_hash: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM runs WHERE cap_token_hash=?", (token_hash,)).fetchone()

    def list_runs(self, *, status: str | None = None, target_id: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM runs WHERE 1=1"
        args: list[Any] = []
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        if target_id is not None:
            sql += " AND target_id=?"
            args.append(target_id)
        sql += " ORDER BY started_at DESC"
        return self.conn.execute(sql, args).fetchall()

    def update_run_status(
        self,
        run_id: str,
        status: str,
        *,
        ended_at: str | None = None,
        bump_strike: bool = False,
        clear_strikes: bool = False,
    ) -> None:
        now = utc_now_iso()
        if clear_strikes:  # it moved again: what came before wasn't a loop
            self.conn.execute("UPDATE runs SET loop_strike_count=0 WHERE run_id=?", (run_id,))
        if bump_strike:
            self.conn.execute(
                "UPDATE runs SET status=?, loop_strike_count=loop_strike_count+1, ended_at=COALESCE(?,ended_at) WHERE run_id=?",
                (status, ended_at, run_id),
            )
        else:
            self.conn.execute(
                "UPDATE runs SET status=?, last_progress_at=?, ended_at=COALESCE(?,ended_at) WHERE run_id=?",
                (status, now, ended_at, run_id),
            )
        self.conn.commit()

    def families_rotated_off(self, hyp_id: str) -> set[str]:
        """Model families whose run on this slice was replaced: its next run is another's."""
        rows = self.conn.execute(
            "SELECT DISTINCT model_family FROM runs WHERE status='rotated' AND EXISTS (SELECT 1 FROM json_each(runs.assigned_hyp_ids_json) WHERE value=?)",
            (hyp_id,),
        )
        return {str(r["model_family"]).lower() for r in rows}

    # ------------------------------------------------- sessions & actor_objects
    def upsert_session(self, s: SessionRecord) -> None:
        self.conn.execute(
            """
            INSERT INTO sessions(
                session_id, target_id, actor_profile, cookies_json, headers_json, jwt_raw, expires_at, updated_at
            ) VALUES (
                :session_id, :target_id, :actor_profile, :cookies_json, :headers_json, :jwt_raw, :expires_at, :updated_at
            )
            ON CONFLICT(target_id, actor_profile) DO UPDATE SET
                cookies_json=excluded.cookies_json,
                headers_json=excluded.headers_json,
                jwt_raw=excluded.jwt_raw,
                expires_at=excluded.expires_at,
                updated_at=excluded.updated_at
            """,
            asdict(s),
        )
        self.conn.commit()

    def get_session(self, target_id: str, actor_profile: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM sessions WHERE target_id=? AND actor_profile=?",
            (target_id, actor_profile),
        ).fetchone()

    def count_target_sessions(self, target_id: str) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE target_id=?", (target_id,)).fetchone()
        return int(row["cnt"]) if row else 0

    def insert_observation(self, obs: Observation) -> None:
        self.conn.execute(
            """
            INSERT INTO observations(
                flow_id, ts, target_id, actor_profile, host, method, path_shape,
                status, content_type, body_hash, body_len, flow_file_ref,
                entities_json, scope_status, unreliable
            ) VALUES (
                :flow_id, :ts, :target_id, :actor_profile, :host, :method, :path_shape,
                :status, :content_type, :body_hash, :body_len, :flow_file_ref,
                :entities_json, :scope_status, :unreliable
            )
            """,
            asdict(obs),
        )
        self.conn.commit()

    def get_observation(self, flow_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM observations WHERE flow_id=?", (flow_id,)).fetchone()

    def list_observations(self, target_id: str, *, limit: int = 100) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM observations WHERE target_id=? ORDER BY ts DESC LIMIT ?",
            (target_id, limit),
        ).fetchall()

    def insert_actor_object(self, obj: ActorObject) -> None:
        self.conn.execute(
            """
            INSERT INTO actor_objects(
                obj_id, target_id, actor, entity_type, field_name, value,
                parent_org_id, read_verify_flow_id, canary_token, created_at
            ) VALUES (
                :obj_id, :target_id, :actor, :entity_type, :field_name, :value,
                :parent_org_id, :read_verify_flow_id, :canary_token, :created_at
            )
            """,
            asdict(obj),
        )
        self.conn.commit()

    def list_actor_objects(self, target_id: str, *, actor: str | None = None) -> list[sqlite3.Row]:
        if actor is not None:
            return self.conn.execute(
                "SELECT * FROM actor_objects WHERE target_id=? AND actor=? ORDER BY created_at ASC",
                (target_id, actor),
            ).fetchall()
        return self.conn.execute(
            "SELECT * FROM actor_objects WHERE target_id=? ORDER BY created_at ASC",
            (target_id,),
        ).fetchall()

    # ------------------------------------------------------------ facts & brief
    def insert_fact(self, fact: Fact) -> None:
        self.conn.execute(
            """
            INSERT INTO facts(
                fact_id, program_id, target_id, commit_sha, fact_kind, summary,
                proof_flow_id, superseded_by, created_at
            ) VALUES (
                :fact_id, :program_id, :target_id, :commit_sha, :fact_kind, :summary,
                :proof_flow_id, :superseded_by, :created_at
            )
            """,
            asdict(fact),
        )
        self.conn.commit()

    def supersede_fact(self, old_fact_id: str, new_fact: Fact) -> None:
        self.insert_fact(new_fact)
        self.conn.execute("UPDATE facts SET superseded_by=? WHERE fact_id=?", (new_fact.fact_id, old_fact_id))
        self.conn.commit()

    def search_facts(self, query: str, *, program_id: str | None = None, limit: int = 20) -> list[sqlite3.Row]:
        q = (query or "").strip()
        if not q or q == "*":
            sql = "SELECT * FROM facts WHERE superseded_by IS NULL"
            args: list[Any] = []
            if program_id is not None:
                sql += " AND program_id=?"
                args.append(program_id)
            sql += " ORDER BY created_at DESC LIMIT ?"
            args.append(limit)
            return self.conn.execute(sql, args).fetchall()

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

        sql = """
            SELECT f.* FROM facts_fts fts
            JOIN facts f ON f.fact_id = fts.fact_id
            WHERE facts_fts MATCH ? AND f.superseded_by IS NULL
        """
        args = [fts_q]
        if program_id is not None:
            sql += " AND f.program_id=?"
            args.append(program_id)
        sql += " ORDER BY bm25(facts_fts), f.created_at DESC LIMIT ?"
        args.append(limit)
        try:
            return self.conn.execute(sql, args).fetchall()
        except sqlite3.OperationalError:
            fallback_args = ['"' + q.replace('"', '""') + '"', *args[1:]]
            return self.conn.execute(sql, fallback_args).fetchall()

    def compile_target_brief(self, target_id: str, *, max_lines: int = 50) -> list[str]:
        """Compile active facts + twin summary + prior claims/dead-ends into <= 50 lines."""
        t = self.get_target(target_id)
        if not t:
            return []
        p = self.get_program(t["program_id"])
        lines: list[str] = []
        if p:
            lines.append(
                f"PROGRAM: {p['handle']} (platform={p['platform']}, signal_gated={p['signal_gated']}, "
                f"surface={t['surface_type']}, mode={t['exec_mode']}, campaign={t['campaign_mode']})"
            )
        rows = self.conn.execute(
            """
            SELECT fact_kind, summary FROM facts
            WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND superseded_by IS NULL
            ORDER BY CASE fact_kind WHEN 'policy' THEN 0 WHEN 'auth' THEN 1 WHEN 'waf' THEN 2
                                    WHEN 'architecture' THEN 3 WHEN 'sibling' THEN 4 ELSE 5 END,
                     created_at DESC
            LIMIT 30
            """,
            (t["program_id"], target_id),
        ).fetchall()
        for r in rows:
            if len(lines) >= max_lines - 6:
                break
            lines.append(f"{r['fact_kind'].upper()}: {' '.join(str(r['summary']).split())[:180]}")

        claims_cnt = self.conn.execute("SELECT COUNT(*) AS c FROM claims WHERE target_id=?", (target_id,)).fetchone()["c"]
        dead_cnt = self.conn.execute(
            "SELECT COUNT(*) AS c FROM hypotheses WHERE target_id=? AND status='dead_end'",
            (target_id,),
        ).fetchone()["c"]
        if p:
            key = self.twin_key(str(p["handle"]))
            counts = [f"{k}={len(self.read_twin_sidecar(str(p['handle']), k))}" for k in TWIN_KINDS]
            lines.append(f"TWIN: var/twins/{key}/ ({', '.join(counts)}); patterns in var/patterns/")
        lines.append(f"STATE: existing_claims={claims_cnt}, dead_ends={dead_cnt}")
        return lines[:max_lines]

    # --------------------------------------------------------------- hypotheses
    def insert_hypothesis(self, h: Hypothesis) -> None:
        self.conn.execute(
            """
            INSERT INTO hypotheses(
                hyp_id, target_id, source, domain_skill, endpoint_or_commit, boundary,
                title, slice_spec_json, precommitted_bar, attempt_hashes_json,
                fast_pass_done, assigned_run_id, status, blocker_reason, proof_flow_id,
                code_ref, updated_at
            ) VALUES (
                :hyp_id, :target_id, :source, :domain_skill, :endpoint_or_commit, :boundary,
                :title, :slice_spec_json, :precommitted_bar, :attempt_hashes_json,
                :fast_pass_done, :assigned_run_id, :status, :blocker_reason, :proof_flow_id,
                :code_ref, :updated_at
            )
            """,
            asdict(h),
        )
        self.conn.commit()

    def get_hypothesis(self, hyp_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM hypotheses WHERE hyp_id=?", (hyp_id,)).fetchone()

    def list_hypotheses(
        self,
        target_id: str,
        *,
        status: str | None = None,
        fast_pass_done: int | None = None,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM hypotheses WHERE target_id=?"
        args: list[Any] = [target_id]
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        if fast_pass_done is not None:
            sql += " AND fast_pass_done=?"
            args.append(int(fast_pass_done))
        sql += " ORDER BY updated_at ASC"
        return self.conn.execute(sql, args).fetchall()

    def assign_hypotheses(self, hyp_ids: list[str], run_id: str) -> None:
        now = utc_now_iso()
        for hid in hyp_ids:
            self.conn.execute(
                "UPDATE hypotheses SET assigned_run_id=?, status='running', updated_at=? WHERE hyp_id=?",
                (run_id, now, hid),
            )
        self.conn.commit()

    def append_attempt_hash(self, hyp_id: str, probe_hash: str) -> list[str]:
        row = self.get_hypothesis(hyp_id)
        if row is None:
            raise KeyError(f"hypothesis {hyp_id} not found")
        hashes: list[str] = list(safe_json_loads(row["attempt_hashes_json"], []))
        if probe_hash not in hashes:
            hashes.append(probe_hash)
            self.conn.execute(
                "UPDATE hypotheses SET attempt_hashes_json=?, updated_at=? WHERE hyp_id=?",
                (safe_json_dumps(hashes), utc_now_iso(), hyp_id),
            )
            self.conn.commit()
        return hashes

    def mark_fast_pass_done(self, hyp_id: str) -> None:
        """Mark fast_pass_done=1 and NEVER mark dead_end — always return slice to 'queued' for Conveyor."""
        self.conn.execute(
            """
            UPDATE hypotheses
            SET fast_pass_done=1,
                status=CASE WHEN status='dead_end' THEN 'queued' ELSE 'queued' END,
                assigned_run_id=NULL,
                updated_at=?
            WHERE hyp_id=?
            """,
            (utc_now_iso(), hyp_id),
        )
        self.conn.commit()

    def mark_hypothesis_status(
        self,
        hyp_id: str,
        status: str,
        *,
        blocker_reason: str | None = None,
    ) -> None:
        self.conn.execute(
            "UPDATE hypotheses SET status=?, blocker_reason=COALESCE(?,blocker_reason), updated_at=? WHERE hyp_id=?",
            (status, blocker_reason, utc_now_iso(), hyp_id),
        )
        self.conn.commit()

    # ------------------------------------------------------------------- claims
    def insert_claim(self, c: Claim) -> None:
        self.conn.execute(
            """
            INSERT INTO claims(
                claim_id, target_id, hyp_id, builder_run_id, builder_family, authored_by,
                severity_est, cvss_vector, cwe, root_cause_hash, dedup_fingerprint,
                precommitted_bar, repro_cmd, neg_control_cmd, bundle_dir, bundle_sha256,
                mech_gate_status, mech_gate_json, falsifier_model, falsifier_verdict,
                clarification_q, clarification_a, ratchet_note, finding_chat_id,
                auto_submit_after, neon_submit_gate_verdict, submission_url,
                human_status, human_reason, created_at
            ) VALUES (
                :claim_id, :target_id, :hyp_id, :builder_run_id, :builder_family, :authored_by,
                :severity_est, :cvss_vector, :cwe, :root_cause_hash, :dedup_fingerprint,
                :precommitted_bar, :repro_cmd, :neg_control_cmd, :bundle_dir, :bundle_sha256,
                :mech_gate_status, :mech_gate_json, :falsifier_model, :falsifier_verdict,
                :clarification_q, :clarification_a, :ratchet_note, :finding_chat_id,
                :auto_submit_after, :neon_submit_gate_verdict, :submission_url,
                :human_status, :human_reason, :created_at
            )
            """,
            asdict(c),
        )
        self.conn.commit()

    def set_submit_note(self, claim_id: str, note: str) -> None:
        self.conn.execute("UPDATE claims SET submit_note=? WHERE claim_id=?", (note, claim_id))
        self.conn.commit()

    def set_claim_rating(self, claim_id: str, severity: str, cvss: str, note: str) -> None:
        """Brake 2's own severity and CVSS, when it gave valid ones, and its proof note."""
        if severity in ("low", "medium", "high", "critical"):
            self.conn.execute("UPDATE claims SET severity_est=? WHERE claim_id=?", (severity, claim_id))
        if cvss.startswith("CVSS:"):
            self.conn.execute("UPDATE claims SET cvss_vector=? WHERE claim_id=?", (cvss, claim_id))
        if note.strip():
            self.conn.execute("UPDATE claims SET ratchet_note=? WHERE claim_id=?", (note.strip()[:1000], claim_id))
        self.conn.commit()

    def set_claim_words(self, claim_id: str, title: str, summary: str) -> None:
        self.conn.execute("UPDATE claims SET title=?, summary=? WHERE claim_id=?", (" ".join(title.split())[:120], " ".join(summary.split())[:600], claim_id))
        self.conn.commit()

    def get_claim(self, claim_id: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM claims WHERE claim_id=?", (claim_id,)).fetchone()

    def list_claims(self, *, target_id: str | None = None, human_status: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM claims WHERE 1=1"
        args: list[Any] = []
        if target_id is not None:
            sql += " AND target_id=?"
            args.append(target_id)
        if human_status is not None:
            sql += " AND human_status=?"
            args.append(human_status)
        sql += " ORDER BY created_at DESC"
        return self.conn.execute(sql, args).fetchall()

    def has_dedup_fingerprint(self, fp: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM claims WHERE dedup_fingerprint=?", (fp,)).fetchone()
        return row is not None

    def update_mech_gate(self, claim_id: str, status: str, details: dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE claims SET mech_gate_status=?, mech_gate_json=? WHERE claim_id=?",
            (status, safe_json_dumps(details), claim_id),
        )
        self.conn.commit()

    def update_falsifier(
        self,
        claim_id: str,
        *,
        model: str,
        verdict: str,
        clarification_q: str | None = None,
        clarification_a: str | None = None,
        ratchet_note: str | None = None,
        auto_submit_after: str | None = None,
        finding_chat_id: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            UPDATE claims SET
                falsifier_model=?,
                falsifier_verdict=?,
                clarification_q=COALESCE(?, clarification_q),
                clarification_a=COALESCE(?, clarification_a),
                ratchet_note=COALESCE(?, ratchet_note),
                auto_submit_after=COALESCE(?, auto_submit_after),
                finding_chat_id=COALESCE(?, finding_chat_id)
            WHERE claim_id=?
            """,
            (
                model,
                verdict,
                clarification_q,
                clarification_a,
                ratchet_note,
                auto_submit_after,
                finding_chat_id,
                claim_id,
            ),
        )
        self.conn.commit()

    def update_human_and_submit_gate(
        self,
        claim_id: str,
        *,
        human_status: str,
        human_reason: str | None = None,
        neon_submit_gate_verdict: str | None = None,
        submission_url: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            UPDATE claims SET
                human_status=?,
                human_reason=COALESCE(?, human_reason),
                neon_submit_gate_verdict=COALESCE(?, neon_submit_gate_verdict),
                submission_url=COALESCE(?, submission_url)
            WHERE claim_id=?
            """,
            (human_status, human_reason, neon_submit_gate_verdict, submission_url, claim_id),
        )
        self.conn.commit()

    # --------------------------------------------------------- 3 flat sidecars
    def append_event(self, event_kind: str, payload: dict[str, Any]) -> None:
        path = self.config.events_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": utc_now_iso(), "kind": event_kind, **payload}
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")

    def twin_key(self, program_handle: str) -> str:
        """Programs sharing code share twins (`shared_code_family`); a name that could leave the folder never names one."""
        row = self.conn.execute("SELECT shared_code_family FROM programs WHERE handle=? AND shared_code_family IS NOT NULL LIMIT 1", (program_handle,)).fetchone()
        key = str(row["shared_code_family"]) if row and row["shared_code_family"] else program_handle
        return re.sub(r"[^A-Za-z0-9._-]", "_", key).lstrip(".") or "_"

    def write_twin_sidecar(self, program_handle: str, kind: str, lines: list[str]) -> Path:
        if kind not in TWIN_KINDS:
            raise ValueError(f"invalid twin kind: {kind!r}")
        pdir = self.config.twins_dir / self.twin_key(program_handle)
        pdir.mkdir(parents=True, exist_ok=True)
        out = pdir / f"{kind}.txt"
        cleaned = sorted({line.strip() for line in lines if line.strip()})
        out.write_text("\n".join(cleaned) + ("\n" if cleaned else ""), encoding="utf-8")
        return out

    def read_twin_sidecar(self, program_handle: str, kind: str) -> list[str]:
        out = self.config.twins_dir / self.twin_key(program_handle) / f"{kind}.txt"
        if not out.exists():
            return []
        return [l for l in out.read_text(encoding="utf-8").splitlines() if l.strip()]

    def merge_twin_sidecar(self, program_handle: str, kind: str, lines: list[str]) -> Path:
        """Union *lines* into an existing twin sidecar instead of replacing it."""
        return self.write_twin_sidecar(program_handle, kind, self.read_twin_sidecar(program_handle, kind) + list(lines))

    def load_patterns(self) -> list[PatternRule]:
        pdir = self.config.patterns_dir
        if not pdir.exists():
            return []
        rules: list[PatternRule] = []
        for yml in sorted(pdir.glob("*.yaml")):
            raw = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
            if not isinstance(raw, dict):
                continue
            regexes = []
            for pat in raw.get("match_regex", []) or []:
                try:
                    regexes.append(re.compile(str(pat)))
                except re.error:
                    continue
            # The shipped patterns say `surfaces`, `id` and `title`.
            surfaces = list(raw.get("surface_types") or raw.get("surfaces") or [])
            if not surfaces and raw.get("surface_type"):
                surfaces = [str(raw["surface_type"])]
            rules.append(
                PatternRule(
                    pattern_id=str(raw.get("pattern_id") or raw.get("id") or yml.stem),
                    name=str(raw.get("name") or raw.get("title") or yml.stem),
                    surface_types=[str(s) for s in surfaces],
                    domain_skill=str(raw.get("domain_skill", "bb-hunt-code")),
                    severity_default=str(raw.get("severity_default", "medium")),
                    sink_indicators=[str(x) for x in (raw.get("sink_indicators") or [])],
                    match_regex=[str(x) for x in (raw.get("match_regex") or [])],
                    compiled_regexes=regexes,
                    selector_provenance_q=str(raw.get("selector_provenance_q", "")),
                    guard_clearance_q=str(raw.get("guard_clearance_q", "")),
                    precommitted_bar=str(raw.get("precommitted_bar", "Medium+ deterministic repro + negative control")),
                    raw=raw,
                )
            )
        return rules
