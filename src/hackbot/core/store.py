"""SQLite WAL store for Hackbot v7 (`hackbot-implementation-spec.md` §2), `facts_fts`, the target brief and sidecars."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from hackbot.core.config import HackbotConfig, get_config
from hackbot.core.models import ActorObject, Fact, Observation, PatternRule, Program, Run, SessionRecord, Target
from hackbot.core.util import new_ulid, safe_json_dumps, safe_json_loads, utc_now_iso

TWIN_KINDS: tuple[str, ...] = ("routes", "graphql_ops", "flags", "sinks", "hosts")
SCHEMA_VERSION = 8
# v6 tables that v7+ replaces; dropped on first open when they hold nothing.
V6_TABLES: tuple[str, ...] = ("claims", "hypotheses", "runs", "targets")

ROLES: tuple[str, ...] = (
    "scout_lead", "scout_sub", "prover", "checker", "tiebreaker",
    "cartographer", "web_broad", "web_deep", "verifier", "jury", "chainer", "final_gate",
)
VERDICT_ROLES: tuple[str, ...] = ("prover", "checker", "tiebreaker", "web_deep", "verifier", "jury", "chainer", "final_gate")
FINAL_STATUSES: tuple[str, ...] = ("closed", "reported", "unproved")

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
    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3','mobile')),
    source_path TEXT NOT NULL,
    commit_shas_json TEXT NOT NULL DEFAULT '{}',
    shared_folder TEXT NOT NULL,
    apk_path TEXT,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','scouting','verifying','chaining','done','paused')),
    scout_ended_at TEXT,
    coverage_gaps_json TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    role TEXT NOT NULL CHECK (role IN (
        'scout_lead','scout_sub','prover','checker','tiebreaker',
        'cartographer','web_broad','web_deep','verifier','jury','chainer','final_gate'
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
    status TEXT NOT NULL DEFAULT 'running',
    last_progress_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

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

CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT REFERENCES targets(target_id),
    commit_sha TEXT,
    fact_kind TEXT NOT NULL CHECK (fact_kind IN ('policy','waf','patched','sibling','architecture','auth','unknown','primitive')),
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
        'closed','reported','unproved')),
    final_by TEXT CHECK (final_by IN ('checker','tiebreaker','verifier','final_gate')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    verdict_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    role TEXT NOT NULL CHECK (role IN (
        'prover','checker','tiebreaker','web_deep','verifier','jury','chainer','final_gate'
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
    cand_id INTEGER PRIMARY KEY REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    title TEXT NOT NULL,
    markdown TEXT NOT NULL,
    created_at TEXT NOT NULL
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
        CHECK (operator_status IN ('pending','approved','auto_submitted_neon','held','dismissed','captcha_paused')),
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
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    name TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'user_a',
    steps_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'recorded',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Variant 07 AttackGraph tables (shared Schema v8 foundation)
CREATE TABLE IF NOT EXISTS ag_assets (
    asset_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    kind TEXT NOT NULL,
    locator TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ag_evidence (
    evidence_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    flow_id TEXT,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ag_unknowns (
    unknown_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    area TEXT NOT NULL,
    reason TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0,1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ag_hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    subsystem TEXT NOT NULL,
    claim TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    priority REAL NOT NULL DEFAULT 0.5,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ag_primitives (
    primitive_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    flow_id TEXT,
    cand_id INTEGER,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(campaign_mode, status);
CREATE INDEX IF NOT EXISTS idx_runs_target_role ON runs(target_id, role, status);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id);
CREATE INDEX IF NOT EXISTS idx_obs_target_actor ON observations(target_id, actor_profile);
CREATE INDEX IF NOT EXISTS idx_cand_target_status ON candidates(target_id, status);
CREATE INDEX IF NOT EXISTS idx_verdicts_cand ON verdicts(cand_id, created_at);
CREATE INDEX IF NOT EXISTS idx_oob_probes_target ON oob_probes(target_id);
CREATE INDEX IF NOT EXISTS idx_oob_hits_probe ON oob_hits(probe_id);
CREATE INDEX IF NOT EXISTS idx_workflows_target ON workflows(target_id);
"""


OPERATOR_NOTE = "NOTE FROM THE OPERATOR: "  # how `hb hq note` marks the facts it adds
OPERATOR_NOTE_MAX = 400


def now_us() -> str:
    """UTC time to the microsecond. Priors, verdicts, questions and drafts all use it: agent 4's history sorts them by
    time as text, and a whole-second stamp sorts after every finer one in the same second."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class HuntStore:
    """Single-host SQLite store plus the flat sidecars."""

    def __init__(self, db_path: Path | str | None = None, *, config: HackbotConfig | None = None) -> None:
        self.config = config or get_config()
        self.db_path = Path(db_path) if db_path is not None else self.config.db_path
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if str(self.db_path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL;")
        self._drop_v6_tables()
        self._migrate_v7_to_v8()
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.executescript(SCHEMA_SQL)
        self._add_columns()
        self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self.conn.commit()

    def _table_exists(self, name: str) -> bool:
        return self._one("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)) is not None

    def _migrate_v7_to_v8(self) -> None:
        """Upgrade an existing v7 SQLite database in place to Schema v8 (widening CHECK constraints cleanly)."""
        ver = int(self.conn.execute("PRAGMA user_version").fetchone()[0])
        if ver != 7:
            return
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        # Recreate tables whose CHECK constraints widened in v8 while preserving 100% of existing rows.
        recreate = (
            "programs",
            "targets",
            "runs",
            "facts",
            "candidates",
            "verdicts",
            "priors",
            "reports",
        )
        saved: dict[str, tuple[list[str], list[tuple[Any, ...]]]] = {}
        for tbl in recreate:
            if not self._table_exists(tbl):
                continue
            cols = [r[1] for r in self.conn.execute(f"PRAGMA table_info({tbl})")]
            rows = [tuple(r) for r in self.conn.execute(f"SELECT {', '.join(cols)} FROM {tbl}").fetchall()]
            saved[tbl] = (cols, rows)
        # Drop triggers & FTS so facts recreates cleanly before repopulating.
        for trig in ("facts_ai", "facts_ad", "facts_au"):
            self.conn.execute(f"DROP TRIGGER IF EXISTS {trig}")
        self.conn.execute("DROP TABLE IF EXISTS facts_fts")
        for tbl in reversed(recreate):
            if tbl in saved:
                self.conn.execute(f"DROP TABLE {tbl}")
        self.conn.executescript(SCHEMA_SQL)
        for tbl in recreate:
            if tbl not in saved:
                continue
            cols, rows = saved[tbl]
            if not rows:
                continue
            placeholders = ", ".join("?" * len(cols))
            self.conn.executemany(f"INSERT INTO {tbl}({', '.join(cols)}) VALUES ({placeholders})", rows)
        self.conn.execute("PRAGMA user_version=8")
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
            ],
            "runs": [
                ("sent_after_ts", "TEXT"),
                ("last_seen_turn_ts", "TEXT"),
                ("queued_row_id", "INTEGER"),
                ("queued_at", "TEXT"),
                ("nudge_count", "INTEGER NOT NULL DEFAULT 0"),
                ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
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
        }
        for table, columns in added.items():
            have = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in columns:
                if name not in have:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def _drop_v6_tables(self) -> None:
        """v7 replaces v6's targets, runs, hypotheses and claims outright; refuse rather than drop real v6 data."""
        if int(self.conn.execute("PRAGMA user_version").fetchone()[0]) >= SCHEMA_VERSION:
            return
        have = {r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not ({"claims", "hypotheses"} & have):
            return
        full = [t for t in V6_TABLES if t in have and self.conn.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone()]
        if full:
            raise RuntimeError(f"{self.db_path} holds v6 data in {', '.join(full)}; move it aside before running v7")
        self.conn.execute("PRAGMA foreign_keys=OFF;")
        for t in ("observations", "actor_objects", "sessions", "facts"):
            # Their foreign keys name v6's targets; recreated empty below when they hold nothing.
            if t in have and not self.conn.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone():
                self.conn.execute(f"DROP TABLE {t}")
        for t in V6_TABLES:
            if t in have:
                self.conn.execute(f"DROP TABLE {t}")
        self.conn.commit()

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

    def list_programs(self, *, signal_gated: int | None = None, platform: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM programs WHERE 1=1"
        args: list[Any] = []
        if signal_gated is not None:
            sql += " AND signal_gated=?"
            args.append(int(signal_gated))
        if platform is not None:
            sql += " AND platform=?"
            args.append(platform)
        return self._all(sql + " ORDER BY updated_at DESC", args)

    # ------------------------------------------------------------------ targets
    def upsert_target(self, t: Target) -> None:
        self.conn.execute(
            """
            INSERT INTO targets(
                target_id, program_id, campaign_mode, freshness_tier, ev_score, surface_type,
                source_path, commit_shas_json, shared_folder, apk_path, status, scout_ended_at,
                coverage_gaps_json, updated_at
            ) VALUES (
                :target_id, :program_id, :campaign_mode, :freshness_tier, :ev_score, :surface_type,
                :source_path, :commit_shas_json, :shared_folder, :apk_path, :status, :scout_ended_at,
                :coverage_gaps_json, :updated_at
            )
            ON CONFLICT(target_id) DO UPDATE SET
                campaign_mode=excluded.campaign_mode,
                freshness_tier=excluded.freshness_tier,
                ev_score=excluded.ev_score,
                surface_type=excluded.surface_type,
                source_path=excluded.source_path,
                commit_shas_json=excluded.commit_shas_json,
                shared_folder=excluded.shared_folder,
                apk_path=excluded.apk_path,
                status=excluded.status,
                scout_ended_at=excluded.scout_ended_at,
                coverage_gaps_json=excluded.coverage_gaps_json,
                updated_at=excluded.updated_at
            """,
            asdict(t),
        )
        self.conn.commit()

    def get_target(self, target_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM targets WHERE target_id=?", (target_id,))

    def list_targets(self, *, status: str | None = None, campaign_mode: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM targets WHERE 1=1"
        args: list[Any] = []
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        if campaign_mode is not None:
            sql += " AND campaign_mode=?"
            args.append(campaign_mode)
        return self._all(sql + " ORDER BY ev_score DESC, updated_at DESC", args)

    def set_target_status(self, target_id: str, status: str) -> None:
        self.conn.execute("UPDATE targets SET status=?, updated_at=? WHERE target_id=?", (status, utc_now_iso(), target_id))
        self.conn.commit()

    def update_target_status(self, target_id: str, status: str) -> None:
        self.set_target_status(target_id, status)

    def set_scout_ended(self, target_id: str, coverage_gaps: Any) -> None:
        now = utc_now_iso()
        self.conn.execute(
            "UPDATE targets SET scout_ended_at=COALESCE(scout_ended_at, ?), coverage_gaps_json=?, updated_at=? WHERE target_id=?",
            (now, safe_json_dumps(coverage_gaps), now, target_id),
        )
        self.conn.commit()

    def begin_scout(self, target_id: str, commit_shas: dict[str, str]) -> None:
        """A new run over the target (the first or a rerun): the commits it hunts, and no scout end or gaps yet."""
        self.conn.execute(
            "UPDATE targets SET commit_shas_json=?, scout_ended_at=NULL, coverage_gaps_json=NULL, updated_at=? WHERE target_id=?",
            (safe_json_dumps(commit_shas), utc_now_iso(), target_id),
        )
        self.conn.commit()

    def commit_shas(self, target_id: str) -> dict[str, str]:
        t = self.get_target(target_id)
        return dict(safe_json_loads(t["commit_shas_json"], {})) if t else {}

    def count_triaged_bootstrap_vdps(self) -> int:
        row = self._one(
            """
            SELECT COUNT(*) AS cnt FROM reports r
            JOIN candidates c ON c.cand_id = r.cand_id
            JOIN targets t ON t.target_id = c.target_id
            WHERE t.campaign_mode = 'signal_bootstrap'
              AND r.operator_status IN ('approved','auto_submitted_neon')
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
                nudge_count, retry_count, status, last_progress_at, started_at, ended_at
            ) VALUES (
                :run_id, :target_id, :role, :harness, :model_id, :model_family, :chat_id, :session_id,
                :session_title, :parent_run_id, :script_mode, :cap_token_hash, :current_cand_id,
                :verdicts_seen_at, :sent_after_ts, :last_seen_turn_ts, :queued_row_id, :queued_at,
                :nudge_count, :retry_count, :status, :last_progress_at, :started_at, :ended_at
            )
            """,
            asdict(r),
        )
        self.conn.commit()

    def update_run_sync(
        self,
        run_id: str,
        *,
        sent_after_ts: str | None = None,
        last_seen_turn_ts: str | None = None,
        queued_row_id: int | None = None,
        queued_at: str | None = None,
        nudge_count: int | None = None,
        retry_count: int | None = None,
        clear_queued: bool = False,
    ) -> None:
        """Persist orchestrator turn-sync state in SQLite so restarts never trigger false transitions (§3.7 #2)."""
        sets: list[str] = []
        vals: list[Any] = []
        if sent_after_ts is not None:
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
        if not sets:
            return
        vals.append(run_id)
        self.conn.execute(f"UPDATE runs SET {', '.join(sets)} WHERE run_id=?", vals)
        self.conn.commit()

    def get_run(self, run_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM runs WHERE run_id=?", (run_id,))

    def get_run_by_token_hash(self, token_hash: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM runs WHERE cap_token_hash=?", (token_hash,))

    def list_runs(
        self, *, status: str | None = None, target_id: str | None = None, role: str | None = None
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM runs WHERE 1=1"
        args: list[Any] = []
        for col, val in (("status", status), ("target_id", target_id), ("role", role)):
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
        if token_run["role"] != "scout_lead" or not session_id or session_id == token_run["session_id"]:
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

    def set_cap_token_hash(self, run_id: str, token_hash: str) -> None:
        self.conn.execute("UPDATE runs SET cap_token_hash=? WHERE run_id=?", (token_hash, run_id))
        self.conn.commit()

    def set_current_cand(self, run_id: str, cand_id: int | None) -> None:
        now = utc_now_iso()
        self.conn.execute("UPDATE runs SET current_cand_id=?, last_progress_at=? WHERE run_id=?", (cand_id, now, run_id))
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

    def count_candidates(self, target_id: str) -> int:
        row = self._one("SELECT COUNT(*) AS c FROM candidates WHERE target_id=?", (target_id,))
        return int(row["c"]) if row else 0

    def next_queued(self, target_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM candidates WHERE target_id=? AND status='queued' ORDER BY cand_id ASC LIMIT 1", (target_id,))

    def next_queued_prioritized(self, target_id: str) -> sqlite3.Row | None:
        """Priority verification queue (§3.7 #7): OOB / CANARY_LEAK / chain_of / High|Critical first."""
        rows = self._all("SELECT * FROM candidates WHERE target_id=? AND status='queued' ORDER BY cand_id ASC", (target_id,))
        if not rows:
            return None

        def _score(r: sqlite3.Row) -> tuple[int, int]:
            story = f"{r['title']} {r['attacker_story']}".lower()
            prio = 0
            if "oob_" in story or "interactsh" in story:
                prio += 40
            if "canary_leak" in story or "canary" in story:
                prio += 30
            if safe_json_loads(r["chain_of_json"], []):
                prio += 25
            if any(k in story for k in ("critical", "high", "rce", "ssrf", "account takeover", "ato", "sqli")):
                prio += 15
            return (-prio, int(r["cand_id"]))

        return min(rows, key=_score)

    def open_candidates(self, target_id: str) -> int:
        row = self._one(
            "SELECT COUNT(*) AS c FROM candidates WHERE target_id=? AND status NOT IN ('closed','reported','unproved')",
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
            WHERE c.reporter_run_id=? AND c.status IN ('closed','reported','unproved')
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
        return self._one("SELECT * FROM drafts WHERE cand_id=?", (int(cand_id),))

    # ------------------------------------------------------------------ reports
    def add_report(
        self, *, cand_id: int, written_by: str, title: str, markdown: str, self_proved: bool, auto_submit_after: str
    ) -> str:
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

    # --------------------------------------------------------------------- asks (removed in v8; safe no-op on fresh DBs)
    def list_asks(self, cand_id: int) -> list[sqlite3.Row]:
        if not self._table_exists("asks"):
            return []
        return self._all(
            """
            SELECT a.*, r.role AS from_role FROM asks a LEFT JOIN runs r ON r.run_id = a.from_run_id
            WHERE a.cand_id=? ORDER BY a.created_at ASC, a.rowid ASC
            """,
            (int(cand_id),),
        )

    def answered_since(self, target_id: str, since: str | None) -> bool:
        if not self._table_exists("asks"):
            return False
        row = self._one(
            """
            SELECT 1 FROM asks a JOIN candidates c ON c.cand_id = a.cand_id
            WHERE c.target_id=? AND a.answered_at IS NOT NULL AND (? IS NULL OR a.answered_at > ?) LIMIT 1
            """,
            (target_id, since, since),
        )
        return row is not None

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
    ) -> str:
        hid = hit_id or new_ulid("ooh_")
        self.conn.execute(
            "INSERT INTO oob_hits(hit_id, probe_id, target_id, protocol, remote_ip, raw_request, received_at) VALUES (?,?,?,?,?,?,?)",
            (hid, probe_id, target_id, protocol, remote_ip, raw_request, utc_now_iso()),
        )
        self.conn.commit()
        return hid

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

    # ------------------------------------------------- v8 Workflows (Add-On A)
    def upsert_workflow(
        self,
        *,
        target_id: str,
        name: str,
        actor: str,
        steps: list[dict[str, Any]],
        workflow_id: str | None = None,
        status: str = "recorded",
    ) -> str:
        wid = workflow_id or new_ulid("wf_")
        now = utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO workflows(workflow_id, target_id, name, actor, steps_json, status, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(workflow_id) DO UPDATE SET
                name=excluded.name,
                actor=excluded.actor,
                steps_json=excluded.steps_json,
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            (wid, target_id, name, actor, safe_json_dumps(steps), status, now, now),
        )
        self.conn.commit()
        return wid

    def get_workflow(self, workflow_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM workflows WHERE workflow_id=?", (workflow_id,))

    def list_workflows(self, target_id: str) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM workflows WHERE target_id=? ORDER BY updated_at DESC", (target_id,))

    def compact_brief(self, target_id: str, *, max_lines: int = 40) -> str:
        """<= 40-line durable SQLite state snapshot for Droid `PreCompact` hook (`hb compact-brief`)."""
        t = self.get_target(target_id)
        if t is None:
            return f"TARGET: {target_id} (not found)"
        p = self.get_program(str(t["program_id"]))
        lines = [
            f"=== HACKBOT COMPACT BRIEF ({target_id}, surface={t['surface_type']}, status={t['status']}) ===",
        ]
        if p:
            lines.append(f"PROGRAM: {p['handle']} ({p['platform']}) anti_ai={p['anti_ai_status']} max_rps={p['max_rps']}")
        sess = self._all("SELECT actor_profile, updated_at, expires_at FROM sessions WHERE target_id=? ORDER BY actor_profile", (target_id,))
        if sess:
            lines.append("SESSIONS: " + ", ".join(f"{r['actor_profile']}(upd={str(r['updated_at'])[:19]})" for r in sess))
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
        wfs = self.list_workflows(target_id)
        if wfs:
            lines.append("WORKFLOWS: " + ", ".join(f"{w['workflow_id']}({w['name']})" for w in wfs[:5]))
        probes = self.list_oob_probes(target_id)
        if probes:
            hits = self.list_oob_hits(target_id=target_id)
            lines.append(f"OOB: {len(probes)} probes, {len(hits)} hits")
        facts = self._all(
            "SELECT fact_kind, summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND superseded_by IS NULL ORDER BY created_at DESC LIMIT 15",
            (t["program_id"], target_id),
        )
        for f in facts:
            if len(lines) >= max_lines - 1:
                break
            lines.append(f"{str(f['fact_kind']).upper()}: {' '.join(str(f['summary']).split())[:140]}")
        return "\n".join(lines[:max_lines])

    # ------------------------------------------------- sessions & actor_objects
    def upsert_session(self, s: SessionRecord) -> None:
        self.conn.execute(
            """
            INSERT INTO sessions(
                session_id, target_id, actor_profile, cookies_json, headers_json, jwt_raw, expires_at, status, updated_at
            ) VALUES (
                :session_id, :target_id, :actor_profile, :cookies_json, :headers_json, :jwt_raw, :expires_at, :status, :updated_at
            )
            ON CONFLICT(target_id, actor_profile) DO UPDATE SET
                cookies_json=excluded.cookies_json,
                headers_json=excluded.headers_json,
                jwt_raw=excluded.jwt_raw,
                expires_at=excluded.expires_at,
                status=excluded.status,
                updated_at=excluded.updated_at
            """,
            asdict(s),
        )
        self.conn.commit()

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
    ) -> None:
        self.upsert_session(
            SessionRecord(
                session_id=new_ulid("sess_"),
                target_id=target_id,
                actor_profile=actor_profile,
                cookies_json=safe_json_dumps(cookies or {}),
                headers_json=safe_json_dumps(headers or {}),
                jwt_raw=jwt_raw,
                expires_at=expires_at,
                status=status,
                updated_at=utc_now_iso(),
            )
        )

    def get_session(self, target_id: str, actor_profile: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM sessions WHERE target_id=? AND actor_profile=?", (target_id, actor_profile))

    def list_sessions(self, target_id: str | None = None) -> list[sqlite3.Row]:
        if target_id:
            return self._all("SELECT * FROM sessions WHERE target_id=? ORDER BY actor_profile", (target_id,))
        return self._all("SELECT * FROM sessions ORDER BY target_id, actor_profile")

    def set_session_status(self, target_id: str, actor_profile: str, status: str) -> None:
        self.conn.execute(
            "UPDATE sessions SET status=?, updated_at=? WHERE target_id=? AND actor_profile=?",
            (status, utc_now_iso(), target_id, actor_profile),
        )
        self.conn.commit()

    def count_target_sessions(self, target_id: str) -> int:
        row = self._one("SELECT COUNT(*) AS cnt FROM sessions WHERE target_id=?", (target_id,))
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
        return self._one("SELECT * FROM observations WHERE flow_id=?", (flow_id,))

    def list_observations(self, target_id: str, *, limit: int = 100) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM observations WHERE target_id=? ORDER BY ts DESC LIMIT ?", (target_id, limit))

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
            return self._all(
                "SELECT * FROM actor_objects WHERE target_id=? AND actor=? ORDER BY created_at ASC", (target_id, actor)
            )
        return self._all("SELECT * FROM actor_objects WHERE target_id=? ORDER BY created_at ASC", (target_id,))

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
            return self._all(sql, args)
        except sqlite3.OperationalError:
            fallback_args = ['"' + q.replace('"', '""') + '"', *args[1:]]
            return self._all(sql, fallback_args)

    def compile_target_brief(self, target_id: str, *, max_lines: int = 50) -> list[str]:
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
        rows = self._all(
            """
            SELECT fact_kind, summary FROM facts
            WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND superseded_by IS NULL
            ORDER BY CASE fact_kind WHEN 'policy' THEN 0 WHEN 'auth' THEN 1 WHEN 'waf' THEN 2
                                    WHEN 'architecture' THEN 3 WHEN 'sibling' THEN 4 ELSE 5 END,
                     created_at DESC
            LIMIT 30
            """,
            (t["program_id"], target_id),
        )
        for r in rows:
            if len(lines) >= max_lines - 4:
                break
            summary = " ".join(str(r["summary"]).split())
            # The Operator's own notes (scope, rules) are shown whole; other facts are cut to keep the brief short.
            cut = len(OPERATOR_NOTE) + OPERATOR_NOTE_MAX if summary.startswith(OPERATOR_NOTE) else 180
            lines.append(f"{r['fact_kind'].upper()}: {summary[:cut]}")
        if p:
            key = self.twin_key(str(p["handle"]))
            counts = [f"{k}={len(self.read_twin_sidecar(str(p['handle']), k))}" for k in TWIN_KINDS]
            lines.append(f"TWIN: var/twins/{key}/ ({', '.join(counts)}); patterns in patterns/")
        by_status = {r["status"]: r["n"] for r in self._all("SELECT status, COUNT(*) AS n FROM candidates WHERE target_id=? GROUP BY status", (target_id,))}
        if by_status:
            lines.append("CANDIDATES: " + ", ".join(f"{k}={v}" for k, v in sorted(by_status.items())))
        return lines[:max_lines]

    # --------------------------------------------------------------- sidecars
    def append_event(self, event_kind: str, payload: dict[str, Any]) -> None:
        path = self.config.events_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": utc_now_iso(), "kind": event_kind, **payload}
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")

    def candidate_dir(self, cand_id: int) -> Path:
        """`var/candidates/<cand_id>/`: change sets, build output, reports."""
        return self.config.var_dir / "candidates" / str(int(cand_id))

    def twin_key(self, program_handle: str) -> str:
        """Programs sharing code share twins (`shared_code_family`); a name that could leave the folder never names one."""
        row = self._one("SELECT shared_code_family FROM programs WHERE handle=? AND shared_code_family IS NOT NULL LIMIT 1", (program_handle,))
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
            surfaces = list(raw.get("surface_types") or raw.get("surfaces") or [])
            if not surfaces and raw.get("surface_type"):
                surfaces = [str(raw["surface_type"])]
            rules.append(
                PatternRule(
                    pattern_id=str(raw.get("pattern_id") or raw.get("id") or yml.stem),
                    name=str(raw.get("name") or raw.get("title") or yml.stem),
                    surface_types=[str(s) for s in surfaces],
                    domain_skill=str(raw.get("domain_skill", "bb-scout")),
                    severity_default=str(raw.get("severity_default", "medium")),
                    sink_indicators=[str(x) for x in (raw.get("sink_indicators") or [])],
                    match_regex=[str(x) for x in (raw.get("match_regex") or [])],
                    compiled_regexes=regexes,
                    selector_provenance_q=str(raw.get("selector_provenance_q", "")),
                    guard_clearance_q=str(raw.get("guard_clearance_q", "")),
                    precommitted_bar=str(raw.get("precommitted_bar", "")),
                    raw=raw,
                )
            )
        return rules
