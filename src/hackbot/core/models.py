"""Dataclasses for the Hackbot v8 tables."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ProjectionContext:
    """Zero-trust capability context carried from verified capability tokens into store/gateway projections."""

    run_id: str | None = None
    role: str | None = None
    wave_epoch: int = 1
    cand_id: int | None = None
    allowed_ops: frozenset[str] = frozenset()


ANTI_AI_STATUSES: tuple[str, ...] = ("allowed", "restricted", "prohibited", "unknown")
ELIGIBLE_ANTI_AI_STATUSES: frozenset[str] = frozenset({"allowed", "restricted"})


def is_anti_ai_eligible(status: str | None, *, allow_local_fixture: bool = False) -> bool:
    """Fail-closed Anti-AI gate: only an Operator-verified `allowed`/`restricted` program (or a local fixture) may be tested."""
    if allow_local_fixture:
        return True
    return str(status or "unknown").strip().lower() in ELIGIBLE_ANTI_AI_STATUSES
@dataclass(slots=True)
class Program:
    program_id: str
    platform: str  # hackerone | bugcrowd | intigriti | yeswehack | web3 | oss
    handle: str
    scope_json: str
    approved_scope_hash: str
    approved_by: str
    updated_at: str
    signal_gated: int = 0
    auto_signup_allowed: int = 1
    max_rps: float = 2.0
    shared_code_family: str | None = None
    required_headers_json: str = "{}"
    anti_ai_status: str = "unknown"  # allowed | restricted | prohibited | unknown
    policy_text: str = ""
    status: str = "active"


@dataclass(slots=True)
class Target:
    target_id: str
    program_id: str
    campaign_mode: str  # signal_bootstrap | bounty_ev
    surface_type: str  # code | web | web3 | mobile
    source_path: str
    shared_folder: str
    updated_at: str
    freshness_tier: str = "normal"
    ev_score: float = 0.0
    ev_pinned: int = 0
    commit_shas_json: str = "{}"
    last_audited_shas_json: str = "{}"
    apk_path: str | None = None
    status: str = "queued"  # queued | scouting | verifying | chaining | done | paused | archived
    paused_from_status: str | None = None
    scout_ended_at: str | None = None
    coverage_gaps_json: str | None = None
    web_variant: str | None = None
    hunt_epoch: int = 1


@dataclass(slots=True)
class Run:
    run_id: str
    target_id: str
    role: str  # scout_lead | scout_sub | prover | checker | tiebreaker | cartographer | web_broad | web_deep | verifier | chainer | final_gate
    harness: str
    model_id: str
    model_family: str
    script_mode: str  # on | off
    last_progress_at: str
    started_at: str
    chat_id: str | None = None
    session_id: str | None = None
    session_title: str | None = None
    parent_run_id: str | None = None
    cap_token_hash: str | None = None  # None for scout_sub: it uses its lead's token
    current_cand_id: int | None = None
    verdicts_seen_at: str | None = None
    sent_after_ts: str | None = None
    last_seen_turn_ts: str | None = None
    queued_row_id: int | None = None
    queued_at: str | None = None
    nudge_count: int = 0
    retry_count: int = 0
    context_tokens: int = 0
    retry_after_at: str | None = None
    silent_nudge_at: str | None = None
    silent_nudge_cand_id: int | None = None
    unattended_count: int | None = None
    unattended_at: str | None = None
    nudged_cand_id: int | None = None
    watchdog_state_json: str | None = None
    status: str = "running"
    ended_at: str | None = None
    hunt_epoch: int = 1
    wave: int = 1
    wave_epoch: int = 1

    def __post_init__(self) -> None:
        if self.wave_epoch != 1 and self.wave == 1:
            self.wave = int(self.wave_epoch)
        elif self.wave != 1 and self.wave_epoch == 1:
            self.wave_epoch = int(self.wave)


@dataclass(slots=True)
class SessionRecord:
    session_id: str
    target_id: str
    actor_profile: str  # validated named principal slug (e.g. user_a, user_b, user_c, staff, admin)
    updated_at: str
    program_id: str = ""  # resolved from target_id if omitted
    cookies_json: str = "{}"
    headers_json: str = "{}"
    jwt_raw: str | None = None
    expires_at: str | None = None
    status: str = "valid"


@dataclass(slots=True)
class Observation:
    flow_id: str
    ts: str
    target_id: str
    actor_profile: str
    host: str
    method: str
    path_shape: str
    status: int
    body_hash: str
    body_len: int
    flow_file_ref: str
    scope_status: str
    content_type: str | None = None
    entities_json: str = "{}"
    unreliable: int = 0
    run_id: str | None = None


@dataclass(slots=True)
class ActorObject:
    obj_id: str
    target_id: str
    actor: str
    entity_type: str
    field_name: str
    value: str
    created_at: str
    program_id: str = ""  # resolved from target_id if omitted
    parent_org_id: str | None = None
    read_verify_flow_id: str | None = None
    canary_token: str | None = None


@dataclass(slots=True)
class Fact:
    fact_id: str
    program_id: str
    fact_kind: str  # policy | waf | patched | sibling | architecture | auth
    summary: str
    created_at: str
    target_id: str | None = None
    commit_sha: str | None = None
    proof_flow_id: str | None = None
    superseded_by: str | None = None
    run_id: str | None = None
    wave: int = 1
    wave_epoch: int = 1

    def __post_init__(self) -> None:
        if self.wave_epoch != 1 and self.wave == 1:
            self.wave = int(self.wave_epoch)
        elif self.wave != 1 and self.wave_epoch == 1:
            self.wave_epoch = int(self.wave)


import re

# Recommended canonical fact_kind slugs (any clean lowercase slug matching FACT_KIND_RE is accepted).
FACT_KINDS: tuple[str, ...] = (
    "policy",
    "waf",
    "patched",
    "sibling",
    "architecture",
    "auth",
    "authz",
    "idor",
    "ssrf",
    "sqli",
    "xss",
    "massassign",
    "workflow",
    "crypto",
    "credential",
    "endpoint",
    "sink",
    "gate",
    "ruled_out",
    "unknown",
    "primitive",
)
# Prior-wave facts of these kinds are hidden from Wave 2+ callers to prevent cognitive anchoring.
WAVE_ISOLATED_FACT_KINDS: tuple[str, ...] = ("ruled_out", "gate", "unknown")
CLOSURE_FACT_KINDS: tuple[str, ...] = ("ruled_out", "gate", "patched")
FACT_KIND_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def normalize_fact_kind(raw: str) -> str:
    """Validate and normalize a durable fact_kind slug (lowercase `[a-z][a-z0-9_-]{0,31}`)."""
    kind = str(raw or "").strip().lower()
    if not FACT_KIND_RE.match(kind):
        raise ValueError(f"fact_kind must be a lowercase slug (^[a-z][a-z0-9_-]{{0,31}}$), got {raw!r}")
    canonical = re.sub(r"[-_]+", "_", kind)
    if canonical in CLOSURE_FACT_KINDS and kind not in CLOSURE_FACT_KINDS:
        raise ValueError(f"use canonical closure fact_kind {canonical!r} instead of {raw!r}")
    return kind


def severity_floor(campaign_mode: str) -> str:
    """The lowest severity a target's reports may have (Operator, 2026-11-25): Medium+ while the first VDPs build Signal
    (`signal_bootstrap`, master architecture), Low+ on paid programs, where a valid Low is resolved and paid."""
    return "Medium+" if str(campaign_mode) == "signal_bootstrap" else "Low+"
