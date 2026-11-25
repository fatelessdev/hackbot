"""Domain models, SQLite table dataclasses, and JSON contracts for Hackbot v6 Final."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Program:
    program_id: str
    platform: str  # hackerone | bugcrowd | intigriti | web3 | oss
    handle: str
    scope_json: str
    approved_scope_hash: str
    approved_by: str
    updated_at: str
    signal_gated: int = 0
    auto_signup_allowed: int = 1
    max_rps: float = 0.8
    shared_code_family: str | None = None
    required_headers_json: str = "{}"
    status: str = "active"


@dataclass(slots=True)
class Target:
    target_id: str
    program_id: str
    campaign_mode: str  # signal_bootstrap | bounty_ev
    surface_type: str  # code | web | web3
    exec_mode: str  # fast_pass | fast_strike | conveyor | deep_hunt | deep_swarm
    updated_at: str
    freshness_tier: str = "normal"
    workstream_session_id: str | None = None
    status: str = "queued"
    ev_score: float = 0.0
    budget_reqs: int = 5000
    spent_reqs: int = 0
    kill_at: str | None = None


@dataclass(slots=True)
class Run:
    run_id: str
    target_id: str
    task_kind: str
    resource_class: str  # light_io | browser | heavy_compute | deep_swarm
    harness: str  # acp.daemon-droid | agy | opencode
    model_id: str
    model_family: str
    script_mode: str  # on | off
    cap_token_hash: str
    token_scope: str  # hunter | falsifier
    last_progress_at: str
    started_at: str
    chat_id: str | None = None
    allow_subagents: int = 0
    assigned_hyp_ids_json: str = "[]"
    scoped_claim_id: str | None = None
    status: str = "queued"
    loop_strike_count: int = 0
    ended_at: str | None = None


@dataclass(slots=True)
class SessionRecord:
    session_id: str
    target_id: str
    actor_profile: str  # user_a | user_b | admin
    updated_at: str
    cookies_json: str = "{}"
    headers_json: str = "{}"
    jwt_raw: str | None = None
    expires_at: str | None = None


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


@dataclass(slots=True)
class ActorObject:
    obj_id: str
    target_id: str
    actor: str
    entity_type: str
    field_name: str
    value: str
    created_at: str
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


@dataclass(slots=True)
class Hypothesis:
    hyp_id: str
    target_id: str
    source: str  # slice | sweep | sweep_id_swap | twin_diff | recon | watcher | post_run_review | pattern
    domain_skill: str
    endpoint_or_commit: str
    boundary: str
    title: str
    slice_spec_json: str
    precommitted_bar: str
    status: str  # queued | running | claimed | dead_end | blocked
    updated_at: str
    attempt_hashes_json: str = "[]"
    fast_pass_done: int = 0
    assigned_run_id: str | None = None
    blocker_reason: str | None = None
    proof_flow_id: str | None = None
    code_ref: str | None = None


@dataclass(slots=True)
class Claim:
    claim_id: str
    target_id: str
    hyp_id: str
    builder_run_id: str
    builder_family: str
    authored_by: str  # workhorse | neon | opus
    severity_est: str  # low | medium | high | critical
    cvss_vector: str
    cwe: str
    root_cause_hash: str
    dedup_fingerprint: str
    precommitted_bar: str
    repro_cmd: str
    neg_control_cmd: str
    bundle_dir: str
    bundle_sha256: str
    created_at: str
    mech_gate_status: str = "pending"
    mech_gate_json: str = "{}"
    falsifier_model: str | None = None
    falsifier_verdict: str = "pending"  # pending | needs_clarification | stage | reject
    clarification_q: str | None = None
    clarification_a: str | None = None
    ratchet_note: str | None = None
    finding_chat_id: str | None = None
    auto_submit_after: str | None = None
    neon_submit_gate_verdict: str | None = None  # submit_approved | hold | reject
    submission_url: str | None = None
    human_status: str = "pending"  # pending | approved | auto_submitted_neon | held | dismissed | captcha_paused
    human_reason: str | None = None


@dataclass(slots=True)
class SliceArtifact:
    slice_id: str
    tier: int
    surface_type: str
    entry_points: list[str]
    auth_guards: list[str]
    state_mutations: list[str]
    cross_crate_consumers: list[str]
    twin_matches: list[str]
    pattern_refs: list[str]
    selector_provenance_q: str
    guard_clearance_q: str
    comment_claims_to_falsify: list[str]
    upstream_pins: list[str]
    trace_the_consumer_check: str
    tight_loop_cmd: str
    bounded_ranges: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PointerEnvelope:
    run_id: str
    target_id: str
    surface_type: str
    workspace_dir: str
    script_mode: str
    allow_subagents: bool
    target_brief_lines: list[str]
    assigned_hyp_ids: list[str]
    slice_spec: dict[str, Any]
    hb_cli_examples: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PostRunReviewDecision:
    target_id: str
    trigger: str
    completed_runs: list[str]
    claims_summary: list[dict[str, Any]]
    dead_ends: list[dict[str, Any]]
    new_facts: list[dict[str, Any]]
    proposed_hypotheses: list[dict[str, Any]]
    target_action: str  # PROMOTE_WORKSTREAM | DISPATCH_SLICE | ARCHIVE


@dataclass(slots=True)
class CleanRoomFalsifyDecision:
    claim_id: str
    token_scope: str
    verdict: str  # STAGE | REJECT | NEEDS_CLARIFICATION
    clarification_q: str | None
    ratchet_note: str | None
    severity_est: str
    cvss_vector: str
    verified_repro_diff: str


@dataclass(slots=True)
class FinalSubmitGateDecision:
    claim_id: str
    program_handle: str
    verdict: str  # SUBMIT_APPROVED | HOLD | REJECT
    policy_exclusion_check: str
    dedup_check: str
    polished_title: str
    polished_markdown_path: str
    target_browser_profile: str = "bounty-chrome"
    hold_reason: str | None = None
    polished_markdown: str = ""


@dataclass(slots=True)
class PatternRule:
    pattern_id: str
    name: str
    surface_types: list[str]
    domain_skill: str
    severity_default: str
    sink_indicators: list[str]
    match_regex: list[str]
    compiled_regexes: list[re.Pattern[str]]
    selector_provenance_q: str
    guard_clearance_q: str
    precommitted_bar: str
    raw: dict[str, Any] = field(default_factory=dict)


# facts.fact_kind (spec §2 DDL)
FACT_KINDS: tuple[str, ...] = ("policy", "waf", "patched", "sibling", "architecture", "auth")


def severity_floor(campaign_mode: str) -> str:
    """The lowest severity a target's claims may have (Operator, 2026-11-25): Medium+ while the first VDPs build Signal
    (`signal_bootstrap`, master architecture), Low+ on paid programs, where a valid Low is resolved and paid."""
    return "Medium+" if str(campaign_mode) == "signal_bootstrap" else "Low+"


def with_floor(bar: str, campaign_mode: str) -> str:
    """*bar* starting with the target's floor, whatever floor it was written with (a hunter's `--bar`, a follow-up's,
    the sweep's): a calibration VDP's Medium+ can't be lowered by the text a model chose."""
    text = str(bar or "").strip()
    for old in ("Low+ ", "Medium+ "):
        if text.startswith(old):
            text = text[len(old):]
            break
    return f"{severity_floor(campaign_mode)} {text}".strip()
