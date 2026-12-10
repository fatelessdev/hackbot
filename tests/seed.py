"""v7 rows for gateway tests: a web program and target, and runs with their capability tokens."""

from __future__ import annotations

from hackbot.core.models import Run
from hackbot.core.store import HuntStore
from hackbot.core.util import generate_cap_token, utc_now_iso
from tests.conftest import make_program, make_target


def seed_run(store: HuntStore, *, run_id: str = "run_hunt1", target_id: str = "tgt_gw", role: str = "scout_lead") -> str:
    """A running session of *role* on *target_id*; returns its raw token."""
    raw_tok, tok_hash = generate_cap_token()
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            role=role,
            harness="acp.daemon-droid",
            model_id=f"custom:model-{role}",
            model_family="x",
            script_mode="off",
            cap_token_hash=tok_hash,
            session_id=f"sess-{run_id}",
            session_title=role,
            last_progress_at=now,
            started_at=now,
        )
    )
    return raw_tok


def seed_web_target(store: HuntStore, *, anti_ai_status: str = "allowed", policy_text: str = "") -> tuple[str, str]:
    prog = make_program(
        "prg_gw",
        platform="bugcrowd",
        handle="acme-bc",
        scope_obj={"include": ["api.example.com"], "exclude": ["admin.example.com"], "blocked_paths": ["/logout"]},
        max_rps=0.8,
        anti_ai_status=anti_ai_status,
        policy_text=policy_text,
    )
    store.upsert_program(prog)
    shared = store.config.work_dir / "tgt_gw" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target("tgt_gw", "prg_gw", surface_type="web", status="scouting", shared_folder=str(shared))
    store.upsert_target(tgt)
    return prog.program_id, tgt.target_id


def prior(store: HuntStore, run_id: str, cand_id: int, stance: str = "real", severity: str = "high") -> None:
    """Agent 3 or 4's own reading (`hb prior`), which its verdict needs first."""
    store.add_prior(cand_id=cand_id, run=store.get_run(run_id), stance=stance, severity=severity, view="read the code: reachable")


def proved_through_agent_4(
    store: HuntStore,
    cand_id: int,
    *,
    severity: str = "high",
    cvss: str = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    filing: tuple[str, str | None] = ("approve", None),
    minutes: int = 10,
    report: tuple[str, str] = ("Owner check missing in transfer", "## Summary\nIt is."),
) -> str:
    """Agents 2 and 3 prove *cand_id* (agent 3 writes the draft), agent 4 proves it and files its report; returns the
    report id. Runs `run_prover`, `run_checker` and `run_tiebreaker` must exist on the candidate's target."""
    from hackbot.runtime.pipeline import record_verdict

    proof = {"exploit_cmd": "cargo test exploit", "control_cmd": "cargo test control", "severity": severity, "cvss_vector": cvss, "cwe": "CWE-862"}
    store.set_candidate_status(cand_id, "proving")
    store.set_current_cand("run_prover", cand_id)
    record_verdict(store, store.get_run("run_prover"), cand_id, "proved", "drained", **proof)
    store.set_current_cand("run_checker", cand_id)
    prior(store, "run_checker", cand_id)
    record_verdict(store, store.get_run("run_checker"), cand_id, "proved", "reran it", report=("Draft", "draft"), **proof)
    store.set_current_cand("run_tiebreaker", cand_id)
    prior(store, "run_tiebreaker", cand_id)
    record_verdict(store, store.get_run("run_tiebreaker"), cand_id, "proved", "reran it too", report=report, filing=filing,
                   auto_submit_minutes=minutes, **proof)
    rep = store.report_for(cand_id)
    assert rep is not None
    return str(rep["report_id"])
