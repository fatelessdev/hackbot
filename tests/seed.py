"""v7 rows for gateway tests: a web program and target, and runs with their capability tokens."""

from __future__ import annotations

from hackbot.models import Run
from hackbot.store import HuntStore
from hackbot.util import generate_cap_token, utc_now_iso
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


def seed_web_target(store: HuntStore) -> tuple[str, str]:
    prog = make_program(
        "prg_gw",
        platform="bugcrowd",
        handle="acme-bc",
        scope_obj={"include": ["api.example.com"], "exclude": ["admin.example.com"], "blocked_paths": ["/logout"]},
        max_rps=0.8,
    )
    store.upsert_program(prog)
    shared = store.config.work_dir / "tgt_gw" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target("tgt_gw", "prg_gw", surface_type="web", status="scouting", shared_folder=str(shared))
    store.upsert_target(tgt)
    return prog.program_id, tgt.target_id
