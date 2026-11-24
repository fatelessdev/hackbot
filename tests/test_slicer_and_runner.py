from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from tests.conftest import make_program, make_target

from hackbot.config import BASE_CLI_TOOLS, HackbotConfig, restrict_tool_ids_for
from hackbot.ipc import OP_CHANGE_SIDEBAR_PIN, build_workstream_launch_options
from hackbot.models import Claim, Fact, Hypothesis, Observation
from hackbot.runner import LaneScheduler
from hackbot.slicer import TargetSlicer
from hackbot.store import HuntStore
from hackbot.util import new_ulid, safe_json_dumps, utc_now_iso


def _create_sample_repo(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text('[package]\nname = "sample-ledger"\nversion = "0.1.0"\n', encoding="utf-8")
    (root / "src" / "config").mkdir(parents=True)
    (root / "src" / "ledger").mkdir(parents=True)
    # Shallow config toggle file that slicer MUST exclude
    (root / "src" / "config" / "defaults.rs").write_text(
        'pub const BIND_ADDR: &str = "0.0.0.0:10340";\npub const DEFAULT_PORT: u16 = 8080;\n',
        encoding="utf-8",
    )
    # Deep state-mutating security boundary file matching patterns + skeptical comment
    lines = [
        "use std::collections::HashMap;",
        "// caller already validated distinct IDs",
        "pub fn handle_transfer(ctx: &Context, sender: u64, receiver: u64, amount: u64) -> Result<(), &'static str> {",
        "    require_signer(ctx, sender);",
        "    debit_sender(sender, amount);",
        "    credit_receiver(receiver, amount);",
        "    Ok(())",
        "}",
        "pub fn deliver_webhook(callback_url: &str, client: &Client) {",
        "    let _ = reqwest::get(callback_url);",
        "}",
    ]
    # Add realistic body size so slicer captures boundaries cleanly
    lines.extend([f"// state_invariant check line {i}" for i in range(60)])
    (root / "src" / "ledger" / "transfer.rs").write_text("\n".join(lines), encoding="utf-8")


def test_slicer_excludes_shallow_config_writes_twins_and_loads_patterns(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    _create_sample_repo(repo)

    prog = make_program("prg_slice", platform="oss", handle="sample-ledger")
    store.upsert_program(prog)
    tgt = make_target("tgt_slice", "prg_slice", surface_type="code")
    store.upsert_target(tgt)

    patterns = store.load_patterns()
    assert len(patterns) >= 7
    assert any(p.pattern_id == "ssrf-webhook-path-sink" for p in patterns)

    slicer = TargetSlicer(store, tmp_cfg)
    brief, hyps = slicer.slice_and_queue("tgt_slice", repo, max_slices=8)
    assert "src/config/defaults.rs" in brief.excluded_config_files
    assert hyps
    first_spec = json.loads(hyps[0].slice_spec_json) if False else __import__("json").loads(hyps[0].slice_spec_json)
    assert first_spec["tight_loop_cmd"].startswith("cargo test")
    assert "selector_provenance_q" in first_spec
    assert "guard_clearance_q" in first_spec
    assert any("caller already validated" in c for c in first_spec["comment_claims_to_falsify"])
    assert any("src/ledger/transfer.rs" in r["path"] for r in first_spec["bounded_ranges"])
    assert first_spec["repo_root"] == str(repo.resolve())
    assert store.read_twin_sidecar("sample-ledger", "sinks")

    # Scheduling code/web3 dispatches stages repo_root source files into run_ws
    sched = LaneScheduler(store, config=tmp_cfg)
    dispatches = sched.plan_dispatches("tgt_slice")
    assert dispatches
    ws_dir = Path(dispatches[0].pointer_envelope.workspace_dir)
    assert (ws_dir / "Cargo.toml").exists()
    assert (ws_dir / "src" / "ledger" / "transfer.rs").exists()


def test_4lane_scheduler_0_48h_split_fast_pass_conveyor_and_deep_swarm(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    prog = make_program("prg_4l", platform="hackerone", handle="paid-drop")
    store.upsert_program(prog)
    # Fresh 0-48h high-EV target with > 3 slices
    tgt = make_target(
        "tgt_drop",
        "prg_4l",
        campaign_mode="bounty_ev",
        surface_type="code",
        freshness_tier="fresh_0_48h",
        ev_score=9.5,
    )
    store.upsert_target(tgt)

    for i in range(5):
        store.insert_hypothesis(
            Hypothesis(
                hyp_id=f"hyp_d_{i}",
                target_id="tgt_drop",
                source="slice",
                domain_skill="bb-hunt-code",
                endpoint_or_commit=f"src/mod_{i}.rs::fn_{i}",
                boundary=f"invariant_{i}",
                title=f"Slice {i}",
                slice_spec_json=safe_json_dumps({"slice_id": f"sl_{i}", "entry_points": [f"src/mod_{i}.rs::fn_{i}"]}),
                precommitted_bar="Medium+ impact",
                fast_pass_done=0,
                status="queued",
                updated_at=utc_now_iso(),
            )
        )

    store.insert_fact(
        Fact(
            fact_id="fact_arch1",
            program_id="prg_4l",
            target_id="tgt_drop",
            fact_kind="architecture",
            summary="Batch entrypoint forwards unverified actor ID",
            created_at=utc_now_iso(),
        )
    )
    store.write_twin_sidecar("paid-drop", "sinks", ["src/mod_0.rs: debit_sender"])

    sched = LaneScheduler(store, config=tmp_cfg)
    dispatches = sched.plan_dispatches("tgt_drop", script_mode="on")
    kinds = [d.run.task_kind for d in dispatches]
    # Fresh 0-48h > 3 slices launches deep_swarm + fast_pass + conveyor on disjoint slices
    assert kinds == ["deep_swarm", "fast_pass", "conveyor"]

    ds_dispatch, fp_dispatch, conv_dispatch = dispatches
    # Disjoint hyp_ids
    ds_ids = set(ds_dispatch.pointer_envelope.assigned_hyp_ids)
    fp_ids = set(fp_dispatch.pointer_envelope.assigned_hyp_ids)
    conv_ids = set(conv_dispatch.pointer_envelope.assigned_hyp_ids)
    assert ds_ids.isdisjoint(fp_ids)
    assert ds_ids.isdisjoint(conv_ids)
    assert fp_ids.isdisjoint(conv_ids)

    # deep_swarm never starts from scratch and enables subagents + workstream tools
    assert ds_dispatch.deep_swarm_context["inherited_traces"] is True
    assert ds_dispatch.deep_swarm_context["twins"]["sinks"]
    assert ds_dispatch.launch_options["sandboxProfile"] == "hackbot-airgap"
    assert ds_dispatch.launch_options["mcpServers"] == []
    assert "spawn-agent" in ds_dispatch.launch_options["restrictToolIds"]
    assert set(BASE_CLI_TOOLS).issubset(conv_dispatch.launch_options["restrictToolIds"])
    assert "task-cli" not in conv_dispatch.launch_options["restrictToolIds"]

    # fast_pass leaves slice 'queued' with fast_pass_done=1 so conveyor inspects it afterward
    fp_hyp = fp_dispatch.pointer_envelope.assigned_hyp_ids[0]
    sched.record_fast_pass_finding(
        "tgt_drop",
        fp_hyp,
        "clm_fp_1",
        twin_note="Check sibling batch_debit",
        rejected_ratchet_reason="Missing negative control",
    )
    row = store.get_hypothesis(fp_hyp)
    assert row is not None and row["fast_pass_done"] == 1 and row["status"] == "queued"

    # IPC launch sends Hackbot HQ SidebarPinChange + createChat carrying the Pointer Envelope prompt
    class FakeIpc:
        def __init__(self) -> None:
            self.calls: list[tuple[str, Any]] = []

        async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
            self.calls.append((method, params))
            return {"ok": True}

        async def create_chat(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(("create_chat", kwargs))
            return {"chatId": "chat_hq_1"}

        async def send_message(self, chat_id: str, text: str) -> dict[str, Any]:
            self.calls.append(("send_message", {"chat_id": chat_id, "text": text}))
            return {"ok": True}

    fake_ipc = FakeIpc()
    chat_id = asyncio.run(sched.launch_via_ipc(fake_ipc, conv_dispatch))
    assert chat_id == "chat_hq_1"
    pin_calls = [p for m, p in fake_ipc.calls if m == "Mutate" and p.get("op") == OP_CHANGE_SIDEBAR_PIN]
    assert len(pin_calls) == 2
    assert pin_calls[0]["change"]["action"] == "section"
    assert pin_calls[0]["change"]["change"]["action"] == "create"
    assert pin_calls[1]["change"]["change"]["action"] == "assign"
    assert pin_calls[1]["change"]["change"]["sessionId"] == "chat_hq_1"
    (create_kwargs,) = [p for m, p in fake_ipc.calls if m == "create_chat"]
    assert create_kwargs["sandbox"] in ("read-only", "workspace-write", "danger-full-access")
    assert create_kwargs["droid_session"]["sandboxProfile"] == "hackbot-airgap"
    assert create_kwargs["droid_session"]["hbCapToken"] == conv_dispatch.cap_token
    assert conv_dispatch.launch_options["droidSession"]["hbCapToken"] == conv_dispatch.cap_token
    assert conv_dispatch.cap_token
    assert "pointer_envelope" in create_kwargs["prompt"]

    opts = build_workstream_launch_options(role="conveyor", model_id="custom:glm-5-3", script_mode="off")
    assert restrict_tool_ids_for("conveyor") == opts["restrictToolIds"]

    # deep_swarm uses LaunchDroidWorkstream -> BindDroidSession -> Hackbot HQ and persists workstream_session_id
    class WorkstreamFakeIpc(FakeIpc):
        async def launch_workstream(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(("launch_workstream", kwargs))
            return {"chatId": "chat_ds_1", "sessionId": "ws_sess_99", "cwd": kwargs["cwd"]}

    ws_ipc = WorkstreamFakeIpc()
    ds_chat_id = asyncio.run(sched.launch_via_ipc(ws_ipc, ds_dispatch))
    assert ds_chat_id == "chat_ds_1"
    assert not [c for c in ws_ipc.calls if c[0] == "create_chat"]
    (ws_kwargs,) = [p for m, p in ws_ipc.calls if m == "launch_workstream"]
    assert ws_kwargs["launch_options"]["sandboxProfile"] == "hackbot-airgap"
    assert ws_kwargs["launch_options"]["droidSession"]["hbCapToken"] == ds_dispatch.cap_token
    assert "spawn-agent" in ws_kwargs["launch_options"]["restrictToolIds"]
    assign_ds = [p for m, p in ws_ipc.calls if m == "Mutate" and p.get("op") == OP_CHANGE_SIDEBAR_PIN]
    assert assign_ds[-1]["change"]["change"]["sessionId"] == "chat_ds_1"
    assert store.get_target("tgt_drop")["workstream_session_id"] == "ws_sess_99"
