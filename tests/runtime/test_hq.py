"""Hackbot HQ's readings and the person's actions on v7 rows (spec §5): the scout's state and unread files, the queue
with every verdict, reports with agent 4's filing decision and the timer, paused targets with why, and the report buttons."""

from __future__ import annotations

from pathlib import Path

import pytest

from hackbot import cli as hb
from hackbot.runtime import hq
from hackbot.core.config import HackbotConfig
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.pipeline import record_verdict
from hackbot.core.store import HuntStore
from tests.seed import prior
from tests.runtime.test_gate import TID, _report


def _more_candidates(store: HuntStore) -> dict[str, int]:
    """Besides the reported one: one waiting, one agent 2 dropped and agent 3 agreed, one nobody proved."""
    scout = store.get_run("run_scout")
    add = lambda title: store.add_candidate(target_id=TID, reporter=scout, title=title, locations=["src/a.rs:5"], shipped_version="v1", attacker_story="s")  # noqa: E731
    waiting, dropped, unproved = add("Waiting one"), add("Dropped one"), add("Unproved one")
    store.set_candidate_status(dropped, "proving")
    store.set_current_cand("run_prover", dropped)
    record_verdict(store, store.get_run("run_prover"), dropped, "drop", "the modifier stops it", drop_rule="guard-holds")
    store.set_current_cand("run_checker", dropped)
    prior(store, "run_checker", dropped, stance="drop", severity="none")
    record_verdict(store, store.get_run("run_checker"), dropped, "drop", "same", drop_rule="guard-holds", same_reason=True)
    store.set_candidate_status(unproved, "unproved")
    return {"waiting": waiting, "dropped": dropped, "unproved": unproved}


def test_hq_shows_the_queue_reports_and_what_waits_for_you(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, filing=("hold", "Needs a capture"))
    ids = _more_candidates(store)
    store.set_scout_ended(TID, {"unread": ["src/b.rs (all 40 lines)"], "reasons": "b.rs is generated"})
    hq.write_heartbeat(tmp_cfg, paused={})

    s = hq.snapshot(store, tmp_cfg)
    (t,) = s["targets"]
    assert t["queue"] == {"queued": 1, "proving": 0, "checking": 0, "tiebreak": 0, "closed": 1, "reported": 1, "held": 0, "unproved": 1}
    assert t["scout"]["unread"] == 1 and t["for_you"] == 1
    assert [(w["kind"], w["candidate"]) for w in s["waiting"]] == [("split", store.get_report(rid)["cand_id"])]
    assert s["waiting"][0]["filing"]["state"] == "yours" and s["week"]["candidates"] == 4 and s["loop"]["alive"]

    d = hq.target_detail(store, TID)
    assert d["scout"] == {"ended": d["scout"]["ended"], "unread": ["src/b.rs (all 40 lines)"], "reasons": "b.rs is generated"}
    by_id = {c["id"]: c for c in d["candidates"]}
    assert [v["who"] for v in by_id[ids["dropped"]]["verdicts"]] == ["Agent 2", "Agent 3"]
    assert by_id[ids["dropped"]]["verdicts"][0]["why"] == "a check stops it" and by_id[ids["unproved"]]["stage"] == "nobody could prove it"
    assert by_id[ids["waiting"]]["by"] == "Scout"

    f = hq.finding_detail(store, int(store.get_report(rid)["cand_id"]), tmp_cfg)
    proof = f["verdicts"][-1]
    assert proof["exploit"]["cmd"] == "cargo test exploit" and proof["proof_by"] == "Agent 4" and proof["kind"] == "Missing permission check"
    assert [v["proof_by"] for v in f["verdicts"]] == ["Agent 2", "Agent 3", "Agent 4"]
    assert f["report"]["split"] and f["report"]["neon"] == {"verdict": "HOLD", "note": "Needs a capture"} and not f["report"]["self_proved"]


def test_a_paused_target_says_why(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _report(store)
    store.set_target_status(TID, "paused")
    hq.write_heartbeat(tmp_cfg, paused={TID: "agent 2's turn failed: 429"})
    s = hq.snapshot(store, tmp_cfg)
    assert s["targets"][0]["paused"] == "agent 2's turn failed: 429"
    assert ("paused", "agent 2's turn failed: 429") in [(w["kind"], w["title"]) for w in s["waiting"]]


def test_agents_are_told_nothing_about_reports_and_cannot_reach_hq(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    told = GatewayHandler(store, config=tmp_cfg).handle_rpc({"op": "status"})
    assert rid not in str(told) and "cap_token_hash" not in str(told)
    for op in ("hq", "approve", "pause"):
        assert GatewayHandler(store, config=tmp_cfg).handle_rpc({"op": op})["ok"] is False
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = "hb_worker"
    with pytest.raises(hb.HbError):
        hb.dispatch(hb.build_parser().parse_args(["hq", "show"]), client, tmp_cfg)


def test_your_words_reach_the_agents_and_can_be_taken_back(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    hq.add_note(store, TID, "Admin is behind a VPN.  Skip it.")
    hq.decide(store, tmp_cfg, cand, "dismiss", "Needs an admin already")
    brief = "\n".join(store.compile_target_brief(TID))
    assert "Admin is behind a VPN. Skip it." in brief and "Needs an admin already" in brief
    assert store.get_report(rid)["operator_status"] == "dismissed"
    d = hq.target_detail(store, TID)
    assert len(d["notes"]) == 1 and len(d["learned"]) == 1
    hq.forget(store, d["notes"][0]["id"])
    assert "VPN" not in "\n".join(store.compile_target_brief(TID))
    long = "Out of scope: " + "every clause matters here; " * 13 + "and this last one too."
    hq.add_note(store, TID, long)
    assert long in "\n".join(store.compile_target_brief(TID))  # an Operator's note reaches the agents whole


def test_approving_copies_the_report_and_submits_nothing(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    out = hq.decide(store, tmp_cfg, cand, "approve")
    rep = store.get_report(rid)
    assert out["report"].startswith("# Owner check missing in transfer\n") and rep["operator_status"] == "approved" and rep["submission_url"] is None
    with pytest.raises(ValueError, match="no report"):
        hq.decide(store, tmp_cfg, cand + 99, "approve")
    assert hb.build_parser().parse_args(["hq", "submitted", str(cand), "--url", "https://h1/r/1"]).url == "https://h1/r/1"


def test_a_new_install_hunts_nothing_until_told_and_start_reruns_a_finished_target(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    assert hq.read_settings(tmp_cfg) == {"paused": True, "hunting": [], "max_parallel": 1, "auto_submit": False, "retry": 0}
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(from: u8, to: u8, n: i64) -> i64 {\n    n\n}\n", encoding="utf-8")
    added = hq.add_target(store, tmp_cfg, repo, "ledger")
    t = store.get_target(added["target"])
    assert t["source_path"] == str(repo.resolve()) and t["shared_folder"] == str(tmp_cfg.work_dir / added["target"] / "shared")
    assert hq.snapshot(store, tmp_cfg)["targets"][0]["hunting"] is False
    store.set_target_status(added["target"], "done")
    hq.set_hunting(store, tmp_cfg, added["target"], True)
    assert store.get_target(added["target"])["status"] == "queued"
    assert hq.read_settings(tmp_cfg)["hunting"] == [added["target"]] and hq.set_limit(tmp_cfg, 99)["settings"]["max_parallel"] == hq.MAX_PARALLEL


def test_hq_renders_web_roles_and_web_proof_artifacts_without_keyerrors(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import json
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    for idx, role in enumerate(("cartographer", "web_broad", "web_deep", "verifier", "jury", "chainer", "final_gate")):
        seed_run(store, run_id=f"run_w_{idx}", target_id=tid, role=role)

    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_w_2"),
        title="FK-graft cross-tenant write",
        locations=["POST /api/v1/projects"],
        shipped_version="live",
        attacker_story="user_b overwrites user_a project via org_id graft",
    )
    store.add_verdict(
        cand_id=cid,
        run=store.get_run("run_w_6"),
        verdict="proved",
        reason="Verified via CANARY_LEAK read-back",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-639",
        proof_artifacts_json=json.dumps(
            {
                "proof_flows": ["flow_p1"],
                "control_flows": ["flow_c1"],
                "oob_hits": ["hit_1"],
                "artifacts": ["/tmp/shot.png"],
            }
        ),
        origin_tag="opus_deep",
    )

    snap = hq.snapshot(store, tmp_cfg)
    assert snap["ok"] is True
    role_labels = {a["role"] for a in snap["agents"]}
    assert {"Cartographer", "Web Broad", "Web Deep", "Verifier", "Jury", "Chainer", "Final Gate"} <= role_labels

    td = hq.target_detail(store, tid)
    assert td["surface"] == "web" and td["ok"] is True

    fd = hq.finding_detail(store, cid, tmp_cfg)
    assert fd["ok"] is True
    v = fd["verdicts"][-1]
    assert v["who"] == "Final Gate" and v["origin_tag"] == "opus_deep"
    assert v["web_proof"]["proof_flows"] == ["flow_p1"]
    assert v["web_proof"]["oob_hits"] == ["hit_1"]
    assert v["web_proof"]["artifacts"] == ["/tmp/shot.png"]


def test_hq_plugin_role_and_held_contract_parity(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_web_deep", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_web_deep"),
        title="Unauthenticated billing invoice export",
        locations=["GET /api/v1/invoices/export"],
        shipped_version="live",
        attacker_story="unauthenticated caller exports tenant invoices",
    )
    store.set_candidate_status(cid, "held")

    snap = hq.snapshot(store, tmp_cfg)
    (target_row,) = [t for t in snap["targets"] if t["id"] == tid]
    assert target_row["queue"]["held"] == 1
    assert snap["week"]["held"] == 1
    assert snap["week"]["open"] == 0
    assert snap["week"]["candidates"] == 1

    td = hq.target_detail(store, tid)
    assert td["candidates"][0]["status"] == "held"
    assert td["candidates"][0]["stage"] == "held for operator review"

    plugin_dir = Path(__file__).resolve().parents[2] / "hq-plugin"
    init_luau = (plugin_dir / "init.luau").read_text(encoding="utf-8")
    parts_luau = (plugin_dir / "parts.luau").read_text(encoding="utf-8")
    target_luau = (plugin_dir / "target.luau").read_text(encoding="utf-8")
    running_luau = (plugin_dir / "running.luau").read_text(encoding="utf-8")

    # Every backend role emitted by snapshot() (all hq.ROLES except scout_sub) must appear in init.luau's role order.
    for role_key, role_label in hq.ROLES.items():
        if role_key == "scout_sub":
            continue
        assert f'"{role_label}"' in init_luau, f"hq-plugin/init.luau missing role {role_label!r} ({role_key})"
    assert 'P.count(#agents, "agent")' in init_luau
    assert "table.sort(extra)" in init_luau

    # Held state must be wired across M.STATES, segment(), target stage color, week_card(), and running.luau.
    reported_idx = parts_luau.index('{ key = "reported", one = "reported" }')
    held_idx = parts_luau.index('{ key = "held", one = "held" }')
    tiebreak_idx = parts_luau.index('{ key = "tiebreak", one = "with agent 4" }')
    assert reported_idx < held_idx < tiebreak_idx
    assert "held = M.STUCK" in parts_luau
    assert 'st == "held" or st == "unproved"' in target_luau
    assert "held = w.held or 0" in init_luau
    assert '{ w.held or 0, "held" }' in init_luau
    assert 'week("held")' in running_luau
    assert '"Held for operator review"' in running_luau

