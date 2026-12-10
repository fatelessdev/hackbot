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


def test_hq_snapshot_emits_persistent_code_git_readiness_warning_until_commit(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import subprocess

    repo = tmp_path / "plain-code"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")

    added = hq.add_target(store, tmp_cfg, repo, "plain-code")
    assert "warning" in added and "No git repository" in added["warning"]

    snap = hq.snapshot(store, tmp_cfg)
    (row,) = [t for t in snap["targets"] if t["id"] == added["target"]]
    assert row["warning"] and "No git repository" in row["warning"]

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    snap_init = hq.snapshot(store, tmp_cfg)
    (row_init,) = [t for t in snap_init["targets"] if t["id"] == added["target"]]
    assert row_init["warning"] and "no commits" in row_init["warning"].lower()

    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)

    snap_ready = hq.snapshot(store, tmp_cfg)
    (row_ready,) = [t for t in snap_ready["targets"] if t["id"] == added["target"]]
    assert row_ready["warning"] is None


def test_hq_snapshot_emits_web_anti_ai_readiness_warnings_and_catalog_flow(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web import intake

    def fake_fetcher(plat: str, _url: str) -> list[dict]:
        if plat == "yeswehack":
            return [
                {
                    "slug": "acme-allowed",
                    "name": "Acme Allowed",
                    "max_bounty": 5000,
                    "policy": "AI tools are allowed for testing.",
                    "targets": {"in_scope": ["https://app.acme.example"]},
                },
                {
                    "slug": "acme-restricted",
                    "name": "Acme Restricted",
                    "max_bounty": 3000,
                    "policy": "Researchers must disclose AI usage in reports.",
                    "targets": {"in_scope": ["https://labs.acme.example"]},
                },
                {
                    "slug": "acme-unknown",
                    "name": "Acme Unknown",
                    "max_bounty": 1000,
                    "policy": "Standard bug bounty scope.",
                    "targets": {"in_scope": ["https://pay.acme.example"]},
                },
                {
                    "slug": "acme-prohibited",
                    "name": "Acme Prohibited",
                    "max_bounty": 2000,
                    "policy": "AI generated reports are strictly prohibited.",
                    "targets": {"in_scope": ["https://legacy.acme.example"]},
                },
            ]
        return []

    synced = intake.sync_catalog(tmp_cfg, fetcher=fake_fetcher, platforms=("yeswehack",))
    assert synced["ok"] is True

    search = intake.search_catalog(tmp_cfg, query="acme", platform="yeswehack", bounty_only=True)
    assert search["ok"] is True and search["stale"] is False
    by_handle = {p["handle"]: p for p in search["programs"]}
    assert by_handle["acme-allowed"]["anti_ai_status"] == "allowed"
    assert by_handle["acme-restricted"]["anti_ai_status"] == "restricted"
    assert by_handle["acme-unknown"]["anti_ai_status"] == "unknown"
    assert by_handle["acme-prohibited"]["anti_ai_status"] == "prohibited"

    res_allowed = hq.add_web_target(store, tmp_cfg, from_catalog="acme-allowed", platform="yeswehack")
    assert "warning" not in res_allowed

    res_restricted = hq.add_web_target(store, tmp_cfg, from_catalog="acme-restricted", platform="yeswehack")
    assert "anti_ai_status=restricted" in res_restricted["warning"]

    res_unknown = hq.add_web_target(store, tmp_cfg, from_catalog="acme-unknown", platform="yeswehack")
    assert "anti_ai_status=unknown" in res_unknown["warning"]

    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(store, tmp_cfg, from_catalog="acme-prohibited", platform="yeswehack")

    snap = hq.snapshot(store, tmp_cfg)
    rows = {t["id"]: t for t in snap["targets"]}
    assert rows["tgt_acme-allowed"]["warning"] is None
    assert rows["tgt_acme-restricted"]["warning"] and "restricted" in rows["tgt_acme-restricted"]["warning"]
    assert rows["tgt_acme-unknown"]["warning"] and "unknown" in rows["tgt_acme-unknown"]["warning"]

    # Host-only enforcement for hb intake search/sync
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = "hb_worker"
    for argv in (["intake", "sync"], ["intake", "search"]):
        with pytest.raises(hb.HbError, match="host"):
            hb.dispatch(hb.build_parser().parse_args(argv), client, tmp_cfg)

