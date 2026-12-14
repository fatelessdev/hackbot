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
    store.pause_target(TID, "agent 2's turn failed: 429")
    hq.write_heartbeat(tmp_cfg)
    s = hq.snapshot(store, tmp_cfg)
    assert s["targets"][0]["paused"] == "agent 2's turn failed: 429"
    assert ("paused", "agent 2's turn failed: 429") in [(w["kind"], w["title"]) for w in s["waiting"]]

    # Without a specific pause lockout reason, error-stopped targets fall back to "Stopped" (not "Paused").
    store.close_lockouts(TID, kind="paused")
    hq.write_heartbeat(tmp_cfg)
    store.append_event("target_paused", {"target_id": TID})
    s_fallback = hq.snapshot(store, tmp_cfg)
    assert s_fallback["targets"][0]["paused"] == "Stopped"
    assert ("paused", "Stopped") in [(w["kind"], w["title"]) for w in s_fallback["waiting"]]
    assert s_fallback["activity"][0]["title"] == "Stopped"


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
    # Unfiled approved report stays in waiting queues and for_you counts until a URL is recorded.
    snap = hq.snapshot(store, tmp_cfg)
    assert [w["report"] for w in snap["waiting"]] == [rid]
    assert snap["targets"][0]["for_you"] == 1
    assert hq.finding_detail(store, cand, tmp_cfg)["report"]["operator"] == "approved"

    # Recording submission URL transitions to submitted and removes it from waiting queues.
    sub = hq.decide(store, tmp_cfg, cand, "submitted", url="https://h1/r/1")
    assert sub["operator_status"] == "submitted"
    assert store.get_report(rid)["operator_status"] == "submitted"
    assert store.get_report(rid)["submission_url"] == "https://h1/r/1"
    snap_after = hq.snapshot(store, tmp_cfg)
    assert snap_after["waiting"] == [] and snap_after["targets"][0]["for_you"] == 0

    with pytest.raises(ValueError, match="no report"):
        hq.decide(store, tmp_cfg, cand + 99, "approve")
    assert hb.build_parser().parse_args(["hq", "submitted", str(cand), "--url", "https://h1/r/1"]).url == "https://h1/r/1"


def test_hq_retry_filing_clears_stopped_state_without_changing_target_retry(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    cand = int(store.get_report(rid)["cand_id"])
    store.set_submit_note(rid, "The bounty browser isn't connected yet, so nothing was sent.")
    assert hq.finding_detail(store, cand, tmp_cfg)["report"]["filing"]["state"] == "stopped"

    # Approving a stopped report still preserves the stopped notice so HQ can display Retry auto-submit.
    hq.decide(store, tmp_cfg, cand, "approve")
    fd_approved = hq.finding_detail(store, cand, tmp_cfg)
    assert fd_approved["report"]["operator"] == "approved"
    assert fd_approved["report"]["filing"]["state"] == "stopped"

    # CLI `hb hq retry-filing <cand>` clears submit_note and resets operator_status to pending.
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = None
    res = hb.dispatch(hb.build_parser().parse_args(["hq", "retry-filing", str(cand)]), client, tmp_cfg)
    assert res["ok"] is True and res["operator_status"] == "pending"
    rep = store.get_report(rid)
    assert rep["operator_status"] == "pending" and rep["submit_note"] == ""

    # `hb hq retry` still only bumps the target-resume settings counter.
    before = hq.read_settings(tmp_cfg)["retry"]
    res_target = hb.dispatch(hb.build_parser().parse_args(["hq", "retry"]), client, tmp_cfg)
    assert res_target["ok"] is True and res_target["settings"]["retry"] == before + 1


def test_a_new_install_hunts_nothing_until_told_and_start_reruns_a_finished_target(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    assert hq.read_settings(tmp_cfg) == {
        "paused": True,
        "hunting": [],
        "max_parallel": 1,
        "auto_submit": False,
        "retry": 0,
        "default_web_variant": "var-04-solo",
        "stop_targets": [],
        "abort_runs": [],
    }
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(from: u8, to: u8, n: i64) -> i64 {\n    n\n}\n", encoding="utf-8")
    added = hq.add_target(store, tmp_cfg, repo, "ledger")
    tid = added["target"]
    t = store.get_target(tid)
    assert t["source_path"] == str(repo.resolve()) and t["shared_folder"] == str(tmp_cfg.work_dir / tid / "shared")
    assert hq.snapshot(store, tmp_cfg)["targets"][0]["hunting"] is False
    detail_before = hq.target_detail(store, tid, tmp_cfg)
    assert detail_before["hq_paused"] is True and detail_before["hunting"] is False

    store.set_target_status(tid, "done")
    started = hq.set_hunting(store, tmp_cfg, tid, True)
    assert started["resumed"] is True
    assert started["settings"]["paused"] is False
    assert started["settings"]["hunting"] == [tid]
    assert store.get_target(tid)["status"] == "queued"
    assert hq.read_settings(tmp_cfg)["paused"] is False
    assert hq.read_settings(tmp_cfg)["hunting"] == [tid]
    assert hq.set_limit(tmp_cfg, 99)["settings"]["max_parallel"] == hq.MAX_PARALLEL

    # Starting again when HQ is already resumed reports resumed=False.
    started_again = hq.set_hunting(store, tmp_cfg, tid, True)
    assert started_again["resumed"] is False
    detail_active = hq.target_detail(store, tid, tmp_cfg)
    assert detail_active["hq_paused"] is False and detail_active["hunting"] is True

    # Resting a single target removes only that target and leaves global pause unchanged.
    rested = hq.set_hunting(store, tmp_cfg, tid, False)
    assert rested["resumed"] is False
    assert rested["settings"]["paused"] is False
    assert rested["settings"]["hunting"] == []
    detail_resting = hq.target_detail(store, tid, tmp_cfg)
    assert detail_resting["hq_paused"] is False and detail_resting["hunting"] is False

    # Pausing HQ globally is reflected in target_detail.
    hq.set_paused(tmp_cfg, True)
    assert hq.target_detail(store, tid, tmp_cfg)["hq_paused"] is True


def test_hq_renders_web_roles_and_web_proof_artifacts_without_keyerrors(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import json
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    for idx, role in enumerate(("cartographer", "web_broad", "web_deep", "verifier", "chainer", "final_gate")):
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
        run=store.get_run("run_w_5"),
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
    assert {"Cartographer", "Web Broad", "Web Deep", "Verifier", "Chainer", "Final Gate"} <= role_labels

    td = hq.target_detail(store, tid)
    assert td["surface"] == "web" and td["ok"] is True

    fd = hq.finding_detail(store, cid, tmp_cfg)
    assert fd["ok"] is True
    v = fd["verdicts"][-1]
    assert v["who"] == "Final Gate" and v["origin_tag"] == "opus_deep"
    assert v["web_proof"]["proof_flows"] == ["flow_p1"]
    assert v["web_proof"]["oob_hits"] == ["hit_1"]
    assert v["web_proof"]["artifacts"] == ["/tmp/shot.png"]


def test_hq_stop_abort_telemetry_and_offline_sqlite_waf_freezes(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import time

    _report(store)
    store.update_run_sync("run_prover", context_tokens=42500)
    hq.set_hunting(store, tmp_cfg, TID, True)

    client = hb.HbClient(socket_path=tmp_cfg.gateway_socket_path, config=tmp_cfg)
    stop_res = hb.dispatch(hb.build_parser().parse_args(["hq", "stop", TID]), client, tmp_cfg)
    assert stop_res["ok"] is True and stop_res["target"] == TID
    assert TID not in stop_res["settings"]["hunting"]
    assert stop_res["settings"]["stop_targets"] == [TID]

    abort_res = hb.dispatch(hb.build_parser().parse_args(["hq", "abort", "run_prover"]), client, tmp_cfg)
    assert abort_res["ok"] is True and abort_res["run_id"] == "run_prover"
    assert abort_res["settings"]["abort_runs"] == ["run_prover"]

    with pytest.raises(hb.HbError, match="not found"):
        hb.dispatch(hb.build_parser().parse_args(["hq", "stop", "tgt_missing"]), client, tmp_cfg)
    with pytest.raises(hb.HbError, match="not found"):
        hb.dispatch(hb.build_parser().parse_args(["hq", "abort", "run_missing"]), client, tmp_cfg)

    # Active SQLite WAF freezes surface in `hb hq show` even when the gateway socket is offline
    store.set_waf_freeze("api.example.com", time.time() + 300.0, target_id=TID, status=403, source="proxy")
    shown = hb.dispatch(hb.build_parser().parse_args(["hq", "show"]), client, tmp_cfg)
    assert shown["gateway"] is False
    assert any(c["host"] == "api.example.com" and c["for"] > 0 for c in shown["cooling"])
    prover_agent = next(a for a in shown["agents"] if a["run_id"] == "run_prover")
    assert prover_agent["context_tokens"] == 42500
    assert prover_agent["budget"] is not None and prover_agent["budget"]["budget_m"] == float(tmp_cfg.max_hunt_minutes)


def test_candidate_row_exposes_severity_from_report_or_proved_verdict(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, severity="high")
    rep_cid = int(store.get_report(rid)["cand_id"])
    scout = store.get_run("run_scout")
    cid_no_rep = store.add_candidate(
        target_id=TID,
        reporter=scout,
        title="Proved without report yet",
        locations=["src/b.rs:10"],
        shipped_version="v1",
        attacker_story="s",
    )
    store.add_verdict(
        cand_id=cid_no_rep,
        run=store.get_run("run_prover"),
        verdict="proved",
        reason="proved",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
    )
    cid_unproved = store.add_candidate(
        target_id=TID,
        reporter=scout,
        title="No verdict yet",
        locations=["src/c.rs:2"],
        shipped_version="v1",
        attacker_story="s",
    )
    td = hq.target_detail(store, TID)
    by_id = {c["id"]: c for c in td["candidates"]}
    assert by_id[rep_cid]["severity"] == "high"
    assert by_id[cid_no_rep]["severity"] == "critical"
    assert by_id[cid_unproved]["severity"] == ""


def test_reopen_supersedes_dismissal_fact_and_clears_auto_submit(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=10)
    cand = int(store.get_report(rid)["cand_id"])
    hq.decide(store, tmp_cfg, cand, "dismiss", "False alarm on staging")
    assert "False alarm on staging" in "\n".join(store.compile_target_brief(TID))

    reopened = hq.decide(store, tmp_cfg, cand, "reopen")
    assert reopened["ok"] is True
    assert reopened["operator_status"] == "pending"
    assert reopened["superseded_facts"] == 1
    assert store.get_report(rid)["auto_submit_after"] is None
    assert "False alarm on staging" not in "\n".join(store.compile_target_brief(TID))


def test_bulk_decide_updates_reported_and_unreported_and_skips_auto_submitted(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    rid = _report(store)
    rep_cid = int(store.get_report(rid)["cand_id"])
    ids = _more_candidates(store)
    res_hold = hq.bulk_decide(store, tmp_cfg, [rep_cid, ids["waiting"]], "hold")
    assert res_hold["ok"] is True
    assert set(res_hold["updated"]) == {rep_cid, ids["waiting"]}
    assert res_hold["skipped"] == []
    assert store.get_report(rid)["operator_status"] == "held"
    assert store.get_candidate(ids["waiting"])["status"] == "held"

    # Bulk dismiss with shared reason
    res_dis = hq.bulk_decide(store, tmp_cfg, [rep_cid, ids["unproved"]], "dismiss", reason="Out of scope in v2")
    assert set(res_dis["updated"]) == {rep_cid, ids["unproved"]}
    brief = "\n".join(store.compile_target_brief(TID))
    assert "Out of scope in v2" in brief

    # auto_submitted_neon stays immutable and is reported in skipped
    store.set_operator_status(rid, "auto_submitted_neon")
    res_imm = hq.bulk_decide(store, tmp_cfg, [rep_cid, 999999], "hold")
    assert res_imm["updated"] == []
    assert len(res_imm["skipped"]) == 2


def test_edit_report_and_approve_redact_secrets_and_home_paths(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    secret_home = f"{Path.home()}/secrets.txt"
    edited = hq.edit_report(
        store,
        cand,
        title="Edited title Authorization: Bearer supersecret999",
        markdown=f"Proof at {secret_home} with key sk-abcdef1234567890abcd",
    )
    assert edited["ok"] is True
    assert "supersecret999" not in edited["title"]
    assert "sk-abcdef1234567890abcd" not in edited["markdown"]
    assert str(Path.home()) not in edited["markdown"]
    assert "[REDACTED]" in edited["title"]
    assert "[REDACTED_API_KEY]" in edited["markdown"]

    # Raw unredacted local path in DB is blocked by the approve lint gate
    store.conn.execute(
        "UPDATE reports SET polished_markdown=? WHERE report_id=?",
        ("Path: /home/alice/secrets.txt", rid),
    )
    store.conn.commit()
    blocked = hq.decide(store, tmp_cfg, cand, "approve")
    assert blocked["ok"] is False
    assert any(i["kind"] == "local_path" for i in blocked["issues"])

    # Unredacted secret patterns in DB are blocked fail-closed by decide("approve") until scrubbed
    store.conn.execute(
        "UPDATE reports SET polished_markdown=? WHERE report_id=?",
        ("Cookie: sid=topsecret\nProof verified.", rid),
    )
    store.conn.commit()
    blocked_secret = hq.decide(store, tmp_cfg, cand, "approve")
    assert blocked_secret["ok"] is False
    assert blocked_secret["secret_audit"]["clean"] is False
    scrubbed = hq.scrub_report(store, tmp_cfg, cand)
    assert scrubbed["ok"] is True
    assert scrubbed["clean"] is True
    approved = hq.decide(store, tmp_cfg, cand, "approve")
    assert approved["ok"] is True
    assert "topsecret" not in approved["report"]
    assert "[REDACTED]" in approved["report"]

    # submitted and auto_submitted_neon refuse edit
    store.set_operator_status(rid, "submitted")
    with pytest.raises(ValueError, match="already filed"):
        hq.edit_report(store, cand, title="Nope")
    store.set_operator_status(rid, "auto_submitted_neon")
    with pytest.raises(ValueError, match="already filed"):
        hq.edit_report(store, cand, title="Nope")


def test_resume_captcha_updates_filing_and_supports_retry(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from tests.runtime.test_gate import FakeSubmitter

    rid = _report(store, platform="hackerone")
    cand = int(store.get_report(rid)["cand_id"])
    store.set_operator_status(rid, "captcha_paused", note="turnstile")
    store.set_submit_note(rid, "Stopped at a CAPTCHA")

    f0 = hq.filing(store, tmp_cfg, store.get_report(rid))
    assert f0["state"] == "captcha" and f0["can_resume"] is True and "CAPTCHA" in f0["words"]

    resumed = hq.resume_captcha(store, tmp_cfg, cand)
    assert resumed["ok"] is True
    assert resumed["url"] == "https://hackerone.com/acme-sec/reports/new"
    f1 = hq.filing(store, tmp_cfg, store.get_report(rid))
    assert f1["state"] == "captcha" and "hackerone.com/acme-sec/reports/new" in f1["words"]

    retried = hq.resume_captcha(store, tmp_cfg, cand, retry_filing=True, submitter=FakeSubmitter("auto_submitted_neon"))
    assert retried["ok"] is True and retried["retried"] is True
    assert store.get_report(rid)["operator_status"] == "auto_submitted_neon"


def test_new_hq_cli_subcommands_enforce_host_only_and_dispatch(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import json

    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    parser = hb.build_parser()

    worker = hb.HbClient(config=tmp_cfg)
    worker.cap_token = "hb_worker_token"
    for argv in (
        ["hq", "reopen", str(cand)],
        ["hq", "bulk", "hold", str(cand)],
        ["hq", "edit-report", str(cand), "--title", "x"],
        ["hq", "resume-captcha", str(cand)],
        ["hq", "export", "--cand-id", str(cand), "--format", "sarif"],
    ):
        with pytest.raises(hb.HbError, match="not available to agents"):
            hb.dispatch(parser.parse_args(argv), worker, tmp_cfg)

    # Zero backward-compat shim: `hb hq edit` must stay free for target editing (#10)
    with pytest.raises(SystemExit):
        parser.parse_args(["hq", "edit", str(cand), "--title", "x"])

    host = hb.HbClient(config=tmp_cfg)
    host.cap_token = None
    assert hb.dispatch(parser.parse_args(["hq", "edit-report", str(cand), "--title", "CLI Edited"]), host, tmp_cfg)["title"] == "CLI Edited"
    sarif_res = hb.dispatch(parser.parse_args(["hq", "export", "--cand-id", str(cand), "--format", "sarif"]), host, tmp_cfg)
    assert json.loads(sarif_res["content"])["version"] == "2.1.0"
    assert hb.dispatch(parser.parse_args(["hq", "bulk", "dismiss", str(cand), "--reason", "cli bulk"]), host, tmp_cfg)["updated"] == [cand]
    assert hb.dispatch(parser.parse_args(["hq", "reopen", str(cand)]), host, tmp_cfg)["operator_status"] == "pending"


def test_hq_plugin_luau_wiring_and_minimal_permissions() -> None:
    import json

    plugin_dir = Path(__file__).resolve().parents[2] / "hq-plugin"
    manifest = json.loads((plugin_dir / "zeron-plugin.json").read_text(encoding="utf-8"))
    assert manifest["permissions"] == ["pages.add", "panel.tabs", "navigate", "sessions.read", "clipboard", "commands"]
    assert manifest["commands"] == ["hb"]

    parts = (plugin_dir / "parts.luau").read_text(encoding="utf-8")
    assert "function M.severity_tone" in parts

    target_src = (plugin_dir / "target.luau").read_text(encoding="utf-8")
    for token in ("hackbot-hq-search", "hackbot-hq-bulk-hold", "hackbot-hq-bulk-dismiss", "hackbot-hq-bulk-export", '"bulk"', '"export"', "P.severity_tone"):
        assert token in target_src

    finding_src = (plugin_dir / "finding.luau").read_text(encoding="utf-8")
    for token in ('require("@ds/text_area")', 'require("@ds/text_field")', "hackbot-hq-edit-report", "hackbot-hq-reopen", "hackbot-hq-resume-captcha", '"resume-captcha"', '"reopen"', '"edit-report"', '"export"'):
        assert token in finding_src
    assert '{ "hq", "edit",' not in finding_src
    assert 'local text = `# {r.title}' not in finding_src


def test_hq_export_is_read_only_and_plugin_decouples_copy_from_approve(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    assert store.get_report(rid)["operator_status"] == "pending"

    # Read-only clipboard copy via `hb hq export --cand-id <id> --format markdown`
    copied = hq.export_reports(store, tmp_cfg, fmt="markdown", cand_id=cand)
    assert copied["ok"] is True and copied["count"] == 1
    assert copied["content"].startswith("# Owner check missing in transfer\n")
    # operator_status must remain untouched
    assert store.get_report(rid)["operator_status"] == "pending"

    # Multi-candidate selection via cand_ids
    copied_multi = hq.export_reports(store, tmp_cfg, fmt="markdown", cand_ids=[cand])
    assert copied_multi["ok"] is True and copied_multi["count"] == 1
    assert store.get_report(rid)["operator_status"] == "pending"

    # Saved target export writes to var_dir/exports without mutating status
    saved = hq.export_reports(store, tmp_cfg, fmt="sarif", target_id=TID, save=True)
    assert saved["ok"] is True and saved["count"] == 1 and Path(saved["output"]).is_file()
    assert store.get_report(rid)["operator_status"] == "pending"

    # Verify HQ Luau plugins replaced Approve & copy cleanly with one unified footer
    repo_root = Path(__file__).resolve().parents[2]
    finding_luau = (repo_root / "hq-plugin" / "finding.luau").read_text(encoding="utf-8")
    target_luau = (repo_root / "hq-plugin" / "target.luau").read_text(encoding="utf-8")
    assert "Approve & copy" not in finding_luau
    assert '"Copy report"' in finding_luau
    assert '"Export…"' in finding_luau
    assert '"Approve"' in finding_luau
    assert '"I filed it…"' in finding_luau
    assert '"Retry auto-submit"' in finding_luau
    assert '"hq", "export"' in finding_luau
    assert '"Export reports"' in target_luau
    assert '"hq", "export"' in target_luau


def test_parse_markdown_blocks_and_finding_report_blocks(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    md = (
        "# Cross-tenant write\n\n"
        "A **cross-tenant** write via `org_id` and [proof](https://example.test/p).\n\n"
        "> Quoted impact note with _emphasis_ preserved cleanly for `user_a`.\n\n"
        "- First item with **bold**\n"
        "- Second item\n\n"
        "1. Step one\n"
        "2. Step two\n\n"
        "| Actor | Status |\n"
        "| --- | --- |\n"
        "| `user_a` | 200 |\n"
        "| `user_b` | 403 |\n\n"
        "```http\n"
        "POST /api/v1/projects HTTP/1.1\n"
        "Host: acme.test\n"
        "```\n"
    )
    blocks = hq.parse_markdown_blocks(md)
    assert [b["type"] for b in blocks] == ["heading", "paragraph", "blockquote", "list", "list", "table", "code"]
    assert blocks[0] == {"type": "heading", "level": 1, "text": "Cross-tenant write"}
    assert "org_id" in blocks[1]["text"] and "**" not in blocks[1]["text"] and "`" not in blocks[1]["text"]
    assert "user_a" in blocks[2]["text"] and "_" not in blocks[2]["text"].replace("user_a", "")
    assert blocks[3] == {"type": "list", "ordered": False, "items": ["First item with bold", "Second item"]}
    assert blocks[4] == {"type": "list", "ordered": True, "items": ["Step one", "Step two"]}
    assert blocks[5] == {"type": "table", "headers": ["Actor", "Status"], "rows": [["user_a", "200"], ["user_b", "403"]]}
    assert blocks[6] == {"type": "code", "lang": "http", "code": "POST /api/v1/projects HTTP/1.1\nHost: acme.test"}

    rid = _report(store)
    f = hq.finding_detail(store, int(store.get_report(rid)["cand_id"]), tmp_cfg)
    assert isinstance(f["report"]["blocks"], list) and len(f["report"]["blocks"]) > 0
    assert isinstance(f["verdicts"][-1]["exploit"]["out"], dict)
    assert set(f["verdicts"][-1]["exploit"]["out"].keys()) == {"text", "total_bytes", "truncated"}


def test_output_metadata_tracks_bytes_and_truncation(tmp_path: Path) -> None:
    small = tmp_path / "small.txt"
    small.write_text("hello\nworld\n", encoding="utf-8")
    out_small = hq._output(small, limit=20_000)
    assert out_small == {"text": "hello\nworld\n", "total_bytes": 12, "truncated": False}

    big = tmp_path / "big.txt"
    big.write_bytes(b"A" * 20_500)
    out_big = hq._output(big, limit=20_000)
    assert out_big["total_bytes"] == 20_500
    assert out_big["truncated"] is True
    assert len(out_big["text"]) == 20_000

    assert hq._output(None) == {"text": "", "total_bytes": 0, "truncated": False}
    assert hq._output(tmp_path / "does-not-exist.txt") == {"text": "(missing)", "total_bytes": 0, "truncated": False}


def test_finding_detail_enriches_chain_of_candidates(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _report(store)
    scout = store.get_run("run_scout")
    parent_id = store.add_candidate(
        target_id=TID,
        reporter=scout,
        title="Leak org UUID",
        locations=["src/api.rs:12"],
        shipped_version="v1",
        attacker_story="unauthenticated UUID leak",
    )
    store.set_candidate_status(parent_id, "reported")
    child_id = store.add_candidate(
        target_id=TID,
        reporter=scout,
        title="Cross-tenant write",
        locations=["src/api.rs:44"],
        shipped_version="v1",
        attacker_story="grafts leaked UUID",
        chain_of=[parent_id, 999999],
    )

    fd = hq.finding_detail(store, child_id, tmp_cfg)
    assert fd["chain_of"] == [
        {"id": parent_id, "title": "Leak org UUID", "status": "reported", "stage": "report written", "exists": True},
        {"id": 999999, "title": "Candidate 999999", "status": "unknown", "stage": "unknown", "exists": False},
    ]


def test_hq_evidence_loads_flow_oob_artifact_and_blocks_traversal(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    import gzip
    import json
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_ev_1", target_id=tid, role="web_deep")
    run = store.get_run("run_ev_1")
    cid = store.add_candidate(
        target_id=tid,
        reporter=run,
        title="Evidence test candidate",
        locations=["POST /api/v1/projects"],
        shipped_version="live",
        attacker_story="story",
    )

    # Seed gzipped HTTP flow observation
    flow_file = tmp_path / "flow_p1.json.gz"
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://acme.test/api/v1/projects",
                "method": "POST",
                "actor": "user_b",
                "status": 200,
                "request_headers": {"Content-Type": "application/json"},
                "request_body": '{"org_id":"victim"}',
                "response_headers": {"Content-Type": "application/json"},
                "response_body": '{"status":"created"}',
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_p1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="acme.test",
            method="POST",
            path_shape="/api/v1/projects",
            status=200,
            content_type="application/json",
            body_hash="abc123",
            body_len=20,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    # Seed OOB probe + hit
    probe_id = store.add_oob_probe(target_id=tid, run_id="run_ev_1", label="ssrf", canary_host="tok_ev_1.oob.test")
    hit_id = store.add_oob_hit(
        probe_id=probe_id,
        target_id=tid,
        protocol="dns",
        remote_ip="10.24.8.19",
        raw_request="DNS A query: tok_ev_1.oob.test",
        hit_id="hit_ev_1",
    )

    # Seed artifacts inside candidate dir + outside secret file + escaping symlink
    cand_dir = store.candidate_dir(cid)
    cand_dir.mkdir(parents=True, exist_ok=True)
    (cand_dir / "proof.log").write_text("line1\nline2\n", encoding="utf-8")
    (cand_dir / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    escape_link = cand_dir / "escape.txt"
    escape_link.symlink_to(outside)

    client = hb.HbClient(config=tmp_cfg)
    flow_res = hb.dispatch(hb.build_parser().parse_args(["hq", "evidence", str(cid), "--kind", "flow", "--ref", "flow_p1"]), client, tmp_cfg)
    assert flow_res["ok"] is True and flow_res["status"] == 200 and flow_res["request_body"] == '{"org_id":"victim"}'

    oob_res = hb.dispatch(hb.build_parser().parse_args(["hq", "evidence", str(cid), "--kind", "oob", "--ref", hit_id]), client, tmp_cfg)
    assert oob_res["ok"] is True and oob_res["protocol"] == "dns" and "tok_ev_1" in oob_res["raw_request"]

    art_res = hb.dispatch(hb.build_parser().parse_args(["hq", "evidence", str(cid), "--kind", "artifact", "--ref", "proof.log"]), client, tmp_cfg)
    assert art_res["ok"] is True and art_res["binary"] is False and art_res["text"] == "line1\nline2\n"

    bin_res = hq.evidence_detail(store, tmp_cfg, cid, "artifact", "shot.png")
    assert bin_res["ok"] is True and bin_res["binary"] is True and bin_res["text"] == ""

    # Path traversal, absolute path outside cand_dir, and symlink escape must be rejected
    for bad_ref in ("../secret.txt", str(outside), "escape.txt"):
        with pytest.raises(ValueError, match="candidate folder"):
            hq.evidence_detail(store, tmp_cfg, cid, "artifact", bad_ref)

    # Worker tokens cannot call hb hq evidence
    worker = hb.HbClient(config=tmp_cfg)
    worker.cap_token = "hb_worker"
    with pytest.raises(hb.HbError, match="operator"):
        hb.dispatch(hb.build_parser().parse_args(["hq", "evidence", str(cid), "--kind", "flow", "--ref", "flow_p1"]), worker, tmp_cfg)


def test_open_path_cross_platform_and_error_checks(store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    cand_dir = store.candidate_dir(1)
    cand_dir.mkdir(parents=True, exist_ok=True)

    launched: list[list[str]] = []

    class _FakeProc:
        def __init__(self, rc: int = 0, err: str = "") -> None:
            self._rc = rc
            self.stderr = type("_Err", (), {"read": lambda _s: err})()

        def wait(self, timeout: float | None = None) -> int:
            return self._rc

    def _fake_popen(cmd: list[str], **_kwargs: object) -> _FakeProc:
        launched.append(cmd)
        return _FakeProc(0)

    # macOS dispatches `open`
    monkeypatch.setattr(hq.sys, "platform", "darwin")
    monkeypatch.setattr(hq.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(hq.subprocess, "Popen", _fake_popen)
    res_mac = hq.open_path(store, tmp_cfg, "1")
    assert res_mac["ok"] is True and res_mac["launcher"] == "open"
    assert launched[-1] == ["/usr/bin/open", str(cand_dir)]

    # Linux headless without DISPLAY or WAYLAND_DISPLAY raises actionable error
    monkeypatch.setattr(hq.sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    with pytest.raises(ValueError, match="headless Linux"):
        hq.open_path(store, tmp_cfg, "1")

    # Linux with DISPLAY but missing xdg-open never returns ok=True
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(hq.shutil, "which", lambda _name: None)
    with pytest.raises(ValueError, match="not installed"):
        hq.open_path(store, tmp_cfg, "1")

    # Linux with DISPLAY and xdg-open succeeds
    monkeypatch.setattr(hq.shutil, "which", lambda name: f"/usr/bin/{name}")
    res_linux = hq.open_path(store, tmp_cfg, "1")
    assert res_linux["ok"] is True and res_linux["launcher"] == "xdg-open"
    assert launched[-1] == ["/usr/bin/xdg-open", str(cand_dir)]

    # Non-zero launcher exit surfaces stderr error
    monkeypatch.setattr(hq.subprocess, "Popen", lambda _cmd, **_kw: _FakeProc(3, "no application registered"))
    with pytest.raises(ValueError, match="no application registered"):
        hq.open_path(store, tmp_cfg, "1")


def test_hq_evidence_caps_response_payload_size_and_finding_uses_settings_group_tables(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import gzip
    import json
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_ev_cap", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_ev_cap"),
        title="Payload cap candidate",
        locations=["POST /api/v1/export"],
        shipped_version="live",
        attacker_story="huge payload evidence",
    )

    # 1. Flow with >64 headers, oversized header values, and huge escaped request/response bodies
    big_headers = {f"X-Hdr-{i}": "V" * 4_000 for i in range(80)}
    flow_file = tmp_path / "flow_big.json.gz"
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://acme.test/api/v1/export",
                "method": "POST",
                "actor": "user_b",
                "status": 200,
                "request_headers": big_headers,
                "request_body": ('"\\' * 15_000),
                "response_headers": big_headers,
                "response_body": ('"\\' * 15_000),
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_big",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="acme.test",
            method="POST",
            path_shape="/api/v1/export",
            status=200,
            content_type="application/json",
            body_hash="big123",
            body_len=30_000,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    flow_res = hq.evidence_detail(store, tmp_cfg, cid, "flow", "flow_big")
    flow_wire = json.dumps(flow_res, ensure_ascii=False).encode("utf-8")
    assert flow_res["ok"] is True and flow_res["truncated"] is True
    assert len(flow_wire) <= hq.EVIDENCE_MAX_RESPONSE_BYTES
    assert len(flow_res["request_headers"]) <= hq.EVIDENCE_MAX_HEADER_COUNT
    assert len(flow_res["response_headers"]) <= hq.EVIDENCE_MAX_HEADER_COUNT

    # Tight explicit cap also enforces response payload size on headers + bodies
    tight_flow = hq.evidence_detail(store, tmp_cfg, cid, "flow", "flow_big", max_response_bytes=2_048)
    assert tight_flow["truncated"] is True
    assert len(json.dumps(tight_flow, ensure_ascii=False).encode("utf-8")) <= 2_048

    # 2. OOB hit with huge multi-byte/escaped raw_request respects response cap
    probe_id = store.add_oob_probe(target_id=tid, run_id="run_ev_cap", label="ssrf", canary_host="cap.oob.test")
    hit_id = store.add_oob_hit(
        probe_id=probe_id,
        target_id=tid,
        protocol="http",
        remote_ip="198.51.100.10",
        raw_request="é" * 18_000,
        hit_id="hit_big",
    )
    oob_res = hq.evidence_detail(store, tmp_cfg, cid, "oob", hit_id, max_response_bytes=4_096)
    assert oob_res["ok"] is True and oob_res["truncated"] is True
    assert len(json.dumps(oob_res, ensure_ascii=False).encode("utf-8")) <= 4_096

    # 3. Artifact with heavy JSON-escaping characters respects response cap
    cand_dir = store.candidate_dir(cid)
    cand_dir.mkdir(parents=True, exist_ok=True)
    (cand_dir / "escaped.log").write_text(('"\n\\' * 6_000), encoding="utf-8")
    art_res = hq.evidence_detail(store, tmp_cfg, cid, "artifact", "escaped.log", max_response_bytes=4_096)
    assert art_res["ok"] is True and art_res["truncated"] is True
    assert len(json.dumps(art_res, ensure_ascii=False).encode("utf-8")) <= 4_096

    # 4. Zeron HQ plugin renders Markdown table blocks with native Settings.Group rows (no @ds/table or $border.subtle)
    finding_luau = (Path(__file__).resolve().parents[2] / "hq-plugin" / "finding.luau").read_text(encoding="utf-8")
    assert "@ds/table" not in finding_luau
    assert "$border.subtle" not in finding_luau
    table_section = finding_luau[finding_luau.index('elseif btype == "table" then') :]
    table_section = table_section[: table_section.index("return out")]
    assert "Settings.Group(trows)" in table_section


def test_hq_plugin_renders_stale_poll_error_banner_and_reads_stdout_json() -> None:
    plugin_dir = Path(__file__).resolve().parents[2] / "hq-plugin"
    src = (plugin_dir / "init.luau").read_text(encoding="utf-8")
    parts_src = (plugin_dir / "parts.luau").read_text(encoding="utf-8")

    # Root view renders shared P.stale_banner when both data and err are non-nil (stale reading on background poll failure)
    assert "P.stale_banner(" in src
    assert "data:get() ~= nil" in src and "err:get()" in src
    assert "has_data() and get_err() ~= nil" in parts_src
    assert "Showing last reading" in parts_src

    # hb() decodes machine-readable JSON error payloads from stdout (zero stderr JSON fallback shims)
    assert 'pcall(ui.json.decode, res.stdout or "")' in src
    assert "decode_err" not in src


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


def test_hq_projects_web_runtime_events_surface_and_surface_aware_final_look(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import json
    import re

    from tests.seed import seed_web_target

    src = Path(__file__).resolve().parents[2] / "src" / "hackbot"
    emitted = set()
    for f in (
        src / "runtime" / "orchestrator.py",
        src / "surfaces" / "web" / "driver.py",
        src / "variants" / "relay.py",
        src / "cli.py",
    ):
        emitted |= set(re.findall(r'append_event\(\s*"([a-z0-9_]+)"', f.read_text(encoding="utf-8")))
    web_events = {
        "web_proxy_dead", "target_gone_410", "hunter_steered", "safety_refusal", "transient_retry", "frontier_restarted",
        "run_ended_stuck", "outbox_error", "orchestrator_error", "relay_wave_started", "relay_wrapup_nudge", "web_coverage_gateway_down",
    }
    assert web_events <= emitted, sorted(web_events - emitted)
    assert web_events <= set(hq._EVENTS)

    _prog, tid = seed_web_target(store)
    tmp_cfg.events_log_path.parent.mkdir(parents=True, exist_ok=True)
    with tmp_cfg.events_log_path.open("a", encoding="utf-8") as fh:
        for kind in sorted(web_events):
            fh.write(json.dumps({"ts": "2026-12-10T10:00:00Z", "kind": kind, "target_id": tid}) + "\n")
    acts = hq.activity(store, tmp_cfg, limit=50)
    assert {a["title"] for a in acts} == {hq._EVENTS[k][1] for k in web_events}

    (row,) = [t for t in hq.snapshot(store, tmp_cfg)["targets"] if t["id"] == tid]
    assert row["surface"] == "web"
    assert hq._final_reviewer(store.get_target(tid)) == "Final Gate"
    assert hq._final_reviewer(None) == "Agent 4"


def test_hq_waiting_surfaces_browser_a_and_b_handoffs_and_completes_them(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import json
    import subprocess
    from typing import Any
    from hackbot.surfaces.web.browse import AgentBrowserDriver, BrowserABroker

    rid = _report(store, minutes=0)
    store.set_operator_status(rid, "captcha_paused", note="Turnstile on HackerOne")
    hb_hoff = store.create_handoff(
        browser="browser_b",
        target_id=TID,
        report_id=rid,
        url="https://hackerone.com/acme-sec/reports/new",
        message="Turnstile on HackerOne",
    )
    ha_hoff = store.create_handoff(
        browser="browser_a",
        target_id=TID,
        actor_profile="user_a",
        url="https://app.acme.test/login",
        message="Log in as user_a in Browser A",
    )

    snap = hq.snapshot(store, tmp_cfg)
    waiting = snap["waiting"]
    # Browser B handoff is attached to the captcha report item (not duplicated); Browser A handoff is its own item
    captcha_items = [w for w in waiting if w["kind"] == "captcha"]
    handoff_items = [w for w in waiting if w["kind"] == "handoff"]
    assert len(captcha_items) == 1 and captcha_items[0]["handoff"] == hb_hoff["handoff_id"]
    assert len(handoff_items) == 1 and handoff_items[0]["handoff"] == ha_hoff["handoff_id"]
    assert handoff_items[0]["browser"] == "browser_a" and handoff_items[0]["actor"] == "user_a"

    # CLI parser accepts `hb hq complete-handoff <id> [--url ...]`
    parsed = hb.build_parser(sandboxed=False).parse_args(["hq", "complete-handoff", hb_hoff["handoff_id"], "--url", "https://hackerone.com/reports/99"])
    assert parsed.sub == "complete-handoff" and parsed.id == hb_hoff["handoff_id"] and parsed.url == "https://hackerone.com/reports/99"

    # Complete Browser B handoff with URL -> marks report approved with URL & resolves handoff
    res_b = hq.complete_handoff(store, tmp_cfg, hb_hoff["handoff_id"], url="https://hackerone.com/reports/99")
    assert res_b["ok"] is True and res_b["status"] == "completed"
    assert store.get_handoff(hb_hoff["handoff_id"])["status"] == "completed"
    assert store.get_report(rid)["submission_url"] == "https://hackerone.com/reports/99"

    # Complete Browser A handoff -> pulls live HttpOnly cookies and saves to sessions
    def fake_ab(argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv,
            0,
            json.dumps({"success": True, "data": {"cookies": [{"name": "sid", "value": "fresh_cookie", "httpOnly": True}]}}),
            "",
        )

    broker = BrowserABroker(
        store,
        config=tmp_cfg,
        driver=AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", executable_path="/usr/bin/chromium", cmd_runner=fake_ab),
    )
    res_a = hq.complete_handoff(store, tmp_cfg, ha_hoff["handoff_id"], broker=broker)
    assert res_a["ok"] is True and res_a["synced_cookie_names"] == ["sid"]
    assert store.get_handoff(ha_hoff["handoff_id"])["status"] == "completed"
    assert json.loads(store.get_session(TID, "user_a")["cookies_json"])["sid"] == "fresh_cookie"

    # Waiting queue is now clear of both handoffs
    snap_after = hq.snapshot(store, tmp_cfg)
    assert not [w for w in snap_after["waiting"] if w["kind"] in ("captcha", "handoff")]


def test_hq_plugin_paused_banner_offers_resume_all_before_other_holds() -> None:
    """With HQ paused and targets set to hunt, the held() banner says so first and its action is `hq resume`."""
    init_luau = (Path(__file__).resolve().parents[2] / "hq-plugin" / "init.luau").read_text(encoding="utf-8")
    held = init_luau[init_luau.index("local function held(): string") :]
    held = held[: held.index("\n\tend\n")]
    paused_at = held.index("if d.settings.paused and #d.settings.hunting > 0 then")
    assert paused_at < held.index("#d.cooling > 0")
    assert "All hunting is paused|" in held
    banner = init_luau[init_luau.index("ui.presence(held, function(h: string): Node") :]
    banner = banner[: banner.index("end, { w_full = true })")]
    resume = banner[banner.index("if hq_paused") :]
    assert 'label = "Resume all"' in resume.split("elseif stopped", 1)[0]
    assert 'act("pause", { "hq", "resume" })' in resume.split("elseif stopped", 1)[0]


def test_hq_snapshot_emits_persistent_code_git_readiness_warning_until_commit(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import subprocess

    repo = tmp_path / "plain-code"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")

    added = hq.add_target(store, tmp_cfg, repo, "plain-code")
    assert "warning" not in added
    assert any("No git repository" in w for w in added["warnings"])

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
    assert "warnings" not in res_allowed

    res_restricted = hq.add_web_target(store, tmp_cfg, from_catalog="acme-restricted", platform="yeswehack")
    assert any("anti_ai_status=restricted" in w for w in res_restricted["warnings"])

    res_unknown = hq.add_web_target(store, tmp_cfg, from_catalog="acme-unknown", platform="yeswehack")
    assert any("anti_ai_status=unknown" in w for w in res_unknown["warnings"])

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



def test_catalog_picker_rows_carry_policy_evidence_and_adds_show_every_warning(tmp_cfg: HackbotConfig) -> None:
    from hackbot.surfaces.web import intake

    def fetcher(plat: str, _url: str) -> list[dict]:
        return [
            {
                "slug": "acme-restricted",
                "name": "Acme Restricted",
                "max_bounty": 3000,
                "url": "https://yeswehack.com/programs/acme-restricted",
                "policy": "Researchers must disclose AI usage in reports.",
                "targets": {"in_scope": ["https://labs.acme.example"]},
            }
        ] if plat == "yeswehack" else []

    intake.sync_catalog(tmp_cfg, fetcher=fetcher, platforms=("yeswehack",))
    (row,) = intake.search_catalog(tmp_cfg, query="acme", platform="yeswehack")["programs"]
    assert row["anti_ai_status"] == "restricted"
    assert row["anti_ai_hits"], row
    assert row["url"] == "https://yeswehack.com/programs/acme-restricted"

    import re

    plugin = Path(__file__).resolve().parents[2] / "hq-plugin"
    init_luau = (plugin / "init.luau").read_text(encoding="utf-8")
    on_added = init_luau[init_luau.index("local function on_added(d: any)") :]
    on_added = on_added[: on_added.index("\n\tend\n")]
    assert "d.warnings" in on_added and not re.search(r"\bd\.warning\b", on_added)
    add_luau = (plugin / "add_target.luau").read_text(encoding="utf-8")
    assert "p.anti_ai_hits" in add_luau and "p.url" in add_luau


def test_hq_refuses_mid_run_variant_switch_unless_resting_or_paused(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from tests.seed import seed_run

    added = hq.add_web_target(store, tmp_cfg, handle="var-guard", urls=["https://varguard.example"], variant="solo")
    tid = added["target"]
    hq.write_settings(tmp_cfg, paused=False, hunting=[tid])
    store.set_target_status(tid, "scouting")
    seed_run(store, run_id="run_var_guard_1", target_id=tid, role="web_deep")

    # Actively hunting + running -> refused
    with pytest.raises(ValueError, match="mid-run"):
        hq.set_target_variant(store, tmp_cfg, tid, "relay")

    # Actively hunting + mid-run status even with no active run -> refused
    store.update_run_status("run_var_guard_1", "done", ended=True)
    with pytest.raises(ValueError, match="mid-run"):
        hq.set_target_variant(store, tmp_cfg, tid, "relay")

    # Resting (not hunting) with no active runs -> allowed
    hq.write_settings(tmp_cfg, paused=False, hunting=[])
    out = hq.set_target_variant(store, tmp_cfg, tid, "relay")
    assert out["ok"] is True and out["web_variant"] == "var-08-relay"

    # Paused target -> allowed even when hunting/active
    hq.write_settings(tmp_cfg, paused=False, hunting=[tid])
    seed_run(store, run_id="run_var_guard_2", target_id=tid, role="web_deep")
    store.set_target_status(tid, "paused")
    out_paused = hq.set_target_variant(store, tmp_cfg, tid, "template-1")
    assert out_paused["ok"] is True and out_paused["web_variant"] == "template-1"

    # Target Luau disables variant switching while mid-run
    target_luau = (Path(__file__).resolve().parents[2] / "hq-plugin" / "target.luau").read_text(encoding="utf-8")
    assert "can_switch" in target_luau and "disabled = active or not can_switch" in target_luau


def test_hq_plugin_zero_hex_tokens_and_error_ux_contracts() -> None:
    import re

    plugin = Path(__file__).resolve().parents[2] / "hq-plugin"
    luau_files = sorted(plugin.glob("*.luau"))
    assert luau_files, "expected hq-plugin/*.luau files"

    hex_re = re.compile(r'"#[0-9a-fA-F]{3,8}"')
    for path in luau_files:
        src = path.read_text(encoding="utf-8")
        assert src.startswith("--!strict\n"), f"{path.name} must start with --!strict"
        matches = hex_re.findall(src)
        assert not matches, f"{path.name} contains raw hex color token(s): {matches}"

    parts = (plugin / "parts.luau").read_text(encoding="utf-8")
    init = (plugin / "init.luau").read_text(encoding="utf-8")
    target = (plugin / "target.luau").read_text(encoding="utf-8")
    finding = (plugin / "finding.luau").read_text(encoding="utf-8")
    running = (plugin / "running.luau").read_text(encoding="utf-8")

    # Shared stale-data banner helper used across init, target, and finding
    assert "function M.stale_banner(" in parts
    assert 'tone = "warning"' in parts and 'label = "Try again"' in parts
    assert "P.stale_banner(" in init
    assert "Showing last reading — refresh failed" not in init
    assert "P.stale_banner(" in target
    assert "P.stale_banner(" in finding

    # finding.luau uses P.severity_tone(severity) and ui.text (not @ds/text with color)
    assert "tone = P.severity_tone(severity)" in finding
    assert not re.search(r"Text\s*\{[^}\n]*\bcolor\s*=", finding)
    assert "must be scrubbed before approving or filing." in finding
    assert re.search(r'ui\.text\s*\{[^\n]*must be scrubbed before approving or filing\.[^\n]*color\s*=\s*P\.STUCK', finding)

    # init.luau log_view surfaces CLI errors with retry instead of silent empty state
    log_view = init[init.index("local function log_view(): Node") : init.index("\n\treturn ui.column {")]
    assert "log_err" in log_view
    assert "local function load_log()" in log_view
    assert "function(d: any, why: string?)" in log_view
    assert "Can't read the log" in log_view
    assert "on_click = load_log" in log_view

    # target.luau guards session-delete with inline confirmation
    assert "confirm_delete_actor" in target
    sess_delete_idx = target.index('"session-delete"')
    sess_window = target[max(0, sess_delete_idx - 700) : sess_delete_idx + 200]
    assert "confirm_delete_actor:get() == actor" in sess_window
    assert '"Confirm delete"' in sess_window
    assert 'tone = "danger"' in sess_window
    assert '"Cancel"' in sess_window

    # target.luau export_selected reports data.count and handles empty exports
    exp_fn = target[target.index("local function export_selected()") : target.index("\n\t\tlocal function candidate(")]
    assert "tonumber(data.count)" in exp_fn
    assert "Selected candidates have no reports to export" in exp_fn
    assert 'P.count(n, "redacted report")' in exp_fn
    assert 'P.count(#ids, "redacted report")' not in exp_fn

    # running.luau rolls back NumberStepper on hb hq limit failure
    limit_idx = running.index('"limit"')
    limit_window = running[max(0, limit_idx - 150) : limit_idx + 260]
    assert "local prev = read().settings.max_parallel" in limit_window
    assert "limit:set(prev)" in limit_window

    # P.Ask and target notes preserve input text until async hb succeeds
    ask_block = parts[parts.index("M.Ask = ui.component(") :]
    assert "on_send: (text: string, clear: () -> ()) -> ()" in ask_block
    assert re.search(r'props\.on_send\(text:peek\(\),\s*function\(\)\s*\n\s*text:set\(""\)', ask_block)
    assert "on_send = function(text: string, clear: () -> ())" in target
    assert "run_bulk(\"dismiss\", text, clear)" in target
    assert finding.count("on_send = function(text: string, clear: () -> ())") == 2
    assert finding.count("clear()") >= 2

    note_idx = target.index('"Agents will read it"')
    note_window = target[max(0, note_idx - 120) : note_idx + 160]
    assert re.search(r'act\(\{\s*"hq",\s*"note",[^\n]*"Agents will read it",\s*nil,\s*function\(\)\s*\n\s*note:set\(""\)', note_window)


def test_add_target_luau_spec_drop_contract_and_graphql_hq_add_web(
    tmp_path: Path, tmp_cfg: HackbotConfig
) -> None:
    import json
    import re
    from hackbot import cli as hb
    from hackbot.core.util import compute_scope_hash
    from hackbot.surfaces.web.scope_import import SUPPORTED_IMPORT_FORMATS

    # 1. Static Luau contract for hq-plugin/add_target.luau spec-drop UI
    add_luau = (Path(__file__).resolve().parents[2] / "hq-plugin" / "add_target.luau").read_text(encoding="utf-8")
    assert add_luau.startswith("--!strict\n")
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", add_luau), "hardcoded hex color found in add_target.luau"
    assert "local IMPORT_FORMATS" in add_luau
    for fmt in ("auto", "openapi", "postman", "har", "graphql", "burp", "urls"):
        assert f'value = "{fmt}"' in add_luau
        assert fmt in SUPPORTED_IMPORT_FORMATS
    assert "local m_import_files = ui.use_state" in add_luau
    assert 'local m_import_format = ui.use_state("auto")' in add_luau
    assert "value = m_import_files" in add_luau
    assert 'choice_row("Spec format", m_import_format, IMPORT_FORMATS)' in add_luau

    submit_fn = add_luau[add_luau.index("local function submit_manual()") : add_luau.index("local function submit_local()")]
    assert "split_lines(m_import_files:peek())" in submit_fn
    assert "#urls == 0 and #import_files == 0" in submit_fn
    assert '"--import-file"' in submit_fn
    assert '"--import-format"' in submit_fn
    assert "m_import_format:peek()" in submit_fn
    # Errors render in m_err without clearing form inputs
    assert 'm_err:set(why or "Couldn\'t add web target")' in submit_fn
    assert "m_import_files:set(" not in submit_fn
    assert "m_urls:set(" not in submit_fn

    # 2. End-to-end hb hq add-web with GraphQL introspection JSON (explicit endpoint)
    parser = hb.build_parser()
    host_client = hb.HbClient(socket_path=tmp_cfg.gateway_socket_path, cap_token="", config=tmp_cfg)

    gql_introspection = tmp_path / "schema.json"
    gql_introspection.write_text(
        json.dumps(
            {
                "endpoint": "https://api.gql-acme.test/graphql",
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "types": [{"kind": "OBJECT", "name": "Query"}],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    added_json = hb.dispatch(
        parser.parse_args(
            [
                "hq",
                "add-web",
                "--handle",
                "gql-json",
                "--import-file",
                str(gql_introspection),
                "--import-format",
                "graphql",
            ]
        ),
        host_client,
        cfg=tmp_cfg,
    )
    assert added_json["ok"] is True
    assert added_json["target"] == "tgt_gql-json"
    assert added_json["in_scope_count"] == 1
    assert added_json["imported"]["format"] == "graphql"
    assert added_json["anti_ai_status"] == "unknown"
    assert any("verify-policy" in w for w in added_json.get("warnings") or [])

    store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        prog = store.get_program("prg_gql-json")
        assert prog is not None
        scope_obj = json.loads(str(prog["scope_json"]))
        assert scope_obj["include"] == ["https://api.gql-acme.test/graphql"]
        assert str(prog["approved_scope_hash"]) == compute_scope_hash(scope_obj)
    finally:
        store.close()

    # 3. GraphQL SDL without endpoint URL fails cleanly alone, succeeds with --url + warning
    gql_sdl_no_url = tmp_path / "schema_no_url.graphql"
    gql_sdl_no_url.write_text(
        "schema { query: Query mutation: Mutation }\ntype Query { viewer: String }\ntype Mutation { ping: Boolean }\n",
        encoding="utf-8",
    )

    with pytest.raises(hb.HbError, match="requires at least one in-scope"):
        hb.dispatch(
            parser.parse_args(
                [
                    "hq",
                    "add-web",
                    "--handle",
                    "gql-no-url",
                    "--import-file",
                    str(gql_sdl_no_url),
                    "--import-format",
                    "graphql",
                ]
            ),
            host_client,
            cfg=tmp_cfg,
        )

    added_sdl = hb.dispatch(
        parser.parse_args(
            [
                "hq",
                "add-web",
                "--handle",
                "gql-sdl-combo",
                "--url",
                "https://portal.gql-acme.test",
                "--import-file",
                str(gql_sdl_no_url),
                "--import-format",
                "auto",
            ]
        ),
        host_client,
        cfg=tmp_cfg,
    )
    assert added_sdl["ok"] is True
    assert added_sdl["imported"]["format"] == "graphql"
    assert any("omits a base/endpoint URL" in w for w in added_sdl.get("warnings") or [])

    store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        assert store.get_target("tgt_gql-no-url") is None
        prog_sdl = store.get_program("prg_gql-sdl-combo")
        assert prog_sdl is not None
        scope_sdl = json.loads(str(prog_sdl["scope_json"]))
        assert scope_sdl["include"] == ["https://portal.gql-acme.test"]
        assert str(prog_sdl["approved_scope_hash"]) == compute_scope_hash(scope_sdl)
    finally:
        store.close()

    # 4. GraphQL SDL with explicit endpoint + prohibited anti-AI policy is refused
    gql_sdl_with_url = tmp_path / "schema_with_url.graphql"
    gql_sdl_with_url.write_text(
        "# endpoint: https://graph.gql-acme.test/v1/graphql\ntype Query { me: String }\n",
        encoding="utf-8",
    )
    with pytest.raises(hb.HbError, match="prohibits AI"):
        hb.dispatch(
            parser.parse_args(
                [
                    "hq",
                    "add-web",
                    "--handle",
                    "gql-prohibited",
                    "--import-file",
                    str(gql_sdl_with_url),
                    "--import-format",
                    "graphql",
                    "--policy-text",
                    "Use of AI or automated LLM testing tools is strictly prohibited.",
                ]
            ),
            host_client,
            cfg=tmp_cfg,
        )
    store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        assert store.get_target("tgt_gql-prohibited") is None
    finally:
        store.close()

    # 5. Missing spec file fails cleanly without DB write
    with pytest.raises(hb.HbError, match="not found"):
        hb.dispatch(
            parser.parse_args(
                [
                    "hq",
                    "add-web",
                    "--handle",
                    "gql-missing",
                    "--import-file",
                    str(tmp_path / "does-not-exist.graphql"),
                    "--import-format",
                    "graphql",
                ]
            ),
            host_client,
            cfg=tmp_cfg,
        )
    store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        assert store.get_target("tgt_gql-missing") is None
    finally:
        store.close()


def test_hq_fail_closed_redaction_across_flow_evidence_and_finding_detail(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import gzip
    import json
    from hackbot.core.models import Observation, SessionRecord
    from hackbot.core.util import utc_now_iso
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_sec_hq", target_id=tid, role="web_deep")
    run = store.get_run("run_sec_hq")

    opaque_tok = "OpaqueActorSessionTok_77889900"
    bearer_tok = "bearer_secret_hq_11223344"
    cookie_val = "cookie_secret_hq_55667788"
    set_cookie_val = "setcookie_secret_hq_99001122"
    partner_key = "partner_secret_hq_33445566"
    escaped_tok = "escaped_json_secret_hq_778899"

    store.upsert_session(
        SessionRecord(
            session_id="sess_hq_redact",
            program_id=str(store.get_target(tid)["program_id"]),
            target_id=tid,
            actor_profile="user_b",
            cookies_json=json.dumps({"sid": opaque_tok}),
            headers_json=json.dumps({}),
            jwt_raw="",
            expires_at=None,
            status="active",
            updated_at=utc_now_iso(),
        )
    )

    flow_file = tmp_path / "flow_sec_hq.json.gz"
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": f"https://acme.test/api/v1/orders?x-partner-key={partner_key}&trace={opaque_tok}",
                "method": "POST",
                "actor": "user_b",
                "status": 200,
                "content_type": "application/json",
                "request_headers": {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {bearer_tok}",
                    "Cookie": f"sid={cookie_val}",
                    "X-Partner-Key": partner_key,
                    "X-Custom-Trace": f"ctx-{opaque_tok}",
                },
                "request_body": json.dumps(
                    {
                        "note": rf'{{\"token\":\"{escaped_tok}\"}}',
                        "opaque": opaque_tok,
                    }
                ),
                "response_headers": {
                    "Content-Type": "application/json",
                    "Set-Cookie": f"sid={set_cookie_val}; HttpOnly; Path=/",
                    "X-Partner-Key": partner_key,
                },
                "response_body": json.dumps(
                    {
                        "leaked_escaped": rf'{{\"token\":\"{escaped_tok}\"}}',
                        "session": opaque_tok,
                    }
                ),
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_sec_hq",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="acme.test",
            method="POST",
            path_shape="/api/v1/orders",
            status=200,
            content_type="application/json",
            body_hash="sec123",
            body_len=128,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    probe_id = store.add_oob_probe(target_id=tid, run_id="run_sec_hq", label="ssrf", canary_host="sec.oob.test")
    hit_id = store.add_oob_hit(
        probe_id=probe_id,
        target_id=tid,
        protocol="http",
        remote_ip="198.51.100.7",
        raw_request=(
            f"GET /cb?token={opaque_tok} HTTP/1.1\r\n"
            f"Authorization: Bearer {bearer_tok}\r\n"
            f"Cookie: sid={cookie_val}\r\n"
            f"X-Partner-Key: {partner_key}\r\n"
            rf'{{\"token\":\"{escaped_tok}\"}}'
        ),
        hit_id="hit_sec_hq",
    )

    cid = store.add_candidate(
        target_id=tid,
        reporter=run,
        title="IDOR on orders",
        locations=["POST /api/v1/orders"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    cand_dir = store.candidate_dir(cid)
    cand_dir.mkdir(parents=True, exist_ok=True)
    (cand_dir / "leak.log").write_text(
        (
            f"Authorization: Bearer {bearer_tok}\n"
            f"Cookie: sid={cookie_val}\n"
            f"Set-Cookie: sid={set_cookie_val}; HttpOnly\n"
            f"X-Partner-Key: {partner_key}\n"
            rf'Escaped: {{\"token\":\"{escaped_tok}\"}}'
            f"\nOpaque: {opaque_tok}\n"
        ),
        encoding="utf-8",
    )

    store.add_verdict(
        cand_id=cid,
        run=run,
        verdict="proved",
        reason="Confirmed IDOR",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        exploit_cmd=f"curl -H 'Authorization: Bearer {bearer_tok}' -H 'X-Partner-Key: {partner_key}' -b 'sid={opaque_tok}' https://acme.test/api/v1/orders",
        control_cmd=f"curl -H 'Cookie: sid={cookie_val}' https://acme.test/api/v1/orders",
        proof_artifacts_json=json.dumps(
            {
                "proof_flows": ["flow_sec_hq"],
                "oob_hits": [hit_id],
                "artifacts": ["leak.log"],
                "meta_note": f"X-Partner-Key: {partner_key} {opaque_tok}",
            }
        ),
    )
    store.add_report(
        cand_id=cid,
        written_by="web_deep",
        title=f"IDOR {opaque_tok}",
        markdown=f"## Proof\nAuthorization: Bearer {bearer_tok}\nX-Partner-Key: {partner_key}\n{opaque_tok}\n",
        self_proved=True,
        auto_submit_after=None,
    )

    all_secrets = (opaque_tok, bearer_tok, cookie_val, set_cookie_val, partner_key, escaped_tok)

    # 1. _resolve_hq_flow (direct call without explicit extra_secrets still scrubs active_session_secrets)
    resolved = hq._resolve_hq_flow(store, "flow_sec_hq")
    resolved_json = json.dumps(resolved)
    for sec in all_secrets:
        assert sec not in resolved_json, f"_resolve_hq_flow leaked {sec}"
    assert "Authorization: Bearer [REDACTED]" in resolved["curl"]
    assert "sid=[REDACTED]" in resolved["curl"]

    # 2. evidence_detail across flow, oob, and artifact
    for kind, ref in (("flow", "flow_sec_hq"), ("oob", hit_id), ("artifact", "leak.log")):
        ev = hq.evidence_detail(store, tmp_cfg, cid, kind, ref)
        ev_json = json.dumps(ev)
        for sec in all_secrets:
            assert sec not in ev_json, f"evidence_detail({kind}) leaked {sec}"

    # 3. finding_detail (web_proof, exploit.cmd, control.cmd, report)
    fd = hq.finding_detail(store, cid, tmp_cfg)
    fd_json = json.dumps(fd)
    for sec in all_secrets:
        assert sec not in fd_json, f"finding_detail leaked {sec}"


def test_hq_edit_report_stdin_only_cli_luau_and_boundary_rejections(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import json
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso
    from tests.seed import seed_run, seed_web_target

    rid = _report(store)
    cand = int(store.get_report(rid)["cand_id"])
    parser = hb.build_parser()

    # Zero backward-compat shim: --markdown argv flag must be rejected by parser
    with pytest.raises(SystemExit):
        parser.parse_args(["hq", "edit-report", str(cand), "--markdown", "body"])

    # Missing both --title and --markdown-stdin reports updated error message
    with pytest.raises(ValueError, match="edit-report requires --title and/or --markdown-stdin"):
        hq.edit_report(store, cand)

    # --markdown-stdin accepts markdown starting with `---` and redacts secrets
    host = hb.HbClient(config=tmp_cfg)
    host.cap_token = None
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("---\nfrontmatter: true\n---\nAuthorization: Bearer stdin_secret_9999\n"),
    )
    edited = hb.dispatch(
        parser.parse_args(["hq", "edit-report", str(cand), "--title", "Stdin Edited", "--markdown-stdin"]),
        host,
        tmp_cfg,
    )
    assert edited["ok"] is True
    assert edited["title"] == "Stdin Edited"
    assert edited["markdown"].startswith("---\nfrontmatter: true\n---")
    assert "stdin_secret_9999" not in edited["markdown"]
    assert "[REDACTED]" in edited["markdown"]

    # Worker cap_token calls to finding, evidence, edit-report, and export fail closed
    worker = hb.HbClient(config=tmp_cfg)
    worker.cap_token = "hb_worker_cap_tok"
    for argv in (
        ["hq", "edit-report", str(cand), "--title", "nope"],
        ["hq", "finding", str(cand)],
        ["hq", "evidence", str(cand), "--kind", "artifact", "--ref", "proof.log"],
        ["hq", "export", "--cand-id", str(cand), "--format", "markdown"],
    ):
        with pytest.raises(hb.HbError, match="not available to agents"):
            hb.dispatch(parser.parse_args(argv), worker, tmp_cfg)

    # Luau finding.luau passes --markdown-stdin via opts.stdin and has zero --markdown argv calls
    finding_src = (Path(__file__).resolve().parents[2] / "hq-plugin" / "finding.luau").read_text(encoding="utf-8")
    assert finding_src.startswith("--!strict")
    assert '"--markdown-stdin"' in finding_src
    assert "{ stdin = edit_md:peek() }" in finding_src
    assert '"--markdown"' not in finding_src

    # Cross-target flow/OOB references fail closed
    _p2, tid2 = seed_web_target(store)
    seed_run(store, run_id="run_other_tgt", target_id=tid2, role="web_deep")
    flow_file = tmp_path / "other_flow.json.gz"
    flow_file.write_text(json.dumps({"url": "https://other.test/a"}), encoding="utf-8")
    store.insert_observation(
        Observation(
            flow_id="flow_other_tgt",
            ts=utc_now_iso(),
            target_id=tid2,
            actor_profile="user_a",
            host="other.test",
            method="GET",
            path_shape="/a",
            status=200,
            content_type="text/plain",
            body_hash="h_other",
            body_len=2,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    probe2 = store.add_oob_probe(target_id=tid2, run_id="run_other_tgt", label="ssrf", canary_host="other.oob.test")
    hit2 = store.add_oob_hit(
        probe_id=probe2,
        target_id=tid2,
        protocol="dns",
        remote_ip="198.51.100.9",
        raw_request="DNS other.oob.test",
        hit_id="hit_other_tgt",
    )
    with pytest.raises(ValueError, match="does not belong to target"):
        hq.evidence_detail(store, tmp_cfg, cand, "flow", "flow_other_tgt")
    with pytest.raises(ValueError, match="does not belong to target"):
        hq.evidence_detail(store, tmp_cfg, cand, "oob", hit2)
    with pytest.raises(ValueError, match="candidate folder"):
        hq.evidence_detail(store, tmp_cfg, cand, "artifact", "../outside.txt")


def test_hq_evidence_truncates_oversized_inputs_without_leaking_boundary_secrets(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import gzip
    import json
    from hackbot.core.models import Observation, SessionRecord
    from hackbot.core.util import utc_now_iso
    from tests.seed import seed_run, seed_web_target

    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_bound_sec", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_bound_sec"),
        title="Bounded truncation candidate",
        locations=["POST /api/v1/blob"],
        shipped_version="live",
        attacker_story="oversized response with boundary secret",
    )
    boundary_secret = "BoundaryOpaqueSecretToken_1234567890"
    store.upsert_session(
        SessionRecord(
            session_id="sess_bound",
            program_id=str(store.get_target(tid)["program_id"]),
            target_id=tid,
            actor_profile="user_a",
            cookies_json=json.dumps({"sid": boundary_secret}),
            headers_json=json.dumps({}),
            jwt_raw="",
            expires_at=None,
            status="active",
            updated_at=utc_now_iso(),
        )
    )

    # Place secret right across the EVIDENCE_MAX_BYTES boundary in both flow body and artifact
    prefix = "A" * (hq.EVIDENCE_MAX_BYTES - 10)
    payload_with_boundary_secret = f"{prefix}{boundary_secret}{'B' * 5_000}"

    flow_file = tmp_path / "flow_boundary.json.gz"
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://acme.test/api/v1/blob",
                "method": "POST",
                "actor": "user_a",
                "status": 200,
                "request_headers": {"Content-Type": "text/plain"},
                "request_body": payload_with_boundary_secret,
                "response_headers": {"Content-Type": "text/plain"},
                "response_body": payload_with_boundary_secret,
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_boundary",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="acme.test",
            method="POST",
            path_shape="/api/v1/blob",
            status=200,
            content_type="text/plain",
            body_hash="bnd123",
            body_len=len(payload_with_boundary_secret),
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    flow_ev = hq.evidence_detail(store, tmp_cfg, cid, "flow", "flow_boundary")
    assert flow_ev["ok"] is True and flow_ev["truncated"] is True
    assert len(json.dumps(flow_ev, ensure_ascii=False).encode("utf-8")) <= hq.EVIDENCE_MAX_RESPONSE_BYTES
    assert boundary_secret not in json.dumps(flow_ev)
    assert "BoundaryOpaqueSecret" not in json.dumps(flow_ev)

    cand_dir = store.candidate_dir(cid)
    cand_dir.mkdir(parents=True, exist_ok=True)
    (cand_dir / "boundary.log").write_text(payload_with_boundary_secret, encoding="utf-8")
    art_ev = hq.evidence_detail(store, tmp_cfg, cid, "artifact", "boundary.log")
    assert art_ev["ok"] is True and art_ev["truncated"] is True
    assert len(json.dumps(art_ev, ensure_ascii=False).encode("utf-8")) <= hq.EVIDENCE_MAX_RESPONSE_BYTES
    assert boundary_secret not in art_ev["text"]
    assert "BoundaryOpaqueSecret" not in art_ev["text"]


