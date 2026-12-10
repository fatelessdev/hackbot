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

