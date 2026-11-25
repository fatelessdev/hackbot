from __future__ import annotations

from pathlib import Path

import pytest

from hackbot import hb, hq
from hackbot.config import HackbotConfig
from hackbot.gateway import GatewayHandler
from hackbot.store import HuntStore
from tests.test_gate_watchdog_and_cli import _seed_claim_case

STAGES = {
    "new": {},
    "failed": {"mech_gate_status": "fail"},
    "reviewing": {"mech_gate_status": "pass"},
    "asked": {"mech_gate_status": "pass", "falsifier_verdict": "needs_clarification", "clarification_q": "Does auth run?"},
    "agreed": {"mech_gate_status": "pass", "falsifier_verdict": "stage"},
    "rejected": {"mech_gate_status": "pass", "falsifier_verdict": "reject"},
    "approved": {"mech_gate_status": "pass", "falsifier_verdict": "stage", "human_status": "approved"},
    "dismissed": {"mech_gate_status": "pass", "falsifier_verdict": "stage", "human_status": "dismissed"},
}


def _seed(store: HuntStore, tmp_path: Path, *names: str) -> None:
    for n in names:
        _seed_claim_case(store, tmp_path, claim_id=f"clm_{n}", builder_family="deepseek")
        for col, value in STAGES[n].items():
            store.conn.execute(f"UPDATE claims SET {col}=? WHERE claim_id=?", (value, f"clm_{n}"))
    store.conn.commit()


def test_every_slice_and_every_lead_is_counted_once(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed(store, tmp_path, *STAGES)
    s = hq.snapshot(store, tmp_cfg)
    (t,) = s["targets"]
    assert len(t["strip"]) == len(STAGES) and all(x["state"] in ("you", "swarm", "deep", "stuck", "quick", "done", "skim", "none") for x in t["strip"])
    w = s["week"]
    assert len(w["leads"]) == len(STAGES)
    assert w["leads"].count("stopped") == w["not_reproduced"] + w["disproved"] + w["by_you"] == 3
    assert [x["kind"] for x in s["waiting"]] == ["finding", "question"]
    assert sum(1 for x in t["strip"] if x["state"] == "you") == len(s["waiting"])


def test_agents_are_told_nothing_about_claims_and_cannot_reach_hq(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed(store, tmp_path, "agreed")
    told = GatewayHandler(store, config=tmp_cfg).handle_rpc({"op": "status"})
    assert "clm_agreed" not in str(told) and "cap_token_hash" not in str(told)
    for op in ("hq", "approve", "pause"):
        assert GatewayHandler(store, config=tmp_cfg).handle_rpc({"op": op})["ok"] is False
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = "hb_worker"
    with pytest.raises(hb.HbError):
        hb.dispatch(hb.build_parser().parse_args(["hq", "show"]), client, tmp_cfg)


def test_your_words_reach_the_agents_and_can_be_taken_back(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed(store, tmp_path, "agreed", "asked")
    hq.add_note(store, "tgt_gate", "Admin is behind a VPN.  Skip it.")
    hq.decide(store, tmp_cfg, "clm_agreed", "dismiss", "Needs an admin already")
    brief = "\n".join(store.compile_target_brief("tgt_gate"))
    assert "Admin is behind a VPN. Skip it." in brief and "Needs an admin already" in brief
    d = hq.target_detail(store, "tgt_gate")
    assert len(d["notes"]) == 1 and len(d["learned"]) == 1
    hq.forget(store, d["notes"][0]["id"])
    assert "VPN" not in "\n".join(store.compile_target_brief("tgt_gate"))
    hq.answer(store, tmp_cfg, "clm_asked", "Yes, on every route")
    assert store.get_claim("clm_asked")["falsifier_verdict"] == "pending"


def test_approving_copies_a_report_and_submits_nothing(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed(store, tmp_path, "agreed", "reviewing")
    with pytest.raises(ValueError):
        hq.decide(store, tmp_cfg, "clm_reviewing", "approve")
    out = hq.decide(store, tmp_cfg, "clm_agreed", "approve")
    c = store.get_claim("clm_agreed")
    assert "## Reproduce" in out["report"] and c["human_status"] == "approved" and c["submission_url"] is None


@pytest.mark.parametrize("action", ["approve", "hold"])
def test_a_split_stays_a_split_once_decided(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, action: str) -> None:
    _seed(store, tmp_path, "agreed")
    store.set_claim_words("clm_agreed", "Old webhook accepted", "It acts on it twice.")
    store.update_human_and_submit_gate("clm_agreed", human_status="pending", human_reason="Needs a capture", neon_submit_gate_verdict="hold")
    out = hq.decide(store, tmp_cfg, "clm_agreed", action)
    d = hq.finding_detail(store, "clm_agreed")
    assert d["split"] and d["final"] == {"verdict": "hold", "note": "Needs a capture"}
    assert action == "hold" or "It acts on it twice." in out["report"]


def test_a_new_install_hunts_nothing_until_told(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    assert hq.read_settings(tmp_cfg) == {"paused": True, "hunting": [], "max_parallel": 1, "auto_submit": False, "retry": 0}
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(from: u8, to: u8, n: i64) -> i64 {\n    n\n}\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text('[package]\nname = "ledger"\nversion = "0.1.0"\n', encoding="utf-8")
    added = hq.add_target(store, tmp_cfg, repo, "ledger")
    assert hq.snapshot(store, tmp_cfg)["targets"][0]["hunting"] is False
    hq.set_hunting(store, tmp_cfg, added["target"], True)
    assert hq.read_settings(tmp_cfg)["hunting"] == [added["target"]] and hq.set_limit(tmp_cfg, 99)["settings"]["max_parallel"] == hq.MAX_PARALLEL
