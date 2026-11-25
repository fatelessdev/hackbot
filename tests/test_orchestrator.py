from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import pytest

from hackbot import hq
from hackbot.browse import BountyChromeSubmitter
from hackbot.config import HackbotConfig, daemon_route
from hackbot.orchestrator import Orchestrator, parse_falsifier_decision
from hackbot.store import HuntStore
from hackbot.util import utc_now_iso
from tests.conftest import make_program, make_target
from tests.test_gate_watchdog_and_cli import _seed_claim_case


def says(text: str) -> list[dict[str, str]]:
    return [{"kind": "text", "text": text}]


class FakeDaemon:
    """Daemon's IPC as the orchestrator uses it: every chat finishes with *reply*."""

    def __init__(self, reply: Any, outcome: str = "completed") -> None:
        self.reply, self.outcome, self.reviews, self.hunts = reply, outcome, [], 0
        self.looks: list[dict[str, Any]] = []
        self.final: Any = lambda cid: says(json.dumps({"claim_id": cid, "verdict": "HOLD", "hold_reason": "Unsure"}))
        self.asks, self.stopped = False, []

    async def list_sessions(self) -> list[dict[str, Any]]:
        ids = [r[0] for r in self.reviews] + [f"hunt{i}" for i in range(self.hunts)]
        return [
            {"chatId": c, "status": "idle", "lastTurnOutcome": {"status": self.outcome, "finishedAt": utc_now_iso(offset_seconds=5)}}
            for c in ids
        ] + [
            {"chatId": l["chat"], "status": "awaitingInput", "pendingInput": {}}
            if self.asks
            else {"chatId": l["chat"], "status": "idle", "lastTurnOutcome": {"status": self.outcome, "finishedAt": utc_now_iso(offset_seconds=5)}}
            for l in self.looks
        ]

    async def create_chat(self, _p: Any, cwd: str, harness: str, model: str, effort: str, prompt: str, **kw: Any) -> dict[str, Any]:
        self.looks.append({"chat": f"look{len(self.looks)}", "harness": harness, "model": model, "prompt": prompt, **kw})
        return {"chatId": self.looks[-1]["chat"]}

    async def request(self, method: str, params: dict[str, Any]) -> Any:
        self.stopped.append((method, params["chatId"], params["command"]["kind"]))

    async def spawn_detached_falsifier(self, claim_id: str, target_id: str, cwd: str, model: str, *_: Any, **kw: Any) -> dict[str, Any]:
        self.reviews.append((f"rev{len(self.reviews)}", claim_id, Path(cwd)))
        assert (Path(cwd) / "bundle" / "manifest.json").is_file() and kw["hb_cap_token"]
        return {"chatId": self.reviews[-1][0]}

    async def snapshot(self, method: str, params: dict[str, Any], **_: Any) -> Any:
        for look in self.looks:
            if look["chat"] == params["chatId"]:
                return {"reset": [{"role": "assistant", "parts": self.final(look["title"].split()[-1])}]}
        cid = next(c for chat, c, _ in self.reviews if chat == params["chatId"])
        draft = json.dumps({"claim_id": cid, "verdict": "STAGE"})
        return {
            "reset": [
                {"role": "user", "parts": [{"kind": "text", "text": draft}]},
                {"role": "assistant", "parts": [{"kind": "reasoning", "text": draft}, *self.reply(cid)]},
            ]
        }


def _orch(store: HuntStore, cfg: HackbotConfig, daemon: FakeDaemon, notes: list[str], **kw: Any) -> Orchestrator:
    return Orchestrator(store, daemon, config=cfg, notifier=lambda t, d: notes.append(t), **kw)


@pytest.mark.skipif(os.name != "posix", reason="Brake 1 runs in bwrap")
@pytest.mark.parametrize(("verdict", "stored"), [("STAGE", "stage"), ("REJECT", "reject")])
def test_a_claim_goes_through_both_brakes_and_is_never_submitted(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, verdict: str, stored: str) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_ok", builder_family="deepseek")
    daemon = FakeDaemon(lambda cid: says(f'Done.\n```json\n{json.dumps({"claim_id": cid, "verdict": verdict, "severity_est": "high"})}\n```'))
    orch = _orch(store, tmp_cfg, daemon, [])
    orch.pipeline.submitter = None  # any use of it raises
    for _ in range(3):
        asyncio.run(orch.tick()); orch.drain_brake1()  # Brake 1 runs in its own thread
    claim = store.get_claim("clm_ok")
    assert (claim["mech_gate_status"], claim["falsifier_verdict"], claim["human_status"]) == ("pass", stored, "pending")
    assert len(daemon.reviews) == 1 and not daemon.reviews[0][2].exists()


APPROVES = {"verdict": "SUBMIT_APPROVED", "program_handle": "acme-sec", "policy_exclusion_check": "pass", "dedup_check": "clear", "polished_title": "Owner check missing", "polished_markdown": "## Summary\nIt is."}


class Form:
    """The bounty browser: what was typed and sent."""

    def __init__(self, **result: Any) -> None:
        self.sent: list[dict[str, str]] = []
        self.result = result or {"submitted": True, "submission_url": "https://hackerone.com/reports/1"}

    def inspect_and_fill_report(self, _d: Path, _u: str, fields: dict[str, str], *, click_submit: bool) -> dict[str, Any]:
        assert click_submit
        self.sent.append(fields)
        return self.result


def _agreed(store: HuntStore, cfg: HackbotConfig, tmp_path: Path, *, on: bool = True, form: Form | None = None, **answer: Any) -> tuple[Orchestrator, FakeDaemon, Form]:
    """An agreed High finding whose ten minutes have passed, Hackbot HQ hunting, and Neon answering *answer*."""
    _seed_claim_case(store, tmp_path, claim_id="clm_ok", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='stage', severity_est='high', auto_submit_after=?", (utc_now_iso(offset_seconds=-5),))
    store.conn.commit()
    hq.write_settings(cfg, paused=False, auto_submit=on)
    daemon = FakeDaemon(lambda c: says(""))
    daemon.final = lambda cid: says(json.dumps({"claim_id": cid, **APPROVES, **answer}))
    orch = _orch(store, cfg, daemon, [], follow_hq=True)
    form = form or Form()
    orch.pipeline.submitter = BountyChromeSubmitter(cfg, driver=form)
    return orch, daemon, form


def _ticks(orch: Orchestrator, n: int = 4) -> None:
    for _ in range(n):
        asyncio.run(orch.tick()); orch.drain_brake1()  # Brake 1 runs in its own thread


def test_silence_files_what_neon_approved_once(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, form = _agreed(store, tmp_cfg, tmp_path)
    _ticks(orch)
    assert [f["title"] for f in form.sent] == ["Owner check missing"]
    c = store.get_claim("clm_ok")
    assert (c["human_status"], c["submission_url"], c["submit_note"]) == ("auto_submitted_neon", "https://hackerone.com/reports/1", "")
    (look,) = daemon.looks
    assert look["access"] == "supervised" and "Use no tools" in look["prompt"]


@pytest.mark.parametrize(
    "answer",
    [
        {"verdict": "HOLD", "hold_reason": "Maybe known"},
        {"verdict": "REJECT", "hold_reason": "Out of scope"},
        {"program_handle": "someone-else"},
        {"policy_exclusion_check": "ambiguous"},
        {"dedup_check": "uncertain"},
        {"polished_markdown": ""},
        {"verdict": "SURE"},
        {"claim_id": "clm_other"},
    ],
)
def test_any_doubt_files_nothing_and_stays_the_persons(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, answer: dict[str, Any]) -> None:
    orch, _daemon, form = _agreed(store, tmp_cfg, tmp_path, **answer)
    _ticks(orch)
    assert not form.sent and store.get_claim("clm_ok")["human_status"] == "pending"


def test_the_person_the_timer_the_switch_and_the_platform_each_stop_it(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, _daemon, form = _agreed(store, tmp_cfg, tmp_path)
    set_ = store.conn.execute

    def stays(sql: str, undo: str) -> None:
        set_(sql)
        store.conn.commit()
        _ticks(orch, 1)
        assert not form.sent, sql
        set_(undo)
        store.conn.commit()

    soon, past = utc_now_iso(offset_seconds=500), utc_now_iso(offset_seconds=-5)
    set_("UPDATE claims SET auto_submit_after=?", (soon,))
    store.conn.commit()
    _ticks(orch, 3)
    assert store.get_claim("clm_ok")["neon_submit_gate_verdict"] == "submit_approved"
    stays("UPDATE claims SET human_status='held', auto_submit_after='%s'" % past, "UPDATE claims SET human_status='pending'")
    stays("UPDATE programs SET platform='oss'", "UPDATE programs SET platform='hackerone'")
    for off in ({"paused": True}, {"auto_submit": False, "paused": False}):
        hq.write_settings(tmp_cfg, **off)
        _ticks(orch, 1)
        assert not form.sent
    hq.write_settings(tmp_cfg, auto_submit=True)
    _ticks(orch, 1)
    assert len(form.sent) == 1


@pytest.mark.parametrize(("result", "status"), [({"wall_detected": "captcha"}, "captcha_paused"), ({"submitted": False}, "pending")])
def test_a_form_that_did_not_send_is_never_called_filed_or_tried_again(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, result: dict[str, Any], status: str) -> None:
    orch, _daemon, form = _agreed(store, tmp_cfg, tmp_path, form=Form(**result))
    _ticks(orch, 5)
    c = store.get_claim("clm_ok")
    assert len(form.sent) == 1 and c["human_status"] == status and c["submit_note"]


def test_without_a_bounty_browser_nothing_is_called_filed(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, *_ = _agreed(store, tmp_cfg, tmp_path)
    orch.pipeline.submitter = BountyChromeSubmitter(tmp_cfg)
    _ticks(orch)
    c = store.get_claim("clm_ok")
    assert c["human_status"] == "pending" and "nothing was sent" in c["submit_note"]


def test_neon_asking_for_anything_is_stopped_not_answered(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, form = _agreed(store, tmp_cfg, tmp_path)
    daemon.asks = True
    _ticks(orch, 5)
    assert daemon.stopped == [("QueueCommand", "look0", "interrupt")] and len(daemon.looks) == 1
    assert orch.finals_paused and not form.sent


def test_daemon_is_asked_for_neon_by_its_own_name() -> None:
    assert daemon_route("agy", "gemini-4-neon-xhigh") == ("antigravity", "gemini-4-neon", "xhigh")
    assert daemon_route("acp.daemon-droid", "custom:m-high", "low") == ("acp.daemon-droid", "custom:m-high", "low")


@pytest.mark.skipif(os.name != "posix", reason="Brake 1 runs in bwrap")
def test_brake1_cannot_read_home_or_reach_the_network(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    probe = f'/bin/sh -c "test -e {Path.home()} || (exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null"'
    _seed_claim_case(store, tmp_path, claim_id="clm_esc", builder_family="deepseek", repro_cmd=probe, neg_cmd="/bin/false")
    _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), []).verify_claims()
    assert store.get_claim("clm_esc")["mech_gate_status"] == "fail"


@pytest.mark.skipif(os.name != "posix", reason="Brake 1 runs in bwrap")
def test_a_review_with_no_verdict_is_retried_once_then_reported(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_mute", builder_family="deepseek")
    daemon, notes = FakeDaemon(lambda cid: says("I am not sure.")), []
    orch = _orch(store, tmp_cfg, daemon, notes)
    for _ in range(6):
        asyncio.run(orch.tick()); orch.drain_brake1()  # Brake 1 runs in its own thread
    assert len(daemon.reviews) == 2 and store.get_claim("clm_mute")["falsifier_verdict"] == "pending"
    assert "Hackbot review gave no verdict" in notes


@pytest.mark.skipif(os.name != "posix", reason="Brake 1 runs in bwrap")
def test_a_usage_limit_pauses_reviews_instead_of_using_up_tries(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_quota", builder_family="deepseek")
    daemon, notes = FakeDaemon(lambda cid: [{"kind": "error", "message": "Free usage limit reached."}]), []
    orch = _orch(store, tmp_cfg, daemon, notes)
    for _ in range(4):
        asyncio.run(orch.tick()); orch.drain_brake1()  # Brake 1 runs in its own thread
    assert len(daemon.reviews) == 1 and "Hackbot paused reviews: the reviewer failed" in notes
    daemon.reply = lambda cid: says(json.dumps({"claim_id": cid, "verdict": "REJECT", "ratchet_note": "no impact"}))
    again = _orch(store, tmp_cfg, daemon, notes)
    for _ in range(2):
        asyncio.run(again.tick())
    assert store.get_claim("clm_quota")["falsifier_verdict"] == "reject"


def test_live_web_targets_are_refused(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(surface_type="web"))
    notes: list[str] = []
    asyncio.run(_orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), notes, target_ids=["tgt_acme_1"]).tick())
    assert notes == ["Hackbot skipped a live target"] and not store.list_runs()


@pytest.mark.parametrize("text", ['{"claim_id":"other","verdict":"STAGE"}', '{"claim_id":"c","verdict":"MAYBE"}', "{broken", ""])
def test_only_a_verdict_on_this_claim_counts(text: str) -> None:
    assert parse_falsifier_decision(text, "c") is None


# ---------------------------------------------------------------- Neon's review of a target that came back empty
def _empty(store: HuntStore, cfg: HackbotConfig, tmp_path: Path, **answer: Any) -> tuple[Orchestrator, FakeDaemon, Path]:
    """A worth-it target whose one slice a deep pass ended without a claim, and Neon answering *answer*."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.rs").write_text("fn a() {}\n", encoding="utf-8")
    _seed_claim_case(store, tmp_path, claim_id="clm_no", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='fail'")
    store.conn.execute("UPDATE hypotheses SET status='dead_end', blocker_reason='guarded', slice_spec_json=?", (json.dumps({"repo_root": str(repo)}),))
    store.conn.execute("UPDATE targets SET freshness_tier='normal', ev_score=?, surface_type='code'", (hq.OPERATOR_EV,))
    store.conn.commit()
    hq.write_settings(cfg, paused=False, hunting=["tgt_gate"])
    daemon = FakeDaemon(lambda c: says(""))
    daemon.final = lambda subject: says(json.dumps({"target_id": subject, "new_facts": [{"fact_kind": "auth", "summary": "Every route checks the owner"}], **answer}))
    orch = _orch(store, cfg, daemon, [], follow_hq=True)
    orch.scheduler.plan_dispatches = lambda _t, **_: []  # type: ignore[method-assign]
    return orch, daemon, repo


def _proposed(store: HuntStore) -> list[Any]:
    return [h for h in store.list_hypotheses("tgt_gate") if h["source"] == "post_run_review"]


PLACE = {"endpoint_or_commit": "src/a.rs::a", "boundary": "owner check", "domain_skill": "nonsense"}


@pytest.mark.parametrize(("action", "places", "mode", "kept"), [("DISPATCH_SLICE", 3, "conveyor", 1), ("PROMOTE_WORKSTREAM", 3, "deep_swarm", 2)])
def test_neon_reviews_an_empty_target_and_its_slices_can_be_hunted(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, action: str, places: int, mode: str, kept: int) -> None:
    orch, daemon, repo = _empty(store, tmp_cfg, tmp_path, target_action=action, proposed_hypotheses=[PLACE] * places)
    _ticks(orch, 2)
    got = _proposed(store)
    assert len(got) == kept and store.get_target("tgt_gate")["exec_mode"] == mode
    assert all(json.loads(h["slice_spec_json"])["repo_root"] == str(repo) and h["domain_skill"] == "bb-hunt-code" for h in got)
    assert any("checks the owner" in r["summary"] for r in store.search_facts("owner"))
    _ticks(orch, 3)
    assert len(daemon.looks) == 1  # its slices wait to be hunted: no second review


def test_a_review_waits_for_the_whole_target_and_has_a_last_word(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, _repo = _empty(store, tmp_cfg, tmp_path, target_action="DISPATCH_SLICE", proposed_hypotheses=[PLACE])
    for sql in ("UPDATE hypotheses SET status='queued'", "UPDATE hypotheses SET status='dead_end'; UPDATE claims SET mech_gate_status='pending', human_status='pending'"):
        store.conn.executescript(sql)
        orch.verify_claims = lambda: None  # type: ignore[method-assign]
        _ticks(orch, 1)
        assert not daemon.looks
    store.conn.executescript("UPDATE claims SET mech_gate_status='fail'")
    for _ in range(6):
        _ticks(orch, 2)
        store.conn.executescript("UPDATE hypotheses SET status='dead_end'")
    assert len(daemon.looks) == 2


@pytest.mark.parametrize("answer", [{"target_action": "DISPATCH_SLICE", "proposed_hypotheses": [{**PLACE, "endpoint_or_commit": w}]} for w in ("src/missing.rs", "../../etc/passwd", "/etc/passwd", "")] + [{"target_action": "PROMOTE_WORKSTREAM", "proposed_hypotheses": []}, {"target_action": "DELETE"}])
def test_a_review_naming_nothing_real_changes_nothing(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, answer: dict[str, Any]) -> None:
    orch, _daemon, _repo = _empty(store, tmp_cfg, tmp_path, **answer)
    before = dict(store.get_target("tgt_gate"))
    _ticks(orch, 3)
    assert not _proposed(store) and dict(store.get_target("tgt_gate")) == before


def test_a_parked_target_stays_in_sight_and_start_brings_it_back(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, _daemon, _repo = _empty(store, tmp_cfg, tmp_path, target_action="ARCHIVE", proposed_hypotheses=[PLACE])
    _ticks(orch, 2)
    (t,) = hq.snapshot(store, tmp_cfg)["targets"]
    assert not t["hunting"] and t["paused"].startswith("Parked") and not _proposed(store)
    hq.set_hunting(store, tmp_cfg, "tgt_gate", True)
    (t,) = hq.snapshot(store, tmp_cfg)["targets"]
    assert t["hunting"] and t["paused"] == ""


def test_a_target_that_found_something_is_not_reviewed(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, _repo = _empty(store, tmp_cfg, tmp_path, target_action="ARCHIVE")
    store.conn.executescript("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='reject'")
    _ticks(orch, 2)
    assert not daemon.looks


# ---------------------------------------------------------------- stuck agents
class Quiet(FakeDaemon):
    """Daemon with one chat that stays working, last heard from *quiet* seconds ago."""

    def __init__(self) -> None:
        super().__init__(lambda c: says(""))
        self.quiet, self.sent = 0, []

    async def list_sessions(self) -> list[dict[str, Any]]:
        return [{"chatId": "c1", "status": "working", "updatedAt": utc_now_iso(offset_seconds=-self.quiet)}]

    async def request(self, method: str, params: dict[str, Any]) -> Any:
        self.sent.append(params["command"]["kind"])


def _running(store: HuntStore, cfg: HackbotConfig, tmp_path: Path, kind: str, scope: str) -> tuple[Orchestrator, Quiet]:
    _seed_claim_case(store, tmp_path, claim_id="clm_x", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='pending'")
    store.conn.execute("UPDATE hypotheses SET status='running', assigned_run_id='run_clm_x'")
    store.conn.execute("UPDATE runs SET status='running', chat_id='c1', task_kind=?, token_scope=?, assigned_hyp_ids_json=?, scoped_claim_id='clm_x'", (kind, scope, '["hyp_clm_x"]'))
    store.conn.commit()
    daemon = Quiet()
    return _orch(store, cfg, daemon, []), daemon


def _quiet(store: HuntStore, orch: Orchestrator, daemon: Quiet, seconds: int) -> Any:
    daemon.quiet = seconds
    store.conn.execute("UPDATE runs SET last_progress_at=? WHERE run_id='run_clm_x'", (utc_now_iso(offset_seconds=-seconds),))
    store.conn.commit()
    _ticks(orch, 4)
    return store.get_run("run_clm_x")


def test_a_quiet_hunter_is_nudged_once_then_replaced_by_another_family(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon = _running(store, tmp_cfg, tmp_path, "conveyor", "hunter")
    assert _quiet(store, orch, daemon, 200)["status"] == "running" and daemon.sent == []
    assert _quiet(store, orch, daemon, 400)["status"] == "running" and daemon.sent == ["steer"]
    assert _quiet(store, orch, daemon, 700)["status"] == "running" and daemon.sent == ["steer"]
    assert _quiet(store, orch, daemon, 1000)["status"] == "rotated"
    _ticks(orch, 2)
    assert daemon.sent == ["steer", "interrupt"]  # the replaced agent is stopped, once
    tgt = dict(store.get_target("tgt_gate"))
    nxt = orch.scheduler._create_dispatch(tgt, task_kind="conveyor", resource_class="heavy_compute", role="conveyor", skill_name="bb-hunt-code", model_id="custom:opencode-go-deepseek-v4.1-flash", hyps=[dict(store.get_hypothesis("hyp_clm_x"))], allow_subagents=False)
    assert nxt.run.model_family not in ("deepseek", tmp_cfg.select_brake2_verifier(nxt.run.model_family)[1])


def test_a_hunter_that_moves_again_starts_over_its_strikes(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon = _running(store, tmp_cfg, tmp_path, "conveyor", "hunter")
    _quiet(store, orch, daemon, 400)
    orch._nudged.clear()
    daemon.quiet = 0
    _ticks(orch, 1)
    assert store.get_run("run_clm_x")["loop_strike_count"] == 0


@pytest.mark.parametrize("kind", ["brake2_falsify", "final_submit_gate"])
def test_a_long_review_is_not_lost_and_a_dead_one_pauses_its_kind(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, kind: str) -> None:
    orch, daemon = _running(store, tmp_cfg, tmp_path, kind, "falsifier")
    for minutes in range(1, 30):  # half an hour of work, always moving
        store.conn.execute("UPDATE runs SET last_progress_at=?", (utc_now_iso(offset_seconds=-320),))
        store.conn.commit()
        daemon.quiet = 1
        _ticks(orch, 1)
    assert store.get_run("run_clm_x")["status"] == "running"
    assert _quiet(store, orch, daemon, 1000)["status"] == "errored"
    assert "stopped answering" in (orch.finals_paused if kind == "final_submit_gate" else orch.reviews_paused)
    assert "interrupt" in daemon.sent and "steer" not in daemon.sent


def test_rotation_never_picks_the_reviewers_own_family(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tmp_cfg.brake2_default_for_non_anthropic = ("custom:opencode-go-muse-spark-1.3-contributor", "muse", "acp.daemon-droid")
    from hackbot.runner import next_model

    seen: set[str] = set()
    while got := next_model(tmp_cfg, seen):
        seen.add(got[1])
    assert seen == {"zhipu", "deepseek", "xiaomi"}


# ---------------------------------------------------------------- what the specs promise of the loop
def test_a_stopped_claim_tells_the_hunters_why_and_reopens_its_slice_once(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    for n, cid in enumerate(("clm_a", "clm_b")):
        _seed_claim_case(store, tmp_path, claim_id=cid, builder_family="deepseek")
        store.conn.execute("UPDATE claims SET hyp_id='hyp_clm_a', mech_gate_status='fail' WHERE claim_id=?", (cid,))
        store.conn.execute("UPDATE hypotheses SET status='claimed' WHERE hyp_id='hyp_clm_a'")
        orch = _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [])
        orch._return_slice(store.get_claim(cid), f"Brake 1 stopped a claim here: exit {n}")
        assert store.get_hypothesis("hyp_clm_a")["status"] == ("queued" if n == 0 else "claimed")
    assert len(store.search_facts("stopped")) == 2


def test_a_slice_with_a_live_claim_stays_closed(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    for cid in ("clm_a", "clm_b"):
        _seed_claim_case(store, tmp_path, claim_id=cid, builder_family="deepseek")
    store.conn.executescript("UPDATE claims SET hyp_id='hyp_clm_a'; UPDATE claims SET mech_gate_status='fail' WHERE claim_id='clm_a'; UPDATE claims SET mech_gate_status='pass' WHERE claim_id='clm_b'; UPDATE hypotheses SET status='claimed'")
    _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [])._return_slice(store.get_claim("clm_a"), "x")
    assert store.get_hypothesis("hyp_clm_a")["status"] == "claimed"


def test_a_quick_pass_out_of_time_is_stopped_and_hands_its_slice_on(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon = _running(store, tmp_cfg, tmp_path, "fast_pass", "hunter")
    store.conn.execute("UPDATE hypotheses SET status='queued', fast_pass_done=0")
    store.conn.execute("UPDATE runs SET started_at=?", (utc_now_iso(offset_seconds=-(tmp_cfg.fast_pass_ttl_seconds + 5)),))
    store.conn.commit()
    daemon.quiet = 1
    _ticks(orch, 1)
    h = store.get_hypothesis("hyp_clm_x")
    assert daemon.sent == ["interrupt"] and store.get_run("run_clm_x")["status"] == "completed"
    assert (h["status"], h["fast_pass_done"]) == ("queued", 1)


def test_a_claim_no_other_family_can_review_waits_without_stopping_the_loop(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_m", builder_family="muse")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass'")
    store.conn.commit()
    tmp_cfg.brake2_default_for_non_anthropic = ("custom:opencode-go-muse-spark-1.3-contributor", "muse", "acp.daemon-droid")
    notes: list[str] = []
    daemon = FakeDaemon(lambda c: says(""))
    _ticks(_orch(store, tmp_cfg, daemon, notes), 3)
    assert notes.count("Hackbot has no reviewer of another family") == 1 and not daemon.reviews


def test_neon_out_of_quota_tries_again_by_itself(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, form = _agreed(store, tmp_cfg, tmp_path)
    good, daemon.final = daemon.final, lambda cid: [{"kind": "error", "message": "429 quota"}]
    _ticks(orch, 2)
    assert orch.finals_paused == "429 quota" and orch.watchdog.agy_cooldown_until
    daemon.final = good
    _ticks(orch, 2)
    assert len(daemon.looks) == 1  # not before its time
    orch.watchdog.agy_cooldown_until = utc_now_iso(offset_seconds=-1)
    _ticks(orch, 3)
    assert len(form.sent) == 1 and orch.watchdog.agy_consecutive_failures == 0


def test_a_swarm_takes_the_slices_that_reach_furthest(store: HuntStore) -> None:
    from hackbot.runner import slice_hardness

    flat = {"slice_spec_json": json.dumps({"state_mutations": ["a"], "cross_crate_consumers": []})}
    wide = {"slice_spec_json": json.dumps({"state_mutations": [], "cross_crate_consumers": ["x::y"]})}
    assert slice_hardness(wide) > slice_hardness(flat) > slice_hardness({"slice_spec_json": "{}"})
