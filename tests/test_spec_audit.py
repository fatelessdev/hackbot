"""What Neon's spec audit (2026-11-25) found broken, each pinned so it stays fixed."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.config import HackbotConfig
from hackbot.gate import VerificationPipeline
from hackbot.gateway import GatewayHandler
from hackbot.models import CleanRoomFalsifyDecision
from hackbot.store import HuntStore
from hackbot.surface import build_bwrap_argv
from tests.test_gate_watchdog_and_cli import _seed_claim_case
from tests.test_orchestrator import FakeDaemon, _orch, _ticks, says


def test_brake1_gives_offline_forge_its_compilers(tmp_path: Path) -> None:
    # Since ADR-0011 solc builds live in the program cache (what hunters fetched), not the Operator's ~/.svm.
    cache = tmp_path / "cache"
    argv, env = build_bwrap_argv(["forge", "test", "--offline"], tmp_path, "t", cache_dir=cache, tools_dir=tmp_path)
    at = argv.index("/tmp/.svm")
    assert argv[at - 2 : at] == ["--symlink", "/opt/hb-cache/svm"] and env["HOME"] == "/tmp"
    assert at > argv.index("--tmpfs") and (cache / "svm").is_dir()


def _falsifier(store: HuntStore, cfg: HackbotConfig, tmp_path: Path) -> tuple[GatewayHandler, str]:
    _seed_claim_case(store, tmp_path, claim_id="clm_r", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass'")
    store.conn.commit()
    _run, token, _packet = VerificationPipeline(store, config=cfg).prepare_clean_room_falsifier("clm_r")
    store.conn.execute(
        "INSERT INTO observations (flow_id, ts, target_id, actor_profile, host, method, path_shape, status, body_hash, body_len, flow_file_ref, scope_status) "
        "VALUES ('flow_other', 'now', 'tgt_gate', 'user_a', 'h', 'GET', '/', 200, 'x', 0, 'f', 'in')"
    )
    store.conn.commit()
    return GatewayHandler(store, config=cfg), token


def test_a_reviewer_reads_no_traffic_but_its_proof_and_never_who_built_it(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    gw, token = _falsifier(store, tmp_cfg, tmp_path)
    assert gw.handle_rpc({"token": token, "op": "obs", "action": "get", "flow_id": "flow_other"})["ok"] is False
    claim = gw.handle_rpc({"token": token, "op": "claim", "action": "get", "claim_id": "clm_r"})["claim"]
    assert claim["repro_cmd"] and not {"builder_run_id", "builder_family", "authored_by", "hyp_id"} & set(claim)


def test_a_reviewer_gets_the_programs_scope_and_its_rating_is_kept(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_r", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', severity_est='high'")
    store.conn.commit()
    pipe = VerificationPipeline(store, config=tmp_cfg, notifier=lambda *_: None)
    _run, _token, packet = pipe.prepare_clean_room_falsifier("clm_r")
    assert packet["program_handle"] == "acme-sec" and "scope" in packet and "upstream_pins" in packet
    vector = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
    pipe.record_falsifier_verdict("clm_r", "m", CleanRoomFalsifyDecision("clm_r", "falsifier", "STAGE", None, None, "low", vector, "exit 0 / exit 1"))
    c = store.get_claim("clm_r")
    assert (c["severity_est"], c["cvss_vector"], c["ratchet_note"]) == ("low", vector, "exit 0 / exit 1")


def test_a_reviewer_outside_droid_gets_the_evidence_and_no_sandbox_to_escape(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_r", builder_family="anthropic")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass'")
    store.conn.commit()
    daemon = FakeDaemon(lambda c: says(""))
    daemon.spawn_detached_falsifier = None  # type: ignore[assignment]  # any use of it fails
    orch = _orch(store, tmp_cfg, daemon, [])
    asyncio.run(orch.start_reviews())
    (look,) = daemon.looks
    assert look["harness"] == "agy" and look["access"] == "supervised" and "Use no tools" in look["prompt"]
    assert "manifest.json" in look["prompt"] and not (Path(tmp_cfg.work_dir) / store.list_runs(status="running")[0]["run_id"] / "bundle").exists()


def test_the_gateway_sits_in_the_memory_slice() -> None:
    unit = (Path(__file__).parent.parent / "deploy" / "arch" / "hackbot-gateway.service").read_text(encoding="utf-8")
    assert "Slice=hackbot-heavy.slice" in unit


def _target(store: HuntStore, cfg: HackbotConfig, tmp_path: Path, *, slices: int = 3, fresh: bool = False) -> Any:
    from tests.conftest import make_program, make_target
    from hackbot.models import Hypothesis
    from hackbot.util import utc_now_iso

    store.upsert_program(make_program("prg_t", platform="oss", handle="t"))
    store.upsert_target(make_target("tgt_t", "prg_t", freshness_tier="fresh_0_48h" if fresh else "normal", ev_score=8.0))
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "a.rs").write_text("fn a() {}\n", encoding="utf-8")
    for n in range(slices):
        store.insert_hypothesis(Hypothesis(hyp_id=f"h{n}", target_id="tgt_t", source="slice", domain_skill="bb-hunt-code", endpoint_or_commit=f"src/a.rs::f{n}", boundary="b", title="t", slice_spec_json=json.dumps({"repo_root": str(repo)}), precommitted_bar="x", fast_pass_done=1, status="queued", updated_at=utc_now_iso()))
    daemon = FakeDaemon(lambda c: says(""))

    async def launch(_ipc: Any, planned: Any) -> str:
        store.update_run_status(planned.run.run_id, "running")
        return "chat"

    orch = _orch(store, cfg, daemon, [], target_ids=["tgt_t"], max_parallel=8)
    orch.scheduler.launch_via_ipc = launch  # type: ignore[method-assign]
    return orch


def _running_classes(store: HuntStore) -> list[str]:
    return sorted(r["resource_class"] for r in store.list_runs(status="running") if r["token_scope"] == "hunter")


def test_builds_wait_for_the_build_slot_and_no_slice_is_locked_for_a_run_that_waits(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from tests.conftest import make_target
    from hackbot.models import Hypothesis
    from hackbot.util import utc_now_iso

    orch = _target(store, tmp_cfg, tmp_path, slices=3)
    store.upsert_target(make_target("tgt_u", "prg_t"))
    spec = store.get_hypothesis("h0")["slice_spec_json"]
    store.insert_hypothesis(Hypothesis(hyp_id="u0", target_id="tgt_u", source="slice", domain_skill="bb-hunt-code", endpoint_or_commit="src/a.rs::u", boundary="b", title="t", slice_spec_json=spec, precommitted_bar="x", fast_pass_done=1, status="queued", updated_at=utc_now_iso()))
    orch.target_ids = ["tgt_t", "tgt_u"]
    for _ in range(3):
        asyncio.run(orch.dispatch())
    assert _running_classes(store) == ["heavy_compute"] * tmp_cfg.max_heavy_compute
    locked = [h for t in ("tgt_t", "tgt_u") for h in store.list_hypotheses(t) if h["status"] == "running"]
    assert len(locked) == tmp_cfg.max_heavy_compute


def test_a_swarm_holds_the_build_slot(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch = _target(store, tmp_cfg, tmp_path, slices=6, fresh=True)
    asyncio.run(orch.dispatch())
    assert _running_classes(store) == ["deep_swarm"]


def test_a_target_past_its_time_to_live_starts_nothing(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.util import utc_now_iso

    orch = _target(store, tmp_cfg, tmp_path)
    store.conn.execute("UPDATE targets SET kill_at=?", (utc_now_iso(offset_seconds=-1),))
    store.conn.commit()
    asyncio.run(orch.dispatch())
    assert not store.list_runs(status="running")


def test_a_promotion_is_one_swarm(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch = _target(store, tmp_cfg, tmp_path)
    store.conn.execute("UPDATE targets SET exec_mode='deep_swarm'")
    store.conn.commit()
    asyncio.run(orch.dispatch())
    assert _running_classes(store) == ["deep_swarm"] and store.get_target("tgt_t")["exec_mode"] == "conveyor"


def test_a_brake1_check_reaches_the_target_and_nothing_else(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.surface import SurfaceExecResult

    _seed_claim_case(store, tmp_path, claim_id="clm_b", builder_family="deepseek")
    gw = GatewayHandler(store, config=tmp_cfg)
    seen: dict[str, Any] = {}

    class Runner:
        def run_verification_cmd(self, argv: list[str], cwd: Path, cap_token: str, **_: Any) -> SurfaceExecResult:
            seen["claim"] = gw.handle_rpc({"token": cap_token, "op": "claim", "action": "submit", "hyp_id": "hyp_clm_b"})
            seen["status"] = gw.handle_rpc({"token": cap_token, "op": "status"})
            return SurfaceExecResult(0 if "true" in argv[0] else 1, "", "", argv, False)

    pipe = VerificationPipeline(store, config=tmp_cfg, surface_runner_factory=lambda _s: Runner())
    store.conn.execute("UPDATE claims SET repro_cmd='true', neg_control_cmd='false'")
    store.conn.commit()
    pipe.run_brake1("clm_b", tmp_path, use_bwrap=False)
    assert seen["status"]["ok"] and "can't use" in seen["claim"]["error"]
    assert not [r for r in store.list_runs(status="running") if r["task_kind"] == "brake1_verify"]


# ---------------------------------------------------------------- batch 3
def _gw(store: HuntStore, cfg: HackbotConfig, sent: list[tuple[str, str, dict[str, str], Any]], *, scope: dict[str, Any] | None = None, required: dict[str, str] | None = None) -> tuple[GatewayHandler, str]:
    import socket

    from tests.test_gateway_and_pack import _seed_gw_env, _seed_run

    _seed_gw_env(store)
    if scope is not None or required is not None:
        from hackbot.util import compute_scope_hash

        sc = scope or json.loads(store.get_program("prg_gw")["scope_json"])
        store.conn.execute("UPDATE programs SET scope_json=?, approved_scope_hash=?, required_headers_json=?", (json.dumps(sc, sort_keys=True), compute_scope_hash(sc), json.dumps(required or {})))
        store.conn.commit()

    def http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        sent.append((method, url, headers, body))
        if url.endswith("/old"):
            return {"status": 302, "headers": {"location": "https://api.example.com/new"}, "body": ""}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": "{}"}

    gw = GatewayHandler(store, config=cfg, http_transport=http, dns_resolver=lambda h, p, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))])
    return gw, _seed_run(store, run_id="run_c1", task_kind="conveyor")


def test_replay_resends_what_was_sent(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    first = gw.handle_rpc({"token": tok, "op": "fetch", "method": "POST", "url": "https://api.example.com/v1/orders", "body": '{"a": 1, "b": 2}', "headers": {"X-Trace": "1"}})
    gw.guard = type(gw.guard)(tmp_cfg)  # a fresh second: rate limits aren't what this tests
    gw.handle_rpc({"token": tok, "op": "replay", "flow_id": first["flow_id"]})
    gw.guard = type(gw.guard)(tmp_cfg)
    gw.handle_rpc({"token": tok, "op": "replay", "flow_id": first["flow_id"], "mutations": [{"b": 9}]})
    assert sent[1][3] == '{"a": 1, "b": 2}' and sent[1][2].get("X-Trace") == "1"
    assert json.loads(sent[2][3]) == {"a": 1, "b": 9}


def test_an_agent_cannot_override_the_programs_required_header(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent, required={"X-Bug-Bounty": "dashi"})
    gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders", "headers": {"x-bug-bounty": "fake", "AUTHORIZATION": "x"}})
    h = sent[0][2]
    assert h["X-Bug-Bounty"] == "dashi" and "x-bug-bounty" not in h and sum(k.lower() == "authorization" for k in h) == 1


def test_an_observation_names_where_the_answer_came_from(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    store.conn.execute("UPDATE programs SET max_rps=10")  # both hops now: pacing isn't what this tests
    store.conn.commit()
    tmp_cfg.vpn_mode = True
    r = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/old"})
    assert len(sent) == 2 and store.get_observation(r["flow_id"])["path_shape"] == "/new"


def test_browse_checks_scope_before_spending_anything(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    before = store.get_target("tgt_gw")["spent_reqs"]
    r = gw.handle_rpc({"token": tok, "op": "browse", "action": "open", "args": {"url": "https://elsewhere.example.net/"}})
    assert "scope denied" in r["error"] and store.get_target("tgt_gw")["spent_reqs"] == before


def test_only_a_quick_pass_hands_its_slice_on(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    assert gw.handle_rpc({"token": tok, "op": "fast_pass_done", "hyp_id": "hyp_gw_1"})["ok"] is False


def test_crawling_skips_the_scopes_exclusions_and_never_exceeds_the_global_rate(tmp_cfg: HackbotConfig) -> None:
    from hackbot import hostexec

    tmp_cfg.vpn_mode = True
    rate = hostexec.recon_rate_args(tmp_cfg.recon_rps(10.0))
    argv = hostexec.build_katana_argv(tmp_cfg, "https://app.example.com/", 2, rate, [], excluded=["billing.example.com", "https://app.example.com/admin/*"], crawl_seconds=60)
    outs = [argv[i + 1] for i, a in enumerate(argv) if a == "-cos"]
    import re

    assert any(re.search(o, "https://billing.example.com/x") for o in outs)
    assert any(re.search(o, "https://app.example.com/admin/users") for o in outs)
    assert not any(re.search(o, "https://app.example.com/ok") for o in outs)
    assert rate.rate_limit_minute <= int(tmp_cfg.max_rps_global * 60)


def test_twins_and_patterns_are_inside_each_runs_folder(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch = _target(store, tmp_cfg, tmp_path)
    store.write_twin_sidecar("t", "sinks", ["src/a.rs::debit"])
    shipped = sorted(p.name for p in tmp_cfg.patterns_dir.glob("*.yaml"))
    d = orch.scheduler._create_dispatch(dict(store.get_target("tgt_t")), task_kind="conveyor", resource_class="heavy_compute", role="conveyor", skill_name="bb-hunt-code", model_id="custom:opencode-go-glm-5.3", hyps=[dict(store.get_hypothesis("h0"))], allow_subagents=False)
    ws = Path(d.pointer_envelope.workspace_dir)
    assert (ws / "var" / "twins" / "t" / "sinks.txt").read_text().strip() == "src/a.rs::debit" and sorted(p.name for p in (ws / "var" / "patterns").glob("*.yaml")) == shipped
    assert any(line.startswith("TWIN: var/twins/t/") for line in d.pointer_envelope.target_brief_lines)
    assert not any("fast-pass-done" in c for c in d.pointer_envelope.hb_cli_examples)


def test_twins_never_leave_their_folder(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    out = store.write_twin_sidecar("../../tmp/pwn", "sinks", ["x"])
    assert out.resolve().is_relative_to(tmp_cfg.twins_dir.resolve())


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("func (s *Server) HandleTransfer(w http.ResponseWriter) {", "HandleTransfer"),
        ("export async function pay(a) {", "pay"),
        ("  private async refund(id: string): Promise<void> {", "refund"),
        ("static int verify_sig(const char *s, int n) {", "verify_sig"),
        ("public Response transfer(Request r) throws IOException {", "transfer"),
    ],
)
def test_the_slicer_finds_functions_in_every_language_it_reads(code: str, name: str) -> None:
    from hackbot.slicer import fn_names

    assert [n for _l, n in fn_names("\n" + code + "\n}\n")] == [name]


def test_a_bundle_redacts_every_text_file(tmp_path: Path) -> None:
    from hackbot.pack import seal_bundle

    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "flow.har").write_text('{"cookie": "session=abc"} Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln', encoding="utf-8")
    (raw / "repro.http").write_text("GET / HTTP/1.1\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln\n", encoding="utf-8")
    seal_bundle(raw, tmp_path / "sealed")
    for f in ("flow.har", "repro.http"):
        assert "eyJhbGciOiJIUzI1NiJ9" not in (tmp_path / "sealed" / f).read_text(encoding="utf-8")


def test_approve_and_copy_copies_neons_report(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot import hq

    _seed_claim_case(store, tmp_path, claim_id="clm_n", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='stage'")
    store.conn.commit()
    saved = tmp_cfg.var_dir / "claims" / "clm_n" / "final_report.json"
    saved.parent.mkdir(parents=True)
    saved.write_text(json.dumps({"title": "Owner check missing", "body": "## Summary\nPolished."}), encoding="utf-8")
    assert hq.decide(store, tmp_cfg, "clm_n", "approve")["report"].startswith("# Owner check missing\n\n## Summary\nPolished.")


# ---------------------------------------------------------------- batch 4: the bugs
@pytest.mark.parametrize(
    ("status", "body", "waf"),
    [
        (403, '{"webserver": "cloudflare", "cf-ray": "1"} Forbidden', False),
        (403, "<title>Attention Required! | Cloudflare</title>", True),
        (503, "<title>Just a moment...</title> /cdn-cgi/challenge-platform", True),
        (429, "", True),
        (403, "Access denied: you don't own this invoice", False),
    ],
)
def test_a_waf_is_a_challenge_not_a_hosting_company(status: int, body: str, waf: bool) -> None:
    from hackbot.gateway import is_waf_response

    assert is_waf_response(status, body) is waf


@pytest.mark.parametrize(
    ("scope", "url", "allowed"),
    [
        ({"include": ["*.example.com"], "exclude": ["https://billing.example.com"]}, "https://billing.example.com/invoices", False),
        ({"include": ["https://api.example.com/v2/*"]}, "https://api.example.com/admin", False),
        ({"include": ["https://api.example.com/v2/*"]}, "https://api.example.com/v2/users", True),
        ({"include": ["api.example.com/v2"]}, "https://api.example.com/v2/users", True),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/LOGOUT", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com//logout", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/%6Cogout", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/login", True),
    ],
)
def test_scope_reads_exclusions_paths_and_disguised_paths(scope: dict[str, Any], url: str, allowed: bool) -> None:
    from hackbot.scope import ScopeChecker
    from hackbot.util import compute_scope_hash

    full = {"include": [], "exclude": [], "blocked_paths": [], **scope}
    assert ScopeChecker(json.dumps(full), compute_scope_hash(full)).check_url(url).allowed is allowed


@pytest.mark.parametrize("ip", ["100.64.0.1", "::ffff:10.0.0.1", "169.254.169.254", "192.0.2.1"])
def test_no_non_public_address_is_ever_reached(ip: str) -> None:
    from hackbot.scope import _is_private_or_metadata_ip

    assert _is_private_or_metadata_ip(ip)


def test_the_address_checked_is_the_address_used(monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot import gateway

    seen: dict[str, Any] = {}

    class Session:
        def __init__(self, **kw: Any) -> None:
            seen.update(kw)

        async def __aenter__(self) -> "Session":
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def request(self, *_a: Any, **_k: Any) -> Any:
            return type("R", (), {"status_code": 200, "headers": {}, "text": ""})()

    async def rebinding(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(gateway, "CurlAsyncSession", Session)
    monkeypatch.setattr(gateway, "resolve_for_pin", rebinding)
    asyncio.run(gateway.async_http_request("GET", "https://api.example.com/x", {}, None))
    assert seen["curl_options"][gateway.CurlOpt.RESOLVE] == ["api.example.com:443:93.184.216.34"]

    async def private(_h: str, _p: int) -> list[str]:
        return ["169.254.169.254"]

    monkeypatch.setattr(gateway, "resolve_for_pin", private)
    with pytest.raises(PermissionError):
        asyncio.run(gateway.async_http_request("GET", "https://api.example.com/x", {}, None))


def test_quoted_values_in_the_operators_env_file_are_read_as_systemd_reads_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot import hb

    (tmp_path / ".config" / "hackbot").mkdir(parents=True)
    (tmp_path / ".config" / "hackbot" / "env").write_text('HACKBOT_BRAKE2="m|muse|acp.daemon-droid"\nHACKBOT_X=\'y\'\n', encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.delenv("HACKBOT_BRAKE2", raising=False)
    monkeypatch.delenv("HACKBOT_X", raising=False)
    hb._load_operator_env()
    import os

    assert os.environ["HACKBOT_BRAKE2"] == "m|muse|acp.daemon-droid" and os.environ["HACKBOT_X"] == "y"


def test_slice_ids_with_underscores_match_only_themselves(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_l", builder_family="deepseek")
    store.conn.execute("UPDATE runs SET status='rotated', assigned_hyp_ids_json='[\"hypXclm_l\"]'")
    store.conn.commit()
    assert store.families_rotated_off("hyp_clm_l") == set()


def test_a_bad_answer_or_a_dropped_connection_never_stops_the_loop(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.ipc import IpcError

    class Broken(FakeDaemon):
        async def list_sessions(self) -> list[dict[str, Any]]:
            raise IpcError("IPC connection lost")

    orch = _orch(store, tmp_cfg, Broken(lambda c: says("")), [])
    ticks = {"n": 0}

    async def run() -> None:
        async def sleep(_s: float) -> None:
            ticks["n"] += 1
            if ticks["n"] >= 2:
                raise asyncio.CancelledError

        import hackbot.orchestrator as o

        real = o.asyncio.sleep
        o.asyncio.sleep = sleep  # type: ignore[assignment]
        try:
            await orch.run_forever(0)
        except asyncio.CancelledError:
            pass
        finally:
            o.asyncio.sleep = real  # type: ignore[assignment]

    asyncio.run(run())
    assert ticks["n"] == 2


def test_an_answered_question_gets_its_review(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_q", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='needs_clarification', clarification_q='Does auth run?'")
    store.conn.commit()
    pipe = VerificationPipeline(store, config=tmp_cfg, notifier=lambda *_: None)
    for status in ("ended", "completed"):
        r, _t, _p = pipe.prepare_clean_room_falsifier("clm_q")
        store.update_run_status(r.run_id, status)
    pipe.attach_clarification_answer("clm_q", "Yes")
    daemon = FakeDaemon(lambda c: says(""))
    asyncio.run(_orch(store, tmp_cfg, daemon, []).start_reviews())
    assert len(daemon.reviews) == 1


def test_a_lead_whose_agents_are_working_is_not_stuck(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from tests.test_orchestrator import _running

    orch, daemon = _running(store, tmp_cfg, tmp_path, "deep_swarm", "hunter")

    async def busy() -> list[dict[str, Any]]:
        return [{"chatId": "c1", "status": "idle", "runningSubagents": 2, "updatedAt": "2026-01-01T00:00:00Z"}]

    daemon.list_sessions = busy  # type: ignore[method-assign]
    from hackbot.util import utc_now_iso

    store.conn.execute("UPDATE runs SET last_progress_at=?", (utc_now_iso(offset_seconds=-2000),))
    store.conn.commit()
    _ticks(orch, 3)
    assert store.get_run("run_clm_x")["status"] == "running"


def test_a_hunter_of_the_reviewers_family_is_swapped_and_no_family_left_hands_the_slice_on(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch = _target(store, tmp_cfg, tmp_path, slices=1)
    tmp_cfg.brake2_default_for_non_anthropic = ("custom:opencode-go-muse-spark-1.3-contributor", "muse", "acp.daemon-droid")
    tgt, hyp = dict(store.get_target("tgt_t")), dict(store.get_hypothesis("h0"))
    d = orch.scheduler._create_dispatch(tgt, task_kind="fast_pass", resource_class="heavy_compute", role="fast_pass", skill_name="bb-fast-pass", model_id="custom:opencode-go-muse-spark-1.3-contributor", hyps=[hyp], allow_subagents=False)
    assert d is not None and d.run.model_family != "muse"
    tmp_cfg.rotation_models = ("custom:opencode-go-muse-spark-1.3-contributor",)
    store.conn.execute("UPDATE hypotheses SET fast_pass_done=0")
    store.conn.commit()
    gone = orch.scheduler._create_dispatch(tgt, task_kind="fast_pass", resource_class="heavy_compute", role="fast_pass", skill_name="bb-fast-pass", model_id="custom:opencode-go-muse-spark-1.3-contributor", hyps=[hyp], allow_subagents=False)
    assert gone is None and store.get_hypothesis("h0")["fast_pass_done"] == 1


def test_brake1_runs_the_control_in_a_copy_the_repro_never_touched(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.surface import SurfaceExecResult

    _seed_claim_case(store, tmp_path, claim_id="clm_w", builder_family="deepseek")
    ws = tmp_path / "ws"
    ws.mkdir()

    class Runner:
        def run_verification_cmd(self, argv: list[str], cwd: Path, cap_token: str, **_: Any) -> SurfaceExecResult:
            if argv[0] == "repro":
                (cwd / "lock").write_text("held", encoding="utf-8")
                return SurfaceExecResult(0, "", "", argv, False)
            return SurfaceExecResult(5 if (cwd / "lock").exists() else 1, "", "", argv, False)

    store.conn.execute("UPDATE claims SET repro_cmd='repro', neg_control_cmd='control'")
    store.conn.commit()
    res = VerificationPipeline(store, config=tmp_cfg, surface_runner_factory=lambda _s: Runner()).run_brake1("clm_w", ws, use_bwrap=False)
    assert res.neg_exit == 1 and not (tmp_path / "ws_control").exists()


def test_a_finished_runs_folder_goes_once_brake1_no_longer_needs_it(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_f", builder_family="deepseek")
    d = Path(tmp_cfg.work_dir) / "run_clm_f"
    d.mkdir(parents=True)
    orch = _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [])
    orch._sweep_workspace("run_clm_f")
    assert d.exists()  # its claim still waits for Brake 1
    store.conn.execute("UPDATE claims SET mech_gate_status='fail'")
    store.conn.commit()
    orch._sweep_workspace("run_clm_f")
    assert not d.exists()


def test_a_sweep_never_sends_a_placeholder_and_stops_when_the_gateway_says_so(store: HuntStore, tmp_path: Path) -> None:
    from hackbot.models import ActorObject
    from hackbot.sweep import ParameterSweeper
    from hackbot.util import utc_now_iso

    _seed_claim_case(store, tmp_path, claim_id="clm_s", builder_family="deepseek")
    for n, field in enumerate(("invoice_id", "order_id", "order_id")):
        store.insert_actor_object(ActorObject(obj_id=f"o{n}", target_id="tgt_gate", actor="user_a", entity_type="x", field_name=field, value=f"v{n}", created_at=utc_now_iso()))
    sent: list[str] = []

    def call(_a: str, _m: str, url: str, _b: Any) -> dict[str, Any]:
        sent.append(url)
        return {"ok": False, "error": "waf_frozen"}

    ParameterSweeper(store).sweep_id_swap("tgt_gate", "https://api.example.com/orders/{order_id}", call, queue_hypotheses=False)
    assert sent == ["https://api.example.com/orders/v1"]


def test_try_again_clears_what_the_loop_paused(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot import hq

    hq.write_settings(tmp_cfg, paused=False, hunting=["t1"])
    orch = _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [], follow_hq=True)
    orch._follow()
    orch.paused["t1"], orch.reviews_paused, orch.finals_paused = "its run failed", "quota", "quota"
    hq.retry(tmp_cfg)
    orch._follow()
    assert (orch.paused, orch.reviews_paused, orch.finals_paused) == ({}, "", "")


def test_a_held_finding_is_not_waiting_for_you(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot import hq

    _seed_claim_case(store, tmp_path, claim_id="clm_h", builder_family="deepseek")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='stage', human_status='held'")
    store.conn.commit()
    (t,) = hq.snapshot(store, tmp_cfg)["targets"]
    assert all(s["state"] != "you" for s in t["strip"]) and t["for_you"] == 0
    store.conn.execute("UPDATE claims SET human_status='captcha_paused'")
    store.conn.commit()
    (t,) = hq.snapshot(store, tmp_cfg)["targets"]
    assert t["for_you"] == 1


def test_one_slow_request_never_blocks_another_agents_call(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import threading
    import time

    from tests.test_gateway_and_pack import _seed_gw_env, _seed_run

    _seed_gw_env(store)
    tok = _seed_run(store, run_id="run_s1", task_kind="conveyor")
    gate = threading.Event()

    def slow(*_a: Any) -> dict[str, Any]:
        gate.wait(5)
        return {"status": 200, "headers": {}, "body": ""}

    import socket

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=slow, dns_resolver=lambda h, p, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))])

    async def both() -> tuple[bool, bool]:
        fetch = asyncio.create_task(gw.handle_rpc_async({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"}))
        other = asyncio.create_task(gw.handle_rpc_async({"token": tok, "op": "fact", "action": "list"}))
        await asyncio.wait({other}, timeout=2)
        state = (other.done(), fetch.done())
        gate.set()
        await fetch
        return state

    assert asyncio.run(both()) == (True, False)  # the other call finished while the fetch still waited


def test_a_request_its_host_refuses_costs_the_global_budget_nothing(tmp_cfg: HackbotConfig) -> None:
    from hackbot.gateway import RateAndWafGuard

    clock = [0.0]
    g = RateAndWafGuard(tmp_cfg, clock=lambda: clock[0])
    for _ in range(10):
        g.check_and_consume("a.example.com", 0.8)
    assert g.check_and_consume("b.example.com", 0.8)[0] is True
