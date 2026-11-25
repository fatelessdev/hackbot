"""Brake 1 is fed what it can actually run (DEPS-CONSENSUS-v2 points 6, 7 and 9)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from hackbot.config import HackbotConfig
from hackbot.gateway import GatewayHandler
from hackbot.store import HuntStore
from tests.test_gateway_and_pack import _seed_gw_env, _seed_run


def _submit(gw: GatewayHandler, tok: str, repro: str, neg: str, rc: str) -> dict[str, Any]:
    return gw.handle_rpc(
        {
            "token": tok,
            "op": "claim",
            "action": "submit",
            "hyp_id": "hyp_gw_1",
            "raw_bundle_dir": "./bundle",
            "severity_est": "medium",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "cwe": "CWE-639",
            "root_cause_hash": rc,
            "repro_cmd": repro,
            "neg_control_cmd": neg,
        }
    )


@pytest.mark.parametrize(
    ("repro", "neg", "why"),
    [
        ("python3 {ws}/bundle/repro.py", "python3 bundle/control.py", "run folder"),
        ("python3 bundle/repro.py", "cat {ws_real}/malachite/x.rs", "run folder"),
        ("cat {home}/.cache/droid-clean-clones/abc/x", "python3 bundle/control.py", "run folder"),
        ("", "python3 bundle/control.py", "empty"),
        ("python3 bundle/check.py", "python3 bundle/check.py", "the same"),
    ],
)
def test_submit_refuses_commands_brake_1_cannot_run(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, repro: str, neg: str, why: str) -> None:
    _seed_gw_env(store)
    tok = _seed_run(store, run_id="run_paths", target_id="tgt_gw", task_kind="conveyor")
    ws = tmp_cfg.work_dir / "run_paths"
    (ws / "bundle").mkdir(parents=True)
    (ws / "bundle" / "repro.py").write_text("print(1)\n", encoding="utf-8")
    fill = {"ws": str(ws), "ws_real": str(ws.resolve()), "home": str(Path.home())}
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    res = _submit(gw, tok, repro.format(**fill), neg.format(**fill), f"rc_{why}")
    assert res["ok"] is False and why in res["error"], res
    assert store.list_claims(target_id="tgt_gw") == []


@pytest.mark.skipif(__import__("os").name != "posix", reason="Brake 1 runs in bwrap")
def test_brake_1_runs_through_a_shell_on_the_clean_target_plus_the_sealed_bundle(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.util import safe_json_dumps
    from tests.test_gate_watchdog_and_cli import _seed_claim_case
    from tests.test_orchestrator import FakeDaemon, _orch, says

    clean = tmp_path / "target_src"
    (clean / "src").mkdir(parents=True)
    (clean / "src" / "lib.rs").write_text("// clean\n", encoding="utf-8")
    _seed_claim_case(
        store, tmp_path, claim_id="clm_clean", builder_family="deepseek",
        repro_cmd="grep -q clean src/lib.rs && test -f bundle/proof.txt", neg_cmd="grep -q dirty src/lib.rs",
    )
    store.conn.execute("UPDATE hypotheses SET slice_spec_json=? WHERE hyp_id='hyp_clm_clean'", (safe_json_dumps({"repo_root": str(clean)}),))
    store.conn.commit()
    hunter = tmp_cfg.work_dir / "run_clm_clean"  # the hunter edited the target in its own folder
    (hunter / "src").mkdir(parents=True)
    (hunter / "src" / "lib.rs").write_text("// dirty\n", encoding="utf-8")
    _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), []).verify_claims()
    c = store.get_claim("clm_clean")
    assert c["mech_gate_status"] == "pass", c["mech_gate_json"]


# ---------------------------------------------------------------- stopped on no progress, not on a clock (point 7)
@pytest.mark.skipif(__import__("os").name != "posix", reason="/proc")
@pytest.mark.parametrize(
    ("script", "idle", "ceiling", "stopped"),
    [
        ("import time; time.sleep(4)", 1.0, 60.0, "idle"),  # silent and idle: hung
        ("import time\nt=time.time()\nwhile time.time()-t<2.5: pass", 1.0, 60.0, ""),  # silent but busy: an honest build
        ("import time,sys\nfor _ in range(5): print('.', flush=True); time.sleep(0.6)", 1.0, 60.0, ""),  # talking
        ("import time\nwhile True: pass", 10.0, 1.5, "ceiling"),  # busy forever: the last-resort ceiling
    ],
)
def test_a_command_is_stopped_only_when_it_stops_making_progress(tmp_cfg: HackbotConfig, tmp_path: Path, script: str, idle: float, ceiling: float, stopped: str) -> None:
    from hackbot.surface import get_surface_runner

    (tmp_path / "s.py").write_text(script, encoding="utf-8")
    res = get_surface_runner("code", tmp_cfg).run_verification_cmd(["/bin/sh", "-c", "/usr/bin/python3 s.py"], tmp_path, "tok", idle_s=idle, ceiling_s=ceiling)
    assert res.stopped == stopped, res
    assert (res.exit_code == 0) == (stopped == "")


@pytest.mark.skipif(__import__("os").name != "posix", reason="Brake 1 runs in bwrap")
def test_a_control_that_hangs_fails_brake_1_instead_of_counting_as_bug_absent(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from tests.test_gate_watchdog_and_cli import _seed_claim_case
    from tests.test_orchestrator import FakeDaemon, _orch, says

    tmp_cfg.brake1_idle_s_code = 1.0
    _seed_claim_case(store, tmp_path, claim_id="clm_hang", builder_family="deepseek", repro_cmd="true", neg_cmd="sleep 5")
    _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), []).verify_claims()
    c = store.get_claim("clm_hang")
    assert c["mech_gate_status"] == "fail" and "neg_control_cmd stopped: idle" in c["mech_gate_json"], c["mech_gate_json"]


# ---------------------------------------------------------------- Brake 1 off the loop's tick (point 8, v3.1 point 5)
def _pending_orch(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> Any:
    from tests.test_gate_watchdog_and_cli import _seed_claim_case
    from tests.test_orchestrator import FakeDaemon, _orch, says

    _seed_claim_case(store, tmp_path, claim_id="clm_slow", builder_family="deepseek")
    return _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [])


def test_a_long_brake_1_doesnt_hold_up_the_loop_and_runs_once(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    import asyncio
    import time

    orch = _pending_orch(store, tmp_cfg, tmp_path)
    calls: list[str] = []
    orch.verify_one = lambda claim: (calls.append(str(claim["claim_id"])), time.sleep(1.5))  # type: ignore[method-assign]
    t = time.monotonic()
    asyncio.run(orch.tick())
    asyncio.run(orch.tick())
    assert time.monotonic() - t < 1.0
    orch.drain_brake1()
    assert calls == ["clm_slow"]


def test_brake_1_takes_the_build_slot_only_when_it_is_free(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    import asyncio

    from tests.test_gateway_and_pack import _seed_run

    orch = _pending_orch(store, tmp_cfg, tmp_path)
    calls: list[str] = []
    orch.verify_one = lambda claim: calls.append(str(claim["claim_id"]))  # type: ignore[method-assign]
    orch.hunting = False  # no dispatch: only Brake 1 competes for the slot
    _seed_run(store, run_id="run_builder", target_id="tgt_gate", task_kind="conveyor")
    store.conn.execute("UPDATE runs SET status='running', resource_class='heavy_compute' WHERE run_id='run_builder'")
    store.conn.commit()
    asyncio.run(orch.tick())
    orch.drain_brake1()
    assert calls == []
    store.update_run_status("run_builder", "completed")
    asyncio.run(orch.tick())
    orch.drain_brake1()
    assert calls == ["clm_slow"]


def test_a_restart_ends_a_half_finished_brake_1_and_the_watchdog_leaves_it_alone(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from tests.test_gateway_and_pack import _seed_run

    orch = _pending_orch(store, tmp_cfg, tmp_path)
    _seed_run(store, run_id="run_b1", target_id="tgt_gate", task_kind="brake1_verify")
    store.conn.execute("UPDATE runs SET status='running', last_progress_at='2020-01-01T00:00:00Z' WHERE run_id='run_b1'")
    store.conn.commit()
    assert all(a["run_id"] != "run_b1" for a in orch.watchdog.check_stalled_runs())
    orch.recover()
    assert store.get_run("run_b1")["status"] != "running"
    assert store.get_claim("clm_slow")["mech_gate_status"] == "pending"  # checked again after the restart


# ---------------------------------------------------------------- a hunter busy building isn't quiet (point 9)
@pytest.mark.skipif(__import__("os").name != "posix", reason="/proc")
@pytest.mark.parametrize(("busy", "turn_age_s", "moved"), [(True, 60, True), (False, 60, False), (True, 4000, False)])
def test_a_hunters_build_cpu_counts_as_progress_for_an_hour_after_its_last_turn(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, busy: bool, turn_age_s: int, moved: bool) -> None:
    import os
    import subprocess
    import time

    from hackbot.util import generate_cap_token, utc_now_iso
    from tests.test_gateway_and_pack import _seed_run
    from tests.test_orchestrator import FakeDaemon, _orch, says

    orch = _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), [])
    raw, digest = generate_cap_token()
    _seed_gw_env(store)
    _seed_run(store, run_id="run_build", target_id="tgt_gw", task_kind="conveyor")
    turn = utc_now_iso(offset_seconds=-turn_age_s)  # its last Droid turn, already counted
    store.conn.execute("UPDATE runs SET status='running', cap_token_hash=?, last_progress_at=? WHERE run_id='run_build'", (digest, turn))
    store.conn.commit()
    work = "import time\nt=time.time()\nwhile time.time()-t<3: pass" if busy else "import time; time.sleep(3)"
    proc = subprocess.Popen(["/usr/bin/python3", "-c", work], env={**os.environ, "HB_CAP_TOKEN": raw})
    try:
        orch._progress(store.get_run("run_build"), {"updatedAt": turn})
        time.sleep(1.2)
        orch._progress(store.get_run("run_build"), {"updatedAt": turn})
    finally:
        proc.kill()
    assert (store.get_run("run_build")["last_progress_at"] != turn) == moved


# ---------------------------------------------------------------- Brake 1's sandbox (v3 points 2-5, v3.1 point 2)
def test_brake_1_mounts_the_program_cache_through_a_throwaway_overlay_and_no_home_caches(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.surface import build_bwrap_argv

    home = tmp_path / "home"
    for d in (".cargo", ".rustup", "go/pkg/mod", ".foundry", ".svm"):
        (home / d).mkdir(parents=True)
    cache, tools, ws = tmp_path / "cache", tmp_path / "tools", tmp_path / "ws"
    tools.mkdir()
    ws.mkdir()
    argv, env = build_bwrap_argv(["true"], ws, "tok", tmp_cfg, home_dir=home, cache_dir=cache, tools_dir=tools)
    line = " ".join(argv)
    assert cache.is_dir() and f"--overlay-src {cache} --tmp-overlay /opt/hb-cache" in line
    assert f"--ro-bind {tools} /opt/hb-tools" in line and "--symlink /opt/hb-cache/svm /tmp/.svm" in line
    assert str(home) not in line  # nothing of the Operator's home: ~/.cargo can hold a crates.io token
    assert "--share-net" not in line and "/etc/ld.so.cache" in line and " /etc /etc" not in line
    path = env["PATH"].split(":")
    assert path[0] == "/opt/hb-tools/bin" and path.index("/usr/bin") < path.index("/opt/hb-cache/cargo/bin")
    assert all(p.startswith("/opt/hb-cache") for p in path[path.index("/sbin") + 1 :])  # writable bins last
    assert {env[k] for k in ("CARGO_NET_OFFLINE", "FOUNDRY_OFFLINE", "PIP_NO_INDEX", "NPM_CONFIG_OFFLINE")} <= {"true", "1"} and env["GOPROXY"] == "off"
    assert env["CARGO_HOME"] == "/opt/hb-cache/cargo" and env["RUSTUP_HOME"] == "/opt/hb-cache/rustup"


@pytest.mark.skipif(__import__("os").name != "posix", reason="bwrap")
def test_nothing_brake_1_does_reaches_the_shared_cache(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    import subprocess

    from hackbot.surface import build_bwrap_argv

    cache, tools, ws = tmp_path / "cache", tmp_path / "tools", tmp_path / "ws"
    (cache / "cargo").mkdir(parents=True)
    (cache / "cargo" / "kept.txt").write_text("from a hunter", encoding="utf-8")
    tools.mkdir()
    ws.mkdir()
    cmd = ["/bin/sh", "-c", "cat /opt/hb-cache/cargo/kept.txt && echo x > /opt/hb-cache/cargo/new.txt && rm /opt/hb-cache/cargo/kept.txt"]
    argv, env = build_bwrap_argv(cmd, ws, "tok", tmp_cfg, home_dir=tmp_path / "nohome", cache_dir=cache, tools_dir=tools)
    done = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
    assert done.returncode == 0 and "from a hunter" in done.stdout, done.stderr
    assert (cache / "cargo" / "kept.txt").is_file() and not (cache / "cargo" / "new.txt").exists()


@pytest.mark.skipif(__import__("os").name != "posix", reason="Brake 1 runs in bwrap")
def test_brake_1_sees_what_the_hunters_put_in_their_programs_cache(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.cache import program_cache_dir
    from tests.test_gate_watchdog_and_cli import _seed_claim_case
    from tests.test_orchestrator import FakeDaemon, _orch, says

    kept = program_cache_dir(tmp_cfg.var_dir, "prg_gate") / "cargo" / "registry" / "crate.txt"
    kept.parent.mkdir(parents=True)
    kept.write_text("downloaded by a hunter", encoding="utf-8")
    _seed_claim_case(store, tmp_path, claim_id="clm_cache", builder_family="deepseek",
                     repro_cmd="test -f /opt/hb-cache/cargo/registry/crate.txt", neg_cmd="test -f /opt/hb-cache/cargo/registry/absent.txt")
    _orch(store, tmp_cfg, FakeDaemon(lambda c: says("")), []).verify_claims()
    c = store.get_claim("clm_cache")
    assert c["mech_gate_status"] == "pass", c["mech_gate_json"]


def test_hb_static_mounts_nothing_from_the_operators_home(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.hostexec import build_static_argv

    ws = tmp_path / "ws"
    ws.mkdir()
    argv, _env = build_static_argv(tmp_cfg, "semgrep", run_cwd=ws, target=ws, config_paths=[])
    mounted = {argv[i + 2] for i, a in enumerate(argv) if a in ("--ro-bind", "--ro-bind-try", "--bind")}
    assert not mounted & {"/opt/hb-cache/cargo", "/opt/hb-cache/rustup", "/opt/hb-cache/foundry"}
    assert "/opt/hb-tools" in mounted


def test_a_waiting_claim_gets_the_next_free_build_slot_before_any_new_hunter(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch = _pending_orch(store, tmp_cfg, tmp_path)
    assert orch._may_start("heavy_compute") is False  # a hunter waits: clm_slow needs Brake 1
    assert orch._may_start("heavy_compute", for_brake1=True) is True
    store.update_mech_gate("clm_slow", "pass", {})
    assert orch._may_start("heavy_compute") is True


# ---------------------------------------------------------------- facts: a hunter learns the allowed kinds, not a SQL error
@pytest.mark.parametrize(("kind", "flow", "needle"), [("root_cause", None, "policy, waf, patched, sibling, architecture, auth"), ("architecture", "flow_nope", "flow_nope")])
def test_a_bad_fact_is_refused_with_a_reason_a_hunter_can_act_on(store: HuntStore, tmp_cfg: HackbotConfig, kind: str, flow: str | None, needle: str) -> None:
    _seed_gw_env(store)
    tok = _seed_run(store, run_id="run_fact", target_id="tgt_gw", task_kind="conveyor")
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    res = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": "s", **({"proof_flow_id": flow} if flow else {})})
    assert res["ok"] is False and needle in res["error"] and "constraint" not in res["error"], res


def test_hb_fact_add_lists_the_allowed_kinds() -> None:
    from hackbot.hb import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["fact", "add", "root_cause", "x"])
    assert build_parser().parse_args(["fact", "add", "auth", "x"]).fact_kind == "auth"
