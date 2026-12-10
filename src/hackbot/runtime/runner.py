"""Starts a v7 target's sessions (spec §1 `runner.py`, §2.1 point 1, §4): the scout lead as a Missions 2.0 lead with
its coverage stop hook and its subagents' model, a Droid agent as an airgapped Droid chat (agents 2 and 3 by
default), an Antigravity agent as a plain chat on the host whose `hb` finds its token in `.hb-token` (agent 4 by
default)."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

from hackbot.core.paths import SafePathError, notes_path, program_of, run_token_file, safe_write_text, work_path
from hackbot.runtime import prompts
from hackbot.surfaces.registry import driver_for, load_surface_module
from hackbot.core.config import DAEMON_HARNESS, HackbotConfig, infer_model_family
from hackbot.runtime.ipc import (
    DEFAULT_SANDBOX_LEVEL,
    assign_session_to_hackbot_hq,
    build_airgap_droid_session,
    build_workstream_launch_options,
    ensure_hackbot_hq_section,
)
from hackbot.core.models import Run
from hackbot.core.store import HuntStore
from hackbot.core.util import generate_cap_token, new_ulid, safe_json_loads, utc_now_iso

TITLES = {
    "scout_lead": "Scout",
    "prover": "Agent 2 (prover)",
    "checker": "Agent 3 (checker)",
    "tiebreaker": "Agent 4 (final check)",
    "cartographer": "Stage 0 (cartographer)",
    "web_broad": "Plane A (web_broad)",
    "web_deep": "Plane B (web_deep)",
    "verifier": "Pass A (verifier)",
    "jury": "Tier-1 Jury",
    "chainer": "Pass B (chainer)",
    "final_gate": "Stage 3 (final_gate)",
}
STOP_HOOK_TIMEOUT_S = 600  # the coverage check lists and reads every file of a big target
WEB_COVERAGE_HOOK_TIMEOUT_S = 30  # soft web coverage reads SQLite + shared/js/
PRECOMPACT_HOOK_TIMEOUT_S = 15


def precompact_hook_command(
    cfg: HackbotConfig,
    target_id: str,
    run_id: str | None = None,
    *,
    role: str | None = None,
    wave_epoch: int = 1,
) -> str:
    dirs = {"HACKBOT_DATA_DIR": cfg.data_dir, "HACKBOT_VAR_DIR": cfg.var_dir, "HACKBOT_WORK_DIR": cfg.work_dir}
    cmd = ["env", *(f"{k}={v}" for k, v in dirs.items()), hb_command(), "compact-brief", "--target", target_id]
    if run_id:
        cmd.extend(["--run-id", str(run_id)])
    if role:
        cmd.extend(["--role", role])
    if int(wave_epoch or 1) > 1:
        cmd.extend(["--wave-epoch", str(int(wave_epoch))])
    return shlex.join(cmd)


def on_host(harness: str) -> bool:
    """Antigravity runs its own tools on the host, outside Daemon's sandbox (spec §4.7)."""
    return harness in DAEMON_HARNESS or harness in DAEMON_HARNESS.values()


def hb_command() -> str:
    """The host's `hb`, beside the Python running Hackbot (its venv), else on PATH."""
    beside = Path(sys.executable).with_name("hb")
    return str(beside) if beside.is_file() else shutil.which("hb") or "hb"


def coverage_hook_command(
    cfg: HackbotConfig,
    target_id: str,
    *,
    role: str | None = None,
    run_id: str | None = None,
) -> str:
    """Daemon runs the hook in its own environment, which has none of Hackbot's settings: name the store and folders
    this orchestrator uses, or the hook would open the default store and never find the target."""
    dirs = {
        "HACKBOT_DATA_DIR": cfg.data_dir,
        "HACKBOT_VAR_DIR": cfg.var_dir,
        "HACKBOT_WORK_DIR": cfg.work_dir,
        "HACKBOT_SOCKET": cfg.gateway_socket_path,
    }
    cmd = ["env", *(f"{k}={v}" for k, v in dirs.items()), hb_command(), "coverage-hook", "--target", target_id]
    if role:
        cmd.extend(["--role", role])
    if run_id:
        cmd.extend(["--run-id", run_id])
    return shlex.join(cmd)


def token_file(cfg: HackbotConfig, target_id: str, role: str, run_id: str | None = None) -> Path:
    """Beside the role's work folder, or per-`run_id` for `final_gate` (§3.7 #4)."""
    return run_token_file(cfg, target_id, role, run_id)


def write_token_file(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    os.chmod(path, 0o600)


def earlier_run(store: HuntStore, target_id: str, shared: Path) -> dict[str, Any] | None:
    """On a rerun (spec §2.1 point 9): the earlier candidates with their verdicts and per-repository commits, written
    to the shared folder for the scout."""
    rows = store.list_candidates(target_id)
    delta_path = shared / "delta-manifest.json"
    has_delta = delta_path.is_file()
    if not rows and not has_delta:
        return None
    out = []
    for c in rows:
        out.append(
            {
                "cand_id": int(c["cand_id"]),
                "title": c["title"],
                "locations": safe_json_loads(c["locations_json"], []),
                "status": c["status"],
                "repo_commits": safe_json_loads(c["repo_commits_json"], {}),
                "verdicts": [
                    {"role": v["role"], "verdict": v["verdict"], "rule": v["drop_rule"], "reason": v["reason"]}
                    for v in store.list_verdicts(int(c["cand_id"]))
                ],
            }
        )
    shared.mkdir(parents=True, exist_ok=True)
    path = shared / "earlier-run.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    prior_shas = store.last_audited_shas(target_id) or store.commit_shas(target_id)
    res: dict[str, Any] = {"commit_shas": prior_shas, "candidates_path": str(path)}
    if has_delta:
        res["delta_manifest_path"] = str(delta_path)
    return res


class Launcher:
    def __init__(self, store: HuntStore, ipc: Any, cfg: HackbotConfig) -> None:
        self.store = store
        self.ipc = ipc
        self.cfg = cfg

    def prepare(self, target_id: str) -> dict[str, Any]:
        """Prepare target folders via the target's registered SurfaceDriver."""
        t = self.store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        return driver_for(str(t["surface_type"])).prepare(self.cfg, self.store, target_id)

    def new_run(
        self,
        target_id: str,
        role: str,
        harness: str,
        model: str,
        *,
        wave: int | None = None,
        wave_epoch: int | None = None,
        cand_id: int | None = None,
    ) -> tuple[Any, str]:
        from hackbot.gateway.ops import ROLE_OPS

        rid = new_ulid("run_")
        epoch = max(1, int(wave_epoch if wave_epoch is not None else (wave if wave is not None else 1)))
        token, token_hash = generate_cap_token(
            run_id=rid,
            role=role,
            wave_epoch=epoch,
            cand_id=cand_id,
            allowed_ops=ROLE_OPS.get(role),
        )
        now = utc_now_iso()
        run = Run(
            run_id=rid,
            target_id=target_id,
            role=role,
            harness=harness,
            model_id=model,
            model_family=infer_model_family(model),
            script_mode=self.cfg.script_mode_for(role),
            last_progress_at=now,
            started_at=now,
            cap_token_hash=token_hash,
            current_cand_id=cand_id,
            wave=epoch,
            wave_epoch=epoch,
        )
        self.store.insert_run(run)
        return self.store.get_run(run.run_id), token

    async def launch(self, run: Any, token: str) -> str:
        """Starts the run's session with its first message; returns the chat id."""
        t = self.store.get_target(str(run["target_id"]))
        role, tid = str(run["role"]), str(run["target_id"])
        run_keys = run.keys() if hasattr(run, "keys") else ()
        wave_epoch = max(
            1,
            int(run["wave_epoch"] or 1) if "wave_epoch" in run_keys else 1,
            int(run["wave"] or 1) if "wave" in run_keys else 1,
        )
        brief = self.store.compile_target_brief(tid, role=role, wave_epoch=wave_epoch, run_id=str(run["run_id"]))
        shared = Path(str(t["shared_folder"]))
        title = f"[Hackbot] {TITLES[role]} {tid}"
        reasoning = self.cfg.reasoning_for(role)
        is_web_surface = str(t["surface_type"]) in ("web", "mobile")
        if role == "scout_lead":
            text = prompts.first_message(
                self.cfg, role=role, run_id=str(run["run_id"]), target=t, brief=brief,
                script_mode=str(run["script_mode"]), earlier_run=earlier_run(self.store, tid, shared),
            )
            opts = build_workstream_launch_options(
                role="workstream_lead",
                model_id=str(run["model_id"]),
                reasoning_effort=reasoning,
                script_mode=str(run["script_mode"]),
                allow_subagents=False,  # its subagents are workstream agents (spawn-agent), not Task
                allowed_skills=prompts.skills_for(role),
                hb_cap_token=token,
                hb_sandbox=driver_for(str(t["surface_type"])).role_sandbox(
                    self.cfg, self.store, tid, role, run_id=str(run["run_id"])
                ),
            )
            opts["droidSession"]["hbStopHook"] = {"command": coverage_hook_command(self.cfg, tid), "timeout": STOP_HOOK_TIMEOUT_S}
            opts["droidSession"]["hbPreCompactHook"] = {
                "command": precompact_hook_command(self.cfg, tid, run_id=str(run["run_id"]), role=role, wave_epoch=wave_epoch),
                "timeout": PRECOMPACT_HOOK_TIMEOUT_S,
            }
            res = await self.ipc.launch_workstream(
                project_id=None,
                cwd=str(t["source_path"]),
                title=title,
                harness=str(run["harness"]),
                model=str(run["model_id"]),
                reasoning=reasoning,
                prompt=text,
                launch_options=opts,
                sandbox=DEFAULT_SANDBOX_LEVEL,
                extra_model_options={
                    "workstreamAgentModel": self.cfg.scout_sub[1],
                    "workstreamAgentReasoning": self.cfg.reasoning_for("scout_sub"),
                },
            )
            chat_id = str(res.get("chatId") or "")
            # The gateway tells the lead from its subagents by this id, so it must be known before the lead's first call.
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_id=str(res.get("sessionId") or "") or None, session_title=title)
        elif on_host(str(run["harness"])):
            work = None if is_web_surface else work_path(self.cfg, tid, role)
            notes = notes_path(self.cfg, tid, role, run_id=str(run["run_id"]))
            if work is not None:
                work.mkdir(parents=True, exist_ok=True)
            (notes / "scratch").mkdir(parents=True, exist_ok=True)
            write_token_file(token_file(self.cfg, tid, role, str(run["run_id"])), token)
            text = prompts.first_message(
                self.cfg, role=role, run_id=str(run["run_id"]), target=t, brief=brief, work_path=work, notes_path=notes,
                inline_skills=True,
            )
            if role == "final_gate" and is_web_surface:
                text += await self._final_gate_candidate_prompt(tid, run)
                prog = self.store.get_program(str(t["program_id"]))
                pol = str(prog["policy_text"] or "").strip() if prog else ""
                if pol and "## Program Rules & Engagement Policy" not in text:
                    web_drv = load_surface_module("web", "driver")
                    policy_file = notes / "program-policy.md"
                    policy_ok = False
                    if notes.is_dir():
                        try:
                            safe_write_text(notes, policy_file, pol + ("\n" if not pol.endswith("\n") else ""), encoding="utf-8")
                            policy_ok = True
                        except SafePathError:
                            policy_ok = False
                    text += "\n\n---\n## Program Rules & Engagement Policy\n" + web_drv.format_inline_policy(
                        pol, policy_file=policy_file if policy_ok else None
                    )
            host_cwd = str(token_file(self.cfg, tid, role, str(run["run_id"])).parent)
            res = await self.ipc.create_chat(
                None, host_cwd, str(run["harness"]), str(run["model_id"]), None, text,
                kind="detached", title=title, access="full-access",
            )
            chat_id = str(res.get("chatId") or "")
            session_id = str(res.get("sessionId") or res.get("harnessSessionId") or "") or None
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_id=session_id, session_title=title)
        else:
            is_web = str(t["surface_type"]) in ("web", "mobile")
            work = None if is_web else work_path(self.cfg, tid, role)
            notes = notes_path(self.cfg, tid, role, run_id=str(run["run_id"]))
            if work is not None:
                work.mkdir(parents=True, exist_ok=True)  # agent 4 may start long after `prepare`, after the folders went
            (notes / "scratch").mkdir(parents=True, exist_ok=True)
            text = prompts.first_message(
                self.cfg, role=role, run_id=str(run["run_id"]), target=t, brief=brief, work_path=work, notes_path=notes,
                script_mode=str(run["script_mode"]),
                inline_skills=(role == "final_gate"),
            )
            role_opts: dict[str, Any] = {}
            if str(t["surface_type"]) in ("web", "mobile"):
                web_pipe = load_surface_module("web", "pipeline")
                custom = web_pipe.variant_first_message(
                    self.cfg, self.store, run=run, target=t, base_text=text, work_path=work, notes_path=notes,
                )
                if custom:
                    text = custom
                role_opts = dict(web_pipe.variant_role_options(self.cfg, self.store, run=run, target=t) or {})
                if role == "final_gate":
                    text += await self._final_gate_candidate_prompt(tid, run)
                prog = self.store.get_program(str(t["program_id"]))
                pol = str(prog["policy_text"] or "").strip() if prog else ""
                if pol and "## Program Rules & Engagement Policy" not in text:
                    web_drv = load_surface_module("web", "driver")
                    if role == "final_gate":
                        policy_root = notes
                        policy_file = notes / "program-policy.md"
                    else:
                        policy_root = Path(str(t["shared_folder"])) if t["shared_folder"] else (work / "shared")
                        policy_file = policy_root / "program-policy.md"
                    policy_ok = False
                    if policy_root.is_dir():
                        try:
                            safe_write_text(policy_root, policy_file, pol + ("\n" if not pol.endswith("\n") else ""), encoding="utf-8")
                            policy_ok = True
                        except SafePathError:
                            policy_ok = False
                    text += "\n\n---\n## Program Rules & Engagement Policy\n" + web_drv.format_inline_policy(
                        pol, policy_file=policy_file if policy_ok else None
                    )
            drv = driver_for(str(t["surface_type"]))
            if is_web_surface:
                sandbox = drv.role_sandbox(
                    self.cfg,
                    self.store,
                    tid,
                    role,
                    run_id=str(run["run_id"]),
                    cap_token=token,
                )
            else:
                sandbox = drv.role_sandbox(self.cfg, self.store, tid, role, run_id=str(run["run_id"]))
            if role_opts.get("allow_live_web_tools") is False:
                # Strict 0-RPS offline analyst (e.g., Var 06 web_broad): keep offline even in proxy mode.
                sandbox["allowNetwork"] = False
                sandbox.pop("proxyUrl", None)
                sandbox.pop("proxyCaFile", None)
            elif sandbox.get("allowNetwork") and str(t["surface_type"]) in ("web", "mobile") and sandbox.get("proxyUrl"):
                prog = self.store.get_program(str(t["program_id"]))
                eff_rps = self.cfg.effective_host_rps(float(prog["max_rps"]) if prog else self.cfg.max_rps_per_host)
                text += (
                    "\n\n---\n"
                    "## Native Web Network via Local Transparent Scope Proxy\n"
                    "- `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, and `HB_PROXY_URL` "
                    "are **automatically exported** in every shell command (`--share-net`, `$HOME` secrets hidden). "
                    "Run native `curl`, `python3` (`httpx`/`requests`/`websockets`), or `agent-browser --proxy \"$HB_PROXY_URL\"` directly.\n"
                    "- **Multi-actor sessions (works inside your sandbox):** Register as many distinct named test accounts as needed via "
                    "`hb session set <actor> --cookies-json '{\"session\":\"...\"}'` (e.g. `user_a`, `user_b`, `user_c`, `staff`, `org_b`; or `-H 'Authorization: Bearer ...'`), verify via `hb session check`, "
                    "then pass `-H 'X-HB-Actor: <actor>'` or `-H 'X-HB-Actor: unauth'`. "
                    "The proxy keeps zero shared cookie jar and binds strictly the chosen actor's credentials.\n"
                    f"- The proxy transparently enforces scope/redirects/SSRF, `<= {eff_rps:g} RPS/host` + WAF cooldowns, "
                    "program safe-harbor headers, and stamps `X-HB-Flow-Id: flow_...` on every response (accepted directly as `proof_flows` by `hb verdict`).\n"
                    "- **Never bypass the proxy** (never unset proxy env vars, pass proxy-bypass flags, or open direct socket/TLS connections such as `openssl`): if the proxy refuses connections, report the failure immediately and stop.\n"
                )
            if str(t["surface_type"]) in ("code", "web3"):
                seeds = load_surface_module("code", "seeds")
                err = await asyncio.to_thread(seeds.sync_role_cache, self.cfg.var_dir, program_of(self.store, tid), Path(str(sandbox["cacheDir"])))
                if err:
                    self.store.append_event("role_cache_copy_failed", {"run_id": str(run["run_id"]), "error": err})
            attach_web_stop_hook = (
                str(t["surface_type"]) in ("web", "mobile")
                and role in ("web_deep", "web_broad")
                and role_opts.get("allow_live_web_tools", True) is not False
                and role_opts.get("enable_stop_hook", True) is not False
            )
            ds = build_airgap_droid_session(
                role=role,
                allowed_skills=prompts.skills_for(role),
                script_mode=str(run["script_mode"]),
                hb_cap_token=token,
                hb_sandbox=dict(sandbox),
                hb_stop_hook=(
                    {
                        "command": coverage_hook_command(self.cfg, tid, role=role, run_id=str(run["run_id"])),
                        "timeout": WEB_COVERAGE_HOOK_TIMEOUT_S,
                    }
                    if attach_web_stop_hook
                    else None
                ),
                hb_pre_compact_hook=(
                    None
                    if role == "final_gate"
                    else {
                        "command": precompact_hook_command(
                            self.cfg, tid, run_id=str(run["run_id"]), role=role, wave_epoch=wave_epoch
                        ),
                        "timeout": PRECOMPACT_HOOK_TIMEOUT_S,
                    }
                ),
                allow_live_web_tools=bool(role_opts.get("allow_live_web_tools", True)),
            )
            # The notes folder always exists and is writable; the work folder is replaced before each candidate.
            res = await self.ipc.create_chat(
                None, str(notes), str(run["harness"]), str(run["model_id"]), reasoning, text,
                droid_session=ds, kind="detached", title=title, script_mode=str(run["script_mode"]),
                sandbox=DEFAULT_SANDBOX_LEVEL,
            )
            chat_id = str(res.get("chatId") or "")
            session_id = str(res.get("sessionId") or res.get("harnessSessionId") or "") or None
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_id=session_id, session_title=title)
        if not chat_id:
            raise RuntimeError(f"Daemon started no chat for {role}")
        try:  # only where it sits in the sidebar
            await ensure_hackbot_hq_section(self.ipc)
            await assign_session_to_hackbot_hq(self.ipc, chat_id)
        except Exception as exc:
            self.store.append_event("sidebar_error", {"chat_id": chat_id, "error": str(exc)})
        return chat_id

    async def _final_gate_candidate_prompt(self, tid: str, run: Any) -> str:
        """The web final_gate's assigned candidate (report draft + evidence pack), built once off the event loop."""
        if run["current_cand_id"] is None:
            return ""
        cand = self.store.get_candidate(int(run["current_cand_id"]))
        if cand is None:
            return ""
        web_pipe = load_surface_module("web", "pipeline")
        cand_prompt = await asyncio.to_thread(web_pipe.prepare_final_gate_candidate, self.store, self.cfg, tid, cand, run)
        return "\n\n---\n## Assigned Candidate\n" + cand_prompt

    def forget_token(self, run: Any) -> None:
        if on_host(str(run["harness"])):
            token_file(self.cfg, str(run["target_id"]), str(run["role"]), str(run["run_id"])).unlink(missing_ok=True)
