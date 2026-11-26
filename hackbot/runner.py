"""Starts a v7 target's sessions (spec §1 `runner.py`, §2.1 point 1, §4): the scout lead as a Missions 2.0 lead with
its coverage stop hook and its subagents' model, a Droid agent as an airgapped Droid chat (agents 2 and 3 by
default), an Antigravity agent as a plain chat on the host whose `hb` finds its token in `.hb-token` (agent 4 by
default)."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

from hackbot import coverage, prompts, workcopy
from hackbot.cache import role_sandbox, work_path
from hackbot.config import DAEMON_HARNESS, HackbotConfig
from hackbot.ipc import (
    DEFAULT_SANDBOX_LEVEL,
    assign_session_to_hackbot_hq,
    build_airgap_droid_session,
    build_workstream_launch_options,
    ensure_hackbot_hq_section,
)
from hackbot.models import Run
from hackbot.store import HuntStore
from hackbot.util import generate_cap_token, new_ulid, safe_json_loads, utc_now_iso

TITLES = {
    "scout_lead": "Scout",
    "prover": "Agent 2 (prover)",
    "checker": "Agent 3 (checker)",
    "tiebreaker": "Agent 4 (final check)",
}
STOP_HOOK_TIMEOUT_S = 600  # the coverage check lists and reads every file of a big target


def infer_model_family(model_id: str) -> str:
    """Recorded on the run for the eval (`runs.model_family`); no rule depends on it."""
    low = model_id.strip().lower()
    for needle, family in (
        ("claude", "anthropic"), ("opus", "anthropic"), ("sonnet", "anthropic"),
        ("gemini", "google"), ("neon", "google"), ("glm", "zhipu"), ("deepseek", "deepseek"),
        ("muse", "muse"), ("mimo", "xiaomi"),
    ):
        if needle in low:
            return family
    return "unknown"


def on_host(harness: str) -> bool:
    """Antigravity runs its own tools on the host, outside Daemon's sandbox (spec §4.7)."""
    return harness in DAEMON_HARNESS or harness in DAEMON_HARNESS.values()


def hb_command() -> str:
    """The host's `hb`, beside the Python running Hackbot (its venv), else on PATH."""
    beside = Path(sys.executable).with_name("hb")
    return str(beside) if beside.is_file() else shutil.which("hb") or "hb"


def coverage_hook_command(target_id: str) -> str:
    return shlex.join([hb_command(), "coverage-hook", "--target", target_id])


def token_file(cfg: HackbotConfig, target_id: str, role: str) -> Path:
    """Beside the role's work folder: `hb` run anywhere under it finds the token (spec §3.7)."""
    return work_path(cfg, target_id, role).parent / ".hb-token"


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
    if not rows:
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
    path = shared / "earlier-run.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return {"commit_shas": store.commit_shas(target_id), "candidates_path": str(path)}


class Launcher:
    def __init__(self, store: HuntStore, ipc: Any, cfg: HackbotConfig) -> None:
        self.store = store
        self.ipc = ipc
        self.cfg = cfg

    def prepare(self, target_id: str) -> None:
        """The shared folder and each agent's folder (spec §2.1 point 1); work copies are made per candidate."""
        t = self.store.get_target(target_id)
        self.store.begin_scout(target_id, workcopy.head_shas(str(t["source_path"])))
        # The coverage hook's own state: a rerun's scout starts with no stops counted and not ended.
        coverage.state_path(self.cfg.var_dir, target_id).unlink(missing_ok=True)
        Path(str(t["shared_folder"])).mkdir(parents=True, exist_ok=True)
        (Path(str(t["shared_folder"])) / "scratch").mkdir(exist_ok=True)
        for role in ("prover", "checker", "tiebreaker"):
            # Daemon binds it into the sandbox before the first candidate fills it, and bwrap needs it to exist.
            work_path(self.cfg, target_id, role).mkdir(parents=True, exist_ok=True)

    def new_run(self, target_id: str, role: str, harness: str, model: str) -> tuple[Any, str]:
        token, token_hash = generate_cap_token()
        now = utc_now_iso()
        run = Run(
            run_id=new_ulid("run_"),
            target_id=target_id,
            role=role,
            harness=harness,
            model_id=model,
            model_family=infer_model_family(model),
            script_mode=self.cfg.default_script_mode,
            last_progress_at=now,
            started_at=now,
            cap_token_hash=token_hash,
        )
        self.store.insert_run(run)
        return self.store.get_run(run.run_id), token

    async def launch(self, run: Any, token: str) -> str:
        """Starts the run's session with its first message; returns the chat id."""
        t = self.store.get_target(str(run["target_id"]))
        role, tid = str(run["role"]), str(run["target_id"])
        brief = self.store.compile_target_brief(tid)
        shared = Path(str(t["shared_folder"]))
        title = f"[Hackbot] {TITLES[role]} {tid}"
        reasoning = self.cfg.role_reasoning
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
                hb_sandbox=role_sandbox(self.cfg, self.store, tid, role),
            )
            opts["droidSession"]["hbStopHook"] = {"command": coverage_hook_command(tid), "timeout": STOP_HOOK_TIMEOUT_S}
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
                    "workstreamAgentReasoning": reasoning,
                },
            )
            chat_id = str(res.get("chatId") or "")
            # The gateway tells the lead from its subagents by this id, so it must be known before the lead's first call.
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_id=str(res.get("sessionId") or "") or None, session_title=title)
        elif on_host(str(run["harness"])):
            work = work_path(self.cfg, tid, role)
            write_token_file(token_file(self.cfg, tid, role), token)
            text = prompts.first_message(
                self.cfg, role=role, run_id=str(run["run_id"]), target=t, brief=brief, work_path=work, inline_skills=True
            )
            res = await self.ipc.create_chat(
                None, str(work.parent), str(run["harness"]), str(run["model_id"]), None, text,
                kind="detached", title=title, access="full-access",
            )
            chat_id = str(res.get("chatId") or "")
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_title=title)
        else:
            work = work_path(self.cfg, tid, role)
            work.mkdir(parents=True, exist_ok=True)  # agent 4 may start long after `prepare`, after the folders went
            text = prompts.first_message(
                self.cfg, role=role, run_id=str(run["run_id"]), target=t, brief=brief, work_path=work,
                script_mode=str(run["script_mode"]),
            )
            ds = build_airgap_droid_session(
                role=role,
                allowed_skills=prompts.skills_for(role),
                script_mode=str(run["script_mode"]),
                hb_cap_token=token,
                hb_sandbox=role_sandbox(self.cfg, self.store, tid, role),
            )
            # The shared folder always exists and is writable; the work folder is replaced before each candidate.
            res = await self.ipc.create_chat(
                None, str(shared), str(run["harness"]), str(run["model_id"]), reasoning, text,
                droid_session=ds, kind="detached", title=title, script_mode=str(run["script_mode"]),
                sandbox=DEFAULT_SANDBOX_LEVEL,
            )
            chat_id = str(res.get("chatId") or "")
            self.store.set_run_session(str(run["run_id"]), chat_id=chat_id or None, session_title=title)
        if not chat_id:
            raise RuntimeError(f"Daemon started no chat for {role}")
        try:  # only where it sits in the sidebar
            await ensure_hackbot_hq_section(self.ipc)
            await assign_session_to_hackbot_hq(self.ipc, chat_id)
        except Exception as exc:
            self.store.append_event("sidebar_error", {"chat_id": chat_id, "error": str(exc)})
        return chat_id

    def forget_token(self, run: Any) -> None:
        if on_host(str(run["harness"])):
            token_file(self.cfg, str(run["target_id"]), str(run["role"])).unlink(missing_ok=True)
