"""Hackbot v7's host loop (spec §1 `orchestrator.py`, §2.1): starts each target's scout and agents, drives
`pipeline.Pipeline` (which candidate goes to which agent), passes `hb ask` questions to the scout, nudges an agent that
ends its turn without a verdict, replaces a silent one, and has Neon look at every report.

It reads and writes only the hunt database, the work folders and Daemon's IPC, so it restarts safely at any point.
The pipeline is synchronous and store-driven; what it asks of sessions goes into an outbox that the loop sends after.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hackbot import coverage, gate, hq, workcopy
from hackbot.cache import work_path
from hackbot.config import HackbotConfig, check_role_models
from hackbot.gateway import send_discord_webhook
from hackbot.pipeline import ROLE_NUMBER, Pipeline
from hackbot.runner import Launcher
from hackbot.store import HuntStore
from hackbot.util import parse_iso_ts, utc_now_iso

log = logging.getLogger("hackbot.orchestrator")

SOURCE_SURFACES = ("code", "web3")
AGENT_ROLES = ("prover", "checker", "tiebreaker")
MAX_FINAL_LOOKS = 2
NUDGE_SILENT = (
    "You have gone quiet. If a command hangs, stop it, then take the next step on your candidate; "
    "finish it with `hb verdict`."
)
NUDGE_UNATTENDED = "Hackbot runs unattended: nobody can answer questions or permission requests. Decide yourself and go on."
WAKE_LEAD = (
    "Your subagents have gone quiet. Check on them (list-agents), answer or redirect them, take over any area left "
    "unread, and finish when the whole target is covered."
)


# ------------------------------------------------------------------ Daemon session state
def _parts(frame: Any, kind: str, field: str) -> list[str]:
    out: list[str] = []
    for entry in (frame or {}).get("reset") or []:
        if entry.get("role") == "assistant":
            out += [str(p.get(field) or "") for p in entry.get("parts") or [] if p.get("kind") == kind]
    return out


def assistant_text(frame: Any) -> str:
    """What the agent answered in a `WatchDocMessages` opening frame: its reasoning and tools left out."""
    return "\n".join(_parts(frame, "text", "text"))


def turn_errors(frame: Any) -> list[str]:
    """Errors in the transcript: Daemon calls a turn that hit a usage limit `completed`."""
    return list(dict.fromkeys(_parts(frame, "error", "message")))


def busy(session: dict[str, Any] | None) -> bool:
    return bool(session) and str(session.get("status")) in ("running", "working")


def asking(session: dict[str, Any] | None) -> bool:
    return bool((session or {}).get("pendingInput")) or str((session or {}).get("status")) == "awaitingInput"


def turn_end(session: dict[str, Any] | None) -> tuple[str, str] | None:
    """`(finishedAt, status)` of the session's last finished turn, while it isn't running another."""
    if not session or busy(session):
        return None
    outcome = session.get("lastTurnOutcome") or {}
    at = outcome.get("finishedAt")
    return (str(at), str(outcome.get("status") or "")) if at else None


def _ts(value: str | None) -> float:
    return parse_iso_ts(value).timestamp() if value else 0.0


# ------------------------------------------------------------------ the pipeline's two ports
class SessionAgents:
    """`pipeline.Agents` over Daemon: decisions are taken now from the store and the sessions read this tick;
    anything that talks to Daemon waits in the outbox."""

    def __init__(self, orch: "Orchestrator") -> None:
        self.o = orch

    def live_run(self, target_id: str, role: str) -> Any:
        return self.o.store.live_run(target_id, role)

    def start(self, target_id: str, role: str) -> Any:
        return self.o.new_run(target_id, role)

    def idle(self, run: Any) -> bool:
        return self.o.idle(run)

    def send(self, run: Any, text: str) -> None:
        self.o.post(run, text)

    def end(self, run: Any) -> None:
        self.o.outbox.append(("end", str(run["run_id"]), ""))

    def final_look(self, report_id: str) -> None:
        self.o.outbox.append(("final_look", report_id, ""))


class WorkFolders:
    """`pipeline.Folders` over `workcopy.py` (spec §3.6)."""

    def __init__(self, store: HuntStore, cfg: HackbotConfig) -> None:
        self.store = store
        self.cfg = cfg

    def work_path(self, target_id: str, role: str) -> Path:
        return work_path(self.cfg, target_id, role)

    def refresh(self, target_id: str, role: str) -> Path:
        t = self.store.get_target(target_id)
        return workcopy.refresh(str(t["source_path"]), self.work_path(target_id, role), work_root=self.cfg.work_dir)

    def apply(self, target_id: str, role: str, change_set_dir: str) -> list[str]:
        results = workcopy.apply(self.work_path(target_id, role), workcopy.load_patches(change_set_dir))
        return [f"{r.repo or '(target root)'}: {r.error}" for r in results if not r.ok]

    def remove(self, target_id: str) -> None:
        for role in AGENT_ROLES:
            folder = self.work_path(target_id, role).parent  # with agent 3's `.hb-token`
            workcopy.remove(folder, work_root=self.cfg.work_dir)


# ------------------------------------------------------------------ the loop
class Orchestrator:
    def __init__(
        self,
        store: HuntStore,
        ipc: Any,
        *,
        config: HackbotConfig | None = None,
        target_ids: list[str] | None = None,
        max_parallel: int = 1,
        follow_hq: bool = False,
        notifier: Callable[[str, dict[str, Any]], None] | None = None,
        filer: gate.Filer | None = None,
    ) -> None:
        self.store = store
        self.ipc = ipc
        self.cfg = config or store.config
        check_role_models(self.cfg)
        self.target_ids = list(target_ids or [])
        self.follow_hq = follow_hq
        self.hunting = True
        self.auto_submit = False
        self.max_parallel = max_parallel
        self.notifier = notifier or (lambda t, d: send_discord_webhook(self.cfg.discord_webhook_url, t, d))
        self.filer = filer or gate.Filer(store, self.cfg, notifier=self.notifier)
        self.launcher = Launcher(store, ipc, self.cfg)
        self.pipeline = Pipeline(store, SessionAgents(self), WorkFolders(store, self.cfg), log=log.info)
        self.sessions: dict[str, dict[str, Any]] = {}
        self.outbox: list[tuple[str, str, str]] = []
        self.tokens: dict[str, str] = {}  # run -> its token until its session starts
        # run -> the session's last turn end when Hackbot last sent it something: only a later end answers it.
        self.sent_after: dict[str, str | None] = {}
        self.turn_seen: dict[str, str] = {}  # run -> the turn end already handled
        self.nudged_silent: dict[str, float] = {}  # run -> when the silent nudge went out
        self.asks_sent: set[str] = set()
        self.lead_woken: dict[str, float] = {}
        self.told_unattended: set[str] = set()
        self.finals_paused = ""
        self.paused_why: dict[str, str] = dict(hq.read_heartbeat(self.cfg).get("paused") or {})  # kept over a restart
        self._retry = hq.read_settings(self.cfg)["retry"]

    # ------------------------------------------------------------ loop
    async def run_forever(self, interval_s: float = 10.0) -> None:
        while True:
            try:
                await self.tick()
            except Exception as exc:  # one bad answer or a dropped connection: log it, the next tick tries again
                log.warning("tick failed: %s", exc)
                self.store.append_event("orchestrator_error", {"error": str(exc)})
            await asyncio.sleep(interval_s)

    async def tick(self) -> None:
        self._follow()
        paused = {str(t["target_id"]): self.paused_why.get(str(t["target_id"]), "") for t in self.store.list_targets(status="paused")}
        hq.write_heartbeat(self.cfg, paused=paused, finals_paused=self.finals_paused)
        self.sessions = {str(s.get("chatId")): s for s in await self.ipc.list_sessions()}
        if self.hunting:
            await self.start_targets()
        await self.sync_runs()
        await self.deliver_asks()
        for t in self.store.list_targets():
            if t["status"] in ("scouting", "verifying"):
                await asyncio.to_thread(self.pipeline.dispatch, str(t["target_id"]))
        await self.flush()
        await self.collect_final_looks()
        if self.hunting:
            for rep in self.store.list_reports():
                if not rep["neon_verdict"]:
                    await self.start_final_look(str(rep["report_id"]))
        self._follow()  # the person's latest word, read again right before anything is filed
        if self.hunting and self.auto_submit:
            await asyncio.to_thread(self.filer.file_due)

    def _follow(self) -> None:
        """Hackbot HQ's settings, read each turn. Pausing starts nothing new; it never stops a running agent."""
        if not self.follow_hq:
            return
        now = hq.read_settings(self.cfg)
        if now["retry"] != self._retry:
            self._retry = now["retry"]
            self.finals_paused = ""
            self.resume()
        self.hunting, self.max_parallel, self.auto_submit = not now["paused"], now["max_parallel"], now["auto_submit"]
        self.target_ids = list(now["hunting"])

    # ------------------------------------------------------------ starting
    async def start_targets(self) -> None:
        active = sum(1 for t in self.store.list_targets() if t["status"] in ("scouting", "verifying"))
        for tid in self.target_ids:
            t = self.store.get_target(tid)
            if t is None or t["status"] != "queued":
                continue
            if t["surface_type"] not in SOURCE_SURFACES:
                self._pause(tid, "Live web targets come with Stage 2")
                continue
            if not t["source_path"] or not Path(str(t["source_path"])).is_dir():
                self._pause(tid, f"Its source folder isn't there: {t['source_path'] or '(none)'}")
                continue
            if active >= self.max_parallel:
                return
            active += 1
            self.launcher.prepare(tid)
            for role in ("scout_lead", "prover", "checker"):
                self.new_run(tid, role)
            self.store.set_target_status(tid, "scouting")
            self.store.append_event("target_started", {"target_id": tid})
            await self.flush()

    def model_for(self, target_id: str, role: str, *, replacing: Any = None) -> tuple[str, str]:
        if replacing is None:
            return getattr(self.cfg, role)
        used = {str(r["model_id"]) for r in self.store.list_runs(target_id=target_id) if r["role"] != "scout_sub"}
        used |= {getattr(self.cfg, r)[1] for r in ("scout_lead", "scout_sub", "prover", "checker", "tiebreaker")}
        for harness, model in self.cfg.replacement_models:
            if model not in used:
                return harness, model
        raise RuntimeError("no replacement model left that no role on this target uses")

    def new_run(self, target_id: str, role: str, *, replacing: Any = None) -> Any:
        harness, model = self.model_for(target_id, role, replacing=replacing)
        run, token = self.launcher.new_run(target_id, role, harness, model)
        self.tokens[str(run["run_id"])] = token
        self.outbox.append(("start", str(run["run_id"]), ""))
        return run

    # ------------------------------------------------------------ talking to sessions
    def idle(self, run: Any) -> bool:
        """Between turns, with nothing Hackbot sent still waiting to be answered."""
        rid = str(run["run_id"])
        if not run["chat_id"] or any(item[1] == rid for item in self.outbox):
            return False
        end = turn_end(self.sessions.get(str(run["chat_id"])))
        if end is None or asking(self.sessions.get(str(run["chat_id"]))):
            return False
        return self.answered(rid, end)

    def answered(self, run_id: str, end: tuple[str, str]) -> bool:
        return run_id not in self.sent_after or end[0] != self.sent_after[run_id]

    def post(self, run: Any, text: str) -> None:
        self.outbox.append(("send", str(run["run_id"]), text))
        end = turn_end(self.sessions.get(str(run["chat_id"]))) if run["chat_id"] else None
        self.sent_after[str(run["run_id"])] = end[0] if end else None

    async def flush(self) -> None:
        while self.outbox:
            kind, key, text = self.outbox.pop(0)
            try:
                if kind == "start":
                    await self._start(key)
                elif kind == "send":
                    run = self.store.get_run(key)
                    if run is not None and run["chat_id"]:
                        await self.ipc.queue_message(str(run["chat_id"]), text)
                elif kind == "end":
                    await self._end(key)
                elif kind == "final_look":
                    await self.start_final_look(key)
            except Exception as exc:
                self.store.append_event("outbox_error", {"kind": kind, "key": key, "error": str(exc)})
                if kind == "start":
                    run = self.store.get_run(key)
                    self.store.update_run_status(key, "errored", ended=True)
                    self._pause(str(run["target_id"]), f"{run['role']} couldn't start: {exc}")

    async def _start(self, run_id: str) -> None:
        run = self.store.get_run(run_id)
        token = self.tokens.pop(run_id)
        await self.launcher.launch(run, token)
        self.sent_after[run_id] = None
        self.store.append_event("run_started", {"run_id": run_id, "role": run["role"], "model": run["model_id"]})

    async def _end(self, run_id: str) -> None:
        run = self.store.get_run(run_id)
        if run is None:
            return
        self.launcher.forget_token(run)
        if run["chat_id"] and busy(self.sessions.get(str(run["chat_id"]))):
            with contextlib.suppress(Exception):
                await self.ipc.command(str(run["chat_id"]), {"kind": "interrupt"})

    def resume(self) -> None:
        """HQ's "Try again": paused source targets go on where they stopped. A role whose session failed to start gets
        a new one; an agent that was holding a candidate is told to go on with it."""
        for t in self.store.list_targets(status="paused"):
            tid = str(t["target_id"])
            if t["surface_type"] not in SOURCE_SURFACES:
                continue
            self.paused_why.pop(tid, None)
            self.store.set_target_status(tid, "verifying" if t["scout_ended_at"] else "scouting")
            roles = ("prover", "checker") if t["scout_ended_at"] else ("scout_lead", "prover", "checker")
            for role in roles:
                run = self.store.live_run(tid, role)
                if run is None:
                    self.new_run(tid, role)
                elif run["role"] == "scout_lead":
                    self.post(run, "Hackbot is going on after a pause. Continue where you stopped.")
                elif run["current_cand_id"] is not None:
                    n = run["current_cand_id"]
                    self.post(run, f"Hackbot is going on after a pause. Continue with candidate {n} and finish it with `hb verdict {n} ...`.")
            self.store.append_event("target_resumed", {"target_id": tid})

    def _pause(self, target_id: str, why: str) -> None:
        """Never switch models quietly after a failure (a quota, a provider error): stop the target and say so."""
        self.store.set_target_status(target_id, "paused")
        self.paused_why[target_id] = why
        self.store.append_event("target_paused", {"target_id": target_id, "why": why})
        self.notifier("Hackbot paused a target", {"target_id": target_id, "why": why})

    # ------------------------------------------------------------ watching sessions
    async def sync_runs(self) -> None:
        now = parse_iso_ts(utc_now_iso()).timestamp()
        for run in self.store.list_runs(status="running"):
            if not run["chat_id"] or run["role"] == "scout_sub":
                continue
            t = self.store.get_target(str(run["target_id"]))
            if run["role"] == "scout_lead" and t is not None and t["scout_ended_at"]:
                self._lead_ended(run)
                continue
            if t is None or t["status"] in ("paused", "done"):
                continue
            session = self.sessions.get(str(run["chat_id"]))
            if session and session.get("updatedAt") and _ts(str(session["updatedAt"])) > _ts(str(run["last_progress_at"])):
                self.store.touch_run(str(run["run_id"]))
                run = self.store.get_run(str(run["run_id"]))
            if asking(session) and str(run["run_id"]) not in self.told_unattended:
                self.told_unattended.add(str(run["run_id"]))
                with contextlib.suppress(Exception):
                    await self.ipc.command(str(run["chat_id"]), {"kind": "interrupt"})
                self.post(run, NUDGE_UNATTENDED)
                continue
            if run["role"] == "scout_lead":
                await self._watch_lead(run, t, session, now)
            else:
                await self._watch_agent(run, session, now)

    async def _turn_failed(self, run: Any, end: tuple[str, str]) -> str | None:
        """Why the turn that just ended failed (a usage limit, a provider error), or None."""
        errors = turn_errors(await self.ipc.snapshot("WatchDocMessages", {"chatId": str(run["chat_id"]), "window": {"limit": 60}}))
        if errors:
            return errors[0]
        return None if end[1] in ("completed", "") else f"its turn ended {end[1]}"

    async def _watch_lead(self, run: Any, t: Any, session: dict[str, Any] | None, now: float) -> None:
        rid, tid = str(run["run_id"]), str(run["target_id"])
        end = turn_end(session)
        if end is None:
            if busy(session) and now - _ts(str(run["last_progress_at"])) > self.cfg.stall_timeout_seconds * 4 and not self._children_working(run, now):
                if rid not in self.nudged_silent:
                    self.nudged_silent[rid] = now
                    await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": WAKE_LEAD})
                elif now - self.nudged_silent[rid] > self.cfg.stall_timeout_seconds * 4:
                    self.nudged_silent[rid] = now
                    self.notifier("Hackbot's scout has gone quiet", {"target_id": tid, "chat_id": run["chat_id"]})
            return
        if self.turn_seen.get(rid) != end[0]:
            self.turn_seen[rid] = end[0]
            why = await self._turn_failed(run, end)
            if why:
                self._pause(tid, f"the scout's turn failed: {why}")
                return
        # Idle but not ended: the hook let it stop because subagents were working. Once they go quiet, wake it.
        if self._children_working(run, now) or now - _ts(end[0]) < self.cfg.lead_quiet_seconds:
            return
        if now - self.lead_woken.get(rid, 0.0) > self.cfg.lead_quiet_seconds:
            self.lead_woken[rid] = now
            self.post(run, WAKE_LEAD)

    def _lead_ended(self, run: Any) -> None:
        """The coverage hook let it end (spec §3.5): its subagents end with it."""
        self.store.update_run_status(str(run["run_id"]), "ended", ended=True)
        for sub in self.store.list_runs(target_id=str(run["target_id"]), role="scout_sub", status="running"):
            self.store.update_run_status(str(sub["run_id"]), "ended", ended=True)

    def _children_working(self, run: Any, now: float) -> bool:
        if not run["session_id"]:
            return False
        family = coverage.child_transcripts(self.cfg.droid_sessions_dir, str(run["session_id"]), modified_after=_ts(str(run["started_at"])))
        return any(
            p.stem != str(run["session_id"]) and p.exists() and now - p.stat().st_mtime < self.cfg.subagent_quiet_seconds
            for p in family
        )

    async def _watch_agent(self, run: Any, session: dict[str, Any] | None, now: float) -> None:
        rid = str(run["run_id"])
        if run["current_cand_id"] is None:
            return  # waiting for the queue is idle, not stuck
        end = turn_end(session)
        if end is not None and self.answered(rid, end) and self.turn_seen.get(rid) != end[0]:
            self.turn_seen[rid] = end[0]
            why = await self._turn_failed(run, end)
            if why:
                self._pause(str(run["target_id"]), f"agent {ROLE_NUMBER[str(run['role'])]}'s turn failed: {why}")
                return
            if (rid, int(run["current_cand_id"])) in self.pipeline._nudged:
                await self.replace(run, "it ended its turn twice without a verdict")
            else:
                self.pipeline.turn_ended(run)
            return
        if not busy(session) or now - _ts(str(run["last_progress_at"])) < self.cfg.stall_timeout_seconds:
            return
        if rid not in self.nudged_silent:
            self.nudged_silent[rid] = now
            await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": NUDGE_SILENT})
        elif now - self.nudged_silent[rid] > self.cfg.stall_timeout_seconds:
            await self.replace(run, "it stayed silent after a nudge")

    async def replace(self, run: Any, why: str) -> None:
        """Ends a stuck agent and starts the same role on a model no other role on the target uses (spec §1);
        its candidate goes back to the front of the role's queue."""
        rid, tid, role = str(run["run_id"]), str(run["target_id"]), str(run["role"])
        cand = run["current_cand_id"]
        self.store.update_run_status(rid, "rotated", ended=True)
        self.store.set_current_cand(rid, None)
        if cand is not None and role == "prover":
            self.store.set_candidate_status(int(cand), "queued")
        await self._end(rid)
        try:
            new = self.new_run(tid, role, replacing=run)
        except RuntimeError as exc:
            self._pause(tid, f"agent {ROLE_NUMBER[role]} {why}, and {exc}")
            return
        self.store.append_event("run_replaced", {"run_id": rid, "by": new["run_id"], "model": new["model_id"], "why": why})
        self.notifier("Hackbot replaced an agent", {"target_id": tid, "role": role, "why": why, "model": new["model_id"]})
        await self.flush()

    # ------------------------------------------------------------ hb ask
    async def deliver_asks(self) -> None:
        """Each open question goes to the scout lead once, queued behind its current turn (spec §3.8)."""
        rows = self.store.conn.execute(
            """
            SELECT a.*, c.target_id, c.reporter_title, r.role AS from_role FROM asks a
            JOIN candidates c ON c.cand_id = a.cand_id JOIN runs r ON r.run_id = a.from_run_id
            WHERE a.status = 'open' ORDER BY a.created_at
            """
        ).fetchall()
        for ask in rows:
            if str(ask["ask_id"]) in self.asks_sent:
                continue
            lead = self.store.live_run(str(ask["target_id"]), "scout_lead")
            if lead is None or not lead["chat_id"]:
                continue
            self.asks_sent.add(str(ask["ask_id"]))
            n = ROLE_NUMBER.get(str(ask["from_role"]), "?")
            await self.ipc.queue_message(
                str(lead["chat_id"]),
                f"Agent {n} asks about candidate {ask['cand_id']}, filed by {ask['reporter_title']}:\n\n{ask['question']}\n\n"
                f"Answer with `hb answer {ask['ask_id']} \"...\"` (ask that subagent first if you need to). Agent {n} waits up to 10 minutes.",
            )

    # ------------------------------------------------------------ Neon's final look
    def _look_path(self, report_id: str) -> Path:
        rep = self.store.get_report(report_id)
        return self.store.candidate_dir(int(rep["cand_id"])) / "final-look.json"

    def _look_state(self, report_id: str) -> dict[str, Any]:
        try:
            return json.loads(self._look_path(report_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_look(self, report_id: str, state: dict[str, Any]) -> None:
        path = self._look_path(report_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state), encoding="utf-8")

    async def start_final_look(self, report_id: str) -> None:
        rep = self.store.get_report(report_id)
        state = self._look_state(report_id)
        if rep is None or rep["neon_verdict"] or state.get("chat_id") or self.finals_paused:
            return
        if int(state.get("attempts", 0)) >= MAX_FINAL_LOOKS:
            return
        prompt = gate.final_prompt(self.cfg, await asyncio.to_thread(gate.final_packet, self.store, report_id))
        cwd = self.cfg.work_dir / f"final-{report_id}"
        cwd.mkdir(parents=True, exist_ok=True)
        created = await self.ipc.create_chat(
            None, str(cwd), self.cfg.final_submit_gate_harness, self.cfg.final_submit_gate_model, None, prompt,
            kind="detached", title=f"[Hackbot] Neon's final look {report_id}",
            access="supervised",  # anything more than answering is asked, and nobody says yes
        )
        chat_id = str(created.get("chatId") or "")
        if not chat_id:
            raise RuntimeError("Daemon returned no chat for Neon")
        self._save_look(report_id, {"chat_id": chat_id, "attempts": int(state.get("attempts", 0)) + 1, "started_at": utc_now_iso()})
        with contextlib.suppress(Exception):
            await hq_sidebar(self.ipc, chat_id)

    async def collect_final_looks(self) -> None:
        for rep in self.store.list_reports():
            if rep["neon_verdict"]:
                continue
            rid = str(rep["report_id"])
            state = self._look_state(rid)
            chat = state.get("chat_id")
            if not chat:
                continue
            session = self.sessions.get(str(chat))
            asked = asking(session)
            end = turn_end(session)
            if not asked and end is None:  # a chat of its own: its first finished turn is the answer
                continue
            if asked:
                with contextlib.suppress(Exception):
                    await self.ipc.command(str(chat), {"kind": "interrupt"})
            frame = None if asked else await self.ipc.snapshot("WatchDocMessages", {"chatId": str(chat), "window": {"limit": 60}})
            decision = gate.parse_final_decision(assistant_text(frame), rid) if frame is not None else None
            errors = turn_errors(frame)
            self._save_look(rid, {**state, "chat_id": None, "ended_at": utc_now_iso()})
            shutil.rmtree(self.cfg.work_dir / f"final-{rid}", ignore_errors=True)
            if decision is not None:
                verdict = gate.record_final_look(self.store, rid, decision)
                if verdict != "SUBMIT_APPROVED":
                    self.notifier("Hackbot: Neon isn't sure about a report", {"report_id": rid, "verdict": verdict})
                continue
            if asked or errors:
                # A quota or provider error, or it wanted to do something: never switch models, never say yes for it.
                self.finals_paused = "Neon asked to do something, and nothing is allowed" if asked else errors[0]
                self.store.append_event("neon_error", {"report_id": rid, "error": self.finals_paused})
                self.notifier("Hackbot paused Neon's final looks", {"report_id": rid, "error": self.finals_paused})
            elif int(state.get("attempts", 0)) >= MAX_FINAL_LOOKS:
                self.store.set_final_look(rid, verdict="HOLD", note="Neon gave no verdict twice.", polished_title=None, polished_markdown=None)
                self.notifier("Hackbot: Neon gave no verdict on a report", {"report_id": rid})


async def hq_sidebar(ipc: Any, chat_id: str) -> None:
    from hackbot.ipc import assign_session_to_hackbot_hq, ensure_hackbot_hq_section

    await ensure_hackbot_hq_section(ipc)
    await assign_session_to_hackbot_hq(ipc, chat_id)
