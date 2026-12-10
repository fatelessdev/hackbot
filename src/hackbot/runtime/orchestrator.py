"""Hackbot v7's host loop (spec §1 `orchestrator.py`, §2.1): starts each target's scout and agents, drives
`pipeline.Pipeline` (which candidate goes to which agent), passes `hb ask` questions to the scout, nudges an agent that
ends its turn without a verdict, replaces a silent one, and files what agent 4 cleared once the Operator's ten
minutes pass.

It reads and writes only the hunt database, the work folders and Daemon's IPC, so it restarts safely at any point.
The pipeline is synchronous and store-driven; what it asks of sessions goes into an outbox that the loop sends after.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.models import is_anti_ai_eligible
from hackbot.core.notify import send_discord_webhook
from hackbot.core.paths import notes_path, safe_write_text, work_path
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_run_budget, parse_iso_ts, safe_json_dumps, safe_json_loads, utc_now_iso
from hackbot.runtime import gate, hq
from hackbot.runtime.pipeline import ROLE_NUMBER, Pipeline
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.registry import driver_for, load_surface_module

log = logging.getLogger("hackbot.orchestrator")

SOURCE_SURFACES = ("code", "web3")
WEB_SURFACES = ("web", "mobile")
AGENT_ROLES = ("prover", "checker", "tiebreaker")
# §3.7 #5: Frontier no-downgrade lock — never silently downgrade these to replacement_models.
FRONTIER_LOCKED_ROLES = frozenset({"web_deep", "verifier", "chainer", "final_gate", "tiebreaker"})
# Active verification/chaining/gating frontier roles get a clean grace checkpoint instead of immediate hard-kill on wall-clock budget hit.
BUDGET_GRACE_ROLES = FRONTIER_LOCKED_ROLES - {"web_deep"}
BUDGET_GRACE_SECONDS = 300.0
BUDGET_GRACE_PROMPT = (
    "[BUDGET GRACE CHECKPOINT] The hunt wall-clock budget has been reached. "
    "Do not start new exploration; finish and submit your current verdict, chain, or report cleanly now."
)
TRANSIENT_PROVIDER_ERRORS = (
    "429",
    "502",
    "503",
    "529",
    "rate limit",
    "rate_limit",
    "overloaded",
    "timeout",
    "timed out",
    "temporarily unavailable",
    "connection error",
    "connection reset",
    "econnreset",
    "econnrefused",
    "socket hang up",
    "network error",
    "bad gateway",
    "service unavailable",
    "internal server error",
)
TRANSIENT_BACKOFF_SECONDS = (30.0, 90.0)
SAFETY_REFUSAL_HINTS = ("safety", "policy", "refused", "cannot assist", "content_filter", "blocked by safety")
MAX_SEND_TRIES = 3
MAX_UNATTENDED_TOLD = 3
UNATTENDED_RETRY_SECONDS = 120
NUDGE_SILENT = (
    "You have gone quiet. If a command hangs, stop it, then take the next step on your candidate; "
    "finish it with `hb verdict`."
)
NUDGE_SILENT_WEB = (
    "You have gone quiet. If a command hangs, stop it, then continue your hunt and file any proved findings "
    "or finish your turn cleanly."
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
    """Errors in the LATEST assistant turn only (after the last user message) so already-recovered errors
    from earlier turns in the 60-message WatchDocMessages window never trigger phantom pauses."""
    entries = (frame or {}).get("reset") or []
    last_user_idx: int | None = None
    for idx, entry in enumerate(entries):
        if isinstance(entry, dict) and entry.get("role") == "user":
            last_user_idx = idx
    tail = entries[last_user_idx + 1 :] if last_user_idx is not None else entries
    out: list[str] = []
    for entry in tail:
        if isinstance(entry, dict) and entry.get("role") == "assistant":
            out += [str(p.get("message") or "") for p in entry.get("parts") or [] if isinstance(p, dict) and p.get("kind") == "error"]
    return list(dict.fromkeys(e for e in out if e))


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


def _ts_to_iso(value: float) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")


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


class WorkFolders:
    """`pipeline.Folders` over `workcopy.py` (spec §3.6)."""

    def __init__(self, store: HuntStore, cfg: HackbotConfig) -> None:
        self.store = store
        self.cfg = cfg

    def work_path(self, target_id: str, role: str) -> Path:
        return work_path(self.cfg, target_id, role)

    def refresh(self, target_id: str, role: str) -> Path:
        t = self.store.get_target(target_id)
        return driver_for(str(t["surface_type"])).refresh_workcopy(self.cfg, self.store, target_id, role)

    def remove(self, target_id: str) -> None:
        t = self.store.get_target(target_id)
        if t is not None:
            driver_for(str(t["surface_type"])).remove_workcopies(self.cfg, target_id)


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
        # §3.7 #2: Hydrate turn-sync state from SQLite `runs` so restarts never trigger false transitions.
        self.sent_after: dict[str, str | None] = {}
        self.turn_seen: dict[str, str] = {}
        self.nudged_silent: dict[str, tuple[float, Any]] = {}
        self.lead_woken: dict[str, float] = {}
        self.told_unattended: dict[str, tuple[int, float]] = {}
        self.own_interrupt: set[str] = set()
        self.queued: dict[str, tuple[str, str, float]] = {}
        self.unstuck: set[tuple[str, str]] = set()
        self.send_failures: dict[str, int] = {}
        self.retry_after: dict[str, float] = {}
        self._web_watchdog_state: dict[str, dict[str, Any]] = {}
        self._hydrate_sync_state()
        self._recovered = False
        self._web_proxies: dict[str, Any] = {}
        self._proxy_wrapup_deadlines: dict[str, float] = {}
        self.paused_why: dict[str, str] = dict(hq.read_heartbeat(self.cfg).get("paused") or {})  # kept over a restart
        self._retry = hq.read_settings(self.cfg)["retry"]
        self._pending_stop_targets: list[str] = []
        self._pending_abort_runs: list[str] = []
        self._budget_grace_sent: dict[str, float] = {}

    def _hydrate_sync_state(self) -> None:
        for run in self.store.list_runs(status="running"):
            rid = str(run["run_id"])
            if run["sent_after_ts"] is not None:
                self.sent_after[rid] = str(run["sent_after_ts"])
            if run["last_seen_turn_ts"] is not None:
                self.turn_seen[rid] = str(run["last_seen_turn_ts"])
            if run["chat_id"] and run["queued_row_id"] is not None and run["queued_at"]:
                self.queued[rid] = (str(run["chat_id"]), str(run["queued_row_id"]), _ts(str(run["queued_at"])))
            if run["retry_after_at"] is not None:
                self.retry_after[rid] = _ts(str(run["retry_after_at"]))
            if run["silent_nudge_at"] is not None:
                cand_id = int(run["silent_nudge_cand_id"]) if run["silent_nudge_cand_id"] is not None else None
                self.nudged_silent[rid] = (_ts(str(run["silent_nudge_at"])), cand_id)
            if run["unattended_count"] is not None or run["unattended_at"] is not None:
                self.told_unattended[rid] = (
                    int(run["unattended_count"] or 0),
                    _ts(str(run["unattended_at"])) if run["unattended_at"] else 0.0,
                )
            raw_wd = run["watchdog_state_json"] if "watchdog_state_json" in run.keys() else None
            if raw_wd:
                parsed_wd = safe_json_loads(str(raw_wd), {})
                if isinstance(parsed_wd, dict) and parsed_wd:
                    self._web_watchdog_state[rid] = parsed_wd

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
        if not self._recovered:
            self._recover_starts()
            self._recovered = True
        self._follow()
        paused = {str(t["target_id"]): self.paused_why.get(str(t["target_id"]), "") for t in self.store.list_targets(status="paused")}
        hq.write_heartbeat(self.cfg, paused=paused)
        # §3.7 #9: skip `list_sessions()` when paused with 0 active runs and no pending stop/abort requests.
        active_runs = self.store.list_runs(status="running")
        if not self.hunting and not active_runs and not self._pending_stop_targets and not self._pending_abort_runs:
            return
        self.sessions = {str(s.get("chatId")): s for s in await self.ipc.list_sessions()}
        if self._pending_stop_targets or self._pending_abort_runs:
            await self._drain_abort_requests()
            paused = {str(t["target_id"]): self.paused_why.get(str(t["target_id"]), "") for t in self.store.list_targets(status="paused")}
            hq.write_heartbeat(self.cfg, paused=paused)
        if self.hunting:
            await self.start_targets()
        await self._check_web_proxies()
        await self.sync_runs()
        for t in self.store.list_targets():
            if t["status"] in ("scouting", "verifying", "chaining"):
                if str(t["surface_type"]) in WEB_SURFACES:
                    web_pipe = load_surface_module("web", "pipeline")
                    web_pipe.dispatch_web_target(self, str(t["target_id"]))
                else:
                    await asyncio.to_thread(self.pipeline.dispatch, str(t["target_id"]))
        await self._cleanup_finished_web_proxies()
        await self.flush()
        self._follow()  # the person's latest word, read again right before anything is filed
        if self.hunting and self.auto_submit:
            await asyncio.to_thread(self.filer.file_due)
        await asyncio.to_thread(self.filer.reconcile_expired, auto_submit_enabled=bool(self.hunting and self.auto_submit))

    def _follow(self) -> None:
        """Hackbot HQ's settings, read each turn. Pausing starts nothing new; explicit stop/abort requests are queued."""
        if not self.follow_hq:
            return
        now = hq.read_settings(self.cfg)
        if now["retry"] != self._retry:
            self._retry = now["retry"]
            self.resume()
        for tid in now.get("stop_targets") or []:
            if tid not in self._pending_stop_targets:
                self._pending_stop_targets.append(tid)
        for rid in now.get("abort_runs") or []:
            if rid not in self._pending_abort_runs:
                self._pending_abort_runs.append(rid)
        self.hunting, self.max_parallel, self.auto_submit = not now["paused"], now["max_parallel"], now["auto_submit"]
        self.target_ids = list(now["hunting"])

    def _release_run_candidate(self, run: Any) -> None:
        rid = str(run["run_id"])
        if run["current_cand_id"] is None:
            return
        cand_id = int(run["current_cand_id"])
        cand = self.store.get_candidate(cand_id)
        if cand is not None and str(cand["status"]) not in ("closed", "reported", "held", "unproved"):
            self.store.set_candidate_status(cand_id, "queued")
        self.store.set_current_cand(rid, None)

    async def _abort_run(self, run_id: str, *, reason: str = "operator_abort") -> None:
        run = self.store.get_run(run_id)
        if run is None or str(run["status"]) != "running":
            return
        self.outbox = [item for item in self.outbox if item[1] != run_id]
        self.tokens.pop(run_id, None)
        self._release_run_candidate(run)
        self.store.update_run_status(run_id, "aborted", ended=True)
        if run["role"] == "scout_lead":
            for sub in self.store.list_runs(target_id=str(run["target_id"]), role="scout_sub", status="running"):
                self.store.update_run_status(str(sub["run_id"]), "aborted", ended=True)
        await self._end(run_id)
        self.store.append_event(
            "run_aborted",
            {"run_id": run_id, "target_id": str(run["target_id"]), "role": str(run["role"]), "reason": reason},
        )

    async def _stop_target(self, target_id: str) -> None:
        for run in self.store.list_runs(target_id=target_id, status="running"):
            await self._abort_run(str(run["run_id"]), reason="operator_stop")
        proxy = self._web_proxies.pop(target_id, None)
        if proxy is not None:
            with contextlib.suppress(Exception):
                await proxy.stop()
        self.target_ids = [tid for tid in self.target_ids if tid != target_id]
        if self.store.get_target(target_id) is not None:
            self._pause(target_id, "Stopped by operator")

    async def _drain_abort_requests(self) -> None:
        stops = list(dict.fromkeys(self._pending_stop_targets))
        aborts = list(dict.fromkeys(self._pending_abort_runs))
        self._pending_stop_targets.clear()
        self._pending_abort_runs.clear()
        for tid in stops:
            await self._stop_target(tid)
        for rid in aborts:
            await self._abort_run(rid, reason="operator_abort")
        if self.follow_hq and (stops or aborts):
            processed_stops = set(stops)
            processed_aborts = set(aborts)
            cur = hq.read_settings(self.cfg)
            rem_stops = [t for t in cur["stop_targets"] if t not in processed_stops]
            rem_aborts = [r for r in cur["abort_runs"] if r not in processed_aborts]
            if rem_stops != cur["stop_targets"] or rem_aborts != cur["abort_runs"]:
                hq.write_settings(self.cfg, stop_targets=rem_stops, abort_runs=rem_aborts)

    def _requeue_held_candidate(self, role: str, cand_id: Any) -> None:
        """Revert a candidate held by a crashed/rotated/proxy-failed run back to `queued`."""
        if cand_id is None:
            return
        cid = int(cand_id)
        if role == "prover":
            self.store.set_candidate_status(cid, "queued")
        elif role in ("verifier", "jury"):
            cand = self.store.get_candidate(cid)
            if cand is not None and str(cand["status"]) == "checking":
                self.store.set_candidate_status(cid, "queued")

    def _recover_starts(self) -> None:
        """A run is stored before its session starts, and its token lives only in memory until then: one that has
        no chat after a restart can never start, and would hold its role on the target forever. Also sweep any
        orphaned `proving` (all surfaces) or `checking` (web/mobile) candidates with no live run back to `queued`."""
        for run in self.store.list_runs(status="running"):
            if run["chat_id"] or run["role"] == "scout_sub" or str(run["run_id"]) in self.tokens:
                continue
            self.store.update_run_status(str(run["run_id"]), "errored", ended=True)
            self.store.set_current_cand(str(run["run_id"]), None)
            self._requeue_held_candidate(str(run["role"]), run["current_cand_id"])
            self._pause(str(run["target_id"]), f"{run['role']} was starting when Hackbot stopped")
        live_held = {
            int(r["current_cand_id"])
            for r in self.store.list_runs(status="running")
            if r["current_cand_id"] is not None
        }
        for t in self.store.list_targets():
            tid = str(t["target_id"])
            is_web = str(t["surface_type"]) in WEB_SURFACES
            for cand in self.store.list_candidates(tid):
                cid = int(cand["cand_id"])
                cstatus = str(cand["status"])
                if cid in live_held:
                    continue
                if cstatus == "proving" or (cstatus == "checking" and is_web):
                    self.store.set_candidate_status(cid, "queued")
                    self.store.append_event(
                        "candidate_requeued",
                        {"target_id": tid, "cand_id": cid, "from_status": cstatus, "reason": "orphaned_on_startup"},
                    )

    # ------------------------------------------------------------ starting
    async def start_targets(self) -> None:
        active = sum(1 for t in self.store.list_targets() if t["status"] in ("scouting", "verifying", "chaining"))
        for tid in self.target_ids:
            t = self.store.get_target(tid)
            if t is None or t["status"] != "queued":
                continue
            surface = str(t["surface_type"])
            if surface in WEB_SURFACES:
                if not getattr(self.cfg, "allow_local_fixture_scope", False):
                    prog = self.store.get_program(str(t["program_id"]))
                    anti_ai = str(prog["anti_ai_status"]).strip().lower() if prog is not None else "unknown"
                    if not is_anti_ai_eligible(anti_ai):
                        self.store.append_event(
                            "anti_ai_denied",
                            {
                                "target_id": tid,
                                "program_id": str(t["program_id"]),
                                "anti_ai_status": anti_ai,
                                "via": "orchestrator",
                            },
                        )
                        self._pause(
                            tid,
                            f"anti_ai_denied: program anti_ai_status={anti_ai!r}; "
                            f"run `hb hq verify-policy {tid} --status allowed|restricted`",
                        )
                        continue
                if active >= self.max_parallel:
                    return
                active += 1
                self.launcher.prepare(tid)
                if getattr(self.cfg, "web_proxy_enabled", False) and tid not in self._web_proxies:
                    await self._start_web_proxy(tid)
                self.store.set_target_status(tid, "scouting")
                load_surface_module("web", "pipeline").start_web_target(self, tid)
                self.store.append_event("target_started", {"target_id": tid, "surface_type": surface})
                await self.flush()
                continue
            if surface not in SOURCE_SURFACES:
                self._pause(tid, f"unsupported surface {surface!r}")
                continue
            if not t["source_path"] or not Path(str(t["source_path"])).is_dir():
                self._pause(tid, f"Its source folder isn't there: {t['source_path'] or '(none)'}")
                continue
            if active >= self.max_parallel:
                return
            prep = self.launcher.prepare(tid)
            if isinstance(prep, dict) and prep.get("skipped"):
                self.store.set_target_status(tid, "done")
                self.store.append_event(
                    "target_skipped_unchanged",
                    {
                        "target_id": tid,
                        "commit_shas": prep.get("commit_shas", {}),
                        "reason": prep.get("reason", "unchanged"),
                    },
                )
                continue
            active += 1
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

    def new_run(
        self,
        target_id: str,
        role: str,
        *,
        replacing: Any = None,
        model_override: tuple[str, str] | None = None,
        wave: int = 1,
    ) -> Any:
        harness, model = model_override if model_override is not None else self.model_for(target_id, role, replacing=replacing)
        run, token = self.launcher.new_run(target_id, role, harness, model, wave=wave)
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
        rid = str(run["run_id"])
        self.outbox.append(("send", rid, text))
        end = turn_end(self.sessions.get(str(run["chat_id"]))) if run["chat_id"] else None
        self.sent_after[rid] = end[0] if end else None

    def steer(self, run: Any, text: str) -> None:
        """Enqueue a non-blocking mid-turn steer command for a busy run."""
        rid = str(run["run_id"])
        self.outbox.append(("steer", rid, text))

    async def flush(self) -> None:
        """§3.7 #3: Non-blocking flush — defer failed outbox items to `retry_next_tick` so one flaky chat never stalls others."""
        retry_next_tick: list[tuple[str, str, str]] = []
        while self.outbox:
            item = self.outbox.pop(0)
            kind, key, text = item
            if kind == "send" and key in self.retry_after:
                now = parse_iso_ts(utc_now_iso()).timestamp()
                if now < self.retry_after[key]:
                    retry_next_tick.append(item)
                    continue
                self.retry_after.pop(key, None)
                self.store.update_run_sync(key, clear_retry_after=True)
            try:
                if kind == "start":
                    await self._start(key)
                elif kind == "send":
                    run = self.store.get_run(key)
                    if run is not None and run["chat_id"]:
                        res = await self.ipc.queue_message(str(run["chat_id"]), text)
                        row = str((res or {}).get("id") or "") if isinstance(res, dict) else ""
                        now_iso = utc_now_iso()
                        self.queued[key] = (str(run["chat_id"]), row, parse_iso_ts(now_iso).timestamp())
                        sent_after_val = self.sent_after.get(key)
                        self.store.update_run_sync(
                            key,
                            sent_after_ts=sent_after_val,
                            clear_sent_after=(sent_after_val is None),
                            queued_row_id=int(row) if row.isdigit() else 0,
                            queued_at=now_iso,
                        )
                        self.send_failures.pop(key, None)
                elif kind == "steer":
                    run = self.store.get_run(key)
                    if run is not None and run["chat_id"]:
                        await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": text})
                elif kind == "end":
                    await self._end(key)
            except Exception as exc:
                log.error("outbox_error kind=%s key=%s error=%s", kind, key, exc)
                self.store.append_event("outbox_error", {"kind": kind, "key": key, "error": str(exc)})
                if kind == "start":
                    run = self.store.get_run(key)
                    self.store.update_run_status(key, "errored", ended=True)
                    self._pause(str(run["target_id"]), f"{run['role']} couldn't start: {exc}")
                elif kind == "send":
                    tries = self.send_failures[key] = self.send_failures.get(key, 0) + 1
                    if tries < MAX_SEND_TRIES:
                        retry_next_tick.append(item)
                        continue
                    self.send_failures.pop(key, None)
                    self.sent_after.pop(key, None)
                    self.store.update_run_sync(key, clear_sent_after=True)
                    run = self.store.get_run(key)
                    if run is not None:
                        self._pause(str(run["target_id"]), f"{run['role']}'s message couldn't be sent {tries} times: {exc}")
        if retry_next_tick:
            self.outbox = [*retry_next_tick, *self.outbox]

    async def _start(self, run_id: str) -> None:
        run = self.store.get_run(run_id)
        token = self.tokens.pop(run_id)
        await self.launcher.launch(run, token)
        self.sent_after[run_id] = None
        self.store.append_event("run_started", {"run_id": run_id, "role": run["role"], "model": run["model_id"]})

    async def _end(self, run_id: str) -> None:
        self._budget_grace_sent.pop(run_id, None)
        run = self.store.get_run(run_id)
        if run is None:
            return
        self.launcher.forget_token(run)
        if run["chat_id"] and busy(self.sessions.get(str(run["chat_id"]))):
            self.own_interrupt.add(run_id)
            with contextlib.suppress(Exception):
                await self.ipc.command(str(run["chat_id"]), {"kind": "interrupt"})

    def resume(self) -> None:
        """HQ's "Try again": paused targets (`code`/`web3` and `web`/`mobile`) go on where they stopped.
        Source targets respawn missing roles; web/mobile targets restore status (`chaining` if a chainer ran,
        else `scouting`), nudge live candidate-holding runs, and let `_check_web_proxies()` restore `WebScopeProxy`
        before dispatch."""
        for t in self.store.list_targets(status="paused"):
            tid = str(t["target_id"])
            surface = str(t["surface_type"])
            if surface in WEB_SURFACES:
                self.paused_why.pop(tid, None)
                self._proxy_wrapup_deadlines.pop(tid, None)
                runs = self.store.list_runs(target_id=tid)
                next_status = "chaining" if any(str(r["role"]) == "chainer" for r in runs) else "scouting"
                self.store.set_target_status(tid, next_status)
                for run in self.store.list_runs(target_id=tid, status="running"):
                    rid = str(run["run_id"])
                    ws = self._web_watchdog_state.get(rid)
                    if isinstance(ws, dict) and ws.pop("gone_410_paused", None) is not None:
                        self.store.update_run_sync(rid, watchdog_state_json=json.dumps(ws, sort_keys=True, default=str))
                    if run["current_cand_id"] is not None:
                        n = run["current_cand_id"]
                        self.post(
                            run,
                            f"Hackbot is going on after a pause. Continue with candidate {n} and finish it with `hb verdict {n} ...`.",
                        )
                self.store.append_event("target_resumed", {"target_id": tid})
                continue
            if surface not in SOURCE_SURFACES:
                continue
            self.paused_why.pop(tid, None)
            self.store.set_target_status(tid, "verifying" if t["scout_ended_at"] else "scouting")
            roles = ("prover", "checker", "tiebreaker") if t["scout_ended_at"] else ("scout_lead", "prover", "checker", "tiebreaker")
            for role in roles:
                run = self.store.live_run(tid, role)
                if run is None:
                    if role != "tiebreaker":  # agent 4 starts when a candidate needs it
                        self.new_run(tid, role)
                elif run["role"] == "scout_lead":
                    self.post(run, "Hackbot is going on after a pause. Continue where you stopped.")
                elif run["current_cand_id"] is not None:
                    n = run["current_cand_id"]
                    self.post(run, f"Hackbot is going on after a pause. Continue with candidate {n} and finish it with `hb verdict {n} ...`.")
            self.store.append_event("target_resumed", {"target_id": tid})

    async def _start_web_proxy(self, tid: str) -> Any:
        proxy_mod = load_surface_module("web", "proxy")
        proxy = proxy_mod.WebScopeProxy(
            self.store,
            self.cfg,
            tid,
            port=0,
            allow_local_fixture_scope=bool(getattr(self.cfg, "allow_local_fixture_scope", False)),
        )
        await proxy.start()
        self._web_proxies[tid] = proxy
        return proxy

    async def _hard_fail_dead_proxy(self, tid: str, proxy_url: str, reason: str) -> None:
        """Hard-fail every active run and halt the target when its local scope proxy dies.
        Never allow silent direct-egress fallback."""
        log.error("web_proxy_dead target=%s proxy=%s reason=%s — hard-failing active runs", tid, proxy_url, reason)
        failed_runs: list[str] = []
        for run in self.store.list_runs(target_id=tid, status="running"):
            rid = str(run["run_id"])
            failed_runs.append(rid)
            self.store.update_run_status(rid, "errored", ended=True)
            self.store.set_current_cand(rid, None)
            self._requeue_held_candidate(str(run["role"]), run["current_cand_id"])
            await self._end(rid)
        proxy = self._web_proxies.pop(tid, None)
        if proxy is not None:
            with contextlib.suppress(Exception):
                await proxy.stop()
        proxy_mod = load_surface_module("web", "proxy")
        with contextlib.suppress(OSError, ValueError):
            proxy_mod.proxy_state_path(self.cfg, tid).unlink(missing_ok=True)
        self.store.append_event(
            "web_proxy_dead",
            {"target_id": tid, "proxy_url": proxy_url, "reason": reason, "failed_runs": failed_runs},
        )
        self._pause(tid, f"web_proxy_dead: scope proxy {proxy_url} died ({reason}); halted {len(failed_runs)} active run(s)")

    async def _check_web_proxies(self) -> None:
        """Verify every active web target has a live scope proxy when `web_proxy_enabled=True`.
        Mid-run proxy death hard-fails all active runs and halts the target (no direct-egress fallback).
        On clean restart/resume with zero active live-network runs, restores a fresh proxy before dispatch."""
        if not getattr(self.cfg, "web_proxy_enabled", False):
            return
        proxy_mod = load_surface_module("web", "proxy")
        for t in self.store.list_targets():
            tid = str(t["target_id"])
            if str(t["surface_type"]) not in WEB_SURFACES:
                continue
            if t["status"] not in ("scouting", "verifying", "chaining"):
                continue
            proxy = self._web_proxies.get(tid)
            if proxy is not None:
                if not proxy.is_alive():
                    await self._hard_fail_dead_proxy(tid, proxy.url, "server not serving")
                    continue
                ok, reason = await proxy_mod.probe_proxy_url(proxy.url)
                if not ok:
                    await self._hard_fail_dead_proxy(tid, proxy.url, reason)
                continue
            # Target is active (`scouting`/`verifying`/`chaining`) after an orchestrator restart/resume
            # with no in-memory proxy yet: if live-network runs are still running against a dead proxy,
            # hard-fail them; otherwise start a fresh proxy so new sprints bind a live listener.
            live_net_runs = [
                r
                for r in self.store.list_runs(target_id=tid, status="running")
                if str(r["role"]) in ("cartographer", "web_broad", "web_deep", "verifier", "chainer")
            ]
            pjson = proxy_mod.proxy_state_path(self.cfg, tid)
            stale_url = "(missing)"
            if pjson.is_file() and not pjson.is_symlink():
                try:
                    import json as _json

                    pdata = _json.loads(pjson.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(pdata, dict) and pdata.get("proxy_url"):
                        stale_url = str(pdata["proxy_url"])
                except Exception:
                    stale_url = "(corrupt proxy state)"
            if live_net_runs:
                ok, reason = (await proxy_mod.probe_proxy_url(stale_url)) if stale_url.startswith("http") else (False, "missing proxy state")
                if not ok:
                    await self._hard_fail_dead_proxy(tid, stale_url, f"proxy dead while {len(live_net_runs)} live run(s) active: {reason}")
                continue
            try:
                await self._start_web_proxy(tid)
                log.info("web_proxy_restored target=%s url=%s", tid, self._web_proxies[tid].url)
            except Exception as exc:
                await self._hard_fail_dead_proxy(tid, stale_url, f"failed to start scope proxy: {exc}")

    async def _cleanup_finished_web_proxies(self) -> None:
        now = parse_iso_ts(utc_now_iso()).timestamp()
        wrapup_s = float(getattr(self.cfg, "paused_proxy_wrapup_seconds", 300.0))
        for tid in list(self._web_proxies):
            t = self.store.get_target(tid)
            if t is None or t["status"] == "done":
                self._proxy_wrapup_deadlines.pop(tid, None)
                proxy = self._web_proxies.pop(tid, None)
                if proxy is not None:
                    with contextlib.suppress(Exception):
                        await proxy.stop()
                continue
            if t["status"] == "paused":
                live_runs = self.store.list_runs(target_id=tid, status="running")
                if live_runs:
                    deadline = self._proxy_wrapup_deadlines.setdefault(tid, now + wrapup_s)
                    if now < deadline:
                        continue
                self._proxy_wrapup_deadlines.pop(tid, None)
                proxy = self._web_proxies.pop(tid, None)
                if proxy is not None:
                    with contextlib.suppress(Exception):
                        await proxy.stop()
            else:
                self._proxy_wrapup_deadlines.pop(tid, None)

    def _pause(self, target_id: str, why: str) -> None:
        """Never switch models quietly after a failure (a quota, a provider error): stop the target and say so."""
        log.error("target_paused target=%s why=%s", target_id, why)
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
            rid = str(run["run_id"])
            sess_id = await self._ensure_run_session_id(run)
            sampled_tokens = self._droid_session_context_tokens(run, session_id=sess_id or None)
            prev_tokens = int(run["context_tokens"] or 0) if "context_tokens" in run.keys() else 0
            if sampled_tokens > 0 and sampled_tokens != prev_tokens:
                self.store.update_run_sync(rid, context_tokens=sampled_tokens)
                run = self.store.get_run(rid)
            effective_tokens = sampled_tokens if sampled_tokens > 0 else prev_tokens
            lockout_s = 0.0
            if run["started_at"]:
                try:
                    lockout_s = self.store.sum_target_lockout_seconds(
                        str(run["target_id"]),
                        since_epoch=_ts(str(run["started_at"])),
                        until_epoch=now,
                    )
                except ValueError:
                    lockout_s = 0.0
            budget = compute_run_budget(
                self.cfg,
                run["started_at"],
                now=datetime.fromtimestamp(now, tz=timezone.utc),
                excluded_seconds=lockout_s,
            )
            max_tokens = int(getattr(self.cfg, "max_tokens_per_run", 0) or 0)
            wall_exceeded = budget is not None and budget["remaining_m"] <= 0.0
            token_exceeded = max_tokens > 0 and effective_tokens >= max_tokens
            budget_reason: str | None = None
            if token_exceeded:
                budget_reason = f"{run['role']} exceeded token budget ({effective_tokens} / {max_tokens} tokens)"
            elif wall_exceeded:
                role = str(run["role"])
                if role in BUDGET_GRACE_ROLES:
                    grace_sent_at = self._budget_grace_sent.get(rid)
                    if grace_sent_at is None:
                        self._budget_grace_sent[rid] = now
                        with contextlib.suppress(Exception):
                            await self.ipc.command(
                                str(run["chat_id"]),
                                {"kind": "steer", "prompt": BUDGET_GRACE_PROMPT},
                            )
                        self.store.append_event(
                            "budget_grace_checkpoint",
                            {
                                "run_id": rid,
                                "target_id": str(run["target_id"]),
                                "role": role,
                                "grace_s": BUDGET_GRACE_SECONDS,
                                "budget": budget,
                            },
                        )
                    elif (now - grace_sent_at) >= BUDGET_GRACE_SECONDS:
                        budget_reason = (
                            f"{role} exceeded hunt time budget + grace window "
                            f"({budget['elapsed_m']}m / {budget['budget_m']}m)"
                        )
                else:
                    budget_reason = f"{role} exceeded hunt time budget ({budget['elapsed_m']}m / {budget['budget_m']}m)"
            if budget_reason is not None:
                self.outbox = [item for item in self.outbox if item[1] != rid]
                self.tokens.pop(rid, None)
                self._release_run_candidate(run)
                self.store.update_run_status(rid, "budget_exceeded", ended=True)
                if run["role"] == "scout_lead":
                    for sub in self.store.list_runs(target_id=str(run["target_id"]), role="scout_sub", status="running"):
                        self.store.update_run_status(str(sub["run_id"]), "budget_exceeded", ended=True)
                await self._end(rid)
                self.store.append_event(
                    "budget_exceeded",
                    {
                        "run_id": rid,
                        "target_id": str(run["target_id"]),
                        "role": str(run["role"]),
                        "reason": budget_reason,
                        "context_tokens": effective_tokens,
                        "budget": budget,
                    },
                )
                self._pause(str(run["target_id"]), budget_reason)
                continue
            session = self.sessions.get(str(run["chat_id"])) or self._session_missing(run, now)
            if session is None:
                continue
            if session.get("updatedAt") and _ts(str(session["updatedAt"])) > _ts(str(run["last_progress_at"])):
                self.store.touch_run(rid)
                run = self.store.get_run(rid)
            if asking(session):
                await self._tell_unattended(run, now)
                continue
            if await self._unstick_queue(run, session, now):
                continue
            if run["role"] == "scout_lead":
                await self._watch_lead(run, t, session, now)
            else:
                await self._watch_agent(run, session, now)

    async def _tell_unattended(self, run: Any, now: float) -> None:
        """It asked for input or permission, which nobody gives. `interrupt` freezes Daemon's queue for the chat
        (`interrupt_and_pause_queue`) and a queued message never thaws it; a steer does, and starts the next turn."""
        rid, tid = str(run["run_id"]), str(run["target_id"])
        told, last = self.told_unattended.get(rid, (0, 0.0))
        if now - last < UNATTENDED_RETRY_SECONDS:
            return  # Daemon's list may not show the steered turn yet
        told += 1
        self.told_unattended[rid] = (told, now)
        self.store.update_run_sync(rid, unattended_count=told, unattended_at=_ts_to_iso(now))
        if told > MAX_UNATTENDED_TOLD:
            if run["role"] == "scout_lead":
                self._pause(tid, f"the scout kept asking for input ({told - 1} times)")
            else:
                await self.replace(run, "it kept asking for input")
            return
        with contextlib.suppress(Exception):
            await self.ipc.command(str(run["chat_id"]), {"kind": "interrupt"})
        self.own_interrupt.add(rid)
        try:
            await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": NUDGE_UNATTENDED})
        except Exception as exc:
            self._pause(tid, f"{run['role']} asked for input and couldn't be told to go on: {exc}")

    async def _unstick_queue(self, run: Any, session: dict[str, Any], now: float) -> bool:
        """An idle session that hasn't taken the message Hackbot queued for it: Daemon's queue for the chat is frozen
        (after a Stop, or a restart that recovered the queue). Push the row out once; if that doesn't help either,
        an agent is replaced and the person is told about the scout."""
        rid = str(run["run_id"])
        if rid not in self.queued:
            return False
        end = turn_end(session)
        if end is not None and self.answered(rid, end):
            return False
        if end is None and busy(session):
            return False
        chat, row, at = self.queued[rid]
        if now - at < self.cfg.stall_timeout_seconds:
            return False
        if (rid, row) not in self.unstuck:
            self.unstuck.add((rid, row))
            self.queued[rid] = (chat, row, now)
            sent: Any = None
            with contextlib.suppress(Exception):
                sent = (await self.ipc.request("SteerQueuedMessageNow", {"chatId": chat, "id": row})).get("sent")
            self.store.append_event("queue_unstuck", {"run_id": rid, "row": row, "sent": sent})
            return True
        if run["role"] == "scout_lead":
            self.queued.pop(rid)
            self.notifier("Hackbot's scout isn't taking its messages", {"target_id": run["target_id"], "chat_id": chat})
        else:
            await self.replace(run, "its messages stopped reaching it")
        return True

    def _session_missing(self, run: Any, now: float) -> dict[str, Any] | None:
        """Daemon lists only sessions that ran since it started, so after a Daemon restart an idle chat is missing.
        Quiet a while, it counts as idle with its turn ended at its last progress: held work gets nudged, and a
        chat that is really gone fails to take messages, which pauses the target."""
        if now - _ts(str(run["last_progress_at"])) < self.cfg.stall_timeout_seconds:
            return None
        session = {"status": "idle", "lastTurnOutcome": {"finishedAt": str(run["last_progress_at"]), "status": "completed"}}
        self.sessions[str(run["chat_id"])] = session
        return session

    def _own_interrupt(self, rid: str, end: tuple[str, str]) -> bool:
        """The turn Hackbot itself stopped (see `_tell_unattended`) didn't fail."""
        if end[1] == "interrupted" and rid in self.own_interrupt:
            self.own_interrupt.discard(rid)
            self.turn_seen[rid] = end[0]
            return True
        return False

    async def _turn_failed(self, run: Any, end: tuple[str, str], who: str) -> tuple[str | None, str]:
        """Return `(reason_or_none, classification)` where classification is `ok | transient | safety_refusal | fatal` (§3.7 #8)."""
        frame = await self.ipc.snapshot("WatchDocMessages", {"chatId": str(run["chat_id"]), "window": {"limit": 60}})
        errors = turn_errors(frame)
        if errors:
            msg = errors[0]
            low = msg.lower()
            if any(tok in low for tok in TRANSIENT_PROVIDER_ERRORS):
                return f"{who}'s turn hit transient provider error: {msg}", "transient"
            if any(tok in low for tok in SAFETY_REFUSAL_HINTS):
                return f"{who} refused turn (safety_refusal): {msg}", "safety_refusal"
            return f"{who}'s turn failed: {msg}", "fatal"
        # Detect 0-tool-call safety-filter refusal on assistant text
        entries = (frame or {}).get("reset") or []
        last_assistant = next((e for e in reversed(entries) if e.get("role") == "assistant"), None)
        if last_assistant is not None:
            parts = last_assistant.get("parts") or []
            has_tool = any(p.get("kind") in ("tool", "tool_use", "toolCall") for p in parts)
            txt = " ".join(str(p.get("text") or "") for p in parts if p.get("kind") == "text").lower()
            if not has_tool and any(h in txt for h in ("i cannot assist", "i can't assist", "cannot help with hacking", "safety policy", "against my guidelines")):
                return f"{who} issued a 0-tool-call safety_refusal", "safety_refusal"
        if end[1] == "interrupted":
            return f"{who}'s turn was interrupted outside Hackbot", "fatal"
        return (None, "ok") if end[1] in ("completed", "") else (f"{who}'s turn failed: it ended {end[1]}", "fatal")

    async def _handle_turn_failure(self, run: Any, why: str, kind: str, now: float) -> None:
        rid, tid = str(run["run_id"]), str(run["target_id"])
        if kind == "safety_refusal":
            self.store.update_run_status(rid, "safety_refusal", ended=True)
            self.store.append_event("safety_refusal", {"run_id": rid, "target_id": tid, "role": run["role"], "why": why})
            self._pause(tid, f"safety_refusal: {why}")
            return
        if kind == "transient":
            retries = int(run["retry_count"] or 0)
            if retries < len(TRANSIENT_BACKOFF_SECONDS):
                delay = TRANSIENT_BACKOFF_SECONDS[retries]
                retry_at = now + delay
                self.retry_after[rid] = retry_at
                self.store.update_run_sync(rid, retry_count=retries + 1, retry_after_at=_ts_to_iso(retry_at))
                self.store.append_event("transient_retry", {"run_id": rid, "retry": retries + 1, "delay_s": delay, "why": why})
                self.post(run, "Your last turn hit a transient provider error. Retry your last step and continue.")
                return
        self._pause(tid, why)

    async def _watch_lead(self, run: Any, t: Any, session: dict[str, Any] | None, now: float) -> None:
        rid, tid = str(run["run_id"]), str(run["target_id"])
        end = turn_end(session)
        if end is None:
            if busy(session) and now - _ts(str(run["last_progress_at"])) > self.cfg.stall_timeout_seconds * 4 and not self._children_working(run, now):
                if rid not in self.nudged_silent:
                    self.nudged_silent[rid] = (now, None)
                    self.store.update_run_sync(rid, silent_nudge_at=_ts_to_iso(now), silent_nudge_cand_id=None)
                    with contextlib.suppress(Exception):
                        await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": WAKE_LEAD})
                elif now - self.nudged_silent[rid][0] > self.cfg.stall_timeout_seconds * 4:
                    self.nudged_silent[rid] = (now, None)
                    self.store.update_run_sync(rid, silent_nudge_at=_ts_to_iso(now), silent_nudge_cand_id=None)
                    self.notifier("Hackbot's scout has gone quiet", {"target_id": tid, "chat_id": run["chat_id"]})
            return
        if self.turn_seen.get(rid) != end[0] and not self._own_interrupt(rid, end):
            self.turn_seen[rid] = end[0]
            self.store.update_run_sync(rid, last_seen_turn_ts=end[0])
            why, kind = await self._turn_failed(run, end, "the scout")
            if why:
                await self._handle_turn_failure(run, why, kind, now)
                return
            if int(run["retry_count"] or 0) > 0 or rid in self.retry_after:
                self.retry_after.pop(rid, None)
                self.store.update_run_sync(rid, retry_count=0, clear_retry_after=True)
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
        coverage = load_surface_module("code", "coverage")
        family = coverage.child_transcripts(self.cfg.droid_sessions_dir, str(run["session_id"]), modified_after=_ts(str(run["started_at"])))
        return any(
            p.stem != str(run["session_id"]) and p.exists() and now - p.stat().st_mtime < self.cfg.subagent_quiet_seconds
            for p in family
        )

    def _droid_session_slug_dir(self, run: Any) -> Path | None:
        """Return `~/.factory/sessions/<cwd-slug>` for *run*'s notes directory when it exists on disk."""
        try:
            npath = notes_path(self.cfg, str(run["target_id"]), str(run["role"]), run_id=str(run["run_id"]))
            slug = str(npath).replace("/", "-")
            cand = self.cfg.droid_sessions_dir / slug
            return cand if cand.is_dir() else None
        except Exception:
            return None

    async def _ensure_run_session_id(self, run: Any) -> str:
        """Resolve and persist Droid's `session_id` for *run* when `create_chat` did not return one synchronously.

        Zeron's `Mutate(op="createChat")` + `QueueCommand` returns only `chatId`; Droid mints the
        underlying session UUID asynchronously (`harnessSessionId` in Zeron `WatchChats`, and
        `<session_id>.settings.json` with matching `sha256(hbCapToken) == runs.cap_token_hash`).
        """
        existing = str(run["session_id"] or "").strip()
        if existing:
            return existing
        rid = str(run["run_id"])
        cap_hash = str(run["cap_token_hash"] or "").strip()
        resolved = ""

        # 1. Fast 0-RPC local match via unique per-run `hbCapToken` inside Droid's `.settings.json`.
        if cap_hash and self.cfg.droid_sessions_dir.is_dir():
            slug_dir = self._droid_session_slug_dir(run)
            search_files = list(slug_dir.glob("*.settings.json")) if slug_dir is not None else list(self.cfg.droid_sessions_dir.rglob("*.settings.json"))
            for sf in search_files:
                try:
                    data = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    continue
                tok = str(data.get("hbCapToken") or "") if isinstance(data, dict) else ""
                if tok and hashlib.sha256(tok.encode("utf-8")).hexdigest() == cap_hash:
                    resolved = sf.stem.removesuffix(".settings")
                    break

        # 2. Live Zeron `WatchChats` lookup (`chat["harnessSessionId"]`) for non-airgap or early-turn runs.
        if not resolved and run["chat_id"]:
            chat_id = str(run["chat_id"])
            with contextlib.suppress(Exception):
                chats = await self.ipc.list_chats()
                for c in chats or ():
                    if isinstance(c, dict) and (c.get("id") == chat_id or c.get("chatId") == chat_id):
                        cand = str(c.get("harnessSessionId") or c.get("sessionId") or "").strip()
                        if cand:
                            resolved = cand
                        break

        if resolved:
            self.store.set_run_session(rid, session_id=resolved)
        return resolved

    def _droid_session_context_tokens(self, run: Any, *, session_id: str | None = None) -> int:
        """Read latest context fill (`inputTokens + cacheReadTokens`) from Droid's session `.settings.json`."""
        sess_id = str(session_id or run["session_id"] or "").strip()
        if not sess_id:
            return 0
        try:
            slug_dir = self._droid_session_slug_dir(run)
            direct = (slug_dir / f"{sess_id}.settings.json") if slug_dir is not None else None
            candidates = (
                [direct]
                if (direct is not None and direct.is_file())
                else list(self.cfg.droid_sessions_dir.rglob(f"{sess_id}.settings.json"))
            )
            for sf in candidates:
                data = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
                last = data.get("lastCallTokenUsage") or {}
                if isinstance(last, dict):
                    return int(last.get("inputTokens") or 0) + int(last.get("cacheReadTokens") or 0)
        except Exception:
            pass
        return 0

    async def _maybe_steer_web_hunter(self, run: Any, now: float) -> None:
        """Behavioral mid-turn steer & multi-path 410 dead-target breaker for busy live web hunters."""
        rid = str(run["run_id"])
        tid = str(run["target_id"])
        role = str(run["role"])
        chat_id = str(run["chat_id"] or "")
        if not chat_id:
            return
        try:
            watchdog = load_surface_module("web", "watchdog")
            state = self._web_watchdog_state.setdefault(rid, {})
            before_json = safe_json_dumps(state)

            # Always resolve & persist Droid's async session_id (`harnessSessionId` / `.settings.json`) for live telemetry.
            await self._ensure_run_session_id(run)

            # General dead-target breaker: >=5 consecutive HTTP 410 Gone across >=2 distinct paths in last 3m.
            gone = watchdog.is_target_gone_410(self.store, tid, now=now)
            if gone is not None and not state.get("gone_410_paused"):
                state["gone_410_paused"] = True
                self.store.set_run_watchdog_state(rid, state)
                paths_str = ", ".join(gone["distinct_paths"][:4])
                self._pause(tid, f"target_gone_410: {gone['consecutive_410']} consecutive HTTP 410 Gone across {paths_str}")
                self.store.append_event("target_gone_410", {"run_id": rid, "target_id": tid, "role": role, **gone})
                log.warning("target_gone_410 target=%s run=%s paths=%s", tid, rid, gone["distinct_paths"])
                stop_prompt = (
                    f"[Target Unavailable — 410 Gone] {gone['consecutive_410']} consecutive requests across "
                    f"multiple paths ({paths_str}) returned HTTP 410 Gone. "
                    "Target has been paused so you do not waste turns against an unavailable host. "
                    "File any already-proved findings now and wrap up."
                )
                await self.ipc.command(chat_id, {"kind": "steer", "prompt": stop_prompt})
                return

            decision = watchdog.evaluate_web_hunter_steer(self.store, self.cfg, run, now=now, state=state)
            if decision is not None:
                trigger, prompt = decision
                self.store.set_run_watchdog_state(rid, state)
                await self.ipc.command(chat_id, {"kind": "steer", "prompt": prompt})
                self.store.update_run_sync(rid, nudge_count=int(run["nudge_count"] or 0) + 1)
                self.store.append_event(
                    "hunter_steered",
                    {"run_id": rid, "target_id": tid, "role": role, "trigger": trigger},
                )
                log.info("hunter_steered target=%s run=%s role=%s trigger=%s", tid, rid, role, trigger)
                return

            handoff_note = watchdog.should_escalate_unrecovered_fixation(self.store, run, now=now, state=state)
            if safe_json_dumps(state) != before_json:
                self.store.set_run_watchdog_state(rid, state)
            if handoff_note is not None:
                state["escalated"] = True
                self.store.set_run_watchdog_state(rid, state)
                t_row = self.store.get_target(tid)
                if t_row is not None and t_row["shared_folder"]:
                    with contextlib.suppress(OSError):
                        sf = Path(str(t_row["shared_folder"]))
                        sf.mkdir(parents=True, exist_ok=True)
                        safe_write_text(sf, "watchdog-handoff.md", handoff_note + "\n")
                self.store.append_event(
                    "watchdog_escalated",
                    {
                        "run_id": rid,
                        "target_id": tid,
                        "role": role,
                        "steer_count": int(state.get("steer_count") or 0),
                        "consecutive_unrecovered_steers": int(state.get("consecutive_unrecovered_steers") or 0),
                    },
                )
                log.warning("watchdog_escalated target=%s run=%s role=%s — rotating session", tid, rid, role)
                await self.replace(
                    run,
                    f"exhausted {int(state.get('consecutive_unrecovered_steers') or 0)} unrecovered fixation steers; ruled-out handoff written to watchdog-handoff.md",
                )
                return
        except Exception as exc:
            log.warning("hunter_steer_failed run=%s error=%s", rid, exc)

    async def _watch_agent(self, run: Any, session: dict[str, Any] | None, now: float) -> None:
        rid = str(run["run_id"])
        role = str(run["role"])
        if run["current_cand_id"] is None:
            # Non-candidate web roles (`cartographer`, `web_broad`, `web_deep`, `chainer`, and Var 07 micro-sprints)
            # finish their turn without holding a candidate: inspect errors and invoke `on_web_run_turn_end`.
            if role not in ("cartographer", "web_broad", "web_deep", "chainer"):
                return  # waiting for the queue is idle, not stuck
            end = turn_end(session)
            pending_outbox = any(item[1] == rid for item in self.outbox)
            if end is None:
                if busy(session):
                    await self._maybe_steer_web_hunter(run, now)
                    t_now = self.store.get_target(str(run["target_id"]))
                    if t_now is None or str(t_now["status"]) in ("paused", "done"):
                        return
                    if now - _ts(str(run["last_progress_at"])) >= self.cfg.stall_timeout_seconds:
                        nudged = self.nudged_silent.get(rid)
                        if nudged is None or nudged[1] is not None:
                            self.nudged_silent[rid] = (now, None)
                            self.store.update_run_sync(rid, silent_nudge_at=_ts_to_iso(now), silent_nudge_cand_id=None)
                            with contextlib.suppress(Exception):
                                await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": NUDGE_SILENT_WEB})
                        elif now - nudged[0] >= self.cfg.stall_timeout_seconds:
                            await self.replace(run, "it stayed silent after a nudge")
                    return
                if (
                    asking(session)
                    or rid in self.retry_after
                    or pending_outbox
                    or now - _ts(str(run["last_progress_at"])) < self.cfg.stall_timeout_seconds
                ):
                    return
                # Session went idle/reaped (`lastTurnOutcome=null`): inspect transcript once before replacing/closing.
                frame = await self.ipc.snapshot("WatchDocMessages", {"chatId": str(run["chat_id"]), "window": {"limit": 60}})
                errors = turn_errors(frame)
                if errors:
                    synthetic_end = (str(run["last_progress_at"]), "failed")
                    why, kind = await self._turn_failed(run, synthetic_end, role)
                    if why:
                        await self._handle_turn_failure(run, why, kind, now)
                        return
                txt = assistant_text(frame).strip()
                if txt:
                    load_surface_module("web", "pipeline").on_web_run_turn_end(self, run, txt)
                    return
                await self.replace(run, "its session went idle without finishing")
                return
            if not self.answered(rid, end) or self.turn_seen.get(rid) == end[0]:
                return
            if self._own_interrupt(rid, end):
                return
            self.turn_seen[rid] = end[0]
            self.store.update_run_sync(rid, last_seen_turn_ts=end[0])
            why, kind = await self._turn_failed(run, end, role)
            if why:
                await self._handle_turn_failure(run, why, kind, now)
                return
            if int(run["retry_count"] or 0) > 0 or rid in self.retry_after:
                self.retry_after.pop(rid, None)
                self.store.update_run_sync(rid, retry_count=0, clear_retry_after=True)
            frame = await self.ipc.snapshot("WatchDocMessages", {"chatId": str(run["chat_id"]), "window": {"limit": 60}})
            load_surface_module("web", "pipeline").on_web_run_turn_end(self, run, assistant_text(frame))
            return
        end = turn_end(session)
        if end is not None and self.answered(rid, end) and self.turn_seen.get(rid) != end[0]:
            if self._own_interrupt(rid, end):
                return
            self.turn_seen[rid] = end[0]
            self.store.update_run_sync(rid, last_seen_turn_ts=end[0])
            label = f"agent {ROLE_NUMBER[str(run['role'])]}" if str(run["role"]) in ROLE_NUMBER else str(run["role"])
            why, kind = await self._turn_failed(run, end, label)
            if why:
                await self._handle_turn_failure(run, why, kind, now)
                return
            if int(run["retry_count"] or 0) > 0 or rid in self.retry_after:
                self.retry_after.pop(rid, None)
                self.store.update_run_sync(rid, retry_count=0, clear_retry_after=True)
            if self.pipeline.was_nudged(run):
                await self.replace(run, "it ended its turn twice without a verdict")
            elif self.pipeline.turn_ended(run):
                self.store.update_run_sync(rid, nudge_count=int(run["nudge_count"] or 0) + 1)
            else:
                await self.replace(run, "it ended its turn without a verdict")
            return
        pending_outbox = any(item[1] == rid for item in self.outbox)
        if not busy(session):
            if (
                asking(session)
                or rid in self.retry_after
                or pending_outbox
                or now - _ts(str(run["last_progress_at"])) < self.cfg.stall_timeout_seconds
            ):
                return
            # Session went idle / reaped (`session_inactivity`) still holding a candidate with no active turn: nudge once, then replace.
            if self.pipeline.was_nudged(run):
                await self.replace(run, "its session went idle without a verdict")
            elif self.pipeline.turn_ended(run):
                self.store.update_run_sync(rid, nudge_count=int(run["nudge_count"] or 0) + 1)
                self.store.touch_run(rid)
            else:
                await self.replace(run, "its session went idle without a verdict")
            return
        if now - _ts(str(run["last_progress_at"])) < self.cfg.stall_timeout_seconds:
            return
        nudged = self.nudged_silent.get(rid)
        if nudged is None or nudged[1] != run["current_cand_id"]:  # each candidate gets its own nudge
            cand_id = int(run["current_cand_id"])
            self.nudged_silent[rid] = (now, cand_id)
            self.store.update_run_sync(rid, silent_nudge_at=_ts_to_iso(now), silent_nudge_cand_id=cand_id)
            with contextlib.suppress(Exception):
                await self.ipc.command(str(run["chat_id"]), {"kind": "steer", "prompt": NUDGE_SILENT})
        elif now - nudged[0] > self.cfg.stall_timeout_seconds:
            await self.replace(run, "it stayed silent after a nudge")

    async def replace(self, run: Any, why: str) -> None:
        """Ends a stuck agent and starts the same role on a model no other role on the target uses (spec §1);
        its candidate goes back to the front of the role's queue. A stuck agent 4 is not replaced: its verdict is
        final and it decides what is filed, so the target pauses and "Try again" starts agent 4 afresh on its own
        model."""
        rid, tid, role = str(run["run_id"]), str(run["target_id"]), str(run["role"])
        cand = run["current_cand_id"]
        self.store.update_run_status(rid, "rotated", ended=True)
        self.store.set_current_cand(rid, None)
        self._requeue_held_candidate(role, cand)
        await self._end(rid)
        if role in FRONTIER_LOCKED_ROLES:
            # §3.7 #5: Frontier no-downgrade lock — restart AT MOST ONCE on own model, then pause with alert!
            if role == "final_gate" and cand is not None:
                can_restart = self.store.count_frontier_restarts(tid, role, cand_id=int(cand)) < 1
            else:
                restarts = len([r for r in self.store.list_runs(target_id=tid, role=role) if r["status"] == "rotated"])
                can_restart = restarts <= 1 and role != "tiebreaker"
            if can_restart:
                new = self.new_run(
                    tid,
                    role,
                    replacing=None,
                    model_override=(str(run["harness"]), str(run["model_id"])),
                    wave=int(run["wave"] or 1),
                )
                if role == "final_gate" and cand is not None:
                    cand_row = self.store.get_candidate(int(cand))
                    t_row = self.store.get_target(tid)
                    if cand_row is not None and t_row is not None and str(t_row["surface_type"]) in WEB_SURFACES:
                        self.store.set_current_cand(str(new["run_id"]), int(cand_row["cand_id"]))
                ev_payload: dict[str, Any] = {
                    "target_id": tid,
                    "run_id": rid,
                    "by": new["run_id"],
                    "role": role,
                    "model": new["model_id"],
                    "why": why,
                }
                if cand is not None:
                    ev_payload["cand_id"] = int(cand)
                self.store.append_event("frontier_restarted", ev_payload)
                await self.flush()
                return
            self.store.append_event("run_ended_stuck", {"run_id": rid, "role": role, "why": why})
            label = f"agent {ROLE_NUMBER[role]}" if role in ROLE_NUMBER else role
            self._pause(tid, f"{label} {why}; Frontier role is never downgraded to replacement models. Try again to restart afresh")
            return
        try:
            new = self.new_run(tid, role, replacing=run)
        except RuntimeError as exc:
            label = f"agent {ROLE_NUMBER[role]}" if role in ROLE_NUMBER else role
            self._pause(tid, f"{label} {why}, and {exc}")
            return
        self.store.append_event("run_replaced", {"run_id": rid, "by": new["run_id"], "model": new["model_id"], "why": why})
        self.notifier("Hackbot replaced an agent", {"target_id": tid, "role": role, "why": why, "model": new["model_id"]})
        await self.flush()
