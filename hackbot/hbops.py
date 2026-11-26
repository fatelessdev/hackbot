"""The gateway's v7 operations (`hackbot-implementation-spec.md` §3.2–3.8): candidates, verdicts, scope, asking the
scout, build admission, and agent 3's sandbox. Mixed into `GatewayHandler`, which owns the store and config."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot import buildrunner, pipeline
from hackbot.cache import role_sandbox
from hackbot.cache import work_path as _work_path
from hackbot.models import severity_floor
from hackbot.util import new_ulid, safe_json_loads, utc_now_iso

if TYPE_CHECKING:
    from hackbot.config import HackbotConfig
    from hackbot.store import HuntStore

AGENT_ROLES = ("prover", "checker", "tiebreaker")
_COMMON = frozenset({"status", "scope", "fact", "static", "obs"})
ROLE_OPS: dict[str, frozenset[str]] = {
    "scout_lead": _COMMON | {"candidate", "answer", "recon", "fetch", "replay", "sweep", "browse", "obj"},
    "scout_sub": _COMMON | {"candidate", "recon", "fetch", "replay", "sweep", "browse", "obj"},
    "prover": _COMMON | {"candidate", "verdict", "build_acquire", "build_release", "fetch", "replay", "browse"},
    "checker": _COMMON | {"candidate", "verdict", "build_acquire", "build_release", "ask", "sandbox_spec", "fetch", "replay", "browse"},
    "tiebreaker": _COMMON | {"candidate", "verdict", "build_acquire", "build_release", "ask", "fetch", "replay", "browse"},
}
CANDIDATE_READ = ("list", "show")
OUTPUT_CAP = 256 * 1024
ASK_WAIT_S = 600.0
ASK_POLL_S = 2.0
BUILD_BEAT_S = 60.0
ROLE_NAME = {"prover": "agent 2", "checker": "agent 3", "tiebreaker": "agent 4"}


def command_string(cmd: str | list[str]) -> tuple[str, str | None]:
    """An agent's `--exploit`/`--control` as `(command, cwd or None)`: `cd x && hb build -- cargo test` and
    `cargo test` (with `--exploit-cwd x`) name the same run."""
    tokens = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    cwd = None
    if len(tokens) >= 3 and tokens[0] == "cd" and tokens[2] == "&&":
        cwd, tokens = tokens[1], tokens[3:]
    if tokens[:3] == ["hb", "build", "--"]:
        tokens = tokens[3:]
    return shlex.join(tokens), cwd


def relative_cwd(cwd: str | None, work: Path) -> str | None:
    """A cwd as `hb build` records it: relative to the work folder, `.` for the folder itself."""
    if cwd is None:
        return None
    if os.path.isabs(cwd):
        try:
            return Path(cwd).resolve().relative_to(work.resolve()).as_posix() or "."
        except ValueError:
            return cwd
    return os.path.normpath(cwd)


class V7Ops:
    store: HuntStore
    config: HackbotConfig
    V7_SYNC_OPS = frozenset({"candidate", "verdict", "scope", "answer", "sandbox_spec"})

    def init_v7(self) -> None:
        self.admission = buildrunner.BuildAdmission(
            buildrunner.ProfileStore(self.config.var_dir / "build-profiles.json"),
            on_caps_changed=self._reapply_caps,
        )

    # ------------------------------------------------------------------ helpers
    def work_path(self, target_id: str, role: str) -> Path:
        return _work_path(self.config, target_id, role)

    def _target(self, run: dict[str, Any]) -> sqlite3.Row:
        t = self.store.get_target(str(run["target_id"]))
        if t is None:
            raise KeyError("target not found")
        return t

    def _own_candidate(self, run: dict[str, Any], cand_id: Any) -> sqlite3.Row | None:
        try:
            cand = self.store.get_candidate(int(cand_id))
        except (TypeError, ValueError):
            return None
        return cand if cand is not None and cand["target_id"] == run["target_id"] else None

    def _candidate_view(self, cand: sqlite3.Row, *, full: bool) -> dict[str, Any]:
        out = {
            "cand_id": cand["cand_id"],
            "title": cand["title"],
            "status": cand["status"],
            "reported_by": cand["reporter_title"],
            "locations": safe_json_loads(cand["locations_json"], []),
        }
        verdicts = self.store.list_verdicts(int(cand["cand_id"]))
        out["verdicts"] = [
            {
                "agent": ROLE_NAME[str(v["role"])],
                "verdict": v["verdict"],
                "rule": v["drop_rule"],
                "reason": v["reason"] if full else str(v["reason"])[:300],
                **(
                    {
                        k: v[k]
                        for k in ("duplicate_of", "exploit_cmd", "exploit_cwd", "control_cmd", "control_cwd", "exploit_output_path",
                                  "control_output_path", "change_set_dir", "proof_author", "severity", "cvss_vector", "cwe")
                        if v[k] is not None
                    }
                    if full
                    else {}
                ),
            }
            for v in verdicts
        ]
        if full:
            out.update(
                version=cand["shipped_version"],
                repo_commits=safe_json_loads(cand["repo_commits_json"], {}),
                story=cand["attacker_story"],
                checked=cand["already_checked"],
                new_evidence=cand["new_evidence"],
                chain_of=safe_json_loads(cand["chain_of_json"], []),
                created_at=cand["created_at"],
            )
            rep = self.store.report_for(int(cand["cand_id"]))
            if rep is not None:
                out["report"] = {"title": rep["title"], "neon_verdict": rep["neon_verdict"], "operator_status": rep["operator_status"]}
        return out

    @staticmethod
    def _feedback_line(v: sqlite3.Row) -> str:
        what = {"drop": "dropped", "proved": "proved", "unproved": "believed real but not proved"}[str(v["verdict"])]
        rule = f" ({v['drop_rule']})" if v["drop_rule"] else ""
        return f"candidate {v['cand_id']}: {what} by {ROLE_NAME[str(v['role'])]}{rule}: {' '.join(str(v['reason']).split())[:240]}"

    # --------------------------------------------------------------- candidates
    def _op_candidate(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        if action == "show":
            cand = self._own_candidate(run, payload.get("cand_id"))
            if cand is None:
                return {"ok": False, "error": f"no candidate {payload.get('cand_id')} on this target"}
            return {"ok": True, "candidate": self._candidate_view(cand, full=True)}
        if action == "list":
            rows = self.store.list_candidates(
                tid,
                status=str(payload["status"]) if payload.get("status") else None,
                reporter_run_id=str(run["run_id"]) if payload.get("mine") else None,
            )
            return {"ok": True, "candidates": [self._candidate_view(r, full=False) for r in rows]}
        if action != "add":
            return {"ok": False, "error": f"unknown candidate action {action!r}"}
        if run["role"] not in ("scout_lead", "scout_sub"):
            return {"ok": False, "error": "only scouts add candidates"}
        title = " ".join(str(payload.get("title") or "").split())
        locations = [str(x).strip() for x in (payload.get("locations") or []) if str(x).strip()]
        version = str(payload.get("version") or "").strip()
        story = str(payload.get("story") or "").strip()
        missing = [n for n, v in (("--title", title), ("--at", locations), ("--version", version), ("--story", story)) if not v]
        if missing:
            return {"ok": False, "error": f"missing {', '.join(missing)}"}
        chain = []
        for c in payload.get("chain_of") or []:
            if self._own_candidate(run, c) is None:
                return {"ok": False, "error": f"--chain-of names candidate {c}, which isn't on this target"}
            chain.append(int(c))
        new_evidence = str(payload.get("new_evidence") or "")
        refused = pipeline.rerun_check(self.store, tid, locations, new_evidence)
        if refused:
            self.store.append_event("candidate_refused", {"run_id": run["run_id"], "error": refused})
            return {"ok": False, "error": refused}
        reporter = self.store.get_run(str(run["run_id"]))
        cand_id = self.store.add_candidate(
            target_id=tid,
            reporter=reporter,
            title=title,
            locations=locations,
            shipped_version=version,
            attacker_story=story,
            already_checked=str(payload.get("checked") or ""),
            new_evidence=new_evidence,
            chain_of=chain,
        )
        self.store.append_event("candidate", {"cand_id": cand_id, "run_id": run["run_id"], "title": title})
        feedback = [self._feedback_line(v) for v in self.store.verdict_feedback(self.store.get_run(str(run["run_id"])))]
        return {"ok": True, "cand_id": cand_id, "feedback": feedback}

    # -------------------------------------------------------------------- scope
    def _op_scope(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        t = self._target(run)
        p = self.store.get_program(str(t["program_id"]))
        policy = [dict(r) for r in self.store.search_facts("*", program_id=str(t["program_id"]), limit=200) if r["fact_kind"] == "policy"]
        return {
            "ok": True,
            "program": p["handle"] if p else None,
            "platform": p["platform"] if p else None,
            "scope": safe_json_loads(p["scope_json"], {}) if p else {},
            "policy": [f["summary"] for f in policy],
            "reporting_bar": severity_floor(str(t["campaign_mode"])),
            "surface": t["surface_type"],
        }

    # ------------------------------------------------------------------ verdict
    def _builds(self, cand_id: int) -> list[dict[str, Any]]:
        path = self.store.candidate_dir(cand_id) / "builds.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _op_verdict(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        from hackbot import workcopy

        cand = self._own_candidate(run, payload.get("cand_id"))
        if cand is None:
            return {"ok": False, "error": f"no candidate {payload.get('cand_id')} on this target"}
        cand_id = int(cand["cand_id"])
        role = str(run["role"])
        verdict = str(payload.get("verdict") or "")
        fields: dict[str, Any] = {}
        if verdict == "drop":
            fields["drop_rule"] = payload.get("rule")
            if payload.get("duplicate_of") is not None:
                if self._own_candidate(run, payload["duplicate_of"]) is None:
                    return {"ok": False, "error": f"--duplicate-of {payload['duplicate_of']} isn't a candidate on this target"}
                fields["duplicate_of"] = int(payload["duplicate_of"])
        report: tuple[str, str] | None = None
        if verdict == "proved":
            t = self._target(run)
            work = self.work_path(str(run["target_id"]), role)
            shas = self.store.commit_shas(str(run["target_id"]))
            if not shas:  # no commit to diff against: no change set, and the test-only rule couldn't see a thing
                return {"ok": False, "error": "this target has no recorded git commit, so a proof can't be checked; tell the person"}
            for name in ("exploit", "control", "severity", "cvss", "cwe"):
                if not str(payload.get(name) or "").strip():
                    return {"ok": False, "error": f"proved needs --{name}"}
            if payload["severity"] not in ("low", "medium", "high", "critical"):
                return {"ok": False, "error": "--severity is low, medium, high or critical"}
            exploit, exploit_cwd = command_string(str(payload["exploit"]))
            control, control_cwd = command_string(str(payload["control"]))
            exploit_cwd = relative_cwd(payload.get("exploit_cwd") or exploit_cwd, work)
            control_cwd = relative_cwd(payload.get("control_cwd") or control_cwd, work)
            if exploit == control and (exploit_cwd is None or control_cwd is None or exploit_cwd == control_cwd):
                return {"ok": False, "error": "--exploit and --control are the same command; the control runs the same harness without the attack"}
            source = Path(str(t["source_path"]))
            current = workcopy.change_set_hash(work, shas, source_path=source)
            # This session's own runs: a replaced agent's passing build is no proof by its replacement.
            runs = [b for b in self._builds(cand_id) if b.get("run_id") == str(run["run_id"])]
            picked: dict[str, dict[str, Any]] = {}
            for name, cmd, cwd in (("exploit", exploit, exploit_cwd), ("control", control, control_cwd)):
                match = [b for b in runs if b["command"] == cmd and (cwd is None or b["cwd"] == cwd)]
                last = match[-1] if match else None
                if last is None or last["exit_code"] != 0 or last["change_set_hash"] != current:
                    passing = [f"(cd {b['cwd']}) {b['command']}" for b in runs if b["exit_code"] == 0][-8:]
                    why = (
                        f"no `hb build` run of `{cmd}` for candidate {cand_id}"
                        if last is None
                        else f"your last `hb build` run of `{cmd}` exited {last['exit_code']}"
                        if last["exit_code"] != 0
                        else f"your work folder changed after your last `hb build` run of `{cmd}`: rerun it"
                    )
                    return {"ok": False, "error": why, "recent_passing_builds": passing}
                picked[name] = last
            patches_dir = self.store.candidate_dir(cand_id) / f"{role}-patches"
            change = workcopy.capture(work, shas, patches_dir, source_path=source)
            if change.hash != current:
                return {"ok": False, "error": "your work folder changed while Hackbot read it; rerun your exploit and control"}
            problems = [f"{r.repo or '.'}: {r.error}" for r in workcopy.dry_run(source, shas, change.patches) if not r.ok]
            if problems:
                return {"ok": False, "error": "your change set doesn't apply to a clean copy: " + "; ".join(problems)[:1500]}
            bad = workcopy.test_only_violations(work, shas, change, source_path=source)
            if bad:
                lines = [f"{f}:{line}: {why}" for f, line, why in bad[:20]]
                return {"ok": False, "error": "change outside test code (only tests may change):\n" + "\n".join(lines)}
            fields.update(
                exploit_cmd=exploit,
                exploit_cwd=picked["exploit"]["cwd"],
                control_cmd=control,
                control_cwd=picked["control"]["cwd"],
                exploit_output_path=picked["exploit"]["output_path"],
                control_output_path=picked["control"]["output_path"],
                change_set_dir=str(patches_dir),
                severity=str(payload["severity"]),
                cvss_vector=str(payload["cvss"]),
                cwe=str(payload["cwe"]),
            )
            if payload.get("proof_author") in AGENT_ROLES and role != "prover":
                fields["proof_author"] = payload["proof_author"]
            if payload.get("report"):
                shared = Path(str(t["shared_folder"])).resolve()
                path = Path(str(payload["report"])).resolve()
                if not path.is_relative_to(shared) or not path.is_file():
                    return {"ok": False, "error": f"--report must be a file in {shared} (e.g. {shared}/report-{cand_id}.md)"}
                markdown = path.read_text(encoding="utf-8", errors="replace")
                title = next((ln.lstrip("# ").strip() for ln in markdown.splitlines() if ln.strip()), cand["title"])
                report = (title[:200], markdown)
        try:
            message, _route = pipeline.record_verdict(
                self.store,
                self.store.get_run(str(run["run_id"])),
                cand_id,
                verdict,
                str(payload.get("reason") or ""),
                report=report,
                auto_submit_minutes=self.config.auto_submit_timeout_minutes,
                **fields,
            )
        except pipeline.VerdictRefused as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "message": message}

    # ---------------------------------------------------------------- ask/answer
    async def _op_ask(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        cand = self._own_candidate(run, payload.get("cand_id"))
        if cand is None:
            return {"ok": False, "error": f"no candidate {payload.get('cand_id')} on this target"}
        question = str(payload.get("question") or "").strip()
        if not question:
            return {"ok": False, "error": "ask what?"}
        if self._target(run)["scout_ended_at"]:
            self.store.add_ask(cand_id=int(cand["cand_id"]), from_run_id=str(run["run_id"]), question=question, status="scout_ended")
            return {"ok": True, "answer": None, "message": "the scout has finished; check the candidate record and the code yourself"}
        ask_id = self.store.add_ask(cand_id=int(cand["cand_id"]), from_run_id=str(run["run_id"]), question=question)
        # The orchestrator delivers it to the scout lead; the answer comes back through `hb answer` into the store.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + ASK_WAIT_S
        while loop.time() < deadline:
            await asyncio.sleep(ASK_POLL_S)
            row = self.store.get_ask(ask_id)
            if row["status"] == "answered":
                return {"ok": True, "ask_id": ask_id, "answer": row["answer"]}
            if row["status"] == "scout_ended" or self._target(run)["scout_ended_at"]:
                self.store.set_ask_status(ask_id, "scout_ended")
                return {"ok": True, "answer": None, "message": "the scout has finished; check the candidate record and the code yourself"}
        self.store.set_ask_status(ask_id, "timed_out")
        return {"ok": True, "answer": None, "message": "no answer from the scout in 10 minutes; go on with the code"}

    def _op_answer(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        ask = self.store.get_ask(str(payload.get("ask_id") or ""))
        if ask is None or self._own_candidate(run, ask["cand_id"]) is None:
            return {"ok": False, "error": f"no question {payload.get('ask_id')} for this target"}
        if not self.store.answer_ask(str(ask["ask_id"]), str(payload.get("answer") or "")):
            return {"ok": False, "error": f"question {ask['ask_id']} is {ask['status']}; nobody is waiting for the answer"}
        return {"ok": True}

    # -------------------------------------------------------------------- builds
    async def _reapply_caps(self, grant: buildrunner.Grant) -> None:
        if grant.scope is not None:
            try:
                await buildrunner.set_scope_limits_async(grant.scope, grant.caps.memory_max, grant.caps.swap_max)
            except Exception as exc:
                self.store.append_event("build_caps_error", {"grant": grant.grant_id, "error": str(exc)})

    async def _op_build_acquire(self, run: dict[str, Any], payload: dict[str, Any], conn: dict[str, Any] | None) -> dict[str, Any]:
        if run["current_cand_id"] is None:
            return {"ok": False, "error": "you hold no candidate: Hackbot sends you one, then build"}
        if conn is None or conn.get("socket") is None:
            return {"ok": False, "error": "hb build talks to the gateway over its socket"}
        if conn.get("build") is not None:
            return {"ok": False, "error": "this connection already holds a build"}
        argv = [str(a) for a in payload.get("argv") or []]
        if not argv:
            return {"ok": False, "error": "hb build -- <command>"}
        work = self.work_path(str(run["target_id"]), str(run["role"]))
        cwd = str(payload.get("cwd") or "")
        try:
            rel = Path(cwd).resolve().relative_to(work.resolve()).as_posix()
        except ValueError:
            return {"ok": False, "error": f"run hb build inside your work folder {work}"}
        scope = buildrunner.scope_of(buildrunner.peer_pid(conn["socket"]))
        if scope is None:
            return {"ok": False, "error": "hb build must run inside Hackbot's sandbox (its own scope under hackbot-builds.slice)"}
        key = buildrunner.normalize_command(argv, work, cwd=cwd)

        def waiting(_waited: float) -> None:
            self.store.touch_run(str(run["run_id"]))

        try:
            grant = await self.admission.acquire(str(run["target_id"]), key, scope=scope, on_wait=waiting)
        except buildrunner.AdmissionTimeout:
            return {"ok": False, "error": "not enough memory came free in 30 minutes; try again later"}
        watch = None
        try:
            watch = buildrunner.ScopeWatch.open(scope).start()
            grant.usage = watch.current_bytes
            await buildrunner.set_scope_limits_async(scope, grant.caps.memory_max, grant.caps.swap_max)
        except BaseException:
            self.admission.release(grant, watch.close() if watch is not None else None, exit_code=0)
            raise
        conn["build"] = {
            "grant": grant,
            "watch": watch,
            "run_id": str(run["run_id"]),
            "role": str(run["role"]),
            "target_id": str(run["target_id"]),
            "cand_id": int(run["current_cand_id"]),
            "command": shlex.join(argv),
            "cwd": rel or ".",
            "started_at": utc_now_iso(),
            "beat": asyncio.create_task(self._beat(str(run["run_id"]))),
        }
        self.store.append_event("build_admitted", {"run_id": run["run_id"], "key": key, "waited_s": grant.waited_s, "memory_max": grant.caps.memory_max})
        return {"ok": True, "memory_max": grant.caps.memory_max, "alone": grant.exclusive, "waited_s": round(grant.waited_s, 1)}

    def _finish_build(self, conn: dict[str, Any], exit_code: int | None, stdout: str, stderr: str, truncated: bool) -> dict[str, Any]:
        from hackbot import workcopy

        b = conn.pop("build")
        b["beat"].cancel()
        stats = b["watch"].close()
        res = self.admission.release(b["grant"], stats, exit_code=exit_code)
        cand_dir = self.store.candidate_dir(b["cand_id"])
        out_dir = cand_dir / "builds"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{b['role']}-{new_ulid('build_')}.txt"
        out_path.write_text(
            f"$ (cd {b['cwd']}) {b['command']}\nexit: {exit_code}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n"
            + ("[output cut]\n" if truncated else ""),
            encoding="utf-8",
        )
        try:
            t = self.store.get_target(b["target_id"])
            digest = workcopy.change_set_hash(
                self.work_path(b["target_id"], b["role"]),
                self.store.commit_shas(b["target_id"]),
                source_path=Path(str(t["source_path"])),
            )
        except Exception as exc:  # a broken work folder can't match any proof
            digest = f"error:{exc}"
        record = {
            "role": b["role"],
            "run_id": b["run_id"],
            "command": b["command"],
            "cwd": b["cwd"],
            "exit_code": exit_code if exit_code is not None else -1,
            "killed_at_cap": res.oom_killed,
            "peak_bytes": res.peak_bytes,
            "change_set_hash": digest,
            "output_path": str(out_path),
            "started_at": b["started_at"],
            "ended_at": utc_now_iso(),
        }
        with (cand_dir / "builds.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        self.store.append_event("build_done", {k: record[k] for k in ("run_id", "command", "exit_code", "killed_at_cap", "peak_bytes")})
        return {"ok": True, "message": res.message, "killed_at_cap": res.oom_killed}

    async def _beat(self, run_id: str) -> None:
        """A running build is progress for the watchdog (spec §3.7), for at most `build_cpu_progress_s`."""
        waited = 0.0
        while waited < self.config.build_cpu_progress_s:
            await asyncio.sleep(BUILD_BEAT_S)
            waited += BUILD_BEAT_S
            self.store.touch_run(run_id)

    async def _op_build_release(self, run: dict[str, Any], payload: dict[str, Any], conn: dict[str, Any] | None) -> dict[str, Any]:
        if conn is None or conn.get("build") is None:
            return {"ok": False, "error": "no build to release on this connection"}
        if conn["build"]["run_id"] != str(run["run_id"]):
            return {"ok": False, "error": "this build belongs to another session"}
        return self._finish_build(
            conn,
            int(payload["exit_code"]) if payload.get("exit_code") is not None else None,
            str(payload.get("stdout") or "")[:OUTPUT_CAP],
            str(payload.get("stderr") or "")[:OUTPUT_CAP],
            bool(payload.get("truncated")),
        )

    def connection_closed(self, conn: dict[str, Any]) -> None:
        if conn.get("build") is not None:
            self.store.append_event("build_lost", {"run_id": conn["build"]["run_id"], "command": conn["build"]["command"]})
            self._finish_build(conn, None, "", "[hb build ended before reporting: killed]", False)

    # ------------------------------------------------------------ agent 3's sandbox
    def _op_sandbox_spec(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Agent 3 runs on Antigravity outside Daemon's sandbox; `hb build` asks for the sandbox to wrap itself in."""
        return {"ok": True, "hbSandbox": role_sandbox(self.config, self.store, str(run["target_id"]), str(run["role"]))}
