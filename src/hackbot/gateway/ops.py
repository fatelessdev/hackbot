"""The gateway's v7 operations (`hackbot-implementation-spec.md` §3.2–3.8): candidates, verdicts, scope, asking the
scout, agents 3 and 4 recording their own reading before they see earlier work (`hb prior`), build admission, and the
sandbox for an agent that runs on the host. Mixed into `GatewayHandler`, which owns the store and config."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import re
import shlex
import sqlite3
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core import cvss, fs_safe
from hackbot.core.models import ProjectionContext, severity_floor
from hackbot.core.paths import notes_path
from hackbot.core.paths import work_path as _work_path
from hackbot.core.redact import redact_body_text, redact_data, redact_text
from hackbot.core.util import new_ulid, safe_json_loads, utc_now_iso
from hackbot.runtime import pipeline
from hackbot.surfaces.registry import driver_for


def _surface_module(surface: str, submodule: str) -> Any:
    return importlib.import_module(f"hackbot.surfaces.{surface}.{submodule}")

buildjobs = _surface_module("code", "buildjobs")
buildrunner = _surface_module("code", "buildrunner")
seeds = _surface_module("code", "seeds")

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

AGENT_ROLES = ("prover", "checker", "tiebreaker")
HUNTER_ROLES = frozenset({"scout_lead", "scout_sub", "cartographer", "web_broad", "web_deep"})
# Gateway RPC ops that trigger live outbound HTTP/OOB network traffic from the host.
# Refused in `GatewayHandler._preflight` whenever a run is offline (e.g., offline `web_broad`,
# `final_gate`) so `/run/hackbot/hb.sock` can never act as a host network bridge past `bwrap --unshare-net`.
# Note: `oracle_replay` is intentionally NOT in `LIVE_NETWORK_OPS` because it executes bounded,
# host-verified replays anchored to existing `flow_id` records strictly through `WebScopeProxy`.
LIVE_NETWORK_OPS: frozenset[str] = frozenset({"sweep", "probe", "crawl", "race", "desync", "oob_new", "js_mirror"})
# Synchronous gateway RPC ops that perform rate-limited network requests or heavy I/O and must run on
# `_network_worker` so they never starve fast SQLite metadata RPCs on `_fast_worker`.
_NETWORK_SYNC_OPS: frozenset[str] = frozenset({
    "sweep", "probe", "crawl",
    "js_mirror", "js_decompile",
    "oob_new", "oob_poll", "oob_list",
})
@dataclass(frozen=True, slots=True)
class RoleProjection:
    """Zero-trust per-role capability and data projection policy."""

    role: str
    allowed_ops: frozenset[str]
    fact_projection: str = "all"  # "all" | "epoch_unanchored" | "policy_only"
    obs_scope: str = "target"  # "target" | "assigned_candidate" (pre-prior blind scope for final_gate)
    blind_until_prior: bool = False


_BASE_READ_OPS = frozenset({"status", "scope", "compact_brief", "env_report"})
_FACT_READ_OPS = frozenset({"fact"})
_FACT_WRITE_OPS = _FACT_READ_OPS
_OBS_READ_OPS = frozenset({"obs"})
_SESSION_READ_OPS = frozenset({"session_list", "session_check"})
_CODE_CHECKING_OPS = frozenset({
    "candidate", "verdict", "prior",
    "build_start", "build_poll", "sandbox_spec", "static",
})
_WEB_HUNTER_OPS = (
    _BASE_READ_OPS
    | _FACT_WRITE_OPS
    | _OBS_READ_OPS
    | _SESSION_READ_OPS
    | {
        "evidence_index", "oob_list",
        "candidate",
        "sweep", "probe", "crawl", "race", "desync", "oob_new", "oob_poll",
        "js_mirror", "js_decompile", "js_extract",
        "jwt", "proto", "obj", "session_set", "session_import", "session_delete",
    }
)
_CODE_SCOUT_OPS = (
    _BASE_READ_OPS
    | _FACT_WRITE_OPS
    | _OBS_READ_OPS
    | _SESSION_READ_OPS
    | {
        "evidence_index", "oob_list", "static",
        "candidate",
        "sweep", "obj",
    }
)
_CODE_PROVER_OPS = (
    _BASE_READ_OPS
    | _FACT_WRITE_OPS
    | _OBS_READ_OPS
    | _SESSION_READ_OPS
    | {
        "evidence_index", "oob_list", "static",
        "candidate", "verdict", "build_start", "build_poll",
    }
)
_CODE_CHECKER_OPS = _BASE_READ_OPS | _FACT_READ_OPS | _OBS_READ_OPS | _SESSION_READ_OPS | {"evidence_index", "oob_list"} | _CODE_CHECKING_OPS
_WEB_VERIFIER_OPS = (
    _BASE_READ_OPS
    | _FACT_READ_OPS
    | _OBS_READ_OPS
    | _SESSION_READ_OPS
    | {
        "evidence_index", "oob_list", "oob_poll",
        "candidate", "prior", "verdict",
        "obj", "jwt", "proto", "oracle_replay",
    }
)
_WEB_FINAL_GATE_OPS = (
    frozenset({"status", "scope", "env_report"})
    | _FACT_READ_OPS
    | _OBS_READ_OPS
    | _SESSION_READ_OPS
    | {
        "evidence_index", "oob_list", "oob_poll",
        "candidate", "prior", "verdict",
        "obj", "jwt", "proto", "oracle_replay",
    }
)

ROLE_PROJECTIONS: dict[str, RoleProjection] = {
    "scout_lead": RoleProjection("scout_lead", _CODE_SCOUT_OPS, fact_projection="all"),
    "scout_sub": RoleProjection("scout_sub", _CODE_SCOUT_OPS, fact_projection="all"),
    "prover": RoleProjection("prover", _CODE_PROVER_OPS, fact_projection="all"),
    "checker": RoleProjection("checker", _CODE_CHECKER_OPS, fact_projection="all", blind_until_prior=True),
    "tiebreaker": RoleProjection("tiebreaker", _CODE_CHECKER_OPS, fact_projection="all", blind_until_prior=True),
    # v8 Web roles (native HTTP/browser runs via local transparent WebScopeProxy)
    "cartographer": RoleProjection("cartographer", _WEB_HUNTER_OPS, fact_projection="epoch_unanchored"),
    "web_broad": RoleProjection("web_broad", _WEB_HUNTER_OPS, fact_projection="epoch_unanchored"),
    "web_deep": RoleProjection("web_deep", _WEB_HUNTER_OPS | {"verdict"}, fact_projection="epoch_unanchored"),
    "chainer": RoleProjection("chainer", _WEB_HUNTER_OPS | {"verdict"}, fact_projection="epoch_unanchored"),
    "verifier": RoleProjection(
        "verifier",
        _WEB_VERIFIER_OPS,
        fact_projection="policy_only",
        obs_scope="target",
        blind_until_prior=True,
    ),
    "final_gate": RoleProjection(
        "final_gate",
        _WEB_FINAL_GATE_OPS,
        fact_projection="policy_only",
        obs_scope="assigned_candidate",
        blind_until_prior=True,
    ),
}
ROLE_OPS: dict[str, frozenset[str]] = {role: proj.allowed_ops for role, proj in ROLE_PROJECTIONS.items()}
STANCES = ("real", "drop", "unsure")
PRIOR_SEVERITIES = ("none", "low", "medium", "high", "critical")
YES_NO = {"yes": True, "no": False}
BUILD_BEAT_S = 60.0
OUTPUT_TAIL = 6000  # of each proof's saved output, shown to the agents that check it
ROLE_NAME = {
    "prover": "agent 2",
    "checker": "agent 3",
    "tiebreaker": "agent 4",
    "web_deep": "web_deep",
    "verifier": "verifier",
    "chainer": "chainer",
    "final_gate": "final_gate",
}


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


# How many tests passed, by what each runner prints: one pattern per runner, group 1 the count ("" for a line that
# stands for one test). Any count > 0 shows a test ran; a zero count (all ignored or skipped, an empty suite, a
# filter that matched nothing) or a line below shows none did.
_PASSED = (
    re.compile(r"test result: \w+\. (\d+) passed"),  # cargo
    re.compile(r"\d+ tests? run: (\d+) passed"),  # cargo nextest
    re.compile(r"Suite result: \w+\. (\d+) passed"),  # forge
    re.compile(r"(?m)^\[PASS\] \S+()"),  # forge, per test
    re.compile(r"(?m)^\s*(\d+) passing"),  # mocha
    re.compile(r"(?m)^\s*--- PASS: \S+()"),  # go test -v, per test
)
# `go test` without -v prints one `ok` line per package whose tests passed; with -v the per-test lines decide, since
# a package whose tests all skipped prints `ok` too.
_GO_OK = re.compile(r"(?m)^ok\s+\S+\s+(?:\(cached\)|[\d.]+m?s)(?![^\n]*\[no tests to run\])")
_GO_VERBOSE = re.compile(r"(?m)^\s*(?:=== RUN|--- (?:PASS|FAIL|SKIP):)\s")
_JEST_SUMMARY = re.compile(r"(?m)^\s*Tests:?\s+(.*\b\d+ (?:passed|failed|skipped|todo|total)\b.*)$")  # jest / vitest
_PYTEST_SUMMARY = re.compile(
    r"(?m)^=*\s*((?:\d+ (?:passed|failed|skipped|deselected|xfailed|xpassed|errors?|warnings?|rerun)(?:, )?)+) in [\d.]+s"
)
_UNITTEST = re.compile(r"(?m)^Ran (\d+) tests? in [\d.]+s(?:\s*\n+\s*(?:OK|FAILED)(?: \(([^)]*)\))?)?")
_NONE_RAN = re.compile(
    r"running 0 tests|Starting 0 tests|\[no tests to run\]|\[no test files\]|no tests to run|no tests ran|collected 0 items"
    r"|^Ran 0 tests|No tests found|No tests match|\b0 passing|Ran 0 test suites",
    re.M,
)
# Commands whose output is known well enough that a passing run with no count shows no test ran.
_TEST_RUNNERS = re.compile(
    r"(?:^|\s)(?:cargo(?: \+\S+)? (?:test|nextest)|go test|forge test|(?:\S*/)?(?:pytest|py\.test|jest|vitest|mocha)"
    r"|python3? -m (?:pytest|unittest))(?:\s|$)"
)
_NO_RUN = re.compile(r"(?:^|\s)--no-run(?:\s|$)")


def _split_build_output(output: str) -> tuple[str | None, str]:
    """A saved `hb build` output (`$ (cd x) cmd`, `exit:`, then stdout and stderr) as `(command, what it printed)`;
    other text is all output. The header is skipped so a test name or filter in the command counts for nothing."""
    m = re.match(r"\$ \(cd [^)]*\) (.*)\nexit: [^\n]*\n(?:--- stdout ---\n)?", output)
    return (m.group(1), output[m.end():]) if m else (None, output)


def tests_ran(output: str, command: str | None = None) -> bool | None:
    """True when the output shows at least one test ran, False when it shows none did (or the command is a known test
    runner and its output shows no test passing), None when it can't tell."""
    header, text = _split_build_output(output)
    command = command if command is not None else header
    if command is not None and _NO_RUN.search(command):
        return False
    counts: list[int] = []
    for pattern in _PASSED:
        for m in pattern.finditer(text):
            counts.append(int(m.group(1)) if m.group(1) else 1)
    if not _GO_VERBOSE.search(text):
        counts += [1 for _ in _GO_OK.finditer(text)]
    else:
        counts.append(0)
    for summary in (_JEST_SUMMARY, _PYTEST_SUMMARY):
        for m in summary.finditer(text):
            passed = re.search(r"(\d+) passed", m.group(1))
            counts.append(int(passed.group(1)) if passed else 0)
    for m in _UNITTEST.finditer(text):
        skipped = re.search(r"skipped=(\d+)", m.group(2) or "")
        counts.append(int(m.group(1)) - (int(skipped.group(1)) if skipped else 0))
    if any(c > 0 for c in counts):
        return True
    if counts or _NONE_RAN.search(text):
        return False
    return False if command is not None and _TEST_RUNNERS.search(command) else None


def output_tail(path: str | None) -> str | None:
    """The end of a saved `hb build` output, redacted: agent 3's sandbox can't read Hackbot's files, so the history
    carries what the proof printed."""
    if not path:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return redact_text(text if len(text) <= OUTPUT_TAIL else "[... cut ...]\n" + text[-OUTPUT_TAIL:])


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
    V7_SYNC_OPS = frozenset({
        "candidate",
        "verdict", "prior", "scope", "sandbox_spec", "compact_brief", "evidence_index", "env_report",
    })

    def init_v7(self) -> None:
        self.admission = buildrunner.BuildAdmission(
            buildrunner.ProfileStore(self.config.var_dir / "build-profiles.json"),
            on_caps_changed=self._reapply_caps,
        )
        self.build_jobs = buildjobs.BuildJobs(lambda: self.admission, root=self.config.var_dir / "build-jobs", events=self.store.append_event)
        self.seeds = seeds.Seeds(self.store, self.config, self.build_jobs)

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

    def notes_path(self, target_id: str, role: str, run_id: str | None = None) -> Path:
        return notes_path(self.config, target_id, role, run_id=run_id)

    def _blind(self, run: dict[str, Any], cand: sqlite3.Row) -> bool:
        """Agent 3 or 4 sees no earlier verdict on a candidate that hasn't yet gone past it until it has recorded its own
        reading: agent 4 judges candidates agent 3 still holds, so those stay hidden from it too."""
        role = str(run["role"])
        if role not in pipeline.BLIND_ROLES or cand["status"] not in pipeline.BLIND_UNTIL_PRIOR[role]:
            return False
        return self.store.get_prior(int(cand["cand_id"]), str(run["run_id"])) is None

    def _history(self, cand: sqlite3.Row, run: dict[str, Any]) -> dict[str, Any]:
        """What the earlier agents did, in order: their own readings, verdicts (with the model that gave each),
        questions to the scout, and agent 3's draft report."""
        cid = int(cand["cand_id"])
        verdicts = self.store.list_verdicts_with_models(cid)
        prover = next((v for v in verdicts if v["role"] == "prover"), None)
        steps: list[dict[str, Any]] = []
        for p in self.store.list_priors(cid):
            if p["run_id"] != run["run_id"]:
                steps.append({"at": p["created_at"], "agent": ROLE_NAME[str(p["role"])], "model": p["model_id"], "own_reading_first": {
                    "stance": p["stance"], "severity": p["severity"], "view": p["view"]}})
        for v in verdicts:
            flags = cvss.flags(v["cvss_vector"])
            if v["role"] != "prover" and prover is not None and v["cvss_vector"] and v["cvss_vector"] == prover["cvss_vector"]:
                flags.append("this CVSS vector is the same as agent 2's, byte for byte: check it was worked out, not copied")
            steps.append({
                "at": v["created_at"],
                "agent": ROLE_NAME[str(v["role"])],
                "model": v["model_id"],
                "verdict": v["verdict"],
                "rule": v["drop_rule"],
                "reason": v["reason"],
                **{k: v[k] for k in ("duplicate_of", "exploit_cmd", "exploit_cwd", "control_cmd", "control_cwd", "exploit_output_path",
                                     "control_output_path", "change_set_dir", "proof_author", "severity", "cvss_vector", "cwe")
                   if v[k] is not None},
                **({"same_reason_as_agent_2": bool(v["same_reason"])} if v["same_reason"] is not None else {}),
                **({"flags": flags} if flags else {}),
                **{f"{k}_output": t for k in ("exploit", "control") if (t := output_tail(v[f"{k}_output_path"])) is not None},
            })
        steps.sort(key=lambda s: str(s["at"]))
        out: dict[str, Any] = {"history": steps}
        draft = self.store.get_draft(cid)
        if draft is not None and run["role"] in ("tiebreaker", "final_gate"):
            out["agent_3_draft_report"] = {"title": draft["title"], "markdown": draft["markdown"]}
            if run["role"] == "final_gate":
                out["draft_report"] = {"title": draft["title"], "markdown": draft["markdown"]}
        return out

    def _candidate_raw_flow_ids(self, cand_id: int) -> tuple[list[str], list[str]]:
        """Return `(proof_flows, control_flows)` cited by earlier verdicts on *cand_id*."""
        proof_flows: list[str] = []
        control_flows: list[str] = []
        seen_p: set[str] = set()
        seen_c: set[str] = set()
        for v in self.store.list_verdicts_with_models(cand_id):
            pa = safe_json_loads(v["proof_artifacts_json"], {})
            if not isinstance(pa, dict):
                continue
            for fid in pa.get("proof_flows") or []:
                s = str(fid).strip()
                if s and s not in seen_p:
                    seen_p.add(s)
                    proof_flows.append(s)
            for fid in pa.get("control_flows") or []:
                s = str(fid).strip()
                if s and s not in seen_c:
                    seen_c.add(s)
                    control_flows.append(s)
        return proof_flows, control_flows

    def _candidate_view(self, cand: sqlite3.Row, *, full: bool, run: dict[str, Any] | None = None) -> dict[str, Any]:
        is_blind = run is not None and self._blind(run, cand)
        out: dict[str, Any] = {
            "cand_id": cand["cand_id"],
            "title": cand["title"],
            "status": cand["status"],
            "reported_by": cand["reporter_title"],
            "locations": safe_json_loads(cand["locations_json"], []),
        }
        if is_blind:
            n = int(cand["cand_id"])
            out["earlier_work"] = f"hidden until you record your own reading with `hb prior {n}`"
            if str(run["role"]) in ("final_gate", "verifier"):
                # Prevent pre-prior anchoring on hunter-authored title/locations/reporter metadata.
                out["title"] = f"Candidate #{n} (hidden until `hb prior {n}`)"
                out["reported_by"] = "hidden"
                out["locations"] = []
                proof_ids, control_ids = self._candidate_raw_flow_ids(n)
                out["proof_flows"] = proof_ids
                out["control_flows"] = control_ids
                if full and hasattr(self, "_read_obs_flow"):
                    tid = str(cand["target_id"])
                    out["proof_flow_records"] = [
                        rec for fid in proof_ids
                        if (rec := self._read_obs_flow(tid, fid, brief=True, redact_secrets=True)) is not None
                    ]
                    out["control_flow_records"] = [
                        rec for fid in control_ids
                        if (rec := self._read_obs_flow(tid, fid, brief=True, redact_secrets=True)) is not None
                    ]
        elif run is not None and str(run["role"]) in HUNTER_ROLES and str(cand["status"]) not in ("closed", "reported", "held", "unproved"):
            # after-r1 §1–§2: hide mid-run drops/verdicts from hunters until finalized.
            out["status"] = "being judged"
            out["verdicts"] = []
        elif full and run is not None and str(run["role"]) in pipeline.BLIND_ROLES:
            out.update(self._history(cand, run))
        else:
            out["verdicts"] = [
                {
                    "agent": ROLE_NAME.get(str(v["role"]), str(v["role"])),
                    "model": v["model_id"],
                    "verdict": v["verdict"],
                    "rule": v["drop_rule"],
                    "reason": str(v["reason"])[:4000] if (full or str(run["role"] if run else "") in HUNTER_ROLES) else str(v["reason"])[:300],
                    **(
                        {
                            k: v[k]
                            for k in ("duplicate_of", "exploit_cmd", "exploit_cwd", "control_cmd", "control_cwd", "exploit_output_path",
                                      "control_output_path", "change_set_dir", "proof_author", "proof_artifacts_json", "primitive_summary",
                                      "origin_tag", "severity", "cvss_vector", "cwe")
                            if v[k] is not None
                        }
                        if full
                        else {}
                    ),
                    **(
                        {"proof_artifacts": safe_json_loads(v["proof_artifacts_json"], {})}
                        if (full and v["proof_artifacts_json"] is not None)
                        else {}
                    ),
                }
                for v in self.store.list_verdicts_with_models(int(cand["cand_id"]))
            ]
        if full:
            if is_blind and run is not None and str(run["role"]) in ("final_gate", "verifier"):
                # Zero-trust blind prior: hide hunter attacker_story, checked notes, and draft_report until `hb prior`.
                out.update(
                    version=cand["shipped_version"],
                    chain_of=safe_json_loads(cand["chain_of_json"], []),
                    created_at=cand["created_at"],
                )
            else:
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
                if run is not None and str(run["role"]) == "final_gate":
                    draft = self.store.get_draft(int(cand["cand_id"]))
                    if draft is not None:
                        out["draft_report"] = {"title": draft["title"], "markdown": draft["markdown"]}
        return out

    @staticmethod
    def _feedback_line(v: sqlite3.Row) -> str:
        what = {"drop": "dropped", "proved": "proved", "unproved": "believed real but not proved"}[str(v["verdict"])]
        rule = f" ({v['drop_rule']})" if v["drop_rule"] else ""
        return f"candidate {v['cand_id']}: {what} by {ROLE_NAME.get(str(v['role']), str(v['role']))}{rule}: {' '.join(str(v['reason']).split())[:4000]}"

    def _run_cap(self, run: dict[str, Any]) -> ProjectionContext:
        cap = run.get("_cap")
        if isinstance(cap, ProjectionContext):
            return cap
        role = str(run.get("role") or "")
        return ProjectionContext(
            run_id=str(run.get("run_id") or "") or None,
            role=role or None,
            wave_epoch=max(1, int(run.get("wave_epoch") or 1)),
            cand_id=int(run["current_cand_id"]) if run.get("current_cand_id") is not None else None,
            allowed_ops=ROLE_OPS.get(role, frozenset()),
        )
    def _op_compact_brief(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        if str(run["role"]) == "final_gate":
            return {"ok": False, "error": "final_gate isolation: compact-brief is disabled for final_gate runs"}
        return {
            "ok": True,
            "brief": self.store.compact_brief(
                str(run["target_id"]),
                cap=self._run_cap(run),
                run_id=str(run["run_id"]),
            ),
        }

    def _op_evidence_index(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        web_ops = _surface_module("web", "ops")
        return web_ops.page_evidence_index(
            self.store,
            str(run["target_id"]),
            str(payload.get("collection") or "all"),
            filter_str=payload.get("filter"),
            offset=int(payload.get("offset") or 0),
            limit=int(payload.get("limit") or 25),
        )

    # --------------------------------------------------------------- candidates
    def _op_candidate(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        def _allowed_final_gate_cands() -> set[int]:
            if run.get("current_cand_id") is not None:
                return {int(run["current_cand_id"])}
            vrows = self.store.conn.execute(
                "SELECT DISTINCT cand_id FROM verdicts WHERE run_id = ?",
                (str(run["run_id"]),),
            ).fetchall()
            return {int(vr[0]) for vr in vrows}

        if action == "show":
            cid = payload.get("cand_id") or payload.get("candidate_id")
            cand = self._own_candidate(run, cid)
            if cand is None:
                return {"ok": False, "error": f"no candidate {cid} on this target"}
            if str(run["role"]) == "final_gate":
                allowed_cids = _allowed_final_gate_cands()
                if int(cand["cand_id"]) not in allowed_cids:
                    return {
                        "ok": False,
                        "error": f"final_gate isolation: candidate {cid} is outside your assigned candidate (use overlapping_candidates in your evidence pack)",
                    }
            return {"ok": True, "candidate": self._candidate_view(cand, full=True, run=run)}
        if action == "list":
            rows = self.store.list_candidates(
                tid,
                status=str(payload["status"]) if payload.get("status") else None,
                reporter_run_id=str(run["run_id"]) if payload.get("mine") else None,
            )
            if str(run["role"]) == "final_gate":
                allowed_cids = _allowed_final_gate_cands()
                rows = [r for r in rows if int(r["cand_id"]) in allowed_cids]
            out_list: dict[str, Any] = {"ok": True, "candidates": [self._candidate_view(r, full=False, run=run) for r in rows]}
            self._maybe_attach_budget(run, out_list)
            return out_list
        if action == "amend":
            cid = payload.get("cand_id") or payload.get("candidate_id")
            cand = self._own_candidate(run, cid)
            if cand is None:
                return {"ok": False, "error": f"no candidate {cid} on this target"}
            if str(cand["status"]) != "queued":
                return {"ok": False, "error": f"candidate {cid} cannot be amended (status={cand['status']}, must be queued)"}
            if payload.get("file"):
                try:
                    cpath = fs_safe.resolve_confined_path(
                        payload["file"],
                        self._allowed_workspace_roots(run),
                        require_file=True,
                    )
                except (ValueError, OSError) as exc:
                    return {"ok": False, "error": f"candidate file rejected: {exc}"}
                web_ops = _surface_module("web", "ops")
                try:
                    parsed = web_ops.parse_markdown_submission(cpath)
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                payload = {**parsed, **{k: v for k, v in payload.items() if v not in (None, "", [])}}
            locs = payload.get("locations") or payload.get("at")
            if isinstance(locs, str):
                locs = [locs]
            ok = self.store.amend_candidate(
                int(cand["cand_id"]),
                title=" ".join(str(payload["title"]).split()) if payload.get("title") else None,
                locations=[str(x).strip() for x in locs if str(x).strip()] if isinstance(locs, list) else None,
                attacker_story=str(payload["story"]).strip() if payload.get("story") else None,
                already_checked=str(payload["checked"]) if payload.get("checked") is not None else None,
                chain_of=[int(x) for x in payload["chain_of"]] if isinstance(payload.get("chain_of"), list) else None,
            )
            return {"ok": ok, "cand_id": int(cand["cand_id"])}
        if action != "add":
            return {"ok": False, "error": f"unknown candidate action {action!r}"}
        if str(run["role"]) not in HUNTER_ROLES and str(run["role"]) != "chainer":
            return {"ok": False, "error": "only hunters or chainer add candidates"}
        if payload.get("file"):
            try:
                cpath = fs_safe.resolve_confined_path(
                    payload["file"],
                    self._allowed_workspace_roots(run),
                    require_file=True,
                )
            except (ValueError, OSError) as exc:
                return {"ok": False, "error": f"candidate file rejected: {exc}"}
            web_ops = _surface_module("web", "ops")
            try:
                parsed = web_ops.parse_markdown_submission(cpath)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            payload = {**parsed, **{k: v for k, v in payload.items() if v not in (None, "", [])}}
        t = self._target(run)
        is_web = str(t["surface_type"]) in ("web", "mobile")
        title = " ".join(str(payload.get("title") or "").split())
        raw_locs = payload.get("locations")
        if not raw_locs:
            at_val = payload.get("at")
            # YAML `at: 2026-12-14T00:30:00Z` parses as datetime/date; never crash or treat timestamps as URL locations.
            if isinstance(at_val, (datetime, date)):
                raw_locs = []
            else:
                raw_locs = at_val or []
        if isinstance(raw_locs, str):
            raw_locs = [raw_locs]
        elif not isinstance(raw_locs, (list, tuple, set)):
            raw_locs = [raw_locs]
        locations = [str(x).strip() for x in raw_locs if not isinstance(x, (datetime, date)) and str(x).strip()]
        version = str(payload.get("version") or ("live" if is_web else "")).strip()
        story = str(payload.get("story") or "").strip()
        missing = [n for n, v in (("--title", title), ("--at", locations), ("--version", version), ("--story", story)) if not v]
        if missing:
            return {"ok": False, "error": f"missing {', '.join(missing)}"}
        raw_chain = payload.get("chain_of")
        chain_items: list[Any]
        if raw_chain is None or raw_chain == "":
            chain_items = []
        elif isinstance(raw_chain, str):
            chain_items = [tok.strip() for tok in re.split(r"[\s,]+", raw_chain) if tok.strip()]
        elif isinstance(raw_chain, (list, tuple, set)):
            chain_items = list(raw_chain)
        else:
            chain_items = [raw_chain]
        chain = []
        for c in chain_items:
            try:
                cid_val = int(str(c).strip())
            except (TypeError, ValueError):
                return {"ok": False, "error": f"--chain-of names invalid candidate id {c!r}"}
            if self._own_candidate(run, cid_val) is None:
                return {"ok": False, "error": f"--chain-of names candidate {cid_val}, which isn't on this target"}
            if cid_val not in chain:
                chain.append(cid_val)
        new_evidence = str(payload.get("new_evidence") or "")
        refused = pipeline.rerun_check(self.store, tid, locations, new_evidence)
        if refused:
            self.store.append_event("candidate_refused", {"run_id": run["run_id"], "error": refused})
            return {"ok": False, "error": refused}
        # Block redundant re-filing when a candidate cites a non-empty flow set that introduces zero new flows beyond an already finalized candidate.
        if is_web:
            web_pipe = _surface_module("web", "pipeline")
            flow_re = web_pipe._FLOW_ID_REF_RE

            cand_text_flows = set(flow_re.findall(f"{story}\n{new_evidence}"))
            if cand_text_flows:
                for existing in self.store.list_candidates(tid):
                    if str(existing["status"]) not in ("closed", "unproved", "held", "reported"):
                        continue
                    ex_flows = set(
                        flow_re.findall(
                            f"{existing['attacker_story'] or ''}\n{existing['new_evidence'] or ''}"
                        )
                    )
                    for vr in self.store.list_verdicts(int(existing["cand_id"])):
                        if vr["proof_artifacts_json"]:
                            ex_flows.update(flow_re.findall(str(vr["proof_artifacts_json"])))
                    if ex_flows and cand_text_flows <= ex_flows:
                        msg = (
                            f"candidate repeats flow set already covered by finalized candidate #{existing['cand_id']} "
                            f"({', '.join(sorted(cand_text_flows)[:4])}) with zero new evidence flows — "
                            f"capture new proof/control flow(s) before filing"
                        )
                        self.store.append_event("candidate_refused", {"run_id": run["run_id"], "error": msg})
                        return {"ok": False, "error": msg}
        # Non-blocking same-run endpoint/location overlap advisory (implementation.md §3.4)
        advisory: list[str] = []
        loc_set = set(locations)
        for existing in self.store.list_candidates(tid):
            ex_locs = set(safe_json_loads(existing["locations_json"], []))
            overlap = loc_set & ex_locs
            if overlap:
                advisory.append(f"overlaps candidate #{existing['cand_id']} on {sorted(overlap)[0]}")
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
        # Hide mid-run non-final verdicts from hunters (after-r1 §1–§2)
        fb_rows = self.store.verdict_feedback(self.store.get_run(str(run["run_id"])))
        feedback = [
            self._feedback_line(v)
            for v in fb_rows
            if str(self.store.get_candidate(int(v["cand_id"]))["status"]) in ("closed", "reported", "held", "unproved")
        ]
        out_res: dict[str, Any] = {"ok": True, "cand_id": cand_id, "feedback": feedback}
        if advisory:
            out_res["advisory"] = advisory[:3]
        self._maybe_attach_budget(run, out_res)
        return out_res

    _HUNTER_CLOCK_HIDDEN_ROLES: frozenset[str] = frozenset({"cartographer", "web_broad", "web_deep", "chainer"})
    _HUNTER_BUDGET_REVEAL_M: float = 15.0

    def _maybe_attach_budget(self, run: dict[str, Any], out: dict[str, Any]) -> None:
        """Attach `budget` on candidate/verdict responses, respecting Turn-83/85 clock hiding for hunters (>15m left)."""
        budget = self._run_budget_info(run)
        if budget is None:
            return
        if str(run.get("role") or "") in self._HUNTER_CLOCK_HIDDEN_ROLES:
            rem = budget.get("remaining_m")
            if rem is None or float(rem) > self._HUNTER_BUDGET_REVEAL_M:
                return
        out["budget"] = budget

    def _allowed_workspace_roots(self, run: dict[str, Any]) -> tuple[Path, ...]:
        """Return the caller's allowed workspace root directories (notes_path, plus shared_folder if configured)."""
        tid = str(run["target_id"])
        role = str(run["role"])
        roots: list[Path] = [self.notes_path(tid, role, run_id=str(run["run_id"]))]
        if role not in ("final_gate", "verifier"):
            t = self._target(run)
            if t and t["shared_folder"]:
                roots.append(Path(str(t["shared_folder"])))
        return tuple(roots)

    def _run_budget_info(self, run: dict[str, Any]) -> dict[str, float] | None:
        """Return authoritative server-side elapsed/remaining hunt budget so hunters never hallucinate clock drift."""
        from hackbot.core.util import compute_run_budget, parse_iso_ts, utc_now_iso

        started_at = run.get("started_at")
        lockout_s = 0.0
        tid = str(run.get("target_id") or "")
        if tid and started_at:
            try:
                lockout_s = self.store.total_locked_seconds(
                    tid, parse_iso_ts(str(started_at)).timestamp(), parse_iso_ts(utc_now_iso()).timestamp()
                )
            except ValueError:
                lockout_s = 0.0
        return compute_run_budget(self.config, started_at, excluded_seconds=lockout_s)

    # -------------------------------------------------------------------- scope
    def _op_scope(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        t = self._target(run)
        p = self.store.get_program(str(t["program_id"]))
        policy_facts = [
            f["summary"]
            for f in self.store.search_facts("*", program_id=str(t["program_id"]), limit=200)
            if f["fact_kind"] == "policy"
        ]
        policy_text = str(p["policy_text"] or "").strip() if p else ""
        policy_out = list(policy_facts)
        if not policy_out and policy_text:
            policy_out = [ln.strip() for ln in policy_text.splitlines() if ln.strip() and not ln.strip().startswith("#")][:10]
        if str(run["role"]) == "final_gate":
            fg_notes = self.notes_path(str(run["target_id"]), "final_gate", run_id=str(run["run_id"]))
            policy_file = str(fg_notes / "program-policy.md") if (fg_notes / "program-policy.md").is_file() else None
        else:
            shared = Path(str(t["shared_folder"])) if t["shared_folder"] else None
            policy_file = str(shared / "program-policy.md") if (shared and (shared / "program-policy.md").is_file()) else None
        out: dict[str, Any] = {
            "ok": True,
            "program": p["handle"] if p else None,
            "platform": p["platform"] if p else None,
            "anti_ai_status": str(p["anti_ai_status"]) if p else "unknown",
            "scope": safe_json_loads(p["scope_json"], {}) if p else {},
            "policy": policy_out,
            "reporting_bar": severity_floor(str(t["campaign_mode"])),
            "surface": t["surface_type"],
        }
        if policy_text:
            out["policy_text"] = policy_text
        if policy_file:
            out["policy_file"] = policy_file
        return out

    # -------------------------------------------------------------------- prior
    def _op_prior(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Agent 3/4 (code) or verifier/final_gate (web) records its own reading of the candidate it holds;
        only then does it see the earlier work (and for code roles, the earlier proof is applied to its copy)."""
        t = self._target(run)
        is_web = not driver_for(str(t["surface_type"])).uses_workcopy
        workcopy = None if is_web else _surface_module("code", "workcopy")

        cand = self._own_candidate(run, payload.get("cand_id"))
        if cand is None:
            return {"ok": False, "error": f"no candidate {payload.get('cand_id')} on this target"}
        cid, role, rid = int(cand["cand_id"]), str(run["role"]), str(run["run_id"])
        held = self.store.get_run(rid)["current_cand_id"]
        if held is None or int(held) != cid:
            return {"ok": False, "error": f"candidate {cid} isn't yours now" + (f"; you hold candidate {held}" if held is not None else "")}
        first = self.store.get_prior(cid, rid) is None
        if first:
            stance, severity = str(payload.get("stance") or ""), str(payload.get("severity") or "")
            view = str(payload.get("view") or "").strip()
            if stance not in STANCES:
                return {"ok": False, "error": f"--stance is {'|'.join(STANCES)}"}
            if severity not in PRIOR_SEVERITIES:
                return {"ok": False, "error": f"--severity is {'|'.join(PRIOR_SEVERITIES)}"}
            if stance == "real" and severity == "none":
                return {"ok": False, "error": "--stance real needs a severity: if you can't name one, say --stance unsure"}
            if len(view) < 40 or len({w.lower() for w in re.findall(r"[\w./:-]{2,}", view)}) < 8:
                return {"ok": False, "error": "--view: say what you found in the proof/code (reachability, impact, controls) in a few sentences"}
            self.store.add_prior(cand_id=cid, run=self.store.get_run(rid), stance=stance, severity=severity, view=view)
            applied = (
                "Your blind reading is recorded; hunter story, verdicts, and draft report are now unlocked."
                if is_web
                else self._apply_earlier_proof(run, cid, workcopy)
            )
            self.store.append_event("prior", {"cand_id": cid, "role": role, "stance": stance, "severity": severity})
        else:
            applied = "Your reading was already recorded; the earlier work is below."
        out: dict[str, Any] = {"ok": True, "applied": applied, "candidate": self._candidate_view(cand, full=True, run=run)}
        draft = self.store.get_draft(cid)
        if role in ("tiebreaker", "final_gate") and (draft is not None or role == "final_gate"):
            from hackbot.core.paths import SafePathError, safe_write_text

            notes_root = self.notes_path(str(run["target_id"]), role, run_id=str(run["run_id"]))
            notes_root.mkdir(parents=True, exist_ok=True)
            path = notes_root / f"report-{cid}.md"
            if path.is_symlink():
                raise SafePathError(f"refusing to write through symlink: {path}")
            if draft is not None and str(draft["markdown"] or "").strip():
                draft_md = str(draft["markdown"])
            else:
                locs = ", ".join(str(x) for x in safe_json_loads(cand["locations_json"], []))
                draft_md = (
                    f"# {cand['title']}\n\n- **Target:** `{run['target_id']}`\n- **Locations:** {locs}\n\n"
                    f"{cand['attacker_story']}\n"
                )
            if first or not path.exists():  # later calls keep judge's edits
                safe_write_text(notes_root, path, draft_md, encoding="utf-8")
            if role == "final_gate" and str(self._target(run)["surface_type"]) in ("web", "mobile"):
                web_pipeline = _surface_module("web", "pipeline")
                unlocked_overlaps = web_pipeline.unlock_final_gate_evidence_pack(
                    self.store, str(run["target_id"]), cand, notes_root
                )
                if unlocked_overlaps:
                    out["overlapping_candidates"] = unlocked_overlaps
            who = "Agent 3's" if role == "tiebreaker" else "The draft"
            out["draft"] = (
                f"{who} report is in {path}. Check it against your own reading and raw evidence, edit it (wording, "
                "severity, CVSS, CWE, anything wrong), and pass it with --report when you prove the candidate."
            )
        return out

    def _apply_earlier_proof(self, run: dict[str, Any], cand_id: int, workcopy: Any) -> str:
        v = pipeline.earlier_proof(self.store, cand_id, str(run["role"]))
        if v is None:
            return "No earlier agent proved it: your copy stays as it was."
        who = pipeline.ROLE_NUMBER[str(v["role"])]
        results = workcopy.apply(self.work_path(str(run["target_id"]), str(run["role"])), workcopy.load_patches(str(v["change_set_dir"])))
        errors = [f"{r.repo or '(target root)'}: {r.error}" for r in results if not r.ok]
        if errors:
            return f"Agent {who}'s change set did NOT apply cleanly to your copy: {'; '.join(errors)[:600]}"
        return f"Agent {who}'s change set is now applied in your copy."

    # ------------------------------------------------------------------ verdict
    def _builds(self, cand_id: int) -> list[dict[str, Any]]:
        path = self.store.candidate_dir(cand_id) / "builds.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _op_verdict(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        cid_raw = payload.get("cand_id") if payload.get("cand_id") is not None else payload.get("candidate_id")
        cand = self._own_candidate(run, cid_raw)
        if cand is None:
            return {"ok": False, "error": f"no candidate {cid_raw} on this target"}
        cand_id = int(cand["cand_id"])
        role = str(run["role"])
        t = self._target(run)
        is_web = str(t["surface_type"]) in ("web", "mobile")

        # File-based verdict submission (`hb verdict <N> verdict.md` or `verdict_file` / `.md` path)
        vfile = payload.get("verdict_file")
        if not vfile and isinstance(payload.get("file"), str) and str(payload["file"]) not in ("approve", "hold"):
            vfile = payload.get("file")
            payload = {k: v for k, v in payload.items() if k != "file"}
        if vfile:
            try:
                vpath = fs_safe.resolve_confined_path(
                    vfile,
                    self._allowed_workspace_roots(run),
                    require_file=True,
                )
            except (ValueError, OSError) as exc:
                return {"ok": False, "error": f"verdict file rejected: {exc}"}
            web_ops = _surface_module("web", "ops")
            try:
                parsed = web_ops.parse_markdown_submission(vpath)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            # Support `body` as `reason` when markdown prose provides the verdict rationale
            if parsed.get("story") and not parsed.get("reason"):
                parsed["reason"] = parsed["story"]
            payload = {**parsed, **{k: v for k, v in payload.items() if v not in (None, "", [])}}

        verdict = str(payload.get("verdict") or payload.get("decision") or "")
        if vfile and not verdict:
            return {
                "ok": False,
                "error": (
                    f"verdict file {Path(str(vfile)).name!r} is missing YAML frontmatter (`--- ... ---`) "
                    "with `verdict: proved|drop|unproved`"
                ),
            }
        fields: dict[str, Any] = {}
        if payload.get("primitive_summary"):
            fields["primitive_summary"] = str(payload["primitive_summary"]).strip()
        if payload.get("origin_tag"):
            fields["origin_tag"] = str(payload["origin_tag"]).strip()

        if is_web:
            web_pipeline = _surface_module("web", "pipeline")
            is_fg_hold = verdict == "proved" and role == "final_gate" and payload.get("file") == "hold"
            if verdict == "drop":
                fields["drop_rule"] = payload.get("rule") or payload.get("drop_rule")
            if (verdict == "drop" or is_fg_hold) and payload.get("duplicate_of") is not None:
                dup_cand = self._own_candidate(run, payload["duplicate_of"])
                if dup_cand is None:
                    return {"ok": False, "error": f"--duplicate-of {payload['duplicate_of']} isn't a candidate on this target"}
                if int(payload["duplicate_of"]) == cand_id:
                    return {"ok": False, "error": "--duplicate-of names this candidate itself: name the earlier one it repeats"}
                if str(dup_cand["status"] or "") == "closed":
                    return {
                        "ok": False,
                        "error": (
                            f"--duplicate-of {payload['duplicate_of']} points to a closed/dropped candidate; "
                            "duplicate_of must reference an open, held, or reported candidate"
                        ),
                    }
                fields["duplicate_of"] = int(payload["duplicate_of"])
            report: tuple[str, str] | None = None
            report_path: Path | None = None
            filing: tuple[str, str | None] | None = None
            if verdict == "proved" and role == "final_gate" and payload.get("file") in ("approve", "hold"):
                filing = (str(payload["file"]), str(payload.get("hold_reason") or "") or None)
            if verdict == "proved":
                try:
                    proof_fields = driver_for(str(t["surface_type"])).validate_proof(self.config, self.store, run, cand, payload)
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                fields.update(proof_fields)
                report_arg = payload.get("report") or payload.get("report_path")
                if report_arg:
                    notes = self.notes_path(str(run["target_id"]), role, run_id=str(run["run_id"])).resolve()
                    try:
                        path = fs_safe.resolve_confined_path(report_arg, (notes,), require_file=True)
                    except (ValueError, OSError):
                        return {"ok": False, "error": f"--report must be a file in your notes folder {notes} (e.g. {notes}/report-{cand_id}.md)"}
                    markdown = path.read_text(encoding="utf-8", errors="replace")
                    report, report_path = (pipeline.report_title(markdown, str(cand["title"])), markdown), path
            try:
                message, _route = web_pipeline.record_web_verdict(
                    self.store,
                    self.store.get_run(str(run["run_id"])),
                    cand_id,
                    verdict,
                    str(payload.get("reason") or ""),
                    report=report,
                    filing=filing,
                    auto_submit_minutes=self.config.auto_submit_timeout_minutes,
                    notifier=self.notifier,
                    **fields,
                )
            except pipeline.VerdictRefused as exc:
                return {"ok": False, "error": str(exc)}
            # Sync enriched/redacted final report markdown back to disk `report_path` so disk report-<N>.md matches SQLite reports.markdown.
            if report_path is not None and verdict == "proved" and role == "final_gate":
                latest_rep = self.store.conn.execute(
                    "SELECT markdown FROM reports WHERE cand_id=? ORDER BY report_id DESC LIMIT 1",
                    (cand_id,),
                ).fetchone()
                if latest_rep is not None and latest_rep["markdown"]:
                    try:
                        report_path.write_text(str(latest_rep["markdown"]), encoding="utf-8")
                    except OSError:
                        pass
            # Keep web report markdown files on disk so hunters and final_gate never hit missing/vanished draft files.
            out_v: dict[str, Any] = {"ok": True, "message": message}
            if verdict == "proved" and role in ("web_deep", "chainer", "verifier") and report is None:
                out_v["warning"] = (
                    "no --report attached; final_gate will only see your short candidate story "
                    "(pass --report <notes>/report-<slug>.md)"
                )
            self._maybe_attach_budget(run, out_v)
            return out_v

        workcopy = _surface_module("code", "workcopy")
        # The cheap refusals first: a proof's change set is captured and dry-run only for a verdict that can stand.
        held = self.store.get_run(str(run["run_id"]))["current_cand_id"]
        if held is None or int(held) != cand_id:
            return {"ok": False, "error": f"candidate {cand_id} isn't yours now" + (f"; you hold candidate {held}" if held is not None else "")}
        if role in pipeline.BLIND_ROLES and self.store.get_prior(cand_id, str(run["run_id"])) is None:
            return {"ok": False, "error": f"record your own reading first: hb prior {cand_id} --stance real|drop|unsure "
                    "--severity none|low|medium|high|critical --view \"...\"; it then shows you the earlier agents' work"}
        if verdict == "drop":
            fields["drop_rule"] = payload.get("rule")
            if payload.get("duplicate_of") is not None:
                if self._own_candidate(run, payload["duplicate_of"]) is None:
                    return {"ok": False, "error": f"--duplicate-of {payload['duplicate_of']} isn't a candidate on this target"}
                if int(payload["duplicate_of"]) == cand_id:
                    return {"ok": False, "error": "--duplicate-of names this candidate itself: name the earlier one it repeats"}
                fields["duplicate_of"] = int(payload["duplicate_of"])
            if payload.get("same_reason") is not None:
                if str(payload["same_reason"]) not in YES_NO:
                    return {"ok": False, "error": "--same-reason is yes or no"}
                fields["same_reason"] = YES_NO[str(payload["same_reason"])]
        report = None
        report_path = None
        filing = None
        if verdict == "proved" and role == "tiebreaker" and payload.get("file"):
            filing = (str(payload["file"]), str(payload.get("hold_reason") or "") or None)
        if verdict == "proved":
            work = self.work_path(str(run["target_id"]), role)
            shas = self.store.commit_shas(str(run["target_id"]))
            if not shas:  # no commit to diff against: no change set, and the test-only rule couldn't see a thing
                return {"ok": False, "error": "this target has no recorded git commit, so a proof can't be checked; tell the person"}
            for name in ("exploit", "control", "severity", "cvss", "cwe"):
                if not str(payload.get(name) or "").strip():
                    return {"ok": False, "error": f"proved needs --{name}"}
            if payload["severity"] not in ("low", "medium", "high", "critical"):
                return {"ok": False, "error": "--severity is low, medium, high or critical"}
            rubric = " ".join(str(payload.get("rubric") or "").split())
            if why := cvss.check(str(payload["severity"]), str(payload["cvss"]), rubric=rubric):
                return {"ok": False, "error": why}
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
                try:
                    ran = tests_ran(Path(str(last["output_path"])).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    ran = None
                if ran is False:
                    return {"ok": False, "error": (
                        f"your last `hb build` run of `{cmd}` shows no test that ran and passed (all filtered out, ignored or "
                        "skipped, an empty suite, or a runner that printed no count): check the test name or filter, and "
                        "if it did run, rerun it with the runner's verbose or summary output on (e.g. -v)"
                    )}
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
                cvss_vector=cvss.normalize(str(payload["cvss"])),
                cwe=str(payload["cwe"]),
            )
            if payload.get("proof_author") in AGENT_ROLES and role != "prover":
                fields["proof_author"] = payload["proof_author"]
            if payload.get("report"):
                notes = self.notes_path(str(run["target_id"]), role, run_id=str(run["run_id"])).resolve()
                path = Path(str(payload["report"])).resolve()
                if not path.is_relative_to(notes) or not path.is_file():
                    return {"ok": False, "error": f"--report must be a file in your notes folder {notes} (e.g. {notes}/report-{cand_id}.md)"}
                markdown = path.read_text(encoding="utf-8", errors="replace")
                report, report_path = (pipeline.report_title(markdown, str(cand["title"])), markdown), path
        try:
            message, route = pipeline.record_verdict(
                self.store,
                self.store.get_run(str(run["run_id"])),
                cand_id,
                verdict,
                str(payload.get("reason") or "") + (f"\n\nSeverity by the program's own rubric: {rubric}" if verdict == "proved" and rubric else ""),
                report=report,
                filing=filing,
                auto_submit_minutes=self.config.auto_submit_timeout_minutes,
                notifier=self.notifier,
                **fields,
            )
        except pipeline.VerdictRefused as exc:
            return {"ok": False, "error": str(exc)}
        if report_path is not None:
            # The store has it now (as agent 3's draft or agent 4's report); a copy left behind would be read for the
            # next candidate of the same number on a rerun, or by agent 4 before it has formed its own reading.
            report_path.unlink(missing_ok=True)
        return {"ok": True, "message": message}

    # -------------------------------------------------------------------- builds
    async def _reapply_caps(self, grant: buildrunner.Grant) -> None:
        if grant.scope is not None:
            try:
                await buildrunner.set_scope_limits_async(grant.scope, grant.caps.memory_max, grant.caps.swap_max)
            except Exception as exc:
                self.store.append_event("build_caps_error", {"grant": grant.grant_id, "error": str(exc)})

    async def _op_build_start(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Starts a build the gateway runs in the role's sandbox, or reattaches to the same build still running or not
        yet collected (the agent's command was killed at its timeout). Returns at once; `build_poll` follows it."""
        if run["current_cand_id"] is None:
            return {"ok": False, "error": "you hold no candidate: Hackbot sends you one, then build"}
        if str(run["role"]) in pipeline.BLIND_ROLES and self.store.get_prior(int(run["current_cand_id"]), str(run["run_id"])) is None:
            n = run["current_cand_id"]
            return {"ok": False, "error": f"read the code and record your own reading with `hb prior {n}` before you build anything"}
        argv = [str(a) for a in payload.get("argv") or []]
        if not argv:
            return {"ok": False, "error": "hb build -- <command>"}
        tid, role, rid, cid = str(run["target_id"]), str(run["role"]), str(run["run_id"]), int(run["current_cand_id"])
        work = self.work_path(tid, role)
        cwd = str(payload.get("cwd") or "")
        try:
            rel = Path(cwd).resolve().relative_to(work.resolve()).as_posix()
        except ValueError:
            return {"ok": False, "error": f"run hb build inside your work folder {work}"}
        env = buildjobs.clean_env(payload.get("env"))
        jobs = self.build_jobs
        jobs.sweep()
        match = (rid, cid, tuple(argv), str(Path(cwd).resolve()), tuple(sorted(env.items())))
        found = jobs.attachable(match)
        if found is not None:
            return jobs.started(found, reattached=True)
        notes = [f"stopped your earlier build `{shlex.join(j.argv)}`: no hb build was following it, and it held your build "
                 "folder's Cargo lock" for j in jobs.stop_detached(tid, role, "a new hb build of another command started")]
        pin = buildjobs.pinned_toolchain(argv, cwd, work, env)
        if pin is not None:
            env = {**env, "RUSTUP_TOOLCHAIN": pin[0]}
            notes.append(f"using toolchain {pin[0]} from {pin[1]} (rustup reads only the toolchain file above where cargo runs)")
        self.seeds.ensure(tid)
        job_id = new_ulid("build_")
        job = buildjobs.Job(
            job_id=job_id,
            target_id=tid,
            role=role,
            argv=argv,
            cwd=cwd,
            key=buildrunner.normalize_command(argv, work, cwd=cwd),
            sandbox=driver_for(str(self._target(run)["surface_type"])).role_sandbox(
                self.config, self.store, tid, role, run_id=rid
            ),
            dir=jobs.job_dir(job_id),
            env=env,
            run_id=rid,
            cand_id=cid,
            rel_cwd=rel or ".",
            match=match,
            notes=notes,
            prepare=lambda j: self.seeds.prepare_role_folder(j, lambda: self.store.touch_run(rid)),
            on_wait=lambda: self.store.touch_run(rid),
            beat=lambda: self._beat(rid),
            on_done=self._record_build,
        )
        jobs.start(job)
        return jobs.started(job)

    async def _op_build_poll(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        job = self.build_jobs.jobs.get(str(payload.get("job_id") or ""))
        if job is None or job.target_id != str(run["target_id"]) or job.role != str(run["role"]):
            return {"ok": False, "error": f"no build {payload.get('job_id')}: its result was already read, or the gateway "
                    "restarted (which ends every build); run hb build again"}
        try:
            offsets = [int(payload.get(k) or 0) for k in ("out_off", "err_off", "note_off")]
        except (TypeError, ValueError):
            return {"ok": False, "error": "out_off, err_off and note_off are byte and note counts"}
        return self.build_jobs.poll(job, *offsets)

    def _record_build(self, job: buildjobs.Job) -> None:
        """The build's record (`builds.jsonl`, which `proved` checks), written when it ends, followed or not."""
        workcopy = _surface_module("code", "workcopy")

        if not job.ran:
            self.store.append_event("build_not_run", {"run_id": job.run_id, "command": shlex.join(job.argv), "message": job.message})
            return
        res = job.result
        stdout, stderr, truncated = job.output()
        stderr = "".join(f"hb build: {n}\n" for n in job.notes) + stderr
        cand_dir = self.store.candidate_dir(int(job.cand_id or 0))
        out_dir = cand_dir / "builds"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{job.role}-{job.job_id}.txt"
        command = shlex.join(job.argv)
        out_path.write_text(
            f"$ (cd {job.rel_cwd}) {command}\nexit: {job.exit_code}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n"
            + ("[output cut]\n" if truncated else ""),
            encoding="utf-8",
        )
        try:
            t = self.store.get_target(job.target_id)
            digest = workcopy.change_set_hash(
                self.work_path(job.target_id, job.role),
                self.store.commit_shas(job.target_id),
                source_path=Path(str(t["source_path"])),
            )
        except Exception as exc:  # a broken work folder can't match any proof
            digest = f"error:{exc}"
        record = {
            "role": job.role,
            "run_id": job.run_id,
            "command": command,
            "cwd": job.rel_cwd,
            "exit_code": job.exit_code if job.exit_code is not None else -1,
            "killed_at_cap": bool(res and res.oom_killed),
            "peak_bytes": res.peak_bytes if res else None,
            "change_set_hash": digest,
            "output_path": str(out_path),
            "started_at": job.started_at,
            "ended_at": utc_now_iso(),
        }
        with (cand_dir / "builds.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        self.store.append_event("build_done", {**{k: record[k] for k in ("run_id", "command", "exit_code", "killed_at_cap", "peak_bytes")},
                                               **({"stopped": job.stopped} if job.stopped else {})})

    async def _beat(self, run_id: str) -> None:
        """A running build is progress for the watchdog (spec §3.7), for at most `build_cpu_progress_s`."""
        waited = 0.0
        while waited < self.config.build_cpu_progress_s:
            await asyncio.sleep(BUILD_BEAT_S)
            waited += BUILD_BEAT_S
            self.store.touch_run(run_id)

    def check_seeds(self) -> None:
        """Every target whose scout is running gets its seed build (spec §3.7)."""
        for tid in sorted({str(r["target_id"]) for r in self.store.list_runs(status="running", role="scout_lead")}):
            self.seeds.ensure(tid)

    # ------------------------------------------------------- a host agent's sandbox
    def _op_sandbox_spec(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """The sandbox an agent's commands run in, for an agent on Antigravity (agent 4 by default), which runs
        outside Daemon's sandbox."""
        t = self._target(run)
        return {
            "ok": True,
            "hbSandbox": driver_for(str(t["surface_type"])).role_sandbox(
                self.config, self.store, str(run["target_id"]), str(run["role"]), run_id=str(run["run_id"])
            ),
        }

    def _op_env_report(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Store-gated environment failure report from any authenticated agent run (including offline roles)."""
        kind = str(payload.get("kind") or "").strip()
        summary = str(payload.get("summary") or "")
        raw_flow = payload.get("evidence_flow_id")
        evidence_flow_id = str(raw_flow).strip() or None if raw_flow is not None else None
        blocking = bool(payload.get("blocking", False))
        try:
            record = self.store.create_env_report(
                kind=kind,
                summary=summary,
                target_id=str(run["target_id"]),
                run_id=str(run["run_id"]),
                role=str(run["role"]),
                evidence_flow_id=evidence_flow_id,
                blocking=blocking,
            )
        except (ValueError, KeyError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, **record}
