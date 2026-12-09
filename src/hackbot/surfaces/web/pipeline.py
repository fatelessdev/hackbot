"""Web surface candidate verdict routing, Settled Target Ledger, Pass B Chainer, Neon Ideation & Template 1 dispatch."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core import cvss
from hackbot.core.paths import notes_path
from hackbot.core.redact import redact_text
from hackbot.core.store import HuntStore
from hackbot.core.util import safe_json_loads, utc_now_iso
from hackbot.runtime import pipeline

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig

WEB_VERDICT_ROLES = frozenset({"web_deep", "verifier", "jury", "chainer", "final_gate"})
_VERIFIED_PRIM_RE = re.compile(r"VERIFIED\((flow_[A-Za-z0-9_-]+)\)")
_CVSS_IN_TEXT_RE = re.compile(r"CVSS:3\.1/[A-Za-z0-9:/]+")


def _sync_report_cvss_metadata(
    markdown: str,
    *,
    severity: str,
    cvss_vector: str,
    cwe: str,
    decision: str,
    hold_reason: str | None,
) -> str:
    """Ensure every finalized web report markdown body carries the authoritative Final Gate CVSS 3.1
    vector + score, severity, CWE, and Neon HOLD/rescoring rationale so readers never miss them."""
    body = markdown.rstrip()
    norm_vec = ""
    score_str = ""
    if cvss_vector.strip():
        try:
            norm_vec = cvss.normalize(cvss_vector)
            score_str = f"{cvss.base_score(norm_vec):.1f}"
        except cvss.CvssError:
            norm_vec = cvss_vector.strip()

    existing_vecs = set(_CVSS_IN_TEXT_RE.findall(body))
    needs_scoring = bool(norm_vec and (norm_vec not in existing_vecs or len(existing_vecs - {norm_vec}) > 0))
    if not existing_vecs and not norm_vec and (severity or cwe):
        needs_scoring = True

    lines: list[str] = []
    if needs_scoring:
        parts: list[str] = []
        if severity:
            parts.append(f"**Severity:** {severity}")
        if norm_vec:
            score_part = f" ({score_str})" if score_str else ""
            parts.append(f"**CVSS 3.1:** `{norm_vec}`{score_part}")
        if cwe:
            parts.append(f"**CWE:** {cwe}")
        if parts:
            lines.append("- " + " | ".join(parts))

    clean_hold = " ".join(str(hold_reason or "").split()).strip()
    if decision == "hold" and clean_hold and clean_hold not in body:
        lines.append(f"- **Final Gate Decision:** HOLD — {clean_hold}")

    if not lines:
        return markdown
    return f"{body}\n\n## Final Gate Scoring\n" + "\n".join(lines) + "\n"


def record_web_verdict(
    store: HuntStore,
    run: sqlite3.Row,
    cand_id: int,
    verdict: str,
    reason: str,
    *,
    report: tuple[str, str] | None = None,
    filing: tuple[str, str | None] | None = None,
    auto_submit_minutes: int = 10,
    **fields: object,
) -> tuple[str, pipeline.Route]:
    """Record a web role's verdict (Template 1 routing: Plane B `web_deep` / `chainer` skips
    self-verification -> `tiebreak` (`final_gate`); `verifier` / `jury` proves -> `tiebreak`
    or drops -> `closed`; `final_gate` finalizes `reported`/`unproved`/`closed`)."""
    role = str(run["role"])
    if role not in WEB_VERDICT_ROLES:
        raise pipeline.VerdictRefused(f"a {role} session can't record web verdicts")
    if verdict not in ("drop", "proved", "unproved"):
        raise pipeline.VerdictRefused(f"unknown verdict {verdict!r}: use drop, proved or unproved")
    if not reason.strip():
        raise pipeline.VerdictRefused("--reason is required")
    if verdict == "drop" and fields.get("drop_rule") not in pipeline.DROP_RULES:
        raise pipeline.VerdictRefused(f"a drop needs --rule {'|'.join(pipeline.DROP_RULES)}")

    cand = store.get_candidate(cand_id)
    if cand is None or str(cand["target_id"]) != str(run["target_id"]):
        raise pipeline.VerdictRefused(f"no candidate {cand_id} on this target")

    cur_status = str(cand["status"])
    if role != "final_gate" and cur_status in ("reported", "held", "closed", "unproved"):
        raise pipeline.VerdictRefused(
            f"candidate {cand_id} is already finalized ({cur_status}); {role} cannot reopen or re-verdict it"
        )

    if role in ("verifier", "jury", "final_gate"):
        held = run["current_cand_id"]
        if held is None or int(held) != int(cand_id):
            raise pipeline.VerdictRefused(
                f"candidate {cand_id} isn't yours now; you hold candidate {held}" if held is not None else "you hold no candidate now"
            )

    if role in ("web_deep", "chainer"):
        if verdict == "proved":
            route = pipeline.Route("tiebreak")  # Plane B Opus / Chainer skips self-verification -> Fresh Neon final_gate
        elif verdict == "drop":
            route = pipeline.Route("closed", role)
        else:
            route = pipeline.Route("unproved", role)
    elif role in ("verifier", "jury"):
        if verdict == "proved":
            route = pipeline.Route("tiebreak")  # Fresh Neon final_gate
        elif verdict == "drop":
            route = pipeline.Route("closed", role)
        else:
            route = pipeline.Route("unproved", role)
    else:  # final_gate
        if verdict == "proved":
            is_hold = bool(filing is not None and filing[0] == "hold")
            route = pipeline.Route("held" if is_hold else "reported", "final_gate", needs_report=True)
        elif verdict == "unproved":
            route = pipeline.Route("unproved", "final_gate")
        else:
            route = pipeline.Route("closed", "final_gate")

    if route.needs_report:
        if report is None or not pipeline.report_body(report[1]):
            raise pipeline.VerdictRefused("final_gate proved verdict requires a non-empty report (--report)")
        if filing is None or filing[0] not in pipeline.FILING:
            raise pipeline.VerdictRefused("final_gate proved verdict requires --file approve or --file hold")
        if filing[0] == "hold" and not (filing[1] or "").strip():
            raise pipeline.VerdictRefused("--file hold requires --hold-reason")

    # Perform verdict, status, draft, and report writes atomically so a failure can never leave partial state.
    with store.conn:
        store.add_verdict(cand_id=cand_id, run=run, verdict=verdict, reason=reason.strip(), **fields)
        store.set_candidate_status(cand_id, route.status, final_by=route.final_by)
        if run["current_cand_id"] is not None and int(run["current_cand_id"]) == int(cand_id):
            store.set_current_cand(str(run["run_id"]), None)
        if report is not None and not route.needs_report:
            store.set_draft(cand_id=cand_id, run_id=str(run["run_id"]), title=report[0], markdown=report[1])
        filed = ""
        if route.needs_report and report is not None and filing is not None:
            decision, hold_reason = filing
            synced_md = _sync_report_cvss_metadata(
                report[1],
                severity=str(fields.get("severity") or "").strip(),
                cvss_vector=str(fields.get("cvss_vector") or "").strip(),
                cwe=str(fields.get("cwe") or "").strip(),
                decision=decision,
                hold_reason=hold_reason,
            )
            title, markdown = redact_text(report[0]), redact_text(synced_md)
            # Single source of truth: sync final_gate's tightened report & title back to drafts + candidates.
            store.set_draft(cand_id=cand_id, run_id=str(run["run_id"]), title=title, markdown=markdown)
            if title and title != str(cand["title"]):
                store.conn.execute(
                    "UPDATE candidates SET title=?, updated_at=? WHERE cand_id=?",
                    (title, utc_now_iso(), int(cand_id)),
                )
            rid = store.add_report(
                cand_id=cand_id,
                written_by=str(route.final_by or "final_gate"),
                title=title,
                markdown=markdown,
                self_proved=bool(route.self_proved),
                auto_submit_after=utc_now_iso(auto_submit_minutes * 60),
            )
            filed = pipeline.record_filing(store, rid, decision, hold_reason, str(fields.get("severity") or ""))
    store.append_event("verdict", {"cand_id": int(cand_id), "role": role, "verdict": verdict, "next": route.status})
    return f"candidate {cand_id}: {verdict} recorded -> {route.status}{filed}", route


def _stage_final_gate_artifacts(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    cid: int,
    fg_notes: Path,
) -> tuple[list[str], list[str], list[str]]:
    """Copy declared prover artifacts (screenshots, videos, PoCs) into `notes/final_gate/artifacts-<cid>/`
    and return `(staged_paths, proof_flows, control_flows)` from the latest proved verdict."""
    verdicts = store.list_verdicts_with_models(cid)
    latest_proved = next((v for v in reversed(verdicts) if str(v["verdict"]) == "proved"), None)
    if latest_proved is None:
        return [], [], []
    pa = safe_json_loads(latest_proved["proof_artifacts_json"], {})
    if not isinstance(pa, dict):
        return [], [], []
    proof_flows = [str(f) for f in (pa.get("proof_flows") or []) if str(f).strip()]
    control_flows = [str(f) for f in (pa.get("control_flows") or []) if str(f).strip()]
    raw_artifacts = [str(a) for a in (pa.get("artifacts") or []) if str(a).strip()]
    staged: list[str] = []
    if raw_artifacts:
        dest_dir = fg_notes / f"artifacts-{cid}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        for idx, raw_path in enumerate(raw_artifacts):
            src = Path(raw_path)
            if not src.is_file():
                continue
            dst = dest_dir / src.name
            if dst.exists() and dst.resolve() != src.resolve():
                dst = dest_dir / f"{idx}_{src.name}"
            if dst.resolve() != src.resolve():
                shutil.copy2(src, dst)
            staged.append(str(dst))
    return staged, proof_flows, control_flows


def _build_final_gate_evidence_pack(
    store: HuntStore,
    target_id: str,
    cand: sqlite3.Row,
    rep_file: Path,
    proof_flows: list[str],
    control_flows: list[str],
    fg_notes: Path,
) -> tuple[Path, list[dict[str, Any]]]:
    """Deterministically pre-assemble `<notes/final_gate>/evidence-<N>.json` so `final_gate`
    reads all cited flows, lint precheck, and potential duplicate overlap in ONE file read."""
    import gzip
    import re

    from hackbot.surfaces.web import ops as web_ops

    _OBJ_ID_RE = re.compile(r"\b[a-z]{2,12}_[0-9a-f]{8,}\b")
    _SECRET_BODY_KEYS = frozenset(
        {
            "container_credential", "password", "passwd", "secret", "api_key", "apikey",
            "access_token", "refresh_token", "client_secret", "private_key", "session_token",
            "join_code",
        }
    )

    def _extract_flow_object_ids(flow_ids: set[str]) -> set[str]:
        found: set[str] = set()
        for fid in flow_ids:
            obs = store.get_observation(fid)
            if not obs:
                continue
            found.update(_OBJ_ID_RE.findall(str(obs["path_shape"] or "")))
            ent = safe_json_loads(obs["entities_json"], {})
            if isinstance(ent, dict):
                for item in ent.get("auto_ids") or []:
                    if isinstance(item, dict):
                        val = str(item.get("value") or "")
                        if _OBJ_ID_RE.fullmatch(val):
                            found.add(val)
            fpath = Path(str(obs["flow_file_ref"] or ""))
            if fpath.is_file():
                try:
                    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                        raw = json.loads(gz.read())
                    if isinstance(raw, dict):
                        found.update(_OBJ_ID_RE.findall(str(raw.get("url") or "")))
                        rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                        found.update(_OBJ_ID_RE.findall(str(rb or "")[:8192]))
                except (OSError, ValueError):
                    pass
        return found

    cid = int(cand["cand_id"])
    cand_locs = {str(x).strip().lower() for x in safe_json_loads(cand["locations_json"], []) if str(x).strip()}
    cand_flows = {str(f).strip() for f in (*proof_flows, *control_flows) if str(f).strip()}
    cand_objs = _extract_flow_object_ids(cand_flows)
    overlaps: list[dict[str, Any]] = []
    for other in store.list_candidates(target_id):
        ocid = int(other["cand_id"])
        if ocid == cid:
            continue
        olocs = {str(x).strip().lower() for x in safe_json_loads(other["locations_json"], []) if str(x).strip()}
        shared_locs = sorted(cand_locs & olocs)
        oflows: set[str] = set()
        for ov in store.list_verdicts(ocid):
            opa = safe_json_loads(ov["proof_artifacts_json"], {})
            if isinstance(opa, dict):
                for fk in ("proof_flows", "control_flows"):
                    for fid_item in (opa.get(fk) or []):
                        if str(fid_item).strip():
                            oflows.add(str(fid_item).strip())
        shared_flows = sorted(cand_flows & oflows)
        shared_objs = sorted(cand_objs & _extract_flow_object_ids(oflows)) if (cand_objs and oflows) else []
        if shared_locs or shared_flows or len(shared_objs) >= 2:
            overlaps.append(
                {
                    "cand_id": ocid,
                    "title": str(other["title"]),
                    "status": str(other["status"]),
                    **({"shared_locations": shared_locs} if shared_locs else {}),
                    **({"shared_flows": shared_flows} if shared_flows else {}),
                    **({"shared_objects": shared_objs[:10]} if len(shared_objs) >= 2 else {}),
                }
            )

    def _redact_evidence_headers(hdrs: dict[str, Any]) -> dict[str, Any]:
        """Redact live Cookie / Set-Cookie / Authorization / API-key secret values in evidence packs while preserving names & schemes."""
        out: dict[str, Any] = {}
        for k, v in (hdrs or {}).items():
            kl = str(k).lower()
            sv = str(v)
            if kl == "cookie":
                parts = []
                for seg in sv.split(";"):
                    name, eq, _val = seg.strip().partition("=")
                    if eq and name:
                        parts.append(f"{name}=[REDACTED]")
                out[k] = "; ".join(parts) if parts else "[REDACTED]"
            elif kl == "set-cookie":
                segs = sv.split(";")
                first_name, eq, _val = segs[0].strip().partition("=")
                attrs = "; ".join(s.strip() for s in segs[1:] if s.strip())
                red = f"{first_name}=[REDACTED]" if (eq and first_name) else "[REDACTED]"
                out[k] = f"{red}; {attrs}" if attrs else red
            elif kl in ("authorization", "proxy-authorization"):
                parts = sv.strip().split(None, 1)
                out[k] = f"{parts[0]} [REDACTED]" if len(parts) == 2 else "[REDACTED]"
            elif kl in ("x-api-key", "x-auth-token"):
                out[k] = "[REDACTED]"
            else:
                out[k] = v
        return out

    def _redact_evidence_body(body: str | None) -> str | None:
        if not body:
            return body
        stripped = body.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except ValueError:
                return body
            def _scrub(node: Any) -> Any:
                if isinstance(node, dict):
                    return {
                        k: ("[REDACTED]" if str(k).strip().lower() in _SECRET_BODY_KEYS and v not in (None, "") else _scrub(v))
                        for k, v in node.items()
                    }
                if isinstance(node, list):
                    return [_scrub(x) for x in node]
                return node
            return json.dumps(_scrub(parsed), ensure_ascii=True)
        return body

    def _load_flow(fid: str) -> dict[str, Any]:
        obs = store.get_observation(fid)
        if not obs or str(obs["target_id"]) != target_id:
            return {"flow_id": fid, "error": "not_found"}
        fpath = Path(str(obs["flow_file_ref"] or ""))
        req_body = None
        resp_body = ""
        req_hdrs: dict[str, Any] = {}
        resp_hdrs: dict[str, Any] = {}
        url = f"https://{obs['host']}{obs['path_shape']}"
        if fpath.is_file():
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    raw = json.loads(gz.read())
                if isinstance(raw, dict):
                    url = str(raw.get("url") or url)
                    rb = raw.get("request_body")
                    sb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                    req_body = rb if isinstance(rb, str) else (json.dumps(rb) if rb is not None else None)
                    resp_body = sb if isinstance(sb, str) else (json.dumps(sb) if sb is not None else "")
                    req_hdrs = _redact_evidence_headers(web_ops.strip_cdn_noise_headers(raw.get("request_headers") or {}))
                    resp_hdrs = _redact_evidence_headers(
                        web_ops.strip_cdn_noise_headers(raw.get("response_headers") or raw.get("headers") or {})
                    )
            except (OSError, ValueError):
                pass
        ent = safe_json_loads(obs["entities_json"], {})
        clean_req = _redact_evidence_body(req_body)
        clean_resp = _redact_evidence_body(resp_body) or ""
        return {
            "flow_id": fid,
            "ts": obs["ts"],
            "actor": obs["actor_profile"],
            "method": obs["method"],
            "url": url,
            "status": int(obs["status"]),
            "body_len": len(resp_body.encode("utf-8")),
            "signals": ent.get("signals", []) if isinstance(ent, dict) else [],
            "request_headers": req_hdrs,
            "request_body": clean_req[:16_384] if clean_req is not None else None,
            "response_headers": resp_hdrs,
            "response_body": clean_resp[:16_384],
        }

    draft_text = rep_file.read_text(encoding="utf-8", errors="replace") if rep_file.is_file() else ""
    target_flow_ids = {
        str(r["flow_id"])
        for r in store.conn.execute("SELECT flow_id FROM observations WHERE target_id=?", (target_id,)).fetchall()
    }
    pack = {
        "cand_id": cid,
        "title": str(cand["title"]),
        "locations": sorted(cand_locs),
        "overlapping_candidates": overlaps,
        "draft_lint": web_ops.lint_report_text(draft_text, existing_flow_ids=target_flow_ids),
        "proof_flows": [_load_flow(fid) for fid in proof_flows],
        "control_flows": [_load_flow(fid) for fid in control_flows],
    }
    pack_path = fg_notes / f"evidence-{cid}.json"
    pack_path.write_text(json.dumps(pack, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return pack_path, overlaps


def prepare_final_gate_candidate(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    cand: sqlite3.Row,
    fg_run: sqlite3.Row,
    *,
    label: str = "",
) -> str:
    """Assign a `tiebreak` candidate to `final_gate`, materialize `notes/final_gate/report-<N>.md`,
    pre-assemble `evidence-<N>.json`, and stage prover proof artifacts into `notes/final_gate/artifacts-<N>/`."""
    cid = int(cand["cand_id"])
    store.set_current_cand(str(fg_run["run_id"]), cid)
    fg_notes = notes_path(cfg, target_id, "final_gate")
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep_file = fg_notes / f"report-{cid}.md"
    if not rep_file.is_file():
        draft = store.get_draft(cid)
        if draft is not None and str(draft["markdown"] or "").strip():
            rep_file.write_text(str(draft["markdown"]), encoding="utf-8")
        else:
            locs = ", ".join(str(x) for x in safe_json_loads(cand["locations_json"], []))
            rep_file.write_text(
                f"# {cand['title']}\n\n- **Target:** `{target_id}`\n- **Locations:** {locs}\n\n"
                f"{cand['attacker_story']}\n",
                encoding="utf-8",
            )
    staged_artifacts, proof_flows, control_flows = _stage_final_gate_artifacts(store, cfg, target_id, cid, fg_notes)
    pack_path, overlaps = _build_final_gate_evidence_pack(
        store, target_id, cand, rep_file, proof_flows, control_flows, fg_notes
    )
    extras: list[str] = [f"Pre-assembled evidence pack (all cited proof/control flows + lint + overlap check): `{pack_path}`."]
    if proof_flows:
        extras.append(f"Proof flows: {', '.join(proof_flows)}.")
    if control_flows:
        extras.append(f"Control flows: {', '.join(control_flows)}.")
    if overlaps:
        ov_str = ", ".join(f"cand #{o['cand_id']} ({o['title']})" for o in overlaps[:3])
        extras.append(f"POTENTIAL DUPLICATE/CHAIN OVERLAP with {ov_str} — check whether this is a distinct root cause or should use `--duplicate-of` / `--file hold`.")
    if staged_artifacts:
        extras.append(f"Staged proof artifacts (readable in your notes folder): {', '.join(staged_artifacts)}.")
    extra_str = (" " + " ".join(extras)) if extras else ""
    prefix = f"Final Gate review for {label} candidate {cid}" if label else f"Final gate review for proved candidate {cid}"
    return (
        f"{prefix}: `{cand['title']}`. Draft report is at `{rep_file}`.{extra_str} "
        f"Start by reading `{pack_path}` and `{rep_file}` (plus `hb scope` and `hb candidate show {cid}`; fetch additional flows via `hb obs get <flow_id>` ONLY if needed; do NOT anchor on hunter `shared/attack-targets.md` or `shared/primitives.md`; never inspect `var/flows/` or `/opt/hb-tools/bin/hb`; put helper files in `{fg_notes}/scratch/`). "
        f"Verify strictly from raw gateway flows: (1) distinct non-duplicate root cause (check any overlapping_candidates shared locations/flows), (2) proof vs negative control (zero overlap), (3) observed-impact CVSS 3.1 (`hb cvss` is authoritative — copy its exact score verbatim, never hand-compute), (4) `hb report lint {rep_file}` clean (zero leaked paths/tokens, zero truncated hex ellipses, coherent CVSS score & Severity). "
        f"Stay focused on this candidate (`<= 12` tool calls): if borderline, under-evidenced, or lacking demonstrated impact, record `--file hold --hold-reason \"...\"` immediately instead of chasing unrelated endpoints. "
        f"Write `{fg_notes}/verdict-{cid}.md` with YAML frontmatter "
        f"(`verdict: proved`, `proof_flows: [flow_...]`, `control_flows: [flow_...]`, `severity: <low|medium|high|critical matching CVSS>`, `cvss: \"CVSS:3.1/...\"`, `cwe: CWE-...`, `reason: \"...\"`) "
        f"and run `hb verdict {cid} {fg_notes}/verdict-{cid}.md --report {rep_file} --file approve` (or `--file hold --hold-reason \"...\"`, or `hb verdict {cid} drop --rule ... --reason \"...\"`)."
    )


def dispatch_fresh_final_gate(
    orch: Any,
    target_id: str,
    tiebreaks: list[Any],
    *,
    label: str = "",
) -> None:
    """Enforce Fresh Judge Per Finding: close any drained `final_gate` session and spawn a fresh session per candidate."""
    store: HuntStore = orch.store
    fg_live = store.live_run(target_id, "final_gate")
    if fg_live is not None and fg_live["current_cand_id"] is None:
        is_idle = True if not getattr(orch, "idle", None) else bool(orch.idle(fg_live))
        if is_idle:
            rid = str(fg_live["run_id"])
            store.update_run_status(rid, "done", ended=True)
            if hasattr(orch, "outbox"):
                orch.outbox.append(("end", rid, ""))
            fg_live = None
    if tiebreaks and fg_live is None:
        fg_run = orch.new_run(target_id, "final_gate") or store.live_run(target_id, "final_gate")
        if fg_run is not None:
            prepare_final_gate_candidate(store, orch.cfg, target_id, tiebreaks[0], fg_run, label=label)


def close_idle_final_gate_if_drained(
    orch: Any,
    target_id: str,
    *,
    producers_done: bool,
    tiebreaks: list[Any],
) -> bool:
    """Close an idle `final_gate` run once all upstream producers are done and no `tiebreak` candidates remain.
    Prevents targets from deadlocking in `scouting` after `final_gate` finishes its last candidate."""
    if not producers_done or tiebreaks:
        return False
    store: HuntStore = orch.store
    fg_live = store.live_run(target_id, "final_gate")
    if fg_live is None:
        return True
    if fg_live["current_cand_id"] is not None:
        return False
    rid = str(fg_live["run_id"])
    store.update_run_status(rid, "done", ended=True)
    if hasattr(orch, "outbox"):
        orch.outbox.append(("end", rid, ""))
    return True


def settled_target_ledger(store: HuntStore, target_id: str) -> list[dict[str, Any]]:
    """Build structured Settled Target Ledger items for Pass B Chainer (`implementation.md §3.5`).
    Strictly excludes any dropped/unproved candidate whose latest verdict has `primitive_summary IS NULL`
    (so hallucinated FPs never pollute Pass B Chainer!)."""
    ledger: list[dict[str, Any]] = []
    for cand in store.list_candidates(target_id):
        cid = int(cand["cand_id"])
        verdicts = store.list_verdicts_with_models(cid)
        if not verdicts:
            continue
        latest = verdicts[-1]
        is_proved = str(latest["verdict"]) == "proved"
        prim = str(latest["primitive_summary"] or "").strip()
        if not is_proved and not prim:
            continue
        ledger.append(
            {
                "cand_id": cid,
                "title": str(cand["title"]),
                "locations": safe_json_loads(cand["locations_json"], []),
                "status": str(cand["status"]),
                "verdict": str(latest["verdict"]),
                "drop_rule": latest["drop_rule"],
                "severity": latest["severity"],
                "primitive_summary": prim or str(cand["title"]),
                "proof_artifacts": safe_json_loads(latest["proof_artifacts_json"], {}),
                "origin_tag": latest["origin_tag"],
            }
        )
    return ledger


def _read_parked_primitives(shared_folder: Path) -> list[str]:
    """Read `VERIFIED(flow_id)` parked primitive lines from `<shared>/primitives.md`."""
    p = shared_folder / "primitives.md"
    if not p.is_file():
        return []
    out: list[str] = []
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and _VERIFIED_PRIM_RE.search(line):
            out.append(line.lstrip("-* ").strip())
    return out


def render_settled_ledger(store: HuntStore, cfg: "HackbotConfig", target_id: str) -> tuple[Path, dict[str, Any]]:
    """Compile the `<= 150`-line Settled Target Ledger into `notes/chainer/settled-ledger.md`
    (implementation.md §3.5: 4 sections — Proved Findings, Real Failed/Unproved Primitives,
    Parked `VERIFIED(flow_id)` Primitives, and Twin/Actor-Object Summary)."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    handle = str(p["handle"]) if p else target_id
    shared = Path(str(t["shared_folder"]))

    entries = settled_target_ledger(store, target_id)
    proved = [e for e in entries if e["verdict"] == "proved"]
    real_failed = [e for e in entries if e["verdict"] != "proved"]
    parked = _read_parked_primitives(shared)
    guard_holds = [e for e in real_failed if e.get("drop_rule") == "guard-holds"]

    routes = store.read_twin_sidecar(handle, "routes")
    gql_ops = store.read_twin_sidecar(handle, "graphql_ops")
    sinks = store.read_twin_sidecar(handle, "sinks")
    objs = store.list_actor_objects(target_id)
    workflows = store.list_workflows(target_id)

    obj_summary = ", ".join(f"{o['actor']}:{o['entity_type']}.{o['field_name']}={o['value']}" for o in objs[:10]) or "none"
    wf_summary = ", ".join(f"{w['workflow_id']}({w['name']})" for w in workflows[:6]) or "none"

    lines: list[str] = [
        f"# Settled Target Ledger — {handle} (`{target_id}`)",
        "",
        "## 1. Proved Findings",
        *(
            [
                f"- **#{e['cand_id']} [{e['severity'] or 'n/a'}]** {e['title']} "
                f"(flows={e['proof_artifacts'].get('proof_flows', [])}, locs={e['locations'][:2]})"
                for e in proved[:25]
            ]
            or ["- *(none yet)*"]
        ),
        "",
        "## 2. Real Failed / Unproved Primitives (`primitive_summary IS NOT NULL`)",
        *(
            [
                f"- **#{e['cand_id']} [{e['verdict']}/{e['drop_rule'] or 'unproved'}]** {e['primitive_summary']}"
                for e in real_failed[:35]
            ]
            or ["- *(none)*"]
        ),
        "",
        "## 3. Parked `VERIFIED(flow_id)` Primitives (`shared/primitives.md`)",
        *([f"- {line}" for line in parked[:30]] or ["- *(none)*"]),
        "",
        "## 4. Twin & Seeded-Object Summary",
        f"- **Routes ({len(routes)}):** {', '.join(routes[:15]) or 'none'}",
        f"- **GraphQL Ops ({len(gql_ops)}):** {', '.join(gql_ops[:12]) or 'none'}",
        f"- **Sinks ({len(sinks)}):** {', '.join(sinks[:10]) or 'none'}",
        f"- **Actor Objects ({len(objs)}):** {obj_summary}",
        f"- **Workflows ({len(workflows)}):** {wf_summary}",
    ]

    dest = notes_path(cfg, target_id, "chainer") / "settled-ledger.md"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines[:150]) + "\n", encoding="utf-8")
    meta = {
        "proved_count": len(proved),
        "real_primitive_count": len(real_failed) + len(parked),
        "guard_holds_count": len(guard_holds),
        "total_primitives": len(proved) + len(real_failed) + len(parked),
        "ledger_path": str(dest),
    }
    return dest, meta


def should_spawn_chainer(store: HuntStore, cfg: "HackbotConfig", target_id: str) -> bool:
    """Spawn Pass B Chainer only when >= 2 settled primitives exist OR >= 1 `guard-holds` / proved sibling pattern."""
    _path, meta = render_settled_ledger(store, cfg, target_id)
    return meta["total_primitives"] >= 2 or meta["guard_holds_count"] >= 1


def build_neon_ideation_prompt(store: HuntStore, cfg: "HackbotConfig", target_id: str) -> str | None:
    """Optional Neon 1-turn read-only chain ideation prompt when Pass B finds 0 chains on >= 3 real primitives."""
    path, meta = render_settled_ledger(store, cfg, target_id)
    if meta["total_primitives"] < 3:
        return None
    ledger_text = path.read_text(encoding="utf-8", errors="replace")
    return (
        f"Review the Settled Target Ledger for `{target_id}` after Pass B found 0 chains on "
        f"{meta['total_primitives']} real primitives. Do NOT run live probes. "
        'Return JSON listing 0-3 concrete, testable chains: '
        '`[{"title": "...", "chain_of": [1, 2], "endpoints": ["..."], "attack_steps": ["..."], "expected_proof": "..."}]`, '
        "or `[]` if none exist.\n\n"
        + ledger_text
    )


def parse_neon_ideation_response(raw_text: str) -> list[dict[str, Any]]:
    """Extract 0-3 validated chain hypotheses from Neon's 1-turn JSON reply."""
    text = (raw_text or "").strip()
    m = re.search(r"\[.*\]", text, re.S)
    if not m:
        return []
    try:
        parsed = json.loads(m.group(0))
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, Any]] = []
    for item in parsed[:3]:
        if isinstance(item, dict) and item.get("title") and item.get("attack_steps"):
            out.append(
                {
                    "title": str(item["title"]).strip(),
                    "chain_of": [int(x) for x in (item.get("chain_of") or []) if str(x).isdigit()],
                    "endpoints": [str(x) for x in (item.get("endpoints") or [])],
                    "attack_steps": [str(x) for x in (item.get("attack_steps") or [])],
                    "expected_proof": str(item.get("expected_proof") or "").strip(),
                }
            )
    return out


def candidate_priority_key(store: HuntStore, cand: sqlite3.Row) -> tuple[int, int]:
    """Priority verification queue (§3.7 #7): OOB / CANARY_LEAK / chain_of / High|Critical first."""
    story = str(cand["attacker_story"] or "").lower()
    chain_of = safe_json_loads(cand["chain_of_json"], [])
    score = 50
    if "oob_hit" in story or "interactsh" in story:
        score -= 30
    if "canary_leak" in story or "workflow_broken" in story:
        score -= 25
    if chain_of:
        score -= 20
    if any(w in story for w in ("critical", "high", "account takeover", "rce", "ssrf", "cross-tenant")):
        score -= 10
    return (score, int(cand["cand_id"]))


def start_web_target(orch: Any, target_id: str) -> None:
    """Template 0/1 startup: optional 0-token live Stage-0 collection -> lazy Stage-0 cartographer."""
    if getattr(orch.cfg, "stage0_live_collect", False):
        from hackbot.surfaces.web.stage0 import collect_live_stage0

        collect_live_stage0(
            orch.store,
            orch.cfg,
            target_id,
            allow_local_fixture_scope=bool(getattr(orch.cfg, "allow_local_fixture_scope", False)),
        )
    orch.new_run(target_id, "cartographer")


def on_web_run_turn_end(orch: Any, run: Any, assistant_output: str) -> None:
    """Mark non-candidate Template-0/1 web runs (`cartographer`, `web_broad`, `web_deep`, `chainer`) done on clean turn end."""
    del assistant_output
    rid = str(run["run_id"])
    orch.store.update_run_status(rid, "done", ended=True)


def variant_first_message(
    cfg: "HackbotConfig",
    store: HuntStore,
    *,
    run: Any,
    target: Any,
    base_text: str,
    work_path: Path | None = None,
    notes_path: Path | None = None,
) -> str | None:
    """Template 0 uses the standard `prompts-web.md` opening prompt unmodified."""
    del cfg, store, run, target, base_text, work_path, notes_path
    return None


def variant_role_options(
    cfg: "HackbotConfig",
    store: HuntStore,
    *,
    run: Any,
    target: Any,
) -> dict[str, Any]:
    """Template 0 role options hook (variants may override, e.g., Var 06 offline `web_broad`)."""
    del cfg, store, run, target
    return {}


def dispatch_web_target(orch: Any, target_id: str) -> None:
    """Template 1 lazy stage-gated dispatch for web targets (implementation.md §3.5, §3.7 #6-#7)."""
    store: HuntStore = orch.store
    cfg = orch.cfg
    t = store.get_target(target_id)
    if t is None:
        return
    shared = Path(str(t["shared_folder"]))
    dossier_ready = (shared / "surface-dossier.md").is_file()

    # 1. Stage 0 -> Stage 1 lazy transition (spawn web_broad & web_deep once dossier exists & cartographer is done or ready).
    # Count only `running`/`done` runs as completed so an `errored`/`ended` run (e.g. after web_proxy_dead or timeout)
    # cleanly respawns on resume instead of closing the target early.
    runs = store.list_runs(target_id=target_id)
    carto_live = store.live_run(target_id, "cartographer")
    has_carto_done = any(r["role"] == "cartographer" and str(r["status"]) == "done" for r in runs)
    has_broad = any(r["role"] == "web_broad" and str(r["status"]) in ("running", "done") for r in runs)
    has_deep = any(r["role"] == "web_deep" and str(r["status"]) in ("running", "done") for r in runs)
    if not dossier_ready and carto_live is None and not has_carto_done and not has_broad and not has_deep:
        orch.new_run(target_id, "cartographer")
    elif dossier_ready and carto_live is None:
        if not has_broad:
            orch.new_run(target_id, "web_broad")
            has_broad = True
        if not has_deep:
            orch.new_run(target_id, "web_deep")
            has_deep = True

    cands = store.list_candidates(target_id)
    queued = sorted([c for c in cands if str(c["status"]) == "queued"], key=lambda c: candidate_priority_key(store, c))
    tiebreaks = sorted([c for c in cands if str(c["status"]) == "tiebreak"], key=lambda c: candidate_priority_key(store, c))

    # 2. Lazily spawn verifier ONLY when queued candidates exist (and enforce priority order)
    if queued:
        ver_live = store.live_run(target_id, "verifier")
        if ver_live is None:
            orch.new_run(target_id, "verifier")
        elif ver_live["current_cand_id"] is None and getattr(orch, "idle", None) and orch.idle(ver_live):
            top = queued[0]
            cid = int(top["cand_id"])
            store.set_candidate_status(cid, "checking")
            store.set_current_cand(str(ver_live["run_id"]), cid)
            orch.post(ver_live, f"Verify candidate {cid}: `{top['title']}`. Inspect `hb candidate show {cid}` and raw flows, then submit `hb verdict {cid} ...`.")

    # 3. Lazily spawn a Fresh Neon final_gate session per tiebreak candidate (zero cross-candidate context leakage)
    dispatch_fresh_final_gate(orch, target_id, tiebreaks)

    # 4. Stage 1 + Pass A drained -> render Settled Target Ledger & lazily spawn Pass B Chainer (if worthwhile)
    stage1_live = any(store.live_run(target_id, r) is not None for r in ("cartographer", "web_broad", "web_deep"))
    pass_a_pending = bool(queued) or any(str(c["status"]) in ("proving", "checking") for c in cands)
    has_chainer = any(r["role"] == "chainer" and str(r["status"]) in ("running", "done") for r in store.list_runs(target_id=target_id))
    if not stage1_live and not pass_a_pending and not has_chainer and (has_broad or has_deep):
        ver_live = store.live_run(target_id, "verifier")
        if ver_live is not None:
            store.update_run_status(str(ver_live["run_id"]), "done", ended=True)
            orch.outbox.append(("end", str(ver_live["run_id"]), ""))
        if should_spawn_chainer(store, cfg, target_id):
            store.set_target_status(target_id, "chaining")
            orch.new_run(target_id, "chainer")
        elif close_idle_final_gate_if_drained(orch, target_id, producers_done=True, tiebreaks=tiebreaks):
            store.set_target_status(target_id, "done")
            store.append_event("target_done", {"target_id": target_id})
    elif not stage1_live and not pass_a_pending and has_chainer:
        chainer_done = store.live_run(target_id, "chainer") is None
        if close_idle_final_gate_if_drained(orch, target_id, producers_done=chainer_done, tiebreaks=tiebreaks):
            if str(t["status"]) != "done":
                store.set_target_status(target_id, "done")
                store.append_event("target_done", {"target_id": target_id})
