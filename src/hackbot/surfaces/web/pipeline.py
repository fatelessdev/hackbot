"""Web surface candidate verdict routing, Settled Target Ledger, Step 0 recon & direct var-04-solo pipeline dispatch."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

from hackbot.core import cvss, fs_safe
from hackbot.core.config import MAX_REPLAYS_PER_DOCKET
from hackbot.core.flows import load_raw_flow
from hackbot.core.models import Fact, is_anti_ai_eligible
from hackbot.core.paths import notes_path, safe_mkdir, safe_write_text
from hackbot.core.redact import redact_body_text, redact_data, redact_headers, redact_text, redact_url
from hackbot.core.report_lint import format_lint_errors, lint_report_text
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, safe_json_loads, utc_now_iso
from hackbot.runtime import pipeline

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig

WEB_VERDICT_ROLES = frozenset({"web_deep", "verifier", "chainer", "final_gate"})
_VERIFIED_PRIM_RE = re.compile(r"VERIFIED\((flow_[A-Za-z0-9_-]+)\)")
_FLOW_ID_REF_RE = re.compile(r"\bflow_[A-Za-z0-9_-]{8,}\b")
_CVSS_IN_TEXT_RE = re.compile(r"CVSS:3\.1/[A-Za-z0-9:/]+")


def _sync_report_cvss_metadata(
    markdown: str,
    *,
    severity: str,
    cvss_vector: str,
    cwe: str,
) -> str:
    """Ensure every finalized web report markdown body carries the authoritative Final Gate CVSS 3.1
    vector + score, severity, and CWE (internal HOLD rationales stay in `reports.neon_note`, never in submission text)."""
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

    if not lines:
        return markdown
    return f"{body}\n\n## Final Gate Scoring\n" + "\n".join(lines) + "\n"


def _same_family_or_model(
    fg_run: sqlite3.Row | dict[str, Any] | None,
    rep_run: sqlite3.Row | dict[str, Any] | None,
) -> tuple[bool, str]:
    """Return `(is_same, label)` for cross-family final_gate checks.

    Never treats literal `"unknown" == "unknown"` as same-family; falls back to normalized
    `model_id` equality when `model_family` is missing or `"unknown"`.
    """
    if fg_run is None or rep_run is None:
        return False, ""
    fg_keys = fg_run.keys() if hasattr(fg_run, "keys") else ()
    rep_keys = rep_run.keys() if hasattr(rep_run, "keys") else ()
    fg_fam = str(fg_run["model_family"] or "").strip().lower() if "model_family" in fg_keys else ""
    rep_fam = str(rep_run["model_family"] or "").strip().lower() if "model_family" in rep_keys else ""
    if fg_fam and rep_fam and fg_fam != "unknown" and rep_fam != "unknown":
        return (fg_fam == rep_fam), fg_fam
    fg_mid = str(fg_run["model_id"] or "").strip().lower() if "model_id" in fg_keys else ""
    rep_mid = str(rep_run["model_id"] or "").strip().lower() if "model_id" in rep_keys else ""
    if fg_mid and rep_mid and fg_mid == rep_mid:
        return True, fg_mid
    return False, ""


def _extract_location_api_prefixes(locations: set[str]) -> set[str]:
    """Extract specific >=3-segment API path prefixes (e.g. `/api/partner/v1`) for cross-endpoint root-cause overlap."""
    prefixes: set[str] = set()
    for loc in locations:
        raw = str(loc or "").strip()
        if not raw:
            continue
        # Strip leading HTTP method if present (e.g. "GET https://..." or "POST /api/...")
        parts = raw.split(None, 1)
        target = parts[1].strip() if len(parts) == 2 and parts[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else raw
        parsed = urlsplit(target)
        path = parsed.path if parsed.scheme else target.split("?", 1)[0]
        segs = [s.lower() for s in path.split("/") if s and not s.startswith(":") and not s.startswith("{")]
        if len(segs) >= 3:
            # Require a specific multi-segment prefix (skip generic 1-2 segment roots like /api/v1)
            prefix = "/" + "/".join(segs[:3])
            host = (parsed.hostname or "").lower()
            prefixes.add(f"{host}{prefix}" if host else prefix)
    return prefixes


def _extract_cwes_from_verdicts(verdicts: list[sqlite3.Row]) -> set[str]:
    cwes: set[str] = set()
    for v in verdicts:
        raw = str(v["cwe"] or "").strip().upper()
        if re.fullmatch(r"CWE-\d+", raw):
            cwes.add(raw)
    return cwes


def _compute_candidate_overlaps(
    store: HuntStore,
    target_id: str,
    cand: sqlite3.Row,
    proof_flows: list[str],
    control_flows: list[str],
    *,
    extract_flow_objects: Callable[[set[str]], set[str]] | None = None,
    cand_objs: set[str] | None = None,
    include_titles: bool = False,
) -> list[dict[str, Any]]:
    """Compute structural + cross-endpoint (CWE / API prefix) overlap metadata against sibling candidates.

    Pre-prior (`include_titles=False`): strictly neutral — never includes sibling titles, hunter stories, or verdicts.
    Post-prior (`include_titles=True`): adds sibling `title` so `final_gate` can evaluate cross-endpoint duplicates.
    """
    cid = int(cand["cand_id"])
    cand_locs = {str(x).strip().lower() for x in safe_json_loads(cand["locations_json"], []) if str(x).strip()}
    cand_prefixes = _extract_location_api_prefixes(cand_locs)
    cand_cwes = _extract_cwes_from_verdicts(store.list_verdicts(cid))
    cand_flows = {str(f).strip() for f in (*proof_flows, *control_flows) if str(f).strip()}
    eff_cand_objs = cand_objs if cand_objs is not None else (extract_flow_objects(cand_flows) if extract_flow_objects else set())
    cand_chain_of = {int(x) for x in safe_json_loads(cand["chain_of_json"], []) if str(x).isdigit()}

    overlaps: list[dict[str, Any]] = []
    for other in store.list_candidates(target_id):
        ocid = int(other["cand_id"])
        if ocid == cid:
            continue
        ostatus = str(other["status"] or "")
        olocs = {str(x).strip().lower() for x in safe_json_loads(other["locations_json"], []) if str(x).strip()}
        shared_locs = sorted(cand_locs & olocs)
        other_verdicts = store.list_verdicts(ocid)
        oflows: set[str] = set()
        for ov in other_verdicts:
            opa = safe_json_loads(ov["proof_artifacts_json"], {})
            if isinstance(opa, dict):
                for fk in ("proof_flows", "control_flows"):
                    for fid_item in (opa.get(fk) or []):
                        if str(fid_item).strip():
                            oflows.add(str(fid_item).strip())
        shared_flows = sorted(cand_flows & oflows)
        shared_objs = (
            sorted(eff_cand_objs & extract_flow_objects(oflows))
            if (eff_cand_objs and oflows and extract_flow_objects is not None)
            else []
        )
        other_chain_of = {int(x) for x in safe_json_loads(other["chain_of_json"], []) if str(x).isdigit()}
        chain_relation = (
            "chains_on" if ocid in cand_chain_of else ("chained_by" if cid in other_chain_of else None)
        )
        # Cross-endpoint root-cause overlap against active/reported/held siblings (ignore closed/dropped non-bugs)
        shared_cwes: list[str] = []
        shared_prefixes: list[str] = []
        if ostatus != "closed":
            if cand_cwes:
                shared_cwes = sorted(cand_cwes & _extract_cwes_from_verdicts(other_verdicts))
            if cand_prefixes:
                shared_prefixes = sorted(cand_prefixes & _extract_location_api_prefixes(olocs))
        if shared_locs or shared_flows or shared_objs or chain_relation or shared_cwes or shared_prefixes:
            entry: dict[str, Any] = {
                "cand_id": ocid,
                "status": ostatus,
                "locations": sorted(olocs)[:6],
                **({"title": str(other["title"])} if include_titles else {}),
                **({"chain_relation": chain_relation} if chain_relation else {}),
                **({"shared_locations": shared_locs} if shared_locs else {}),
                **({"shared_flows": shared_flows} if shared_flows else {}),
                **({"shared_objects": shared_objs[:10]} if shared_objs else {}),
                **({"shared_cwe": shared_cwes} if shared_cwes else {}),
                **({"shared_api_prefix": shared_prefixes[:4]} if shared_prefixes else {}),
            }
            overlaps.append(entry)
    return overlaps


def unlock_final_gate_evidence_pack(
    store: HuntStore,
    target_id: str,
    cand: sqlite3.Row,
    fg_notes: Path,
) -> list[dict[str, Any]]:
    """Post-prior unlock: refresh `evidence-<cid>.json` with candidate `title`, `locations`,
    and unlocked sibling titles in `overlapping_candidates` (preserving pre-computed shared_objects)."""
    from hackbot.core.paths import safe_write_text

    cid = int(cand["cand_id"])
    sib_titles = {int(r["cand_id"]): str(r["title"]) for r in store.list_candidates(target_id)}
    pack_file = fg_notes / f"evidence-{cid}.json"
    unlocked_overlaps: list[dict[str, Any]] = []
    if pack_file.is_file() and not pack_file.is_symlink():
        try:
            pack_doc = json.loads(pack_file.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            pack_doc = None
        if isinstance(pack_doc, dict):
            cand_locs = sorted({str(x).strip().lower() for x in safe_json_loads(cand["locations_json"], []) if str(x).strip()})
            pack_doc["title"] = str(cand["title"])
            pack_doc["locations"] = cand_locs
            raw_ovs = pack_doc.get("overlapping_candidates") or []
            if isinstance(raw_ovs, list):
                for ov in raw_ovs:
                    if isinstance(ov, dict):
                        ov_copy = dict(ov)
                        ocid = int(ov_copy.get("cand_id") or 0)
                        if ocid in sib_titles:
                            ov_copy["title"] = sib_titles[ocid]
                        unlocked_overlaps.append(ov_copy)
                pack_doc["overlapping_candidates"] = unlocked_overlaps
            safe_write_text(
                fg_notes,
                pack_file,
                json.dumps(pack_doc, indent=2, ensure_ascii=True) + "\n",
                encoding="utf-8",
            )
    return unlocked_overlaps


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
    notifier: Callable[[str, dict[str, Any]], Any] | None = None,
    **fields: object,
) -> tuple[str, pipeline.Route]:
    """Record a web role's verdict (Template 1 routing: Plane B `web_deep` / `chainer` skips
    self-verification -> `tiebreak` (`final_gate`); `verifier` proves -> `tiebreak`
    or drops -> `closed`; `final_gate` finalizes `reported`/`unproved`/`closed`)."""
    role = str(run["role"])
    if role not in WEB_VERDICT_ROLES:
        raise pipeline.VerdictRefused(f"a {role} session can't record web verdicts")
    if verdict.strip().lower() == "hold":
        raise pipeline.VerdictRefused(
            "verdict 'hold' is not a status — to hold a candidate for review, set `verdict: proved` "
            "with `--report <report.md> --file hold --hold-reason \"...\"` (plus proof_flows, control_flows, severity, cvss, cwe)"
        )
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

    if role in ("verifier", "final_gate"):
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
    elif role == "verifier":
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

    session_secrets = store.active_session_secrets(str(cand["target_id"]))
    final_title = ""
    final_markdown = ""
    if route.needs_report:
        if report is None or not pipeline.report_body(report[1]):
            raise pipeline.VerdictRefused("final_gate proved verdict requires a non-empty report (--report)")
        if filing is None or filing[0] not in pipeline.FILING:
            raise pipeline.VerdictRefused("final_gate proved verdict requires --file approve or --file hold")
        if filing[0] == "hold" and not (filing[1] or "").strip():
            raise pipeline.VerdictRefused("--file hold requires --hold-reason")
        synced_md = _sync_report_cvss_metadata(
            report[1],
            severity=str(fields.get("severity") or "").strip(),
            cvss_vector=str(fields.get("cvss_vector") or "").strip(),
            cwe=str(fields.get("cwe") or "").strip(),
        )
        final_title = redact_text(report[0], extra_secrets=session_secrets)
        final_markdown = redact_text(synced_md, extra_secrets=session_secrets)
        target_flow_ids = {
            str(r["flow_id"])
            for r in store.conn.execute("SELECT flow_id FROM observations WHERE target_id=?", (str(run["target_id"]),)).fetchall()
        }
        lint_res = lint_report_text(final_markdown, existing_flow_ids=target_flow_ids, extra_secrets=session_secrets)
        if not lint_res["ok"]:
            raise pipeline.VerdictRefused(format_lint_errors(lint_res))

    # Perform verdict, status, draft, and report writes atomically so a failure can never leave partial state.
    with store.conn:
        store.add_verdict(cand_id=cand_id, run=run, verdict=verdict, reason=reason.strip(), **fields)
        store.set_candidate_status(cand_id, route.status, final_by=route.final_by)
        if run["current_cand_id"] is not None and int(run["current_cand_id"]) == int(cand_id):
            store.set_current_cand(str(run["run_id"]), None)
        if report is not None and not route.needs_report:
            store.set_draft(
                cand_id=cand_id,
                run_id=str(run["run_id"]),
                title=redact_text(report[0], extra_secrets=session_secrets),
                markdown=redact_text(report[1], extra_secrets=session_secrets),
            )
        filed = ""
        if route.needs_report and report is not None and filing is not None:
            decision, hold_reason = filing
            title, markdown = final_title, final_markdown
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
            filed = pipeline.record_filing(store, rid, decision, hold_reason, str(fields.get("severity") or ""), notifier=notifier)
    same_family_gate = False
    if role == "final_gate":
        rep_run = store.get_run(str(cand["reporter_run_id"])) if cand["reporter_run_id"] else None
        same_family_gate, _sf_label = _same_family_or_model(run, rep_run)

    store.append_event(
        "verdict",
        {
            "cand_id": int(cand_id),
            "role": role,
            "verdict": verdict,
            "next": route.status,
            **({"filing": filing[0]} if role == "final_gate" and filing is not None else {}),
            **({"same_family_gate": True} if same_family_gate else {}),
        },
    )
    filing_tag = f" ({filing[0].upper()})" if role == "final_gate" and filing is not None else ""
    return f"candidate {cand_id}: {verdict}{filing_tag} recorded -> {route.status}{filed}", route


def _stage_final_gate_artifacts(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    cid: int,
    fg_notes: Path,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Copy declared prover artifacts (screenshots, videos, PoCs) into `notes/final_gate/artifacts-<cid>/`
    and return `(staged_paths, proof_flows, control_flows, oob_hits)` from the latest proved verdict."""
    verdicts = store.list_verdicts_with_models(cid)
    latest_proved = next((v for v in reversed(verdicts) if str(v["verdict"]) == "proved"), None)
    if latest_proved is None:
        return [], [], [], []
    pa = safe_json_loads(latest_proved["proof_artifacts_json"], {})
    if not isinstance(pa, dict):
        return [], [], [], []
    proof_flows = [str(f) for f in (pa.get("proof_flows") or []) if str(f).strip()]
    control_flows = [str(f) for f in (pa.get("control_flows") or []) if str(f).strip()]
    oob_hits = [str(h) for h in (pa.get("oob_hits") or []) if str(h).strip()]
    raw_artifacts = [str(a) for a in (pa.get("artifacts") or []) if str(a).strip()]
    staged: list[str] = []
    if raw_artifacts:
        t = store.get_target(target_id)
        allowed_roots: list[Path] = []
        prover_role = str(latest_proved["role"] or "").strip()
        prover_run_id = str(latest_proved["run_id"] or "").strip() or None
        if prover_role:
            allowed_roots.append(notes_path(cfg, target_id, prover_role, run_id=prover_run_id))
        if t and t["shared_folder"]:
            allowed_roots.append(Path(str(t["shared_folder"])))
        fg_notes.mkdir(parents=True, exist_ok=True)
        dest_dir = safe_mkdir(fg_notes, fg_notes / f"artifacts-{cid}")
        for idx, raw_path in enumerate(raw_artifacts):
            try:
                src = fs_safe.resolve_confined_path(raw_path, allowed_roots, require_file=True)
            except (ValueError, OSError):
                continue
            dst = dest_dir / src.name
            if dst.exists() and dst.resolve() != src.resolve():
                dst = dest_dir / f"{idx}_{src.name}"
            if dst.resolve(strict=False) != src.resolve():
                try:
                    fs_safe.copy_confined_file(src, dst, src_roots=allowed_roots, dest_root=fg_notes)
                except (ValueError, OSError):
                    continue
            staged.append(str(dst))
    return staged, proof_flows, control_flows, oob_hits


def _build_final_gate_evidence_pack(
    store: HuntStore,
    target_id: str,
    cand: sqlite3.Row,
    rep_file: Path,
    proof_flows: list[str],
    control_flows: list[str],
    fg_notes: Path,
    *,
    oob_hits: list[str] | None = None,
    draft_text: str | None = None,
) -> tuple[Path, list[dict[str, Any]]]:
    """Deterministically pre-assemble `<notes/final_gate>/evidence-<N>.json` so `final_gate`
    reads all cited flows, lint precheck, and potential duplicate overlap in ONE file read."""
    import gzip
    import re

    from hackbot.core.redact import redact_data
    from hackbot.surfaces.web import ops as web_ops

    _OBJ_ID_RE = re.compile(
        r"\b(?:[a-z]{2,12}_[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
        re.I,
    )
    _INTERNAL_ID_PREFIXES = ("flow_", "run_", "tgt_", "prog_", "fact_", "obj_", "wf_", "rep_", "oob_")
    _known_actor_vals = {
        str(o["value"]).strip()
        for o in store.list_actor_objects(target_id)
        if len(str(o["value"] or "").strip()) >= 6
    }

    def _is_target_obj_id(val: str) -> bool:
        low = val.lower()
        return bool(val) and not low.startswith(_INTERNAL_ID_PREFIXES)

    _obs_cache: dict[str, sqlite3.Row | None] = {}
    _raw_flow_cache: dict[str, dict[str, Any] | None] = {}

    def _get_obs(fid: str) -> sqlite3.Row | None:
        if fid not in _obs_cache:
            _obs_cache[fid] = store.get_observation(fid)
        return _obs_cache[fid]

    def _read_raw_flow(fid: str, flow_file_ref: str | None = None) -> dict[str, Any] | None:
        if fid in _raw_flow_cache:
            return _raw_flow_cache[fid]
        ref = flow_file_ref
        if ref is None:
            obs = _get_obs(fid)
            if not obs:
                _raw_flow_cache[fid] = None
                return None
            ref = str(obs["flow_file_ref"] or "")
        fpath = Path(str(ref or ""))
        raw: dict[str, Any] | None = None
        if fpath.is_file():
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    parsed = json.loads(gz.read())
                if isinstance(parsed, dict):
                    raw = parsed
            except (OSError, ValueError):
                raw = None
        _raw_flow_cache[fid] = raw
        return raw

    def _extract_flow_object_ids(flow_ids: set[str]) -> set[str]:
        found: set[str] = set()
        for fid in flow_ids:
            obs = _get_obs(fid)
            if not obs:
                continue
            for m in _OBJ_ID_RE.findall(str(obs["path_shape"] or "")):
                if _is_target_obj_id(m):
                    found.add(m)
            ent = safe_json_loads(obs["entities_json"], {})
            if isinstance(ent, dict):
                for item in ent.get("auto_ids") or []:
                    if isinstance(item, dict):
                        val = str(item.get("value") or "").strip()
                        if val and (_OBJ_ID_RE.fullmatch(val) or val in _known_actor_vals) and _is_target_obj_id(val):
                            found.add(val)
            raw = _read_raw_flow(fid, str(obs["flow_file_ref"] or ""))
            if raw is not None:
                url_s = str(raw.get("url") or "")
                req_b = raw.get("request_body")
                req_s = req_b if isinstance(req_b, str) else (json.dumps(req_b) if req_b is not None else "")
                rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                resp_s = rb if isinstance(rb, str) else (json.dumps(rb) if rb is not None else "")
                blob = f"{url_s}\n{req_s[:4096]}\n{resp_s[:8192]}"
                for m in _OBJ_ID_RE.findall(blob):
                    if _is_target_obj_id(m):
                        found.add(m)
                for av in _known_actor_vals:
                    if av in blob:
                        found.add(av)
        return found

    cid = int(cand["cand_id"])
    cand_locs = {str(x).strip().lower() for x in safe_json_loads(cand["locations_json"], []) if str(x).strip()}
    cand_flows = {str(f).strip() for f in (*proof_flows, *control_flows) if str(f).strip()}
    cand_objs = _extract_flow_object_ids(cand_flows)
    overlaps = _compute_candidate_overlaps(
        store,
        target_id,
        cand,
        proof_flows,
        control_flows,
        extract_flow_objects=_extract_flow_object_ids,
        cand_objs=cand_objs,
        include_titles=False,
    )

    session_secrets = store.active_session_secrets(target_id)

    def _load_flow(fid: str) -> dict[str, Any]:
        obs = _get_obs(fid)
        if not obs or str(obs["target_id"]) != target_id:
            return {"flow_id": fid, "error": "not_found"}
        req_body = None
        resp_body = ""
        req_hdrs: dict[str, Any] = {}
        resp_hdrs: dict[str, Any] = {}
        url = f"https://{obs['host']}{obs['path_shape']}"
        raw = _read_raw_flow(fid, str(obs["flow_file_ref"] or ""))
        if raw is not None:
            url = str(raw.get("url") or url)
            rb = raw.get("request_body")
            sb = raw.get("response_body") if "response_body" in raw else raw.get("body")
            req_body = rb if isinstance(rb, str) else (json.dumps(rb) if rb is not None else None)
            resp_body = sb if isinstance(sb, str) else (json.dumps(sb) if sb is not None else "")
            req_hdrs = redact_headers(
                web_ops.strip_cdn_noise_headers(raw.get("request_headers") or {}),
                extra_secrets=session_secrets,
            )
            resp_hdrs = redact_headers(
                web_ops.strip_cdn_noise_headers(raw.get("response_headers") or raw.get("headers") or {}),
                extra_secrets=session_secrets,
            )
        ent = redact_data(safe_json_loads(obs["entities_json"], {}), extra_secrets=session_secrets)
        req_ct = next((str(v) for k, v in req_hdrs.items() if str(k).lower() == "content-type"), None)
        resp_ct = next((str(v) for k, v in resp_hdrs.items() if str(k).lower() == "content-type"), None) or obs["content_type"]
        clean_req = redact_body_text(req_body, content_type=req_ct, extra_secrets=session_secrets)
        clean_resp = redact_body_text(resp_body, content_type=resp_ct, extra_secrets=session_secrets) or ""
        return {
            "flow_id": fid,
            "ts": obs["ts"],
            "actor": obs["actor_profile"],
            "method": obs["method"],
            "url": redact_url(url, extra_secrets=session_secrets),
            "status": int(obs["status"]),
            "body_len": len(resp_body.encode("utf-8")),
            "signals": ent.get("signals", []) if isinstance(ent, dict) else [],
            "request_headers": req_hdrs,
            "request_body": clean_req[:16_384] if clean_req is not None else None,
            "response_headers": resp_hdrs,
            "response_body": clean_resp[:16_384],
            # The SQLite row survived but its gzip flow file is gone/unreadable: say so instead of an empty-body pack.
            **({"flow_file_missing": True} if raw is None else {}),
        }

    if draft_text is None:
        draft_text = rep_file.read_text(encoding="utf-8", errors="replace") if rep_file.is_file() else ""
    target_flow_ids = {
        str(r["flow_id"])
        for r in store.conn.execute("SELECT flow_id FROM observations WHERE target_id=?", (target_id,)).fetchall()
    }

    # Full-entity evidence-pack selection & value-lineage: surface OTHER target flows touching the same object IDs
    # so final_gate sees creation/write/read history across the whole entity (never blind to uncited flows).
    # Always inspect provenance-linked `actor_objects.read_verify_flow_id` rows first so read-back disclosures
    # are never truncated out by the 1,200-row chronological scan cap.
    related_entity_flows: list[dict[str, Any]] = []
    value_lineage: dict[str, list[dict[str, Any]]] = {}
    tracked_objs = sorted(cand_objs)[:12]
    if tracked_objs:
        placeholders = ",".join("?" for _ in tracked_objs)
        prov_fids = [
            str(r["read_verify_flow_id"])
            for r in store.conn.execute(
                f"SELECT DISTINCT read_verify_flow_id FROM actor_objects "
                f"WHERE target_id = ? AND value IN ({placeholders}) AND read_verify_flow_id IS NOT NULL",
                (target_id, *tracked_objs),
            ).fetchall()
            if r["read_verify_flow_id"]
        ]
        prioritized_obs: list[sqlite3.Row] = []
        seen_obs_fids: set[str] = set()
        if prov_fids:
            pf_ph = ",".join("?" for _ in prov_fids)
            for prow in store.conn.execute(
                f"""
                SELECT flow_id, ts, actor_profile, method, host, path_shape, status, flow_file_ref
                FROM observations
                WHERE target_id = ? AND flow_id IN ({pf_ph})
                ORDER BY ts ASC
                """,
                (target_id, *prov_fids),
            ).fetchall():
                pfid = str(prow["flow_id"])
                if pfid not in seen_obs_fids:
                    seen_obs_fids.add(pfid)
                    prioritized_obs.append(prow)
        all_obs = list(prioritized_obs)
        for row in store.conn.execute(
            """
            SELECT flow_id, ts, actor_profile, method, host, path_shape, status, flow_file_ref
            FROM observations
            WHERE target_id = ?
            ORDER BY ts ASC
            LIMIT 1200
            """,
            (target_id,),
        ).fetchall():
            rfid = str(row["flow_id"])
            if rfid not in seen_obs_fids:
                seen_obs_fids.add(rfid)
                all_obs.append(row)
        for row in all_obs:
            if len(related_entity_flows) >= 25 and all(len(value_lineage.get(oid, ())) >= 12 for oid in tracked_objs):
                break
            rfid = str(row["flow_id"])
            url_s = f"https://{row['host']}{row['path_shape']}"
            req_s = ""
            resp_s = ""
            raw = _read_raw_flow(rfid, str(row["flow_file_ref"] or ""))
            if raw is not None:
                url_s = str(raw.get("url") or url_s)
                rb = raw.get("request_body")
                sb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                req_s = rb if isinstance(rb, str) else (json.dumps(rb) if rb is not None else "")
                resp_s = sb if isinstance(sb, str) else (json.dumps(sb) if sb is not None else "")
            hay = f"{url_s}\n{req_s[:4096]}\n{resp_s[:8192]}"
            matched = [oid for oid in tracked_objs if oid in hay]
            if not matched:
                continue
            meth = str(row["method"] or "GET").upper()
            is_write = meth in ("POST", "PUT", "PATCH", "DELETE")
            for oid in matched:
                ev_list = value_lineage.setdefault(oid, [])
                if len(ev_list) < 12:
                    ev_list.append(
                        {
                            "flow_id": rfid,
                            "ts": row["ts"],
                            "actor": str(row["actor_profile"]),
                            "method": meth,
                            "path_shape": str(row["path_shape"]),
                            "status": int(row["status"]),
                            "op": "write" if is_write else "read",
                            "cited": rfid in cand_flows,
                        }
                    )
            if rfid not in cand_flows and len(related_entity_flows) < 25:
                clean_req_p = (redact_body_text(req_s, extra_secrets=session_secrets) or "")[:240] if req_s else None
                clean_resp_p = " ".join((redact_body_text(resp_s, extra_secrets=session_secrets) or "")[:320].split())
                related_entity_flows.append(
                    {
                        "flow_id": rfid,
                        "ts": row["ts"],
                        "actor": str(row["actor_profile"]),
                        "method": meth,
                        "url": redact_url(url_s, extra_secrets=session_secrets),
                        "status": int(row["status"]),
                        "is_write": is_write,
                        "matched_objects": matched,
                        "request_preview": clean_req_p,
                        "response_preview": clean_resp_p,
                    }
                )

    # Host-side sealed-token JWT oracle pre-check for any cited flows carrying JWTs (zero secret exposure).
    from hackbot.surfaces.web import jwt_proto

    t_row = store.get_target(target_id)
    shared_dir = Path(str(t_row["shared_folder"])) if (t_row and t_row["shared_folder"]) else None
    jwt_inspections: list[dict[str, Any]] = []
    resolved_pubkeys: list[tuple[str, bytes, Any]] | None = None
    for fid in list(dict.fromkeys([*proof_flows, *control_flows]))[:12]:
        obs = _get_obs(fid)
        if not obs or str(obs["target_id"]) != target_id:
            continue
        raw = _read_raw_flow(fid, str(obs["flow_file_ref"] or ""))
        if raw is None:
            continue
        if not jwt_proto._collect_flow_jwts(raw):
            continue
        if resolved_pubkeys is None:
            resolved_pubkeys = jwt_proto.resolve_target_pubkeys(
                store,
                target_id,
                shared_folder=shared_dir,
                flow_loader=_read_raw_flow,
            )
        jres = jwt_proto.inspect_flow_jwts(
            store,
            target_id,
            fid,
            shared_folder=shared_dir,
            raw_flow=raw,
            obs_row=obs,
            pubkeys=resolved_pubkeys,
        )
        if jres.get("ok") and int(jres.get("jwt_count") or 0) > 0:
            jwt_inspections.append(jres)

    # Per-metric CVSS evidence checklist extracted from draft vector
    cvss_metrics_to_verify: list[str] = []
    vec_m = _CVSS_IN_TEXT_RE.search(draft_text)
    if vec_m:
        try:
            parts = dict(seg.split(":", 1) for seg in cvss.normalize(vec_m.group(0)).split("/")[1:] if ":" in seg)
            for k in ("C", "I", "A"):
                if parts.get(k) in ("L", "H"):
                    cvss_metrics_to_verify.append(f"{k}:{parts[k]}")
            if parts.get("S") == "C":
                cvss_metrics_to_verify.append("S:C")
        except cvss.CvssError:
            pass

    from hackbot.surfaces.web import oob as web_oob

    def _load_oob_hit(hid: str) -> dict[str, Any]:
        hit = store.get_oob_hit(hid)
        if not hit or str(hit["target_id"]) != target_id:
            return {"hit_id": hid, "error": "not_found"}
        probe = store.get_oob_probe(str(hit["probe_id"]))
        rec_ts = str(hit["received_at"])
        inter_ts = str(hit["interaction_at"] if "interaction_at" in hit.keys() else "") or rec_ts
        clean_raw = web_oob.redact_oob_raw_request(str(hit["raw_request"] or ""))
        return {
            "hit_id": str(hit["hit_id"]),
            "probe_id": str(hit["probe_id"]),
            "canary_host": str(probe["canary_host"]) if probe is not None else "",
            "protocol": str(hit["protocol"]),
            "remote_ip": str(hit["remote_ip"]),
            "interaction_at": inter_ts,
            "received_at": rec_ts,
            "source_status": str(hit["source_status"] if "source_status" in hit.keys() else "valid"),
            "source_reason": str(hit["source_reason"] if "source_reason" in hit.keys() else ""),
            "raw_request": clean_raw[:4000],
        }

    oob_hit_ids = [str(h).strip() for h in (oob_hits or []) if str(h).strip()]
    already_packed = set(cand_flows) | {str(item["flow_id"]) for item in related_entity_flows if item.get("flow_id")}
    cited_text_blobs: list[str] = [
        str(cand["attacker_story"] or ""),
        str(cand["new_evidence"] or ""),
        *(str(vr["reason"] or "") for vr in store.list_verdicts(cid)),
        str(draft_text or ""),
    ]
    cited_extra_ids: list[str] = []
    seen_cited_extra: set[str] = set()
    for blob in cited_text_blobs:
        for fid_m in _FLOW_ID_REF_RE.findall(blob):
            if fid_m not in already_packed and fid_m not in seen_cited_extra and fid_m in target_flow_ids:
                seen_cited_extra.add(fid_m)
                cited_extra_ids.append(fid_m)
                if len(cited_extra_ids) >= 30:
                    break
        if len(cited_extra_ids) >= 30:
            break
    cited_extra_flows = [_load_flow(fid) for fid in cited_extra_ids]

    # Zero-trust blind prior: omit hunter-authored `title` and `locations` pre-prior;
    # `hb prior` unlocks them in both the JSON response and `evidence-<cid>.json`.
    pack = {
        "cand_id": cid,
        "candidate_object_ids": tracked_objs,
        "overlapping_candidates": overlaps,
        "draft_lint": lint_report_text(
            draft_text,
            existing_flow_ids=target_flow_ids,
            extra_secrets=session_secrets,
        ),
        **({"cvss_metrics_to_verify": cvss_metrics_to_verify} if cvss_metrics_to_verify else {}),
        **({"jwt_inspections": jwt_inspections} if jwt_inspections else {}),
        "proof_flows": [_load_flow(fid) for fid in proof_flows],
        "control_flows": [_load_flow(fid) for fid in control_flows],
        **({"oob_hits": [_load_oob_hit(hid) for hid in oob_hit_ids]} if oob_hit_ids else {}),
        **({"related_entity_flows": related_entity_flows} if related_entity_flows else {}),
        **({"cited_extra_flows": cited_extra_flows} if cited_extra_flows else {}),
        **({"value_lineage": value_lineage} if value_lineage else {}),
    }
    from hackbot.core.paths import safe_write_text

    fg_notes.mkdir(parents=True, exist_ok=True)
    pack_path = safe_write_text(
        fg_notes,
        fg_notes / f"evidence-{cid}.json",
        json.dumps(pack, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    # Persist host-only allowlist of evidence-pack related/lineage/jwt flow IDs under `<var_dir>/candidates/`
    # (never writable by sandboxed agents) so `GatewayHandler._judge_allowed_flows` allows `hb obs get`
    # on every flow the host itself surfaced in `evidence-<cid>.json`.
    pack_flow_ids: set[str] = {str(item["flow_id"]) for item in related_entity_flows if item.get("flow_id")}
    pack_flow_ids.update(cited_extra_ids)
    for ev_list in value_lineage.values():
        for ev in ev_list:
            if ev.get("flow_id"):
                pack_flow_ids.add(str(ev["flow_id"]))
    if jwt_inspections:
        for fid_m in re.findall(r"\bflow_[A-Za-z0-9_-]{8,}\b", json.dumps(jwt_inspections, ensure_ascii=True)):
            pack_flow_ids.add(fid_m)
    if pack_flow_ids:
        host_cand_dir = store.config.var_dir / "candidates"
        host_cand_dir.mkdir(parents=True, exist_ok=True)
        safe_write_text(
            host_cand_dir,
            host_cand_dir / f"{target_id}-cand-{cid}-pack-flows.json",
            json.dumps(sorted(pack_flow_ids), ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    return pack_path, overlaps


def prepare_final_gate_candidate(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    cand: sqlite3.Row,
    fg_run: sqlite3.Row,
) -> str:
    """Assign a `tiebreak` candidate to `final_gate`, materialize `notes/final_gate/report-<N>.md`,
    pre-assemble `evidence-<N>.json`, and stage prover proof artifacts into `notes/final_gate/artifacts-<N>/`."""
    from hackbot.core.paths import SafePathError, safe_write_text

    cid = int(cand["cand_id"])
    store.set_current_cand(str(fg_run["run_id"]), cid)
    fg_notes = notes_path(cfg, target_id, "final_gate", run_id=str(fg_run["run_id"]))
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep_file = fg_notes / f"report-{cid}.md"
    if rep_file.is_symlink():
        raise SafePathError(f"refusing to write through symlink: {rep_file}")
    # Blind prior enforcement: NEVER materialize the hunter's narrative draft (`report-<cid>.md`) on disk before
    # `final_gate` records its independent prior via `hb prior` (which unlocks and writes `report-<cid>.md`).
    # Scrub any stale `report-<cid>.md` left from a prior crashed attempt so it cannot leak pre-prior.
    if rep_file.exists():
        rep_file.unlink()
    draft = store.get_draft(cid)
    if draft is not None and str(draft["markdown"] or "").strip():
        draft_md = str(draft["markdown"])
    else:
        locs = ", ".join(str(x) for x in safe_json_loads(cand["locations_json"], []))
        draft_md = (
            f"# {cand['title']}\n\n- **Target:** `{target_id}`\n- **Locations:** {locs}\n\n"
            f"{cand['attacker_story']}\n"
        )
    staged_artifacts, proof_flows, control_flows, oob_hits = _stage_final_gate_artifacts(
        store, cfg, target_id, cid, fg_notes
    )
    pack_path, overlaps = _build_final_gate_evidence_pack(
        store, target_id, cand, rep_file, proof_flows, control_flows, fg_notes, oob_hits=oob_hits, draft_text=draft_md
    )
    extras: list[str] = [f"Pre-assembled evidence pack (all cited proof/control flows + OOB hits + lint + overlap check): `{pack_path}`."]
    if proof_flows:
        extras.append(f"Proof flows: {', '.join(proof_flows)}.")
    if control_flows:
        extras.append(f"Control flows: {', '.join(control_flows)}.")
    if oob_hits:
        extras.append(f"OOB hits: {', '.join(oob_hits)}.")
    if overlaps:
        ov_str = ", ".join(f"cand #{o['cand_id']}" for o in overlaps[:5])
        extras.append(f"POTENTIAL DUPLICATE/CHAIN OVERLAP with {ov_str} — check `overlapping_candidates` in `{pack_path}` (full sibling titles unlock after `hb prior {cid}`; do NOT call `hb candidate show` on sibling IDs; all overlap metadata is already in your pack) and use `--duplicate-of` / `--file hold` if not a distinct root cause.")
    if staged_artifacts:
        extras.append(f"Staged proof artifacts (readable in your notes folder): {', '.join(staged_artifacts)}.")
    rep_run = store.get_run(str(cand["reporter_run_id"])) if cand["reporter_run_id"] else None
    same_family, sf_label = _same_family_or_model(fg_run, rep_run)
    if same_family:
        store.append_event(
            "final_gate_same_family",
            {"target_id": target_id, "cand_id": cid, "fg_run_id": str(fg_run["run_id"]), "model_family": sf_label},
        )
        extras.append(
            f"SAME_MODEL_FAMILY_GATE WARNING: this gate run shares model/family `{sf_label}` with the reporter — apply heightened adversarial skepticism and verify every premise strictly from raw flows."
        )
    extra_str = (" " + " ".join(extras)) if extras else ""
    prefix = f"Final Gate review for solo candidate {cid}"
    return (
        f"{prefix}. Candidate title, locations, sibling overlap titles, and draft report at `{rep_file}` stay blind until you record your independent prior via `hb prior {cid}`.{extra_str} "
        f"Start by inspecting raw proof/control flows (`{pack_path}`, `hb scope`, and `hb candidate show {cid}` — narrative/draft fields stay blind until you record your independent prior via `hb prior {cid} --stance <real|drop|unsure> --severity <none|low|medium|high|critical> --view \"...\"`; use `hb obs jwt <flow_id>` for sealed-token JWT verification; if negative controls are missing, use `hb oracle replay <flow_id> [--actor ... | --idempotency]` — strictly gated to `<= {MAX_REPLAYS_PER_DOCKET}` declarative replays for missing controls; fetch cited flows via `hb obs get <flow_id>` ONLY if needed; do NOT anchor on hunter `shared/attack-targets.md`; never inspect `var/flows/` or `/opt/hb-tools/bin/hb`; put helper files in `{fg_notes}/scratch/`). "
        f"Verify strictly from raw gateway flows: (1) distinct non-duplicate root cause (check `overlapping_candidates` shared locations/flows/objects and `related_entity_flows`/`value_lineage`), (2) proof vs negative control (zero overlap), (3) observed-impact CVSS 3.1 (`hb cvss` is authoritative — copy its exact score verbatim, never hand-compute; bind every non-None `C`/`I`/`A`/`S:C` metric to a specific observed `flow_id` in your verdict reason), (4) `hb report lint {rep_file}` clean (zero leaked paths/tokens, zero truncated hex ellipses, coherent CVSS score & Severity). "
        f"Stay focused on this candidate (`<= 12` tool calls): if borderline, under-evidenced, or lacking demonstrated impact, record `--file hold --hold-reason \"...\"` immediately instead of chasing unrelated endpoints. "
        f"Write `{fg_notes}/verdict-{cid}.md` with YAML frontmatter "
        f"(`verdict: proved`, `proof_flows: [flow_...]`, `control_flows: [flow_...]`, `severity: <low|medium|high|critical matching CVSS>`, `cvss: \"CVSS:3.1/...\"`, `cwe: CWE-...`, `reason: \"...\"`) "
        f"and run `hb verdict {cid} {fg_notes}/verdict-{cid}.md --report {rep_file} --file approve` (or `--file hold --hold-reason \"...\"`, or `hb verdict {cid} drop --rule ... --reason \"...\"`)."
    )


def run_borderline_oracle_check(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    cand_id: int,
    flow_id: str,
    *,
    run_id: str | None = None,
    actor: str | None = None,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    idempotency: bool = False,
    allow_local_fixture_scope: bool = False,
) -> dict[str, Any]:
    """Host-executed bounded deterministic replay for borderline candidates via `OracleVerifier`."""
    from hackbot.surfaces.web.oracle import OracleVerifier

    verifier = OracleVerifier(
        store,
        cfg,
        allow_local_fixture_scope=bool(allow_local_fixture_scope or cfg.allow_local_fixture_scope),
    )
    spec: dict[str, Any] = {"flow_id": flow_id, "idempotency": bool(idempotency)}
    if actor:
        spec["actor"] = actor
    if headers:
        spec["header_override"] = headers
    if params:
        spec["param_override"] = params
    res = verifier.replay(
        target_id,
        spec,
        run_id=run_id,
        cand_id=cand_id,
    )
    store.append_event(
        "borderline_oracle_check",
        {
            "target_id": target_id,
            "cand_id": cand_id,
            "parent_flow_id": flow_id,
            "replay_flow_id": res.get("replay_flow_id"),
            "ok": bool(res.get("ok")),
            "refuted": bool(res.get("refuted")),
        },
    )
    return res


def dispatch_fresh_final_gate(
    orch: Any,
    target_id: str,
    tiebreaks: list[Any],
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
            store.set_current_cand(str(fg_run["run_id"]), int(tiebreaks[0]["cand_id"]))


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
    is_idle = True if not getattr(orch, "idle", None) else bool(orch.idle(fg_live))
    if not is_idle:
        return False
    rid = str(fg_live["run_id"])
    store.update_run_status(rid, "done", ended=True)
    if hasattr(orch, "outbox"):
        orch.outbox.append(("end", rid, ""))
    return True


def advance_web_verification(
    orch: Any,
    target_id: str,
    *,
    producers_done: bool,
    label: str = "",
    meta: dict[str, Any] | None = None,
) -> bool:
    """Unified web verification & target completion coordinator.

    Dispatches fresh `final_gate` sessions for `tiebreak` candidates, closes idle `final_gate` runs
    once all upstream producers are done, and delegates final target completion to `pipeline.complete_target`.
    """
    from hackbot.surfaces.registry import driver_for

    store: HuntStore = orch.store
    cands = store.list_candidates(target_id)
    tiebreaks = sorted(
        [c for c in cands if str(c["status"]) == "tiebreak"],
        key=lambda c: candidate_priority_key(store, c),
    )
    dispatch_fresh_final_gate(orch, target_id, tiebreaks)
    if not close_idle_final_gate_if_drained(orch, target_id, producers_done=producers_done, tiebreaks=tiebreaks):
        return False
    end_run = (lambda r: orch.outbox.append(("end", str(r["run_id"]), ""))) if hasattr(orch, "outbox") else None
    return pipeline.complete_target(
        store,
        driver_for("web"),
        orch.cfg,
        target_id,
        meta=meta,
        end_run=end_run,
    )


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
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    handle = str(p["handle"]) if p else target_id
    shared = Path(str(t["shared_folder"]))

    entries = settled_target_ledger(store, target_id)
    proved = [e for e in entries if e["verdict"] == "proved"]
    real_failed = [e for e in entries if e["verdict"] != "proved"]
    parked = _read_parked_primitives(shared)
    guard_holds = [e for e in real_failed if e.get("drop_rule") == "guard-holds"]

    routes = store.read_twin_sidecar(program_id, "routes")
    gql_ops = store.read_twin_sidecar(program_id, "graphql_ops")
    sinks = store.read_twin_sidecar(program_id, "sinks")
    objs = store.list_actor_objects(target_id)
    workflows = store.list_workflow_graphs(target_id)

    obj_summary = ", ".join(f"{o['actor']}:{o['entity_type']}.{o['field_name']}={o['value']}" for o in objs[:10]) or "none"
    wf_summary = ", ".join(f"{w['graph_id']}({w['name']})" for w in workflows[:6]) or "none"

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

    from hackbot.core.paths import safe_write_text

    chainer_notes = notes_path(cfg, target_id, "chainer")
    chainer_notes.mkdir(parents=True, exist_ok=True)
    dest = safe_write_text(chainer_notes, chainer_notes / "settled-ledger.md", "\n".join(lines[:150]) + "\n", encoding="utf-8")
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


def run_deterministic_step0(
    store: HuntStore,
    cfg: "HackbotConfig",
    target_id: str,
    *,
    extra_signals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """0-token deterministic Step 0: writes `<= 200`-line `surface-dossier.md` + `auto-signals.json`."""
    del cfg
    from hackbot.surfaces.web.driver import compile_surface_dossier

    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)  # host-owned root; hunter-writable symlinks can only exist beneath it
    for sub in ("scratch", "js", "har", "artifacts"):
        safe_mkdir(shared, shared / sub)
    prim = shared / "primitives.md"
    if not prim.exists() and not prim.is_symlink():
        safe_write_text(shared, prim, "# Parked Primitives (VERIFIED(flow_id))\n\n", encoding="utf-8")

    p = store.get_program(str(t["program_id"]))
    scope = safe_json_loads(p["scope_json"], {}) if p else {}
    seed_hosts: list[str] = []
    for inc in scope.get("include") or []:
        raw = str(inc).strip()
        h = (urlparse(raw).hostname or "").lower() if "://" in raw else raw.split("/", 1)[0].split(":", 1)[0].lower()
        if h and "*" not in h and h not in seed_hosts:
            seed_hosts.append(h)
    if p is not None and seed_hosts:
        store.merge_twin_sidecar(str(p["program_id"]), "hosts", seed_hosts)

    signals: list[dict[str, Any]] = list(extra_signals or [])
    for obs in store.list_observations(target_id, limit=500):
        ent = safe_json_loads(obs["entities_json"], {})
        obs_sigs = ent.get("signals") if isinstance(ent, dict) else None
        if obs_sigs:
            signals.append(
                {
                    "flow_id": str(obs["flow_id"]),
                    "actor": str(obs["actor_profile"]),
                    "method": str(obs["method"]),
                    "host": str(obs["host"]),
                    "path_shape": str(obs["path_shape"]),
                    "status": int(obs["status"]),
                    "signals": list(obs_sigs),
                }
            )

    sig_path = shared / "auto-signals.json"
    sig_payload = {
        "generated_at": utc_now_iso(),
        "variant": "var-04-solo",
        "llm_tokens_used": 0,
        "hosts": seed_hosts,
        "signal_count": len(signals),
        "signals": signals[:100],
    }
    safe_write_text(shared, sig_path, json.dumps(sig_payload, indent=2, ensure_ascii=True), encoding="utf-8")

    dossier_path = compile_surface_dossier(store, target_id, shared)

    return {
        "ok": True,
        "llm_tokens_used": 0,
        "dossier_path": str(dossier_path),
        "auto_signals_path": str(sig_path),
        "signal_count": len(signals),
    }


def start_step0_and_optional_decompile(orch: Any, target_id: str) -> bool:
    """Run live Stage 0 (if enabled), 0-token Step 0, and conditional offline `web_broad` decompile.

    Returns ``True`` if offline ``web_broad`` was spawned (caller should wait for it before launching ``web_deep``).
    """
    if getattr(orch.cfg, "stage0_live_collect", False):
        from hackbot.surfaces.web.stage0 import collect_live_stage0

        collect_live_stage0(
            orch.store,
            orch.cfg,
            target_id,
            allow_local_fixture_scope=bool(getattr(orch.cfg, "allow_local_fixture_scope", False)),
            require_existing_proxy=bool(getattr(orch.cfg, "web_proxy_enabled", False)),
        )
    from hackbot.surfaces.web import site_repo

    repo_meta = site_repo.materialize_site_repo(orch.store, orch.cfg, target_id)
    run_deterministic_step0(orch.store, orch.cfg, target_id)
    if site_repo.should_run_offline_decompile(repo_meta):
        orch.new_run(target_id, "web_broad")
        return True
    return False


def load_dossier_brief_parts(shared: Path) -> tuple[str, str, str, Path]:
    """Load capped `surface-dossier.md`, `auto-signals.json` summary line, and optional `attack-targets.md`."""
    dossier = shared / "surface-dossier.md"
    auto_sig = shared / "auto-signals.json"
    attack_targets = shared / "attack-targets.md"
    full_dossier = dossier.read_text(encoding="utf-8", errors="replace") if dossier.is_file() else ""
    dossier_truncated = len(full_dossier) > 12_000
    snippet = full_dossier[:12_000]
    targets_snippet = (
        "\n\n### Offline White-Box Leads (`attack-targets.md`)\n"
        + attack_targets.read_text(encoding="utf-8", errors="replace")[:3500]
        if attack_targets.is_file()
        else ""
    )
    sig_meta = ""
    if auto_sig.is_file():
        data = safe_json_loads(auto_sig.read_text(encoding="utf-8", errors="replace"), {})
        if isinstance(data, dict):
            sig_meta = f"Auto-signals indexed: {data.get('signal_count', 0)} (hosts: {', '.join(data.get('hosts') or []) or 'none'})."
    dossier_line = (
        f"- Surface dossier inlined below (truncated at 12 KB — read `{dossier}` for the tail) and `{auto_sig}` ({sig_meta}).\n"
        if dossier_truncated
        else f"- Full surface dossier is already inlined below (no need to re-read `{dossier}`); see `{auto_sig}` for auto-signals ({sig_meta}).\n"
    )
    return dossier_line, snippet, targets_snippet, dossier


def offline_web_broad_role_options(
    cfg: "HackbotConfig",
    store: HuntStore,
    *,
    run: Any,
    target: Any,
) -> dict[str, Any]:
    """Conditional offline `web_broad` decompiler runs strictly 0-RPS with zero live HTTP/browser tools."""
    del cfg, store, target
    if str(run["role"]) == "web_broad":
        return {"allow_live_web_tools": False}
    return {}


def reset_solo_state(cfg: "HackbotConfig", store: HuntStore, target_id: str) -> None:
    """Solo web pipeline has no variant-local sidecar files; run history is isolated via SQLite `hunt_epoch`."""
    del cfg, store, target_id


def start_solo_target(orch: Any, target_id: str) -> None:
    """Solo startup: 0-token Step 0 + conditional 0-RPS `site-repo/` offline audit -> `web_deep`."""
    if not start_step0_and_optional_decompile(orch, target_id):
        orch.new_run(target_id, "web_deep")


def build_solo_first_message(
    cfg: "HackbotConfig",
    store: HuntStore,
    *,
    run: Any,
    target: Any,
    base_text: str,
) -> str | None:
    """Solo opening brief: conditional 0-RPS offline `web_broad` brief or unbroken `web_deep` brief."""
    role = str(run["role"])
    if role == "web_broad":
        from hackbot.surfaces.web.site_repo import build_decompile_first_message

        return build_decompile_first_message(cfg, store, run=run, target=target, base_text=base_text)
    if role != "web_deep":
        return None
    shared = Path(str(target["shared_folder"])) if target["shared_folder"] else (cfg.work_dir / str(target["target_id"]) / "shared")
    dossier_line, snippet, targets_snippet, _dossier = load_dossier_brief_parts(shared)
    extra = (
        "\n\n---\n"
        "## Variant 04 — Single-Frontier Minimalist Brief\n"
        f"{dossier_line}"
        "- You are the ONLY live hunter on this target. "
        "Drive discovery, multi-actor verification, and negative-control proof directly with `curl`/`python3`/`agent-browser` "
        "(`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` are auto-exported) and `hb` CLI tools (`hb status`, `hb req`, `hb crawl`, `hb probe`, `hb session import`, `hb evidence-index`, `hb sweep`, `hb race`, `hb oob`, `hb jwt`, `hb cvss`, `hb report lint`). "
        "**File each proved bug immediately** via `hb candidate add` + `hb verdict <N> <notes>/verdict-<N>.md --report <notes>/report-<slug>.md` "
        "before moving to the next seam (never batch filings at the end).\n\n"
        f"{snippet}{targets_snippet}\n"
    )
    return base_text + extra


def dispatch_solo_target(orch: Any, target_id: str) -> None:
    """Solo minimalist dispatch: ONE unbroken `web_deep` -> Fresh `final_gate` on `tiebreak` candidates."""
    store: HuntStore = orch.store
    t = store.get_target(target_id)
    if t is None:
        return

    analyst_live = store.live_run(target_id, "web_broad")
    deep_live = store.live_run(target_id, "web_deep")
    hunt_epoch = int(t["hunt_epoch"]) if t["hunt_epoch"] is not None else 1
    runs = store.list_runs(target_id=target_id, hunt_epoch=hunt_epoch)
    has_done_deep = any(r["role"] == "web_deep" and str(r["status"]) == "done" for r in runs)
    if analyst_live is None and deep_live is None and not has_done_deep:
        max_retries = int(getattr(orch.cfg, "max_role_error_retries", 3))
        errored_deep = sum(1 for r in runs if str(r["role"]) == "web_deep" and str(r["status"]) == "errored")
        if errored_deep >= max_retries:
            why = f"web_deep errored {errored_deep} times (limit {max_retries}); pausing target"
            if hasattr(orch, "_pause"):
                orch._pause(target_id, why)
            else:
                store.set_target_status(target_id, "paused")
                store.append_event("target_paused", {"target_id": target_id, "why": why})
            return
        orch.new_run(target_id, "web_deep")
        deep_live = store.live_run(target_id, "web_deep")

    advance_web_verification(
        orch,
        target_id,
        producers_done=(analyst_live is None and deep_live is None and has_done_deep),
        label="solo",
        meta={"variant": "var-04-solo"},
    )


def _ensure_restricted_policy_fact(store: HuntStore, target_id: str, prog: Any) -> None:
    """Attach a mandatory idempotent `policy` Fact to the Target Brief when `anti_ai_status == 'restricted'`."""
    if prog is None or str(prog["anti_ai_status"]).strip().lower() != "restricted":
        return
    existing = store.search_facts("Anti-AI policy restricted", program_id=str(prog["program_id"]), limit=20)
    if any(f["fact_kind"] == "policy" and str(f["target_id"] or "") == target_id for f in existing):
        return
    policy_excerpt = " ".join(str(prog["policy_text"] or "").split())[:240]
    summary = "Anti-AI policy restricted: human review and AI-assistance disclosure required before submission."
    if policy_excerpt:
        summary = f"{summary} Policy: {policy_excerpt}"
    store.insert_fact(
        Fact(
            fact_id=new_ulid("fact_"),
            program_id=str(prog["program_id"]),
            target_id=target_id,
            fact_kind="policy",
            summary=summary,
            created_at=utc_now_iso(),
        )
    )


def start_web_target(orch: Any, target_id: str) -> None:
    """Start a web target directly through the `var-04-solo` pipeline after verifying Anti-AI eligibility."""
    t = orch.store.get_target(target_id)
    p = orch.store.get_program(str(t["program_id"])) if t is not None else None
    anti_ai = str(p["anti_ai_status"]).strip().lower() if p is not None else "unknown"
    allow_local = bool(getattr(orch.cfg, "allow_local_fixture_scope", False))
    if not is_anti_ai_eligible(anti_ai, allow_local_fixture=allow_local):
        orch.store.append_event(
            "anti_ai_denied",
            {
                "target_id": target_id,
                "program_id": str(p["program_id"]) if p is not None else None,
                "anti_ai_status": anti_ai,
                "via": "pipeline",
            },
        )
        orch.store.set_target_status(target_id, "paused")
        return
    _ensure_restricted_policy_fact(orch.store, target_id, p)
    start_solo_target(orch, target_id)


def on_web_run_turn_end(orch: Any, run: Any, assistant_output: str) -> None:
    """Mark non-candidate web runs (`cartographer`, `web_broad`, `web_deep`, `chainer`) done on clean turn end."""
    del assistant_output
    rid = str(run["run_id"])
    orch.store.update_run_status(rid, "done", ended=True)


def dispatch_web_target(orch: Any, target_id: str) -> None:
    """Dispatch web target progression directly through the `var-04-solo` pipeline."""
    dispatch_solo_target(orch, target_id)
