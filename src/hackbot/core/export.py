"""Surface-agnostic, stdlib-only report export engine (SARIF 2.1.0, JSONL, HTML, Markdown).

Loads reports, candidates, verdicts, targets, and programs from ``HuntStore`` and scrubs all
exported metadata and Markdown bodies through ``redact_text()`` / ``redact_data()`` at export time.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from hackbot.core import cvss as cvss_mod
from hackbot.core.redact import redact_data, redact_text
from hackbot.core.store import HuntStore
from hackbot.core.util import safe_json_loads

EXPORT_FORMATS: tuple[str, ...] = ("sarif", "jsonl", "html", "markdown")
SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SEVERITY_DEFAULT_SCORE: dict[str, float] = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}
_SARIF_LEVEL: dict[str, str] = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_VERSION = "0.3.0"
_TOOL_INFO_URI = "https://github.com/fatelessdev/hackbot"

_FILE_LINE_RE = re.compile(r"^(?P<path>[^:\s][^:]*?):(?P<start>\d+)(?:-(?P<end>\d+))?$")
_HTTP_LOC_RE = re.compile(r"^(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<target>\S+)$", re.I)
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_MD_BULLET_RE = re.compile(r"^\s*[-*+]\s+(.*)$")
_MD_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_MD_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")


def resolve_report_verdict(store: HuntStore, rep: Any) -> Any:
    """Return the authoritative verdict row for a report (``written_by`` latest, falling back to latest ``proved``)."""
    cand_id = int(rep["cand_id"])
    verdict = store.latest_verdict(cand_id, str(rep["written_by"]))
    if verdict is not None:
        return verdict
    proved = [v for v in store.list_verdicts(cand_id) if str(v["verdict"]) == "proved"]
    return proved[-1] if proved else None


def _compute_cvss_score(vector: str | None) -> float | None:
    if not vector:
        return None
    try:
        return cvss_mod.base_score(vector)
    except cvss_mod.CvssError:
        return None


def _normalize_filter_severity(min_severity: str | None) -> str | None:
    if min_severity is None or not str(min_severity).strip():
        return None
    norm = str(min_severity).strip().lower()
    if norm not in SEVERITY_RANK:
        raise ValueError(f"invalid min_severity {min_severity!r}: expected one of {', '.join(SEVERITY_RANK)}")
    return norm


def load_export_records(
    store: HuntStore,
    *,
    target_id: str | None = None,
    cand_id: int | None = None,
    cand_ids: Sequence[int] | None = None,
    operator_status: str | None = None,
    neon_verdict: str | None = None,
    min_severity: str | None = None,
) -> list[dict[str, Any]]:
    """Load, filter, sort, and redact report records from ``HuntStore``."""
    norm_min_sev = _normalize_filter_severity(min_severity)
    norm_status = str(operator_status).strip().lower() if operator_status else None
    norm_verdict = str(neon_verdict).strip().upper() if neon_verdict else None
    allowed_cids: set[int] | None = None
    if cand_ids is not None:
        allowed_cids = {int(c) for c in cand_ids}
    if cand_id is not None:
        if allowed_cids is None:
            allowed_cids = {int(cand_id)}
        else:
            allowed_cids.add(int(cand_id))

    rows = store.list_reports(target_id=target_id, operator_status=norm_status)
    records: list[dict[str, Any]] = []
    secrets_by_target: dict[str, list[str]] = {}

    for rep in rows:
        cid = int(rep["cand_id"])
        if allowed_cids is not None and cid not in allowed_cids:
            continue
        rep_verdict = str(rep["neon_verdict"] or "").upper()
        if norm_verdict is not None and rep_verdict != norm_verdict:
            continue

        cand = store.get_candidate(cid)
        tid = str(cand["target_id"]) if cand is not None else str(rep["target_id"] or "")
        if tid not in secrets_by_target:
            secrets_by_target[tid] = store.active_session_secrets(tid) if tid else []
        target_secrets = secrets_by_target[tid]
        tgt = store.get_target(tid) if tid else None
        prog = store.get_program(str(tgt["program_id"])) if tgt is not None else None
        verdict = resolve_report_verdict(store, rep)

        severity = str(verdict["severity"] or "").strip().lower() if verdict is not None else ""
        if norm_min_sev is not None and SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK[norm_min_sev]:
            continue

        cvss_vector = str(verdict["cvss_vector"] or "").strip() if verdict is not None else ""
        cvss_score = _compute_cvss_score(cvss_vector)
        cwe = str(verdict["cwe"] or "").strip() if verdict is not None else ""
        raw_locations = safe_json_loads(cand["locations_json"], []) if cand is not None else []
        locations = (
            [redact_text(str(loc), extra_secrets=target_secrets) for loc in raw_locations if str(loc).strip()]
            if isinstance(raw_locations, list)
            else []
        )

        raw_proof = (
            safe_json_loads(verdict["proof_artifacts_json"], {})
            if verdict is not None and "proof_artifacts_json" in verdict.keys()
            else {}
        )
        proof_artifacts = redact_data(raw_proof, extra_secrets=target_secrets) if isinstance(raw_proof, dict) else {}

        raw_title = str(rep["polished_title"] or rep["title"] or "").strip()
        raw_markdown = str(rep["polished_markdown"] or rep["markdown"] or "").strip()

        rec: dict[str, Any] = {
            "report_id": str(rep["report_id"]),
            "cand_id": cid,
            "target_id": redact_text(tid, extra_secrets=target_secrets),
            "program_id": redact_text(str(tgt["program_id"]), extra_secrets=target_secrets) if tgt is not None else "",
            "program_handle": (
                redact_text(str(prog["handle"]), extra_secrets=target_secrets)
                if prog is not None
                else redact_text(tid, extra_secrets=target_secrets)
            ),
            "platform": str(prog["platform"]) if prog is not None else "",
            "surface_type": str(tgt["surface_type"]) if tgt is not None else "",
            "shipped_version": redact_text(str(cand["shipped_version"] or ""), extra_secrets=target_secrets) if cand is not None else "",
            "title": redact_text(raw_title, extra_secrets=target_secrets),
            "markdown": redact_text(raw_markdown, extra_secrets=target_secrets),
            "attacker_story": redact_text(str(cand["attacker_story"] or ""), extra_secrets=target_secrets) if cand is not None else "",
            "locations": locations,
            "severity": severity,
            "cvss_vector": cvss_vector,
            "cvss_score": cvss_score,
            "cwe": cwe,
            "verdict_reason": redact_text(str(verdict["reason"] or ""), extra_secrets=target_secrets) if verdict is not None else "",
            "written_by": str(rep["written_by"] or ""),
            "self_proved": bool(rep["self_proved"]),
            "neon_verdict": str(rep["neon_verdict"]) if rep["neon_verdict"] else None,
            "neon_note": redact_text(str(rep["neon_note"]), extra_secrets=target_secrets) if rep["neon_note"] else None,
            "operator_status": str(rep["operator_status"] or ""),
            "operator_note": redact_text(str(rep["operator_note"]), extra_secrets=target_secrets) if rep["operator_note"] else None,
            "submission_url": redact_text(str(rep["submission_url"]), extra_secrets=target_secrets) if rep["submission_url"] else None,
            "created_at": str(rep["created_at"] or ""),
            "proof_artifacts": proof_artifacts,
        }
        records.append(rec)

    records.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), r["target_id"], r["cand_id"], r["report_id"]))
    return records


def _security_severity_str(rec: dict[str, Any]) -> str:
    score = rec.get("cvss_score")
    if isinstance(score, (int, float)):
        return f"{float(score):.1f}"
    return f"{_SEVERITY_DEFAULT_SCORE.get(str(rec.get('severity') or ''), 3.0):.1f}"


def _sarif_location(loc: str) -> dict[str, Any]:
    http_m = _HTTP_LOC_RE.match(loc)
    if http_m:
        target = http_m.group("target")
        return {
            "physicalLocation": {"artifactLocation": {"uri": target}},
            "logicalLocations": [{"name": loc, "fullyQualifiedName": loc, "kind": "endpoint"}],
        }
    file_m = _FILE_LINE_RE.match(loc)
    if file_m:
        region: dict[str, Any] = {"startLine": int(file_m.group("start"))}
        if file_m.group("end"):
            end_line = int(file_m.group("end"))
            if end_line >= region["startLine"]:
                region["endLine"] = end_line
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": file_m.group("path")},
                "region": region,
            }
        }
    return {"physicalLocation": {"artifactLocation": {"uri": loc}}}


def render_sarif(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Render redacted records as a SARIF 2.1.0 document dict."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rec in records:
        rule_id = rec["cwe"] or f"HACKBOT-{rec['cand_id']}"
        sec_sev = _security_severity_str(rec)
        tags = ["security"]
        if rec["cwe"]:
            tags.append(f"external/cwe/{rec['cwe'].lower()}")
        if rec["surface_type"]:
            tags.append(f"surface/{rec['surface_type']}")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rec["title"] or rule_id},
                "help": {"text": rec["verdict_reason"] or rec["title"] or rule_id},
                "properties": {
                    "tags": tags,
                    "security-severity": sec_sev,
                },
            }
        else:
            existing_sev = float(rules_by_id[rule_id]["properties"].get("security-severity", "0.0"))
            if float(sec_sev) > existing_sev:
                rules_by_id[rule_id]["properties"]["security-severity"] = sec_sev

        sarif_locs = [_sarif_location(loc) for loc in rec["locations"]]
        if not sarif_locs:
            sarif_locs = [{"physicalLocation": {"artifactLocation": {"uri": rec["target_id"] or "target"}}}]

        res_props: dict[str, Any] = {
            "report_id": rec["report_id"],
            "cand_id": rec["cand_id"],
            "target_id": rec["target_id"],
            "program_handle": rec["program_handle"],
            "platform": rec["platform"],
            "surface_type": rec["surface_type"],
            "severity": rec["severity"] or "unknown",
            "security-severity": sec_sev,
            "operator_status": rec["operator_status"],
            "tags": tags,
        }
        if rec["cvss_vector"]:
            res_props["cvss_vector"] = rec["cvss_vector"]
        if rec["cvss_score"] is not None:
            res_props["cvss_score"] = rec["cvss_score"]
        if rec["cwe"]:
            res_props["cwe"] = rec["cwe"]
        if rec["neon_verdict"]:
            res_props["neon_verdict"] = rec["neon_verdict"]

        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(rec["severity"], "note"),
                "message": {
                    "text": rec["title"] or f"Candidate {rec['cand_id']}",
                    "markdown": rec["markdown"],
                },
                "locations": sarif_locs,
                "partialFingerprints": {"hackbotReportId": rec["report_id"]},
                "properties": res_props,
            }
        )

    rules = [rules_by_id[k] for k in sorted(rules_by_id)]
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hackbot",
                        "informationUri": _TOOL_INFO_URI,
                        "version": _TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_jsonl(records: list[dict[str, Any]]) -> str:
    """Render redacted records as deterministic newline-delimited JSON."""
    if not records:
        return ""
    return "\n".join(json.dumps(rec, ensure_ascii=True, sort_keys=True) for rec in records) + "\n"


def _escape(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def _render_inline_md(text: str) -> str:
    """Escape raw text first, then apply safe inline formatting (code, bold) without allowing raw HTML."""
    escaped = _escape(text)
    escaped = _MD_INLINE_CODE_RE.sub(lambda m: f"<code>{m.group(1)}</code>", escaped)
    escaped = _MD_BOLD_RE.sub(lambda m: f"<strong>{m.group(1)}</strong>", escaped)
    return escaped


def _markdown_to_safe_html(markdown: str) -> str:
    """Convert Markdown text into XSS-safe HTML using strict ``html.escape`` before any tag wrapping."""
    lines = markdown.splitlines()
    out: list[str] = []
    in_code = False
    in_list = False
    code_buf: list[str] = []
    para_buf: list[str] = []

    def _flush_para() -> None:
        if para_buf:
            out.append("<p>" + "<br>\n".join(_render_inline_md(ln) for ln in para_buf) + "</p>")
            para_buf.clear()

    def _close_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            _flush_para()
            _close_list()
            if in_code:
                out.append("<pre><code>" + _escape("\n".join(code_buf)) + "</code></pre>")
                code_buf.clear()
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_buf.append(line)
            continue
        if not stripped:
            _flush_para()
            _close_list()
            continue
        hm = _MD_HEADING_RE.match(stripped)
        if hm:
            _flush_para()
            _close_list()
            lvl = min(6, len(hm.group(1)) + 2)
            out.append(f"<h{lvl}>{_render_inline_md(hm.group(2))}</h{lvl}>")
            continue
        bm = _MD_BULLET_RE.match(line)
        if bm:
            _flush_para()
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_render_inline_md(bm.group(1))}</li>")
            continue
        _close_list()
        para_buf.append(line)

    if in_code:
        out.append("<pre><code>" + _escape("\n".join(code_buf)) + "</code></pre>")
    _flush_para()
    _close_list()
    return "\n".join(out)


def render_html(records: list[dict[str, Any]], *, title: str = "Hackbot Security Report") -> str:
    """Render redacted records as a self-contained, XSS-safe HTML5 report."""
    counts = {sev: sum(1 for r in records if r["severity"] == sev) for sev in ("critical", "high", "medium", "low")}
    summary_rows: list[str] = []
    detail_cards: list[str] = []

    for idx, rec in enumerate(records, start=1):
        anchor = f"finding-{idx}"
        sev = rec["severity"] or "unknown"
        sev_cls = sev if sev in SEVERITY_RANK else "unknown"
        cvss_text = f"{rec['cvss_score']:.1f}" if isinstance(rec["cvss_score"], (int, float)) else "-"
        summary_rows.append(
            "<tr>"
            f"<td><span class=\"badge badge-{_escape(sev_cls)}\">{_escape(sev.upper())}</span></td>"
            f"<td><a href=\"#{anchor}\">{_escape(rec['title'])}</a></td>"
            f"<td><code>{_escape(rec['cwe'] or '-')}</code></td>"
            f"<td>{_escape(cvss_text)}</td>"
            f"<td><code>{_escape(rec['target_id'])}</code></td>"
            f"<td>{_escape(rec['operator_status'])}</td>"
            "</tr>"
        )
        locs_html = (
            "<ul>" + "".join(f"<li><code>{_escape(loc)}</code></li>" for loc in rec["locations"]) + "</ul>"
            if rec["locations"]
            else "<p class=\"muted\">No locations recorded.</p>"
        )
        meta_parts = [
            f"<span><strong>Report ID:</strong> <code>{_escape(rec['report_id'])}</code></span>",
            f"<span><strong>Candidate:</strong> #{int(rec['cand_id'])}</span>",
            f"<span><strong>Target:</strong> <code>{_escape(rec['target_id'])}</code></span>",
            f"<span><strong>Status:</strong> {_escape(rec['operator_status'])}</span>",
        ]
        if rec["cwe"]:
            meta_parts.append(f"<span><strong>CWE:</strong> <code>{_escape(rec['cwe'])}</code></span>")
        if rec["cvss_vector"]:
            meta_parts.append(
                f"<span><strong>CVSS:</strong> <code>{_escape(rec['cvss_vector'])}</code> ({_escape(cvss_text)})</span>"
            )
        if rec["neon_verdict"]:
            meta_parts.append(f"<span><strong>Gate Verdict:</strong> {_escape(rec['neon_verdict'])}</span>")
        detail_cards.append(
            f"<article class=\"finding\" id=\"{anchor}\">"
            "<header class=\"finding-header\">"
            f"<span class=\"badge badge-{_escape(sev_cls)}\">{_escape(sev.upper())}</span>"
            f"<h2>{_escape(rec['title'])}</h2>"
            "</header>"
            f"<div class=\"meta\">{''.join(meta_parts)}</div>"
            "<section class=\"locations\"><h3>Locations</h3>"
            f"{locs_html}"
            "</section>"
            "<section class=\"report-body\"><h3>Report</h3>"
            f"{_markdown_to_safe_html(rec['markdown'])}"
            "</section>"
            "</article>"
        )

    table_section = (
        "<table class=\"summary-table\">"
        "<thead><tr><th>Severity</th><th>Title</th><th>CWE</th><th>CVSS</th><th>Target</th><th>Status</th></tr></thead>"
        f"<tbody>{''.join(summary_rows)}</tbody>"
        "</table>"
        if records
        else "<p class=\"empty\">No matching findings to export.</p>"
    )

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{_escape(title)}</title>\n"
        "<style>\n"
        ":root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --fg: #e2e8f0; --muted: #94a3b8; --border: #334155; --code: #0b1220; }\n"
        "@media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --fg: #0f172a; --muted: #475569; --border: #cbd5e1; --code: #f1f5f9; } }\n"
        "body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 2rem; line-height: 1.6; }\n"
        ".container { max-width: 1024px; margin: 0 auto; }\n"
        "h1 { margin-top: 0; font-size: 1.85rem; }\n"
        ".stats { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1.25rem 0 1.75rem; }\n"
        ".stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 0.65rem 1rem; min-width: 96px; }\n"
        ".stat-num { font-size: 1.35rem; font-weight: 700; display: block; }\n"
        ".stat-lbl { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }\n"
        ".summary-table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 2rem; }\n"
        ".summary-table th, .summary-table td { text-align: left; padding: 0.65rem 0.85rem; border-bottom: 1px solid var(--border); font-size: 0.92rem; }\n"
        ".summary-table th { color: var(--muted); font-weight: 600; }\n"
        ".summary-table a { color: inherit; text-decoration: none; font-weight: 600; }\n"
        ".summary-table a:hover { text-decoration: underline; }\n"
        ".finding { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.5rem; }\n"
        ".finding-header { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }\n"
        ".finding-header h2 { margin: 0; font-size: 1.25rem; }\n"
        ".meta { display: flex; flex-wrap: wrap; gap: 0.75rem 1.25rem; font-size: 0.85rem; color: var(--muted); margin: 0.75rem 0 1rem; padding-bottom: 0.75rem; border-bottom: 1px solid var(--border); }\n"
        ".badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.74rem; font-weight: 700; letter-spacing: 0.04em; }\n"
        ".badge-critical { background: #dc2626; color: #fff; }\n"
        ".badge-high { background: #ea580c; color: #fff; }\n"
        ".badge-medium { background: #d97706; color: #fff; }\n"
        ".badge-low { background: #2563eb; color: #fff; }\n"
        ".badge-unknown { background: #64748b; color: #fff; }\n"
        "pre { background: var(--code); border: 1px solid var(--border); border-radius: 6px; padding: 0.85rem; overflow-x: auto; }\n"
        "code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; }\n"
        ".muted, .empty { color: var(--muted); }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<main class=\"container\">\n"
        f"<h1>{_escape(title)}</h1>\n"
        "<div class=\"stats\">"
        f"<div class=\"stat\"><span class=\"stat-num\">{len(records)}</span><span class=\"stat-lbl\">Total</span></div>"
        f"<div class=\"stat\"><span class=\"stat-num\">{counts['critical']}</span><span class=\"stat-lbl\">Critical</span></div>"
        f"<div class=\"stat\"><span class=\"stat-num\">{counts['high']}</span><span class=\"stat-lbl\">High</span></div>"
        f"<div class=\"stat\"><span class=\"stat-num\">{counts['medium']}</span><span class=\"stat-lbl\">Medium</span></div>"
        f"<div class=\"stat\"><span class=\"stat-num\">{counts['low']}</span><span class=\"stat-lbl\">Low</span></div>"
        "</div>\n"
        f"{table_section}\n"
        f"{''.join(detail_cards)}\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def _slugify(text: str, *, fallback: str = "finding") -> str:
    slug = _SLUG_NON_ALNUM_RE.sub("-", text.lower()).strip("-")
    return (slug[:48].rstrip("-")) or fallback


def render_finding_markdown(rec: dict[str, Any]) -> str:
    """Render a single redacted finding as standalone Markdown."""
    lines = [f"# {rec['title']}", ""]
    meta_rows: list[str] = [
        f"- **Report ID:** `{rec['report_id']}`",
        f"- **Candidate:** #{rec['cand_id']}",
        f"- **Target:** `{rec['target_id']}`",
        f"- **Severity:** {rec['severity'] or 'unknown'}",
        f"- **Status:** {rec['operator_status']}",
    ]
    if rec["cwe"]:
        meta_rows.append(f"- **CWE:** `{rec['cwe']}`")
    if rec["cvss_vector"]:
        score_s = f" ({rec['cvss_score']:.1f})" if isinstance(rec["cvss_score"], (int, float)) else ""
        meta_rows.append(f"- **CVSS:** `{rec['cvss_vector']}`{score_s}")
    if rec["neon_verdict"]:
        meta_rows.append(f"- **Gate Verdict:** {rec['neon_verdict']}")
    if rec["locations"]:
        meta_rows.append(f"- **Locations:** {', '.join(f'`{loc}`' for loc in rec['locations'])}")
    lines.extend(meta_rows)
    lines.extend(["", rec["markdown"], ""])
    return "\n".join(lines)


def render_markdown_bundle(records: list[dict[str, Any]]) -> tuple[str, list[tuple[str, str]]]:
    """Return ``(index_md, [(filename, content), ...])`` for deterministic Markdown directory export."""
    files: list[tuple[str, str]] = []
    index_lines = [
        "# Hackbot Findings Export",
        "",
        f"Total findings: {len(records)}",
        "",
    ]
    if records:
        index_lines.extend(
            [
                "| # | Severity | Title | CWE | CVSS | Target | Status | File |",
                "|---|----------|-------|-----|------|--------|--------|------|",
            ]
        )
        for idx, rec in enumerate(records, start=1):
            fname = f"{idx:03d}-cand-{rec['cand_id']}-{_slugify(rec['title'])}.md"
            files.append((fname, render_finding_markdown(rec)))
            cvss_s = f"{rec['cvss_score']:.1f}" if isinstance(rec["cvss_score"], (int, float)) else "-"
            safe_title = rec["title"].replace("|", "\\|")
            index_lines.append(
                f"| {idx} | {(rec['severity'] or 'unknown').upper()} | {safe_title} | "
                f"{rec['cwe'] or '-'} | {cvss_s} | `{rec['target_id']}` | {rec['operator_status']} | [{fname}]({fname}) |"
            )
    else:
        index_lines.append("_No matching findings to export._")
    index_lines.append("")
    return "\n".join(index_lines), files


def render_markdown_stdout(records: list[dict[str, Any]]) -> str:
    """Render redacted records as a single Markdown stream for stdout/clipboard use."""
    if len(records) == 1:
        rec = records[0]
        return f"# {rec['title']}\n\n{rec['markdown']}\n"
    index_md, files = render_markdown_bundle(records)
    if not files:
        return index_md
    parts = [index_md.rstrip()]
    for _fname, body in files:
        parts.append("---\n\n" + body.rstrip())
    return "\n\n".join(parts) + "\n"


def export_reports(
    store: HuntStore,
    *,
    fmt: str = "sarif",
    output: str | Path | None = None,
    target_id: str | None = None,
    cand_id: int | None = None,
    cand_ids: Sequence[int] | None = None,
    operator_status: str | None = None,
    neon_verdict: str | None = None,
    min_severity: str | None = None,
    title: str = "Hackbot Security Report",
) -> dict[str, Any]:
    """Export redacted reports in ``sarif``, ``jsonl``, ``html``, or ``markdown`` format.

    If ``output`` is omitted or ``"-"``, returns rendered text in ``result["content"]`` for stdout/clipboard callers.
    Otherwise writes to the target file (or directory for ``markdown``) and returns the written path(s).
    """
    norm_fmt = str(fmt or "sarif").strip().lower()
    if norm_fmt not in EXPORT_FORMATS:
        raise ValueError(f"unsupported export format {fmt!r}: expected one of {', '.join(EXPORT_FORMATS)}")

    records = load_export_records(
        store,
        target_id=target_id,
        cand_id=cand_id,
        cand_ids=cand_ids,
        operator_status=operator_status,
        neon_verdict=neon_verdict,
        min_severity=min_severity,
    )

    to_stdout = output is None or str(output).strip() in ("", "-")

    if norm_fmt == "markdown":
        if to_stdout:
            return {
                "ok": True,
                "format": "markdown",
                "count": len(records),
                "content": render_markdown_stdout(records),
            }
        out_dir = Path(output)  # type: ignore[arg-type]
        out_dir.mkdir(parents=True, exist_ok=True)
        index_md, files = render_markdown_bundle(records)
        index_path = out_dir / "README.md"
        index_path.write_text(index_md, encoding="utf-8")
        written = [str(index_path)]
        for fname, body in files:
            fpath = out_dir / fname
            fpath.write_text(body, encoding="utf-8")
            written.append(str(fpath))
        return {
            "ok": True,
            "format": "markdown",
            "count": len(records),
            "output": str(out_dir),
            "index": str(index_path),
            "files": written,
        }

    if norm_fmt == "sarif":
        rendered = json.dumps(render_sarif(records), indent=2, ensure_ascii=True) + "\n"
    elif norm_fmt == "jsonl":
        rendered = render_jsonl(records)
    else:
        rendered = render_html(records, title=title)

    if to_stdout:
        return {
            "ok": True,
            "format": norm_fmt,
            "count": len(records),
            "content": rendered,
        }

    out_path = Path(output)  # type: ignore[arg-type]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    return {
        "ok": True,
        "format": norm_fmt,
        "count": len(records),
        "output": str(out_path),
        "files": [str(out_path)],
    }
