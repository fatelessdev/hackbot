"""Public bounty-targets-data catalog sync/search and Anti-AI ToS classifier (v8)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.util import parse_iso_ts, utc_now_iso

CATALOG_MAX_AGE_HOURS = 6.0
ANTI_AI_STATUSES: tuple[str, ...] = ("allowed", "restricted", "unknown", "prohibited")
CATALOG_BASE_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
CATALOG_FILES: dict[str, str] = {
    "yeswehack": "yeswehack_data.json",
    "intigriti": "intigriti_data.json",
    "hackerone": "hackerone_data.json",
    "bugcrowd": "bugcrowd_data.json",
}

_AI_OR_AUTO_SUBJECT = (
    r"(?:"
    r"ai[\s-]*(?:generated|assisted|powered|driven)(?:\s+(?:reports?|submissions?|tools?|scanners?|agents?|content|research|findings?))?"
    r"|ai[\s-]*(?:reports?|submissions?|tools?|scanners?|agents?|testing|scanning|content|slop)"
    r"|artificial\s+intelligence(?:\s+(?:reports?|submissions?|tools?|scanners?|agents?|testing|scanning))?"
    r"|llms?(?:\s+(?:reports?|submissions?|tools?|scanners?|agents?))?"
    r"|chatgpt|claude"
    r"|automated\s+(?:ai|testing|scann?(?:ing|ers?)|tools?|agents?|reports?|submissions?|vulnerability\s+scann?(?:ing|ers?))"
    r")"
)
_ANTI_AI_PROHIBITED_RES = (
    re.compile(
        rf"(?i)\b(?:no|never|zero\s+tolerance\s+for|prohibit(?:ed|s|ing)?|forbid(?:den|s|ding)?|ban(?:ned|s|ning)?|disallow(?:ed|s|ing)?|do\s+not\s+(?:use|submit|allow|permit|accept))\b[^.;\n]{{0,60}}\b(?:{_AI_OR_AUTO_SUBJECT}|ai)\b"
    ),
    re.compile(
        rf"(?i)\b(?:{_AI_OR_AUTO_SUBJECT}|ai)\b[^.;\n]{{0,40}}\b(?:(?:are|is)\s+)?(?:strictly\s+)?(?:not\s+(?:allowed|permitted|accepted|welcome)|prohibited|forbidden|banned|disallowed)\b"
    ),
)
_ANTI_AI_RESTRICTED_RES = (
    re.compile(r"(?i)\b(?:must|required\s+to)\s+disclose\b[^.\n]{0,40}\b(?:ai|llm|automation)\b"),
    re.compile(r"(?i)\b(?:ai[\s-]*assisted|llm)\b[^.\n]{0,60}\b(?:human\s+(?:review|verification)|must\s+be\s+verified|disclosure)\b"),
    re.compile(r"(?i)\blimited\s+automation\b"),
)
_ALLOWED_CLAUSE_NEGATION = (
    r"(?:no|not|nor|never|cannot|can't|won't|don't|doesn't"
    r"|prohibit(?:ed|s|ing)?|forbid(?:den|s|ding)?|ban(?:ned|s|ning)?|disallow(?:ed|s|ing)?)"
)
_ANTI_AI_ALLOWED_RES = (
    re.compile(
        rf"(?i)(?:^|[.;!\n])\s*(?:(?!\b{_ALLOWED_CLAUSE_NEGATION}\b)[^.;!\n])*?"
        r"\b(?:ai[\s-]*(?:tools?|assisted\s+research)|automated\s+testing)\s+(?:are\s+|is\s+)?(?:allowed|permitted|welcome)\b"
    ),
)
_ANTI_AI_PRECEDENCE: dict[str, int] = {
    "prohibited": 0,
    "restricted": 1,
    "allowed": 2,
    "unknown": 3,
}


def merge_anti_ai_status(
    *classifications: tuple[str, list[str] | tuple[str, ...]],
) -> tuple[str, list[str]]:
    """Deterministically merge ``(status, hits)`` pairs with strict precedence:
    ``prohibited`` > ``restricted`` > ``allowed`` > ``unknown``.
    """
    normalized: list[tuple[str, list[str]]] = []
    for raw_status, raw_hits in classifications:
        st = str(raw_status or "unknown").strip().lower()
        if st not in _ANTI_AI_PRECEDENCE:
            st = "unknown"
        hits = [str(h).strip() for h in (raw_hits or []) if str(h).strip()]
        normalized.append((st, hits))
    if not normalized:
        return "unknown", []
    best_status = min((st for st, _ in normalized), key=lambda st: _ANTI_AI_PRECEDENCE[st])
    combined_hits: list[str] = []
    seen: set[str] = set()
    for st, hits in normalized:
        if st != best_status:
            continue
        for hit in hits:
            if hit not in seen:
                seen.add(hit)
                combined_hits.append(hit)
    return best_status, combined_hits


def classify_anti_ai(policy_text: str) -> tuple[str, list[str]]:
    """Deterministic Anti-AI ToS classifier (`prohibited` | `restricted` | `allowed` | `unknown`)."""
    text = (policy_text or "").strip()
    if not text:
        return "unknown", []
    for status, patterns in (
        ("prohibited", _ANTI_AI_PROHIBITED_RES),
        ("restricted", _ANTI_AI_RESTRICTED_RES),
        ("allowed", _ANTI_AI_ALLOWED_RES),
    ):
        hits: list[str] = []
        for pat in patterns:
            for m in pat.finditer(text):
                hits.append(" ".join(m.group(0).lstrip(".;!").split())[:120])
        if hits:
            return status, hits[:3]
    return "unknown", []


def catalog_dir(cfg: HackbotConfig) -> Path:
    return cfg.data_dir / "catalog"


def catalog_meta_path(cfg: HackbotConfig) -> Path:
    return catalog_dir(cfg) / "meta.json"


def catalog_staleness(cfg: HackbotConfig, *, max_age_hours: float = CATALOG_MAX_AGE_HOURS, now: float | None = None) -> tuple[bool, float | None]:
    """Return ``(is_stale, age_hours)`` for the local ``bounty-targets-data`` snapshot."""
    meta_path = catalog_meta_path(cfg)
    if not meta_path.is_file():
        return True, None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        raw_synced = meta.get("synced_at") if isinstance(meta, dict) else None
        if not isinstance(raw_synced, str) or not raw_synced.strip():
            return True, None
        synced = parse_iso_ts(raw_synced).timestamp()
    except (OSError, ValueError, KeyError, TypeError):
        return True, None
    cur = now if now is not None else time.time()
    age_h = max(0.0, (cur - synced) / 3600.0)
    return age_h > max_age_hours, round(age_h, 2)


def _normalize_catalog_entry(platform: str, raw: dict[str, Any]) -> dict[str, Any]:
    handle = str(raw.get("id") or raw.get("slug") or raw.get("handle") or raw.get("name") or "").strip()
    def _bounty_amount(val: Any) -> float:
        if isinstance(val, dict):
            val = val.get("value") or val.get("amount") or 0
        try:
            return float(val or 0)
        except (TypeError, ValueError):
            return 0.0

    name = str(raw.get("name") or handle).strip()
    offers_bounty = bool(
        raw.get("offers_bounty")
        or raw.get("bounty")
        or _bounty_amount(raw.get("max_bounty")) > 0
        or _bounty_amount(raw.get("min_bounty")) > 0
    )
    targets = raw.get("targets")
    if isinstance(targets, dict):
        in_raw = targets.get("in_scope") if targets.get("in_scope") is not None else raw.get("in_scope")
        out_raw = targets.get("out_of_scope") if targets.get("out_of_scope") is not None else raw.get("out_of_scope")
    else:
        in_raw = raw.get("in_scope")
        out_raw = raw.get("out_of_scope")
    in_raw = in_raw or []
    out_raw = out_raw or []

    def _extract_assets(items: Any) -> list[str]:
        out: list[str] = []
        if not isinstance(items, list):
            return out
        for it in items:
            if isinstance(it, str) and it.strip():
                out.append(it.strip())
            elif isinstance(it, dict):
                val = it.get("target") or it.get("asset_identifier") or it.get("endpoint") or it.get("uri") or ""
                if str(val).strip():
                    out.append(str(val).strip())
        return out

    policy_text = str(raw.get("policy") or raw.get("policy_text") or raw.get("description") or "")
    anti_ai, anti_ai_hits = classify_anti_ai(policy_text)
    return {
        "platform": platform,
        "handle": handle,
        "name": name,
        "url": str(raw.get("url") or raw.get("public_url") or ""),
        "offers_bounty": offers_bounty,
        "in_scope": _extract_assets(in_raw),
        "out_of_scope": _extract_assets(out_raw),
        "policy_text": policy_text,
        "policy_length": len(policy_text),
        "anti_ai_status": anti_ai,
        "anti_ai_hits": anti_ai_hits,
    }


def sync_catalog(
    cfg: HackbotConfig,
    *,
    fetcher: Any | None = None,
    platforms: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Download public ``arkadiyt/bounty-targets-data`` JSON snapshots ($0, zero API keys)."""
    dest = catalog_dir(cfg)
    dest.mkdir(parents=True, exist_ok=True)
    meta_path = catalog_meta_path(cfg)
    prior_synced_at: str | None = None
    if meta_path.is_file():
        try:
            prior_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if (
                isinstance(prior_meta, dict)
                and isinstance(prior_meta.get("synced_at"), str)
                and prior_meta["synced_at"].strip()
            ):
                prior_synced_at = prior_meta["synced_at"]
        except (OSError, ValueError):
            prior_synced_at = None
    counts: dict[str, int] = {}
    errors: dict[str, str] = {}
    chosen = platforms or tuple(CATALOG_FILES.keys())
    for plat in chosen:
        fname = CATALOG_FILES.get(plat)
        if not fname:
            continue
        url = f"{CATALOG_BASE_URL}/{fname}"
        try:
            if fetcher is not None:
                data = fetcher(plat, url)
            else:
                with httpx.Client(timeout=30.0, follow_redirects=True) as client:
                    resp = client.get(url)
                    resp.raise_for_status()
                    data = resp.json()
            if not isinstance(data, list):
                raise ValueError(f"expected JSON list from {url}")
            normalized = [_normalize_catalog_entry(plat, r) for r in data if isinstance(r, dict)]
            (dest / f"{plat}.json").write_text(json.dumps(normalized, ensure_ascii=True), encoding="utf-8")
            counts[plat] = len(normalized)
        except Exception as exc:
            errors[plat] = str(exc)
    synced_at = utc_now_iso() if counts else prior_synced_at
    meta_path.write_text(
        json.dumps({"synced_at": synced_at, "counts": counts, "errors": errors}, indent=2),
        encoding="utf-8",
    )
    return {"ok": bool(counts) and not errors, "synced_at": synced_at, "counts": counts, "errors": errors}


def load_catalog_entries(cfg: HackbotConfig, *, platform: str | None = None) -> list[dict[str, Any]]:
    dest = catalog_dir(cfg)
    if not dest.is_dir():
        return []
    plats = [platform.lower()] if platform else list(CATALOG_FILES.keys())
    rows: list[dict[str, Any]] = []
    for plat in plats:
        fp = dest / f"{plat}.json"
        if not fp.is_file():
            continue
        try:
            loaded = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                rows.extend(loaded)
        except ValueError:
            continue
    return rows


def find_catalog_program(cfg: HackbotConfig, handle: str, *, platform: str | None = None) -> dict[str, Any] | None:
    needle = handle.strip().lower()
    for row in load_catalog_entries(cfg, platform=platform):
        if str(row.get("handle") or "").lower() == needle or str(row.get("name") or "").lower() == needle:
            return row
    return None


def show_catalog_program(
    cfg: HackbotConfig,
    handle: str,
    *,
    platform: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    stale, age_h = catalog_staleness(cfg, now=now)
    entry = find_catalog_program(cfg, handle, platform=platform)
    if entry is None:
        plat_hint = f" on platform {platform!r}" if platform else ""
        raise ValueError(f"program {handle!r} not found in local catalog{plat_hint} (run `hb intake sync`)")
    policy_text = str(entry.get("policy_text") or "")
    policy_present = bool(policy_text.strip())
    anti_ai_status = str(entry.get("anti_ai_status") or "unknown")
    return {
        "ok": True,
        "stale": stale,
        "age_hours": age_h,
        "warning": "catalog is older than 6h (run `hb intake sync` before launching live hunts)" if stale else None,
        "platform": entry["platform"],
        "handle": entry["handle"],
        "name": entry["name"],
        "url": str(entry.get("url") or ""),
        "offers_bounty": bool(entry.get("offers_bounty")),
        "anti_ai_status": anti_ai_status,
        "anti_ai_hits": list(entry.get("anti_ai_hits") or []),
        "policy_present": policy_present,
        "policy_length": len(policy_text),
        "verification_required": anti_ai_status != "allowed" or not policy_present,
        "in_scope": list(entry.get("in_scope") or []),
        "out_of_scope": list(entry.get("out_of_scope") or []),
        "policy_text": policy_text,
    }


def search_catalog(
    cfg: HackbotConfig,
    *,
    platform: str | None = None,
    bounty_only: bool = False,
    query: str | None = None,
    anti_ai: str | None = None,
    limit: int = 25,
    now: float | None = None,
) -> dict[str, Any]:
    stale, age_h = catalog_staleness(cfg, now=now)
    rows = load_catalog_entries(cfg, platform=platform)
    if bounty_only:
        rows = [r for r in rows if r.get("offers_bounty")]
    if anti_ai is not None:
        wanted = anti_ai.strip().lower()
        if wanted not in ANTI_AI_STATUSES:
            raise ValueError(f"invalid anti_ai filter {anti_ai!r}; expected one of {', '.join(ANTI_AI_STATUSES)}")
        rows = [r for r in rows if str(r.get("anti_ai_status") or "unknown").lower() == wanted]
    if query:
        q = query.strip().lower()
        rows = [
            r
            for r in rows
            if q in str(r.get("handle", "")).lower()
            or q in str(r.get("name", "")).lower()
            or any(q in str(a).lower() for a in (r.get("in_scope") or []))
        ]
    # Never surface prohibited programs at the top; sort verified-eligible (allowed/restricted) before unknown/prohibited
    rank = {"allowed": 0, "restricted": 1, "unknown": 2, "prohibited": 3}
    rows.sort(key=lambda r: (rank.get(str(r.get("anti_ai_status", "unknown")), 2), -len(r.get("in_scope") or []), str(r.get("handle", ""))))
    return {
        "ok": True,
        "stale": stale,
        "age_hours": age_h,
        "warning": "catalog is older than 6h (run `hb intake sync` before launching live hunts)" if stale else None,
        "total": len(rows),
        "programs": [
            {
                "platform": r["platform"],
                "handle": r["handle"],
                "name": r["name"],
                "url": str(r.get("url") or ""),
                "offers_bounty": r["offers_bounty"],
                "anti_ai_status": r["anti_ai_status"],
                "anti_ai_hits": list(r.get("anti_ai_hits") or [])[:3],
                "policy_present": bool(str(r.get("policy_text") or "").strip()),
                "verification_required": (
                    str(r.get("anti_ai_status") or "unknown") != "allowed"
                    or not bool(str(r.get("policy_text") or "").strip())
                ),
                "in_scope_count": len(r.get("in_scope") or []),
                "in_scope_sample": (r.get("in_scope") or [])[:5],
            }
            for r in rows[: max(1, min(limit, 100))]
        ],
    }
