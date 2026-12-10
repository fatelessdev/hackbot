"""Public bounty-targets-data catalog sync/search, local diff ledger, EV scoring, and Anti-AI ToS classifier (v8)."""

from __future__ import annotations

import json
import math
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.util import compute_scope_hash, parse_iso_ts, utc_now_iso

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

CATALOG_MAX_AGE_HOURS = 6.0
ANTI_AI_STATUSES: tuple[str, ...] = ("allowed", "restricted", "unknown", "prohibited")
CATALOG_BASE_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
CATALOG_FILES: dict[str, str] = {
    "yeswehack": "yeswehack_data.json",
    "intigriti": "intigriti_data.json",
    "hackerone": "hackerone_data.json",
    "bugcrowd": "bugcrowd_data.json",
}

FRESHNESS_TIERS = ("hot", "fresh", "normal", "stale")
HOT_WINDOW_SECONDS = 48.0 * 3600.0
FRESH_WINDOW_SECONDS = 14.0 * 86400.0
STALE_WINDOW_SECONDS = 60.0 * 86400.0

_PLATFORM_COMPETITION_BASE: dict[str, float] = {
    "yeswehack": 0.35,
    "intigriti": 0.35,
    "bugcrowd": 0.50,
    "hackerone": 0.55,
}
_FRESHNESS_EV_WEIGHTS: dict[str, float] = {
    "hot": 2.5,
    "fresh": 1.6,
    "normal": 0.8,
    "stale": 0.1,
}
_ANTI_AI_EV_WEIGHTS: dict[str, float] = {
    "allowed": 1.5,
    "unknown": 0.9,
    "restricted": 0.3,
    "prohibited": 0.0,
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


def catalog_ledger_path(cfg: HackbotConfig) -> Path:
    return catalog_dir(cfg) / "ledger.json"


def _iso_from_ts(ts: float | None) -> str:
    if ts is None:
        return utc_now_iso()
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_ts_opt(val: Any) -> float | None:
    if not val or not isinstance(val, str):
        return None
    try:
        return parse_iso_ts(val).timestamp()
    except ValueError:
        return None


def _ledger_key(platform: str, handle: str) -> str:
    return f"{platform.strip().lower()}:{handle.strip().lower()}"


def load_catalog_ledger(cfg: HackbotConfig) -> dict[str, Any]:
    path = catalog_ledger_path(cfg)
    if not path.is_file():
        return {"version": 1, "initialized_platforms": [], "entries": {}}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw.setdefault("version", 1)
            raw.setdefault("initialized_platforms", [])
            raw.setdefault("entries", {})
            return raw
    except (OSError, ValueError):
        pass
    return {"version": 1, "initialized_platforms": [], "entries": {}}


def _save_catalog_ledger(cfg: HackbotConfig, ledger: dict[str, Any]) -> None:
    path = catalog_ledger_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, ensure_ascii=True, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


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


def _extract_bounty_field(val: Any) -> tuple[float, str]:
    currency = ""
    if isinstance(val, dict):
        currency = str(val.get("currency") or "").strip().upper()
        val = val.get("value") if val.get("value") is not None else val.get("amount")
    try:
        amount = float(val or 0.0)
    except (TypeError, ValueError):
        amount = 0.0
    if not math.isfinite(amount) or amount < 0:
        amount = 0.0
    return round(amount, 2), currency


def _extract_optional_int(raw: dict[str, Any], keys: tuple[str, ...]) -> int | None:
    for key in keys:
        val = raw.get(key)
        if val is None or isinstance(val, bool):
            continue
        try:
            n = int(float(val))
            if n >= 0:
                return n
        except (TypeError, ValueError):
            continue
    return None


def _normalized_scope_set(assets: list[str]) -> list[str]:
    return sorted({a.strip().lower() for a in assets if a and a.strip()})


def _normalize_catalog_entry(platform: str, raw: dict[str, Any]) -> dict[str, Any]:
    handle = str(raw.get("id") or raw.get("slug") or raw.get("handle") or raw.get("name") or "").strip()
    min_raw = raw.get("min_bounty") if raw.get("min_bounty") is not None else raw.get("min_payout")
    max_raw = raw.get("max_bounty") if raw.get("max_bounty") is not None else raw.get("max_payout")
    min_bounty, min_curr = _extract_bounty_field(min_raw)
    max_bounty, max_curr = _extract_bounty_field(max_raw)
    raw_curr = str(raw.get("bounty_currency") or raw.get("currency") or "").strip().upper()

    name = str(raw.get("name") or handle).strip()
    offers_bounty = bool(
        raw.get("offers_bounty")
        or raw.get("bounty")
        or max_bounty > 0
        or min_bounty > 0
    )
    bounty_currency = max_curr or min_curr or raw_curr or ("USD" if (offers_bounty and (max_bounty > 0 or min_bounty > 0)) else "")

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

    in_scope = _extract_assets(in_raw)
    out_of_scope = _extract_assets(out_raw)
    norm_in_scope = _normalized_scope_set(in_scope)
    in_scope_hash = compute_scope_hash(norm_in_scope)

    reports_count = _extract_optional_int(
        raw,
        (
            "reports_count",
            "resolved_report_count",
            "submissions_count",
            "submission_count",
            "hackers_count",
            "participants_count",
            "researchers_count",
        ),
    )
    managed = bool(raw.get("managed_program") or raw.get("managed"))
    if reports_count is not None:
        competition_proxy = round(min(1.0, math.log10(1.0 + reports_count) / 3.5), 3)
    else:
        base_comp = _PLATFORM_COMPETITION_BASE.get(platform.strip().lower(), 0.45)
        competition_proxy = round(min(1.0, base_comp + (0.1 if managed else 0.0)), 3)

    policy_text = str(raw.get("policy") or raw.get("policy_text") or raw.get("description") or "")
    anti_ai, anti_ai_hits = classify_anti_ai(policy_text)
    return {
        "platform": platform,
        "handle": handle,
        "name": name,
        "url": str(raw.get("url") or raw.get("public_url") or ""),
        "offers_bounty": offers_bounty,
        "min_bounty": min_bounty,
        "max_bounty": max_bounty,
        "bounty_currency": bounty_currency,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "in_scope_hash": in_scope_hash,
        "reports_count": reports_count,
        "managed": managed,
        "competition_proxy": competition_proxy,
        "policy_text": policy_text,
        "policy_length": len(policy_text),
        "anti_ai_status": anti_ai,
        "anti_ai_hits": anti_ai_hits,
    }


def compute_freshness_tier(ledger_rec: dict[str, Any] | None, *, now: float | None = None) -> str:
    """Classify local diff freshness (`hot` | `fresh` | `normal` | `stale`)."""
    if not ledger_rec:
        return "normal"
    cur = now if now is not None else time.time()
    is_baseline = bool(ledger_rec.get("is_baseline"))
    first_seen = _parse_ts_opt(ledger_rec.get("first_seen_at"))
    scope_change = _parse_ts_opt(ledger_rec.get("last_scope_change_at"))
    scope_expansion = _parse_ts_opt(ledger_rec.get("last_scope_expansion_at"))
    bounty_change = _parse_ts_opt(ledger_rec.get("last_bounty_change_at"))

    hot_candidates = [ts for ts in ((None if is_baseline else first_seen), scope_expansion) if ts is not None]
    if hot_candidates and max(0.0, cur - max(hot_candidates)) <= HOT_WINDOW_SECONDS:
        return "hot"

    fresh_candidates = [
        ts
        for ts in ((None if is_baseline else first_seen), scope_expansion, scope_change, bounty_change)
        if ts is not None
    ]
    if fresh_candidates and max(0.0, cur - max(fresh_candidates)) <= FRESH_WINDOW_SECONDS:
        return "fresh"

    activity_candidates = [ts for ts in (scope_expansion, scope_change, bounty_change, first_seen) if ts is not None]
    if activity_candidates and max(0.0, cur - max(activity_candidates)) >= STALE_WINDOW_SECONDS:
        return "stale"

    return "normal"


def compute_ev_breakdown(entry: dict[str, Any], *, freshness_tier: str | None = None) -> dict[str, float]:
    """Compute deterministic EV breakdown and total in ``[0.0, 10.0]``."""
    anti_ai = str(entry.get("anti_ai_status") or "unknown").strip().lower()
    if anti_ai == "prohibited":
        return {
            "payout": 0.0,
            "freshness": 0.0,
            "competition": 0.0,
            "anti_ai": 0.0,
            "total": 0.0,
        }

    max_bounty = float(entry.get("max_bounty") or 0.0)
    min_bounty = float(entry.get("min_bounty") or 0.0)
    effective_bounty = max_bounty if max_bounty > 0 else min_bounty
    if effective_bounty > 0:
        payout_score = min(4.5, max(0.5, math.log10(max(1.0, effective_bounty))))
    elif entry.get("offers_bounty"):
        payout_score = 2.2
    else:
        payout_score = 0.5

    tier = (freshness_tier or str(entry.get("freshness_tier") or "normal")).strip().lower()
    freshness_score = _FRESHNESS_EV_WEIGHTS.get(tier, _FRESHNESS_EV_WEIGHTS["normal"])

    comp = float(entry.get("competition_proxy") if entry.get("competition_proxy") is not None else 0.45)
    comp = max(0.0, min(1.0, comp))
    competition_score = (1.0 - comp) * 1.5

    anti_ai_score = _ANTI_AI_EV_WEIGHTS.get(anti_ai, _ANTI_AI_EV_WEIGHTS["unknown"])
    total = payout_score + freshness_score + competition_score + anti_ai_score
    return {
        "payout": round(payout_score, 2),
        "freshness": round(freshness_score, 2),
        "competition": round(competition_score, 2),
        "anti_ai": round(anti_ai_score, 2),
        "total": round(max(0.0, min(10.0, total)), 2),
    }


def compute_ev_score(entry: dict[str, Any], *, freshness_tier: str | None = None) -> float:
    """Compute deterministic EV score in ``[0.0, 10.0]`` from payout, freshness, competition, and Anti-AI eligibility."""
    return compute_ev_breakdown(entry, freshness_tier=freshness_tier)["total"]


def _apply_ledger_scoring(
    entry: dict[str, Any],
    ledger_rec: dict[str, Any] | None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    tier = compute_freshness_tier(ledger_rec, now=now) if ledger_rec is not None else str(entry.get("freshness_tier") or "normal")
    breakdown = compute_ev_breakdown(entry, freshness_tier=tier)
    out = dict(entry)
    out["freshness_tier"] = tier
    out["ev_score"] = breakdown["total"]
    out["ev_breakdown"] = breakdown
    if ledger_rec is not None:
        out["first_seen_at"] = ledger_rec.get("first_seen_at")
        out["last_scope_change_at"] = ledger_rec.get("last_scope_change_at")
        out["last_bounty_change_at"] = ledger_rec.get("last_bounty_change_at")
    return out


def sync_catalog(
    cfg: HackbotConfig,
    *,
    fetcher: Any | None = None,
    platforms: tuple[str, ...] | None = None,
    now: float | None = None,
    store: HuntStore | None = None,
) -> dict[str, Any]:
    """Download public ``arkadiyt/bounty-targets-data`` JSON snapshots ($0, zero API keys) and update the local diff ledger."""
    dest = catalog_dir(cfg)
    dest.mkdir(parents=True, exist_ok=True)
    cur_ts = now if now is not None else time.time()
    now_iso = _iso_from_ts(cur_ts)

    ledger = load_catalog_ledger(cfg)
    initialized: set[str] = {str(p).lower() for p in ledger.get("initialized_platforms") or []}
    entries_ledger: dict[str, dict[str, Any]] = ledger.get("entries") or {}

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
    diff_summary: dict[str, Any] = {
        "cold_start_platforms": [],
        "new_programs": 0,
        "scope_expansions": 0,
        "bounty_changes": 0,
        "anti_ai_prohibited_flips": 0,
    }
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
            plat_key = plat.lower()
            is_cold_start = plat_key not in initialized
            if is_cold_start:
                diff_summary["cold_start_platforms"].append(plat_key)

            normalized: list[dict[str, Any]] = []
            for r in data:
                if not isinstance(r, dict):
                    continue
                entry = _normalize_catalog_entry(plat, r)
                handle = str(entry.get("handle") or "").strip()
                norm_scope = _normalized_scope_set(list(entry.get("in_scope") or []))
                rec: dict[str, Any] | None = None
                if handle:
                    key = _ledger_key(plat, handle)
                    prev = entries_ledger.get(key)
                    if is_cold_start and prev is None:
                        rec = {
                            "platform": plat_key,
                            "handle": handle,
                            "first_seen_at": now_iso,
                            "last_seen_at": now_iso,
                            "is_baseline": True,
                            "last_scope_change_at": None,
                            "last_scope_expansion_at": None,
                            "last_bounty_change_at": None,
                            "prev_max_bounty": entry["max_bounty"],
                            "prev_scope_hash": entry["in_scope_hash"],
                            "prev_in_scope": norm_scope,
                            "prev_anti_ai_status": entry["anti_ai_status"],
                        }
                    elif prev is None:
                        diff_summary["new_programs"] += 1
                        rec = {
                            "platform": plat_key,
                            "handle": handle,
                            "first_seen_at": now_iso,
                            "last_seen_at": now_iso,
                            "is_baseline": False,
                            "last_scope_change_at": now_iso,
                            "last_scope_expansion_at": now_iso,
                            "last_bounty_change_at": None,
                            "prev_max_bounty": entry["max_bounty"],
                            "prev_scope_hash": entry["in_scope_hash"],
                            "prev_in_scope": norm_scope,
                            "prev_anti_ai_status": entry["anti_ai_status"],
                        }
                    else:
                        rec = dict(prev)
                        prev_hash = str(rec.get("prev_scope_hash") or "")
                        prev_scope = set(rec.get("prev_in_scope") or [])
                        if entry["in_scope_hash"] != prev_hash:
                            rec["last_scope_change_at"] = now_iso
                            if set(norm_scope) - prev_scope:
                                rec["last_scope_expansion_at"] = now_iso
                                diff_summary["scope_expansions"] += 1
                            rec["prev_scope_hash"] = entry["in_scope_hash"]
                            rec["prev_in_scope"] = norm_scope

                        prev_bounty = float(rec.get("prev_max_bounty") or 0.0)
                        if float(entry["max_bounty"]) != prev_bounty:
                            rec["last_bounty_change_at"] = now_iso
                            diff_summary["bounty_changes"] += 1
                            rec["prev_max_bounty"] = entry["max_bounty"]

                        prev_ai = str(rec.get("prev_anti_ai_status") or "unknown")
                        if prev_ai != "prohibited" and entry["anti_ai_status"] == "prohibited":
                            diff_summary["anti_ai_prohibited_flips"] += 1
                        rec["prev_anti_ai_status"] = entry["anti_ai_status"]
                        rec["last_seen_at"] = now_iso
                    entries_ledger[key] = rec

                normalized.append(_apply_ledger_scoring(entry, rec, now=cur_ts))

            initialized.add(plat_key)
            (dest / f"{plat}.json").write_text(json.dumps(normalized, ensure_ascii=True), encoding="utf-8")
            counts[plat] = len(normalized)
        except Exception as exc:
            errors[plat] = str(exc)
    synced_at = now_iso if counts else prior_synced_at
    if counts:
        ledger["initialized_platforms"] = sorted(initialized)
        ledger["entries"] = entries_ledger
        ledger["last_synced_at"] = synced_at
        if "initialized_at" not in ledger:
            ledger["initialized_at"] = synced_at
        _save_catalog_ledger(cfg, ledger)

    meta_path.write_text(
        json.dumps({"synced_at": synced_at, "counts": counts, "errors": errors, "diff": diff_summary}, indent=2),
        encoding="utf-8",
    )
    out: dict[str, Any] = {
        "ok": bool(counts) and not errors,
        "synced_at": synced_at,
        "counts": counts,
        "errors": errors,
        "diff": diff_summary,
    }
    if store is not None:
        out["rescore"] = rescore_queued_targets(store, cfg, now=cur_ts)
    return out


def load_catalog_entries(cfg: HackbotConfig, *, platform: str | None = None, now: float | None = None) -> list[dict[str, Any]]:
    dest = catalog_dir(cfg)
    if not dest.is_dir():
        return []
    plats = [platform.lower()] if platform else list(CATALOG_FILES.keys())
    ledger_entries = load_catalog_ledger(cfg).get("entries") or {}
    rows: list[dict[str, Any]] = []
    for plat in plats:
        fp = dest / f"{plat}.json"
        if not fp.is_file():
            continue
        try:
            loaded = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                for row in loaded:
                    if not isinstance(row, dict):
                        continue
                    key = _ledger_key(str(row.get("platform") or plat), str(row.get("handle") or ""))
                    rec = ledger_entries.get(key)
                    rows.append(_apply_ledger_scoring(row, rec, now=now) if rec is not None else row)
        except ValueError:
            continue
    return rows


def find_catalog_program(
    cfg: HackbotConfig,
    handle: str,
    *,
    platform: str | None = None,
    now: float | None = None,
) -> dict[str, Any] | None:
    needle = handle.strip().lower()
    for row in load_catalog_entries(cfg, platform=platform, now=now):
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
    min_bounty: float | None = None,
    min_ev: float | None = None,
    freshness: str | None = None,
    anti_ai: str | None = None,
    limit: int = 25,
    now: float | None = None,
) -> dict[str, Any]:
    stale, age_h = catalog_staleness(cfg, now=now)
    rows = load_catalog_entries(cfg, platform=platform, now=now)
    if bounty_only:
        rows = [r for r in rows if r.get("offers_bounty")]
    if min_bounty is not None:
        mb = float(min_bounty)
        rows = [r for r in rows if float(r.get("max_bounty") or 0.0) >= mb]
    if min_ev is not None:
        mev = float(min_ev)
        rows = [r for r in rows if float(r.get("ev_score") or 0.0) >= mev]
    if freshness:
        want = freshness.strip().lower()
        rows = [r for r in rows if str(r.get("freshness_tier") or "normal").lower() == want]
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
    # Never surface prohibited programs at the top; sort verified-eligible (allowed/restricted) before unknown/prohibited, then ev_score DESC
    rank = {"allowed": 0, "restricted": 1, "unknown": 2, "prohibited": 3}
    rows.sort(
        key=lambda r: (
            rank.get(str(r.get("anti_ai_status", "unknown")), 2),
            -float(r.get("ev_score") or 0.0),
            -len(r.get("in_scope") or []),
            str(r.get("handle", "")),
        )
    )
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
                "min_bounty": float(r.get("min_bounty") or 0.0),
                "max_bounty": float(r.get("max_bounty") or 0.0),
                "bounty_currency": str(r.get("bounty_currency") or ""),
                "freshness_tier": str(r.get("freshness_tier") or "normal"),
                "ev_score": float(r.get("ev_score") or 0.0),
                "ev_breakdown": r.get("ev_breakdown") or compute_ev_breakdown(r),
                "competition_proxy": float(r.get("competition_proxy") if r.get("competition_proxy") is not None else 0.45),
                "reports_count": r.get("reports_count"),
                "managed": bool(r.get("managed", False)),
                "first_seen_at": r.get("first_seen_at"),
                "last_scope_change_at": r.get("last_scope_change_at"),
                "last_bounty_change_at": r.get("last_bounty_change_at"),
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


def rescore_queued_targets(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Refresh ``ev_score`` and ``freshness_tier`` for queued unpinned catalog web targets."""
    entries = load_catalog_entries(cfg, now=now)
    by_plat_handle: dict[tuple[str, str], dict[str, Any]] = {}
    by_handle: dict[str, dict[str, Any]] = {}
    for entry in entries:
        plat = str(entry.get("platform") or "").strip().lower()
        handle = str(entry.get("handle") or "").strip().lower()
        if not handle:
            continue
        by_plat_handle[(plat, handle)] = entry
        by_handle.setdefault(handle, entry)

    updated: list[dict[str, Any]] = []
    flagged_prohibited: list[dict[str, Any]] = []
    skipped_active = 0
    skipped_pinned = 0
    skipped_unmatched = 0

    for t in store.list_targets():
        if str(t["surface_type"]) != "web":
            continue
        status = str(t["status"])
        if status != "queued":
            if status in ("scouting", "verifying", "chaining"):
                skipped_active += 1
            continue
        is_pinned = int(t["ev_pinned"] or 0) == 1
        prog = store.get_program(str(t["program_id"]))
        if prog is None:
            if is_pinned:
                skipped_pinned += 1
            else:
                skipped_unmatched += 1
            continue
        plat = str(prog["platform"] or "").strip().lower()
        handle = str(prog["handle"] or "").strip().lower()
        entry = by_plat_handle.get((plat, handle)) or by_handle.get(handle)
        if entry is None:
            if is_pinned:
                skipped_pinned += 1
            else:
                skipped_unmatched += 1
            continue

        tid = str(t["target_id"])
        old_ev = float(t["ev_score"] or 0.0)
        old_tier = str(t["freshness_tier"] or "normal")
        new_ai = str(entry.get("anti_ai_status") or "unknown")
        if new_ai == "prohibited":
            # Fail-closed: never promote a queued program whose policy flipped to prohibited (even if EV-pinned);
            # pause & flag for operator review.
            store.update_target_ev(
                tid,
                ev_score=0.0,
                freshness_tier=str(entry.get("freshness_tier") or "normal"),
                only_queued_unpinned=False,
            )
            store.update_program_anti_ai(str(prog["program_id"]), "prohibited", policy_text=str(entry.get("policy_text") or ""))
            store.set_target_status(tid, "paused")
            store.append_event(
                "anti_ai_policy_prohibited",
                {
                    "target_id": tid,
                    "program_id": str(prog["program_id"]),
                    "platform": plat,
                    "handle": handle,
                    "anti_ai_hits": list(entry.get("anti_ai_hits") or []),
                },
            )
            flagged_prohibited.append(
                {
                    "target_id": tid,
                    "platform": plat,
                    "handle": handle,
                    "anti_ai_hits": list(entry.get("anti_ai_hits") or []),
                }
            )
            continue

        if is_pinned:
            skipped_pinned += 1
            continue

        new_tier = str(entry.get("freshness_tier") or "normal")
        new_ev = float(entry.get("ev_score") or 0.0)
        if store.update_target_ev(tid, ev_score=new_ev, freshness_tier=new_tier, only_queued_unpinned=True):
            updated.append(
                {
                    "target_id": tid,
                    "platform": plat,
                    "handle": handle,
                    "old_ev_score": old_ev,
                    "ev_score": new_ev,
                    "old_freshness_tier": old_tier,
                    "freshness_tier": new_tier,
                }
            )

    return {
        "ok": True,
        "updated_count": len(updated),
        "updated": updated,
        "flagged_prohibited": flagged_prohibited,
        "skipped_active": skipped_active,
        "skipped_pinned": skipped_pinned,
        "skipped_unmatched": skipped_unmatched,
    }
