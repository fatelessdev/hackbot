"""Pluggable IntakeAdapter, public bounty-targets-data catalog sync/search, Anti-AI classifier & EV ranking (v8)."""

from __future__ import annotations

import json
import re
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig, get_config
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, parse_iso_ts, safe_json_dumps, utc_now_iso

CATALOG_MAX_AGE_HOURS = 6.0
CATALOG_BASE_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
CATALOG_FILES: dict[str, str] = {
    "yeswehack": "yeswehack_data.json",
    "intigriti": "intigriti_data.json",
    "hackerone": "hackerone_data.json",
    "bugcrowd": "bugcrowd_data.json",
}

_NO_AUTO_SIGNUP_RE = re.compile(
    r"(?i)(?:do not|no|prohibit(?:ed)?|forbidden|never)\s+(?:automated\s+)?(?:account\s+)?(?:sign[\s-]*up|registrations?|self-register|create\s+accounts)"
)

_ANTI_AI_PROHIBITED_RES = (
    re.compile(r"(?i)\b(?:no|zero\s+tolerance\s+for|prohibit(?:ed|s)?|forbid(?:den|s)?|ban(?:ned|s)?|do\s+not\s+(?:use|submit))\b[^.\n]{0,60}\b(?:ai[\s-]*(?:generated|assisted|tools?|scanners?|agents?)|llm|chatgpt|claude|automated\s+ai)\b"),
    re.compile(r"(?i)\b(?:ai[\s-]*(?:generated|assisted)|llm)\s+(?:reports?|submissions?|tools?)\s+(?:are\s+)?(?:strictly\s+)?(?:not\s+allowed|prohibited|forbidden|banned|disallowed)\b"),
)
_ANTI_AI_RESTRICTED_RES = (
    re.compile(r"(?i)\b(?:must|required\s+to)\s+disclose\b[^.\n]{0,40}\b(?:ai|llm|automation)\b"),
    re.compile(r"(?i)\b(?:ai[\s-]*assisted|llm)\b[^.\n]{0,60}\b(?:human\s+(?:review|verification)|must\s+be\s+verified|disclosure)\b"),
    re.compile(r"(?i)\blimited\s+automation\b"),
)
_ANTI_AI_ALLOWED_RES = (
    re.compile(r"(?i)\b(?:ai[\s-]*(?:tools?|assisted\s+research)|automated\s+testing)\s+(?:are\s+|is\s+)?(?:allowed|permitted|welcome)\b"),
)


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
                hits.append(" ".join(m.group(0).split())[:120])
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
        synced = parse_iso_ts(str(meta["synced_at"])).timestamp()
    except (OSError, ValueError, KeyError):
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
    targets = raw.get("targets") or {}
    in_raw = targets.get("in_scope") if isinstance(targets, dict) else raw.get("in_scope") or []
    out_raw = targets.get("out_of_scope") if isinstance(targets, dict) else raw.get("out_of_scope") or []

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
        "policy_text": policy_text[:4000],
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
    now = utc_now_iso()
    catalog_meta_path(cfg).write_text(
        json.dumps({"synced_at": now, "counts": counts, "errors": errors}, indent=2),
        encoding="utf-8",
    )
    return {"ok": bool(counts) and not errors, "synced_at": now, "counts": counts, "errors": errors}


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


def search_catalog(
    cfg: HackbotConfig,
    *,
    platform: str | None = None,
    bounty_only: bool = False,
    query: str | None = None,
    limit: int = 25,
    now: float | None = None,
) -> dict[str, Any]:
    stale, age_h = catalog_staleness(cfg, now=now)
    rows = load_catalog_entries(cfg, platform=platform)
    if bounty_only:
        rows = [r for r in rows if r.get("offers_bounty")]
    if query:
        q = query.strip().lower()
        rows = [
            r
            for r in rows
            if q in str(r.get("handle", "")).lower()
            or q in str(r.get("name", "")).lower()
            or any(q in str(a).lower() for a in (r.get("in_scope") or []))
        ]
    # Never surface prohibited programs at the top; sort allowed/unknown before restricted/prohibited
    rank = {"allowed": 0, "unknown": 1, "restricted": 2, "prohibited": 3}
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
                "offers_bounty": r["offers_bounty"],
                "anti_ai_status": r["anti_ai_status"],
                "in_scope_count": len(r.get("in_scope") or []),
                "in_scope_sample": (r.get("in_scope") or [])[:5],
            }
            for r in rows[: max(1, min(limit, 100))]
        ],
    }


class IntakeAdapter(ABC):
    """Normalized intake interface for YesWeHack, Intigriti, HackerOne, Bugcrowd, Web3, and OSS."""

    platform: str

    @abstractmethod
    def normalize_record(self, raw: dict[str, Any], *, approved_by: str = "intake") -> tuple[Program, list[Target]]:
        raise NotImplementedError


def _parse_program_common(
    platform: str,
    raw: dict[str, Any],
    *,
    approved_by: str,
    cfg: HackbotConfig,
) -> Program:
    handle = str(raw["handle"]).strip()
    program_id = str(raw.get("program_id") or f"{platform}:{handle}")
    scope_obj = raw.get("scope") or {
        "include": raw.get("in_scope", []),
        "exclude": raw.get("out_of_scope", []),
        "blocked_paths": raw.get("blocked_paths", []),
    }
    policy_text = str(raw.get("policy_text", ""))
    auto_signup = 1
    if "auto_signup_allowed" in raw:
        auto_signup = 1 if raw["auto_signup_allowed"] else 0
    elif _NO_AUTO_SIGNUP_RE.search(policy_text):
        auto_signup = 0

    anti_ai_status = str(raw.get("anti_ai_status") or classify_anti_ai(policy_text)[0])
    signal_gated = 1 if raw.get("signal_gated") else 0
    req_rps = float(raw.get("max_rps", cfg.max_rps_per_host))
    capped_rps = cfg.effective_host_rps(req_rps)
    required_headers = raw.get("required_headers") or {}

    return Program(
        program_id=program_id,
        platform=platform,  # type: ignore[arg-type]
        handle=handle,
        signal_gated=signal_gated,
        auto_signup_allowed=auto_signup,
        max_rps=capped_rps,
        shared_code_family=raw.get("shared_code_family"),
        required_headers_json=safe_json_dumps(required_headers),
        scope_json=safe_json_dumps(scope_obj),
        approved_scope_hash=compute_scope_hash(scope_obj),
        approved_by=approved_by,
        anti_ai_status=anti_ai_status,
        policy_text=policy_text,
        status=str(raw.get("status", "active")),
        updated_at=utc_now_iso(),
    )


def _parse_targets_common(program: Program, raw: dict[str, Any], cfg: HackbotConfig) -> list[Target]:
    now = utc_now_iso()
    raw_targets = raw.get("targets") or [
        {
            "target_id": raw.get("target_id") or new_ulid("tgt_"),
            "surface_type": raw.get("surface_type", "web" if program.platform in ("yeswehack", "hackerone", "bugcrowd", "intigriti") else "code"),
            "freshness_tier": raw.get("freshness_tier", "normal"),
            "source_path": raw.get("source_path", ""),
            "ev_score": raw.get("ev_score", 0.0),
            "is_vdp": raw.get("is_vdp", False),
        }
    ]
    out: list[Target] = []
    for item in raw_targets:
        is_vdp = bool(item.get("is_vdp", raw.get("is_vdp", False)))
        campaign_mode = str(item.get("campaign_mode") or ("signal_bootstrap" if is_vdp else "bounty_ev"))
        tid = str(item.get("target_id") or new_ulid("tgt_"))
        out.append(
            Target(
                target_id=tid,
                program_id=program.program_id,
                campaign_mode=campaign_mode,
                freshness_tier=str(item.get("freshness_tier", "normal")),
                surface_type=str(item.get("surface_type", "code")),
                source_path=str(item.get("source_path") or ""),
                shared_folder=str(cfg.work_dir / tid / "shared"),
                status=str(item.get("status", "queued")),
                ev_score=float(item.get("ev_score", 1.0 if is_vdp else 5.0)),
                updated_at=now,
            )
        )
    return out


class _BasePlatformAdapter(IntakeAdapter):
    def __init__(self, platform: str, config: HackbotConfig | None = None) -> None:
        self.platform = platform
        self.config = config or get_config()

    def normalize_record(self, raw: dict[str, Any], *, approved_by: str = "intake") -> tuple[Program, list[Target]]:
        prog = _parse_program_common(self.platform, raw, approved_by=approved_by, cfg=self.config)
        tgts = _parse_targets_common(prog, raw, self.config)
        return prog, tgts


class YesWeHackAdapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("yeswehack", config)


class HackerOneAdapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("hackerone", config)


class BugcrowdAdapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("bugcrowd", config)


class IntigritiAdapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("intigriti", config)


class Web3Adapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("web3", config)


class OssAdapter(_BasePlatformAdapter):
    def __init__(self, config: HackbotConfig | None = None) -> None:
        super().__init__("oss", config)


class IntakeRegistry:
    """Ingests normalized program catalogs across platforms and ranks queued targets."""

    def __init__(self, store: HuntStore, config: HackbotConfig | None = None) -> None:
        self.store = store
        self.config = config or store.config
        self.adapters: dict[str, IntakeAdapter] = {
            "yeswehack": YesWeHackAdapter(self.config),
            "hackerone": HackerOneAdapter(self.config),
            "bugcrowd": BugcrowdAdapter(self.config),
            "intigriti": IntigritiAdapter(self.config),
            "web3": Web3Adapter(self.config),
            "oss": OssAdapter(self.config),
        }

    def ingest_records(self, records: list[dict[str, Any]], *, approved_by: str = "intake") -> list[str]:
        ingested_targets: list[str] = []
        for raw in records:
            platform = str(raw.get("platform", "oss")).lower()
            adapter = self.adapters.get(platform)
            if adapter is None:
                raise ValueError(f"unsupported intake platform: {platform!r}")
            prog, tgts = adapter.normalize_record(raw, approved_by=approved_by)
            self.store.upsert_program(prog)
            for t in tgts:
                self.store.upsert_target(t)
                ingested_targets.append(t.target_id)
        return ingested_targets

    def ingest_json_file(self, path: Path, *, approved_by: str = "intake") -> list[str]:
        data = json.loads(path.read_text(encoding="utf-8"))
        records = data if isinstance(data, list) else data.get("programs", [data])
        return self.ingest_records(records, approved_by=approved_by)

    def select_next_targets(self, *, limit: int = 10) -> list[dict[str, Any]]:
        """Apply signal_bootstrap while H1 Signal calculates (< 3 VDPs), skipping signal-gated and anti-AI prohibited programs."""
        boot_count = self.store.count_triaged_bootstrap_vdps()
        bootstrap_active = boot_count < self.config.signal_bootstrap_target_vdps
        rows = self.store.conn.execute(
            """
            SELECT t.*, p.handle, p.platform, p.signal_gated, p.shared_code_family, p.anti_ai_status
            FROM targets t
            JOIN programs p ON p.program_id = t.program_id
            WHERE t.status IN ('queued','scouting','verifying')
              AND p.status = 'active'
              AND p.anti_ai_status != 'prohibited'
              AND (? = 0 OR p.signal_gated = 0)
            ORDER BY
              CASE WHEN ? = 1 AND t.campaign_mode = 'signal_bootstrap' THEN 0 ELSE 1 END,
              CASE WHEN t.freshness_tier = 'fresh_0_48h' THEN 0 ELSE 1 END,
              t.ev_score DESC,
              t.updated_at ASC
            LIMIT ?
            """,
            (1 if bootstrap_active else 0, 1 if bootstrap_active else 0, limit),
        ).fetchall()
        return [dict(r) for r in rows]
