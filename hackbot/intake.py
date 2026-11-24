"""Pluggable IntakeAdapter and signal_bootstrap / bounty_ev target ranking."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from hackbot.config import HackbotConfig, get_config
from hackbot.models import Program, Target
from hackbot.store import HuntStore
from hackbot.util import compute_scope_hash, new_ulid, safe_json_dumps, utc_now_iso

_NO_AUTO_SIGNUP_RE = re.compile(
    r"(?i)(?:do not|no|prohibit(?:ed)?|forbidden|never)\s+(?:automated\s+)?(?:account\s+)?(?:sign[\s-]*up|registrations?|self-register|create\s+accounts)"
)


class IntakeAdapter(ABC):
    """Normalized intake interface for HackerOne, Bugcrowd, Intigriti, Web3, and OSS."""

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
        status=str(raw.get("status", "active")),
        updated_at=utc_now_iso(),
    )


def _parse_targets_common(program: Program, raw: dict[str, Any], cfg: HackbotConfig) -> list[Target]:
    now = utc_now_iso()
    raw_targets = raw.get("targets") or [
        {
            "target_id": raw.get("target_id") or new_ulid("tgt_"),
            "surface_type": raw.get("surface_type", "web" if program.platform in ("hackerone", "bugcrowd", "intigriti") else "code"),
            "freshness_tier": raw.get("freshness_tier", "normal"),
            "exec_mode": raw.get("exec_mode", "conveyor"),
            "ev_score": raw.get("ev_score", 0.0),
            "is_vdp": raw.get("is_vdp", False),
        }
    ]
    out: list[Target] = []
    for item in raw_targets:
        is_vdp = bool(item.get("is_vdp", raw.get("is_vdp", False)))
        campaign_mode = str(item.get("campaign_mode") or ("signal_bootstrap" if is_vdp else "bounty_ev"))
        out.append(
            Target(
                target_id=str(item.get("target_id") or new_ulid("tgt_")),
                program_id=program.program_id,
                campaign_mode=campaign_mode,
                freshness_tier=str(item.get("freshness_tier", "normal")),
                surface_type=str(item.get("surface_type", "code")),
                exec_mode=str(item.get("exec_mode", "fast_pass" if item.get("freshness_tier") == "fresh_0_48h" else "conveyor")),
                status=str(item.get("status", "queued")),
                ev_score=float(item.get("ev_score", 1.0 if is_vdp else 5.0)),
                budget_reqs=int(item.get("budget_reqs", cfg.default_target_budget_reqs)),
                spent_reqs=int(item.get("spent_reqs", 0)),
                kill_at=item.get("kill_at"),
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
        """Apply signal_bootstrap while H1 Signal calculates (< 3 VDPs), skipping signal-gated programs."""
        boot_count = self.store.count_triaged_bootstrap_vdps()
        bootstrap_active = boot_count < self.config.signal_bootstrap_target_vdps
        rows = self.store.conn.execute(
            """
            SELECT t.*, p.handle, p.platform, p.signal_gated, p.shared_code_family
            FROM targets t
            JOIN programs p ON p.program_id = t.program_id
            WHERE t.status IN ('queued','running')
              AND p.status = 'active'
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
