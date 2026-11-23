"""Hackbot Intake Engine: self-hosted HuntDeck client, <50ms hard pre-filter,
5-minute watchers (JS bundle AST diff / CT logs / GitHub), and Program Twin dedup.

Plugs into :mod:`hackbot.gateway` via :func:`register` and :mod:`hackbot.hb`
via :func:`cli`.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Sequence

from .models import FetchRequest
from .store import CallerContext, HuntStore, NotFound
from .util import now_iso, sha256_bytes

SUPPORTED_PLATFORMS: frozenset[str] = frozenset({"hackerone", "bugcrowd"})

# Hard onboarding walls forbidden by v4.1 (zero CAPTCHA bypass, zero credit-card/SMS/manual sales)
BLOCKED_AUTH_GATES: frozenset[str] = frozenset(
    {"captcha", "captcha_wall", "credit_card", "card_required", "sms", "sms_phone", "manual_sales", "enterprise_sales"}
)

_ANTI_AI_RE = re.compile(
    r"(?i)("
    r"\bno\s+(?:ai|llm|automated\s+ai|artificial\s+intelligence)\b"
    r"|\b(?:ai|llm|artificial\s+intelligence)[\s-]{1,20}(?:prohibited|forbidden|not\s+allowed|banned|strictly\s+prohibited)\b"
    r"|\bprohibit(?:s|ed|ing)?\s+(?:the\s+use\s+of\s+)?(?:ai|llm|automated\s+tools|artificial\s+intelligence)\b"
    r"|\bdo\s+not\s+use\s+(?:ai|llm|generative\s+ai)\b"
    r")"
)

# Lightweight deterministic JS symbol extractors (routes, GraphQL ops, permission/feature flags)
_JS_ROUTE_RE = re.compile(r"""['"`](/(?:api|v[0-9]+|graphql|internal|admin|oauth|auth|webhooks?)/[A-Za-z0-9_./:${}-]{1,140})['"`]""")
_JS_GQL_RE = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,80})\s*(?:\([^)]*\))?\s*\{""")
_JS_PERM_RE = re.compile(
    r"""['"`]((?:can|is|has|allow|enable|feature|flag|perm|role)[A-Za-z0-9_.:-]{2,64}|(?:FEATURE|FLAG|PERM|ROLE)_[A-Z0-9_]{2,64})['"`]"""
)


# --------------------------------------------------------------------------- HuntDeck HTTP client
class HuntDeckError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class HuntDeckClient:
    """Loopback client for self-hosted HuntDeck (HackerOne + Bugcrowd only)."""

    def __init__(self, base_url: str, *, timeout_s: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = float(timeout_s)

    def _get_json(self, path: str, *, params: dict[str, Any] | None = None, etag: str | None = None) -> dict[str, Any]:
        url = self.base_url + path
        if params:
            q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
            if q:
                url = f"{url}?{q}"
        headers = {"Accept": "application/json", "User-Agent": "hackbot-intake/0.1"}
        if etag:
            headers["If-None-Match"] = etag
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                new_etag = resp.headers.get("ETag")
                data = json.loads(body) if body.strip() else {}
                return {"status": int(resp.status), "not_modified": False, "etag": new_etag, "data": data}
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return {"status": 304, "not_modified": True, "etag": etag, "data": None}
            raise HuntDeckError(f"HuntDeck HTTP {exc.code} on {path}: {exc.reason}", status=exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise HuntDeckError(f"HuntDeck request failed ({url}): {exc}") from exc

    async def fetch_programs(self, *, etag: str | None = None, platform: str | None = None) -> dict[str, Any]:
        params = {"platform": platform} if platform else None
        res = await asyncio.to_thread(self._get_json, "/api/v1/programs", params=params, etag=etag)
        if not res["not_modified"]:
            raw = res["data"]
            items = raw.get("programs", raw) if isinstance(raw, dict) else raw
            if isinstance(items, list):
                res["data"] = [p for p in items if str((p or {}).get("platform", "")).lower() in SUPPORTED_PLATFORMS]
        return res

    async def fetch_disclosed(self, *, query: str | None = None, platform: str | None = None, limit: int = 50) -> dict[str, Any]:
        params = {"q": query, "platform": platform, "limit": int(limit)}
        res = await asyncio.to_thread(self._get_json, "/api/v1/disclosed", params=params)
        raw = res.get("data")
        items = raw.get("reports", raw) if isinstance(raw, dict) else raw
        if isinstance(items, list):
            items = [r for r in items if str((r or {}).get("platform", "")).lower() in SUPPORTED_PLATFORMS]
        return {"status": res["status"], "items": items if isinstance(items, list) else []}

    async def match_scope(self, *, host: str | None = None, query: str | None = None) -> dict[str, Any]:
        params = {"host": host, "q": query}
        res = await asyncio.to_thread(self._get_json, "/api/v1/match", params=params)
        raw = res.get("data")
        items = raw.get("matches", raw) if isinstance(raw, dict) else raw
        if isinstance(items, list):
            items = [m for m in items if str((m or {}).get("platform", "")).lower() in SUPPORTED_PLATFORMS]
        return {"status": res["status"], "matches": items if isinstance(items, list) else []}


# --------------------------------------------------------------------------- <50ms deterministic hard pre-filter
def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def detect_anti_ai(candidate: dict[str, Any]) -> str:
    """Return ``prohibited`` | ``restricted`` | ``allowed`` | ``unknown``."""
    explicit = str(candidate.get("anti_ai_verdict") or "").strip().lower()
    if explicit in ("prohibited", "banned", "no_ai", "deny"):
        return "prohibited"
    if explicit in ("allowed", "permitted", "ok"):
        return "allowed"
    if explicit in ("restricted", "disclosure_required"):
        return "restricted"
    policy_text = "\n".join(
        str(candidate.get(k) or "") for k in ("policy", "policy_text", "rules", "tos_excerpt", "notes")
    )
    if policy_text.strip() and _ANTI_AI_RE.search(policy_text):
        return "prohibited"
    return "unknown"


def evaluate_intake_candidate(
    candidate: dict[str, Any],
    *,
    campaign_mode: str = "signal_bootstrap",
    existing_families: set[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deterministic <50ms hard pre-filter (zero network, zero LLM calls).

    Enforces v4.1 locks:
      * HackerOne + Bugcrowd only
      * Drops Anti-AI ToS programs
      * Drops zero in-scope assets / out-of-scope-only candidates
      * Drops CAPTCHA / credit-card / SMS / manual-enterprise-sales onboarding walls
      * Drops stale low-friction web (>72h without code/JS diffs) in bounty_ev mode
      * Drops barren assets (>14d with 0 resolved reports & no recent diff)
      * Flags shared-code duplicates via ``shared_code_family``
    """
    now_dt = now or datetime.now(timezone.utc)
    reasons: list[str] = []
    warnings: list[str] = []

    platform = str(candidate.get("platform") or "").strip().lower()
    handle = str(candidate.get("handle") or candidate.get("program_id") or "").strip()
    if platform not in SUPPORTED_PLATFORMS:
        reasons.append(f"unsupported_platform:{platform or 'missing'}")

    anti_ai = detect_anti_ai(candidate)
    if anti_ai == "prohibited":
        reasons.append("anti_ai_tos_prohibited")

    in_scope = candidate.get("in_scope_assets") or candidate.get("assets") or []
    if isinstance(in_scope, int):
        in_scope_count = in_scope
    else:
        in_scope_count = len([a for a in in_scope if a]) if isinstance(in_scope, (list, tuple)) else 0
    if in_scope_count <= 0:
        reasons.append("no_in_scope_assets")

    auth_gate = str(candidate.get("auth_gate_type") or candidate.get("onboarding_wall") or "none").strip().lower()
    if auth_gate in BLOCKED_AUTH_GATES:
        reasons.append(f"blocked_onboarding_wall:{auth_gate}")

    # Freshness & diff check
    has_diff = bool(candidate.get("has_recent_diff") or candidate.get("recent_js_diff") or candidate.get("recent_commit_diff"))
    launched_dt = _parse_iso(candidate.get("launched_at") or candidate.get("scope_updated_at"))
    age_hours: float | None = None
    if launched_dt is not None:
        age_hours = max(0.0, (now_dt - launched_dt.astimezone(timezone.utc)).total_seconds() / 3600.0)
    elif candidate.get("age_hours") is not None:
        age_hours = float(candidate["age_hours"])

    if has_diff:
        freshness_tier = "diff_triggered"
    elif age_hours is not None and age_hours <= 24.0:
        freshness_tier = "fresh_0_24h"
    elif age_hours is not None and age_hours <= 72.0:
        freshness_tier = "warm_24_72h"
    else:
        freshness_tier = "stale"

    low_friction_web = bool(candidate.get("low_friction_web", True)) and not bool(candidate.get("has_source_repo"))
    if freshness_tier == "stale" and low_friction_web and not has_diff:
        if campaign_mode == "bounty_ev":
            reasons.append("stale_low_friction_web_gt_72h")
        else:
            warnings.append("stale_low_friction_web_deprioritized")

    days_since_resolved = candidate.get("days_since_resolved")
    resolved_count = candidate.get("resolved_count")
    if days_since_resolved is not None and float(days_since_resolved) > 14.0 and int(resolved_count or 0) == 0 and not has_diff:
        reasons.append("barren_asset_gt_14d_zero_resolved")

    family = str(candidate.get("shared_code_family") or "").strip() or None
    if family and existing_families and family in existing_families and not candidate.get("allow_twin_variant"):
        reasons.append(f"shared_code_duplicate:{family}")

    # Execution mode classification
    if candidate.get("has_source_repo") or candidate.get("repo_url"):
        exec_mode = "whitebox_oss"
    elif candidate.get("has_js_bundles") or candidate.get("spa"):
        exec_mode = "greybox_js"
    else:
        exec_mode = "blackbox"

    # Deterministic EV heuristic (0.0 - 100.0)
    payout = float(candidate.get("payout_ceiling_usd") or 0.0)
    score = 0.0
    if freshness_tier == "fresh_0_24h":
        score += 35.0
    elif freshness_tier == "diff_triggered":
        score += 30.0
    elif freshness_tier == "warm_24_72h":
        score += 18.0
    else:
        score += 5.0

    if exec_mode == "whitebox_oss":
        score += 25.0
    elif exec_mode == "greybox_js":
        score += 15.0
    else:
        score += 8.0

    if campaign_mode == "signal_bootstrap":
        # Prefer responsive/fast-triage programs with moderate scope over giant ceilings
        if candidate.get("offers_bounties") or payout > 0:
            score += 15.0
        if candidate.get("fast_triage") or (candidate.get("response_efficiency_pct") or 0) >= 85:
            score += 15.0
        if auth_gate in ("none", "self_signup", "oauth", "email_otp"):
            score += 10.0
    else:
        # bounty_ev mode weights payout ceiling + complexity
        score += min(30.0, payout / 1000.0)
        if candidate.get("multi_tenant") or candidate.get("has_roles"):
            score += 10.0

    if reasons:
        score = 0.0

    return {
        "accepted": len(reasons) == 0,
        "platform": platform,
        "handle": handle,
        "anti_ai_verdict": anti_ai,
        "auth_gate_type": auth_gate,
        "freshness_tier": freshness_tier,
        "exec_mode": exec_mode,
        "shared_code_family": family,
        "ev_score": round(score, 2),
        "drop_reasons": reasons,
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- JS AST-lite symbol extraction
def extract_js_symbols(js_text: str, bundle_sha: str) -> dict[str, Any]:
    """Deterministically extract routes, GraphQL ops, and permission/feature flags.

    Returns ``{routes, graphql_ops, permissions, symbols}`` where ``symbols`` is
    directly compatible with :meth:`HuntStore.diff_client_symbols`.
    """
    routes = sorted(set(_JS_ROUTE_RE.findall(js_text)))
    gql_ops = sorted({f"{kind}:{name}" for kind, name in _JS_GQL_RE.findall(js_text)})
    perms = sorted(set(_JS_PERM_RE.findall(js_text)))

    symbols: list[dict[str, Any]] = []

    def add(kind: str, name: str, raw: str) -> None:
        ast_hash = hashlib.sha256(f"{kind}:{name}:{raw}".encode("utf-8")).hexdigest()[:32]
        symbols.append(
            {
                "kind": kind,
                "symbol_name": name,
                "ast_hash": ast_hash,
                "raw_ast": raw,
                "bundle_sha": bundle_sha,
            }
        )

    for r in routes:
        add("route", r, r)
    for op in gql_ops:
        add("graphql_op", op, op)
    for perm in perms:
        add("permission_flag", perm, perm)

    return {
        "bundle_sha": bundle_sha,
        "routes": routes,
        "graphql_ops": gql_ops,
        "permissions": perms,
        "symbols": symbols,
    }


# --------------------------------------------------------------------------- Direct watchers (CT / GitHub)
def _public_json_get(url: str, *, timeout_s: float = 15.0, headers: dict[str, str] | None = None) -> Any:
    hdrs = {"Accept": "application/json", "User-Agent": "hackbot-intake/0.1"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


async def watch_ct_logs(domain: str, *, limit: int = 100) -> dict[str, Any]:
    """Query crt.sh for recently issued certificate hostnames under *domain* (operator-only)."""
    clean = domain.strip().lower().lstrip("*.")
    q = urllib.parse.quote(f"%.{clean}")
    url = f"https://crt.sh/?q={q}&output=json"
    rows = await asyncio.to_thread(_public_json_get, url)
    hosts: set[str] = set()
    if isinstance(rows, list):
        for r in rows:
            for name in str((r or {}).get("name_value") or "").splitlines():
                h = name.strip().lower().lstrip("*.")
                if h and (h == clean or h.endswith("." + clean)):
                    hosts.add(h)
    ordered = sorted(hosts)[: int(limit)]
    return {"domain": clean, "count": len(ordered), "hosts": ordered, "checked_at": now_iso()}


async def watch_github_commits(repo: str, *, branch: str | None = None, limit: int = 20, token: str | None = None) -> dict[str, Any]:
    """Poll recent commits on a public/authorized GitHub repo (operator-only)."""
    clean = repo.strip().strip("/")
    qs = urllib.parse.urlencode({"per_page": int(limit), **({"sha": branch} if branch else {})})
    url = f"https://api.github.com/repos/{clean}/commits?{qs}"
    hdrs = {"Authorization": f"Bearer {token}"} if token else None
    rows = await asyncio.to_thread(_public_json_get, url, headers=hdrs)
    commits = []
    if isinstance(rows, list):
        for r in rows:
            c = (r or {}).get("commit") or {}
            commits.append(
                {
                    "sha": (r or {}).get("sha"),
                    "message": str(c.get("message") or "").splitlines()[0][:200],
                    "author": ((c.get("author") or {}).get("name")),
                    "date": ((c.get("author") or {}).get("date")),
                }
            )
    return {"repo": clean, "branch": branch, "count": len(commits), "commits": commits, "checked_at": now_iso()}


# --------------------------------------------------------------------------- Program Twin helpers
def find_program_twins(store: HuntStore, program_id: str) -> list[dict[str, Any]]:
    prog = store.get_program(program_id)
    if prog is None:
        raise NotFound(f"program {program_id}")
    family = prog.get("shared_code_family")
    if not family:
        return []
    return [
        p
        for p in store.list_programs(limit=500)
        if p.get("shared_code_family") == family and p.get("program_id") != program_id
    ]


# --------------------------------------------------------------------------- Gateway RPC registration
def register(gateway: Any) -> None:
    """Register ``intake.*`` RPC handlers on :class:`hackbot.gateway.Gateway`."""
    from .gateway import E_INTERNAL, E_PARAMS, RpcError

    def _hd_client() -> HuntDeckClient:
        return HuntDeckClient(gateway.config.huntdeck_url)

    async def m_prefilter(p: dict[str, Any], c: CallerContext) -> Any:
        cand = p.get("candidate") if isinstance(p.get("candidate"), dict) else p
        mode = str(p.get("campaign_mode") or "signal_bootstrap")
        existing = {
            str(pr["shared_code_family"])
            for pr in gateway.store.list_programs(limit=500)
            if pr.get("shared_code_family")
        }
        return evaluate_intake_candidate(cand, campaign_mode=mode, existing_families=existing)

    async def m_poll(p: dict[str, Any], c: CallerContext) -> Any:
        mode = str(p.get("campaign_mode") or "signal_bootstrap")
        platform = p.get("platform")
        etag = p.get("etag")
        try:
            res = await _hd_client().fetch_programs(etag=etag, platform=platform)
        except HuntDeckError as exc:
            raise RpcError(E_INTERNAL, str(exc), "huntdeck_error", status=exc.status) from exc
        if res["not_modified"]:
            return {"not_modified": True, "etag": res["etag"], "accepted": [], "dropped": []}

        existing_families = {
            str(pr["shared_code_family"])
            for pr in gateway.store.list_programs(limit=500)
            if pr.get("shared_code_family")
        }
        accepted: list[dict[str, Any]] = []
        dropped: list[dict[str, Any]] = []
        persist = bool(p.get("persist", True))

        for item in res.get("data") or []:
            if not isinstance(item, dict):
                continue
            verdict = evaluate_intake_candidate(item, campaign_mode=mode, existing_families=existing_families)
            if verdict["accepted"]:
                if verdict["shared_code_family"]:
                    existing_families.add(verdict["shared_code_family"])
                rec = {"verdict": verdict}
                if persist:
                    pid = item.get("program_id") or f"prog_{verdict['platform']}_{verdict['handle']}"
                    prog = gateway.store.upsert_program(
                        pid,
                        platform=verdict["platform"],
                        handle=verdict["handle"],
                        huntdeck_etag=res.get("etag"),
                        anti_ai_verdict=verdict["anti_ai_verdict"],
                        auth_gate_type=verdict["auth_gate_type"],
                        shared_code_family=verdict["shared_code_family"],
                        payout_ceiling_usd=item.get("payout_ceiling_usd"),
                        status="pending",
                    )
                    tgt = None
                    if bool(p.get("create_targets", True)):
                        existing_tgts = gateway.store.list_targets(program_id=prog["program_id"], limit=5)
                        if not existing_tgts:
                            tgt = gateway.store.create_target(
                                prog["program_id"],
                                campaign_mode=mode,
                                freshness_tier=verdict["freshness_tier"],
                                exec_mode=verdict["exec_mode"],
                                status="queued",
                                ev_score=verdict["ev_score"],
                            )
                        else:
                            tgt = existing_tgts[0]
                    rec["program_id"] = prog["program_id"]
                    rec["target_id"] = tgt["target_id"] if tgt else None
                accepted.append(rec)
            else:
                dropped.append({"platform": verdict["platform"], "handle": verdict["handle"], "reasons": verdict["drop_reasons"]})

        return {
            "not_modified": False,
            "etag": res.get("etag"),
            "accepted_count": len(accepted),
            "dropped_count": len(dropped),
            "accepted": accepted,
            "dropped": dropped,
        }

    async def m_disclosed(p: dict[str, Any], c: CallerContext) -> Any:
        try:
            return await _hd_client().fetch_disclosed(
                query=p.get("query"), platform=p.get("platform"), limit=int(p.get("limit") or 50)
            )
        except HuntDeckError as exc:
            raise RpcError(E_INTERNAL, str(exc), "huntdeck_error", status=exc.status) from exc

    async def m_match(p: dict[str, Any], c: CallerContext) -> Any:
        try:
            return await _hd_client().match_scope(host=p.get("host"), query=p.get("query"))
        except HuntDeckError as exc:
            raise RpcError(E_INTERNAL, str(exc), "huntdeck_error", status=exc.status) from exc

    async def m_watch_js(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        target = gateway._require_target(tid)
        url = str(p.get("url") or "").strip()
        if not url:
            raise RpcError(E_PARAMS, "url required", "invalid_params")
        resp = await gateway.fetch(
            FetchRequest(url=url, target_id=tid, method="GET", actor_profile=p.get("actor_profile"), run_id=c.run_id),
            c,
        )
        if resp.scope_status != "in_scope" or resp.error or not resp.body_ref:
            return {"flow": resp.to_dict(), "diff": None, "seeded_hypotheses": []}

        from pathlib import Path

        body_bytes = (Path(gateway.config.artifacts_dir) / resp.body_ref).read_bytes()
        bundle_sha = resp.body_hash or sha256_bytes(body_bytes)
        js_text = body_bytes.decode("utf-8", errors="replace")
        extracted = extract_js_symbols(js_text, bundle_sha)

        artifact = gateway.store.upsert_js_artifact(
            tid,
            url,
            bundle_sha,
            extracted_routes=extracted["routes"],
            permissions=extracted["permissions"],
            graphql_ops=extracted["graphql_ops"],
        )
        diff = gateway.store.diff_client_symbols(
            target["program_id"], extracted["symbols"], persist=bool(p.get("persist", True)), bundle_sha=bundle_sha
        )
        seeded: list[dict[str, Any]] = []
        if bool(p.get("seed_hypotheses", True)):
            max_seed = int(p.get("max_seed") or 20)
            for sym in diff["added"][:max_seed]:
                hyp = gateway.store.upsert_hypothesis(
                    tid,
                    f"JS {sym['change']} {sym['kind']}: {sym['symbol_name']}",
                    source="js_watcher",
                    domain_skill="bb-web",
                    endpoint_or_commit=sym["symbol_name"],
                    boundary=f"client_symbol:{sym['kind']}",
                    precommitted_bar="Verify server-side authz/validation on newly surfaced client symbol",
                )
                seeded.append({"hyp_id": hyp["hyp_id"], "symbol": sym["symbol_name"], "kind": sym["kind"]})
        return {
            "flow_id": resp.flow_id,
            "artifact_id": artifact["artifact_id"],
            "bundle_sha256": bundle_sha,
            "diff": diff,
            "seeded_hypotheses": seeded,
        }

    async def m_twin_diff(p: dict[str, Any], c: CallerContext) -> Any:
        program_id = p.get("program_id")
        if not program_id:
            tid = gateway._target_of(p, c)
            program_id = gateway._require_target(tid)["program_id"]
        symbols = p.get("symbols") or []
        if not isinstance(symbols, list):
            raise RpcError(E_PARAMS, "symbols must be a list", "invalid_params")
        persist = bool(p.get("persist", False))
        primary = gateway.store.diff_client_symbols(program_id, symbols, persist=persist, bundle_sha=p.get("bundle_sha"))
        twins_out: list[dict[str, Any]] = []
        for tw in find_program_twins(gateway.store, program_id):
            tw_diff = gateway.store.diff_client_symbols(tw["program_id"], symbols, persist=False, bundle_sha=p.get("bundle_sha"))
            twins_out.append({"program_id": tw["program_id"], "handle": tw["handle"], "added_count": tw_diff["added_count"]})
        return {"primary": primary, "twins": twins_out}

    async def m_twins(p: dict[str, Any], c: CallerContext) -> Any:
        program_id = p.get("program_id")
        if not program_id:
            tid = gateway._target_of(p, c)
            program_id = gateway._require_target(tid)["program_id"]
        return {"program_id": program_id, "twins": find_program_twins(gateway.store, program_id)}

    async def m_watch_ct(p: dict[str, Any], c: CallerContext) -> Any:
        domain = str(p.get("domain") or "").strip()
        if not domain:
            raise RpcError(E_PARAMS, "domain required", "invalid_params")
        return await watch_ct_logs(domain, limit=int(p.get("limit") or 100))

    async def m_watch_github(p: dict[str, Any], c: CallerContext) -> Any:
        repo = str(p.get("repo") or "").strip()
        if not repo:
            raise RpcError(E_PARAMS, "repo required (owner/name)", "invalid_params")
        return await watch_github_commits(repo, branch=p.get("branch"), limit=int(p.get("limit") or 20), token=p.get("token"))

    gateway.register_method("intake.prefilter", m_prefilter)
    gateway.register_method("intake.poll", m_poll, operator_only=True)
    gateway.register_method("intake.disclosed", m_disclosed, operator_only=True)
    gateway.register_method("intake.match", m_match, operator_only=True)
    gateway.register_method("intake.watch_js", m_watch_js)
    gateway.register_method("intake.twin_diff", m_twin_diff)
    gateway.register_method("intake.twins", m_twins)
    gateway.register_method("intake.watch_ct", m_watch_ct, operator_only=True)
    gateway.register_method("intake.watch_github", m_watch_github, operator_only=True)


# --------------------------------------------------------------------------- CLI entry (hb intake ...)
def cli(argv: Sequence[str], client: Any) -> Any:
    p = argparse.ArgumentParser(prog="hb intake", add_help=True)
    sub = p.add_subparsers(dest="sub", required=True)

    x = sub.add_parser("poll")
    x.add_argument("--mode", dest="campaign_mode", default="signal_bootstrap", choices=("signal_bootstrap", "bounty_ev"))
    x.add_argument("--platform", default=None, choices=("hackerone", "bugcrowd"))
    x.add_argument("--etag", default=None)
    x.add_argument("--dry-run", action="store_true")

    x = sub.add_parser("prefilter")
    x.add_argument("--file", required=True, help="JSON candidate file")
    x.add_argument("--mode", dest="campaign_mode", default="signal_bootstrap", choices=("signal_bootstrap", "bounty_ev"))

    x = sub.add_parser("disclosed")
    x.add_argument("--query", default=None)
    x.add_argument("--platform", default=None, choices=("hackerone", "bugcrowd"))
    x.add_argument("--limit", type=int, default=50)

    x = sub.add_parser("match")
    x.add_argument("--host", default=None)
    x.add_argument("--query", default=None)

    x = sub.add_parser("watch-js")
    x.add_argument("url")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default=None)
    x.add_argument("--no-seed", action="store_true")

    x = sub.add_parser("twins")
    x.add_argument("--program", default=None)
    x.add_argument("--target", default=None)

    x = sub.add_parser("watch-ct")
    x.add_argument("domain")
    x.add_argument("--limit", type=int, default=100)

    x = sub.add_parser("watch-github")
    x.add_argument("repo", help="owner/name")
    x.add_argument("--branch", default=None)
    x.add_argument("--limit", type=int, default=20)

    args = p.parse_args(list(argv))
    if args.sub == "poll":
        return client.call(
            "intake.poll",
            campaign_mode=args.campaign_mode,
            platform=args.platform,
            etag=args.etag,
            persist=not args.dry_run,
        )
    if args.sub == "prefilter":
        from pathlib import Path

        cand = json.loads(Path(args.file).expanduser().read_text(encoding="utf-8"))
        return client.call("intake.prefilter", candidate=cand, campaign_mode=args.campaign_mode)
    if args.sub == "disclosed":
        return client.call("intake.disclosed", query=args.query, platform=args.platform, limit=args.limit)
    if args.sub == "match":
        return client.call("intake.match", host=args.host, query=args.query)
    if args.sub == "watch-js":
        return client.call(
            "intake.watch_js",
            url=args.url,
            target_id=args.target,
            actor_profile=args.actor,
            seed_hypotheses=not args.no_seed,
        )
    if args.sub == "twins":
        return client.call("intake.twins", program_id=args.program, target_id=args.target)
    if args.sub == "watch-ct":
        return client.call("intake.watch_ct", domain=args.domain, limit=args.limit)
    if args.sub == "watch-github":
        return client.call("intake.watch_github", repo=args.repo, branch=args.branch, limit=args.limit)
    raise ValueError(f"unknown intake subcommand {args.sub!r}")


__all__ = [
    "HuntDeckClient",
    "HuntDeckError",
    "SUPPORTED_PLATFORMS",
    "BLOCKED_AUTH_GATES",
    "detect_anti_ai",
    "evaluate_intake_candidate",
    "extract_js_symbols",
    "find_program_twins",
    "watch_ct_logs",
    "watch_github_commits",
    "register",
    "cli",
]
