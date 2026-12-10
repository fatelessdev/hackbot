"""Shared web surface catch-all detection, prefixed ID normalization, and 2xx GET endpoint discovery."""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

STATIC_ASSET_EXTS: tuple[str, ...] = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
)

# Collapse prefixed resource IDs (e.g. Stripe `cus_9f8a7b6c`, `inv_01`, `client_5a61469b`, `quote_00`)
# into `{id}` for endpoint deduplication and OpenAPI path normalization.
PREFIXED_ID_RE = re.compile(r"(?<=/)[a-z][a-z0-9]*_(?:[0-9a-f]{6,}|\d+)(?=/|$)", re.I)


def query_spa_catchall_hashes(
    store: "HuntStore",
    target_id: str,
    *,
    until_iso: str | None = None,
) -> set[str]:
    """Return HTML `body_hash` values returned across >= 3 distinct 2xx `path_shape`s (SPA catch-all shells)."""
    where_ts = " AND ts <= ?" if until_iso is not None else ""
    params: tuple[Any, ...] = (target_id, until_iso) if until_iso is not None else (target_id,)
    return {
        str(r["body_hash"])
        for r in store.conn.execute(
            f"""
            SELECT body_hash FROM observations
            WHERE target_id = ?{where_ts} AND status BETWEEN 200 AND 299
              AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
              AND body_hash IS NOT NULL AND body_hash != ''
            GROUP BY body_hash
            HAVING COUNT(DISTINCT path_shape) >= 3
            """,
            params,
        ).fetchall()
    }


def discover_2xx_get_endpoints(
    store: "HuntStore",
    target_id: str,
    *,
    owner_actor: str = "user_a",
    limit: int = 25,
    max_limit: int = 50,
    path_filter: str | None = None,
    fallback_non_unauth: bool = False,
    body_sig_fn: Callable[[str], str] | None = None,
) -> list[dict[str, Any]]:
    """Discover distinct observed 2xx GET endpoints for `owner_actor`, skipping static assets and SPA catch-alls."""
    lim = max(1, min(int(limit), int(max_limit)))
    flt_rx = re.compile(path_filter, re.I) if path_filter else None
    catchall_hashes = query_spa_catchall_hashes(store, target_id)

    rows = store.conn.execute(
        """
        SELECT flow_id, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref
        FROM observations
        WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?)
          AND status BETWEEN 200 AND 299 AND UPPER(method) = 'GET'
        ORDER BY ts DESC
        LIMIT 400
        """,
        (target_id, owner_actor),
    ).fetchall()
    if not rows and fallback_non_unauth:
        # Fallback to any non-unauth authenticated 2xx GETs if owner_actor hasn't recorded flows yet
        rows = store.conn.execute(
            """
            SELECT flow_id, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref
            FROM observations
            WHERE target_id = ? AND LOWER(actor_profile) != 'unauth'
              AND status BETWEEN 200 AND 299 AND UPPER(method) = 'GET'
            ORDER BY ts DESC
            LIMIT 400
            """,
            (target_id,),
        ).fetchall()

    seen_eps: set[tuple[str, str]] = set()
    candidates: list[dict[str, Any]] = []
    for r in rows:
        ps = str(r["path_shape"] or "/")
        if ps.lower().endswith(STATIC_ASSET_EXTS):
            continue
        if str(r["body_hash"] or "") in catchall_hashes and ps != "/":
            continue
        if flt_rx and not flt_rx.search(ps):
            continue
        dedup_ps = PREFIXED_ID_RE.sub("{id}", ps)
        ekey = (str(r["host"]), dedup_ps)
        if ekey in seen_eps:
            continue
        seen_eps.add(ekey)
        raw_url = f"https://{r['host']}{ps}"
        owner_sig = ""
        fpath = Path(str(r["flow_file_ref"] or ""))
        if fpath.is_file():
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    raw = json.loads(gz.read())
                if isinstance(raw, dict):
                    raw_url = str(raw.get("url") or raw_url)
                    if body_sig_fn is not None:
                        rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                        if isinstance(rb, str):
                            owner_sig = body_sig_fn(rb)
            except (OSError, ValueError):
                pass
        candidates.append(
            {
                "url": raw_url,
                "path_shape": ps,
                "dedup_path_shape": dedup_ps,
                "content_type": str(r["content_type"] or ""),
                "owner_flow_id": str(r["flow_id"]),
                "owner_status": int(r["status"]),
                "owner_body_len": int(r["body_len"] or 0),
                "owner_sig": owner_sig,
            }
        )
        if len(candidates) >= lim:
            break
    return candidates
