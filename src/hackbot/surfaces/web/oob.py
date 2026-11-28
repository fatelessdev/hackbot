"""Out-of-band canary allocation & polling (`hb oob new|poll`, implementation.md §3.3).

Host-managed `interactsh-client` integration: `oob_new` allocates a unique canary subdomain and persists a
probe row; `oob_poll` reads the interactsh client's per-probe JSONL session log, de-dupes against already
stored hits, and persists new DNS/HTTP/SMTP interactions. The live network I/O (the `interactsh-client`
daemon that appends to the session log) is isolated behind `read_interactions`, which tests inject directly.
`HACKBOT_OOB_SERVER` overrides the canary base domain (core-foundation.md §4A).
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.util import new_ulid

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_DEFAULT_OOB_BASE = "oast.fun"
_PROTOCOLS = ("dns", "http", "https", "smtp", "ldap")


def _oob_session_file(config: "HackbotConfig", probe_id: str) -> Path:
    return Path(config.var_dir) / "oob" / f"{probe_id}.jsonl"


def allocate_canary(config: "HackbotConfig", label: str) -> tuple[str, str]:
    """Return ``(canary_host, correlation_token)`` for a fresh OOB probe."""
    token = secrets.token_hex(10)
    base = (getattr(config, "oob_server", "") or _DEFAULT_OOB_BASE).strip().lstrip(".")
    return f"{token}.{base}", token


def read_interactions(config: "HackbotConfig", probe: Any) -> list[dict[str, Any]]:
    """Read raw interactsh interactions for *probe* from its JSONL session log (live-service seam).

    The host `interactsh-client` daemon appends one JSON object per interaction to this file; tests write
    the same shape directly. Returns `[]` when no interactions have landed yet.
    """
    f = _oob_session_file(config, str(probe["probe_id"]))
    if not f.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _normalize_hit(row: dict[str, Any]) -> dict[str, str]:
    proto = str(row.get("protocol") or row.get("proto") or "dns").strip().lower()
    if proto not in _PROTOCOLS:
        proto = "dns"
    remote = str(row.get("remote-address") or row.get("remote_addr") or row.get("remote_ip") or row.get("source-ip") or "")
    raw = row.get("raw-request") or row.get("raw") or row.get("request") or row.get("raw_request") or ""
    if not isinstance(raw, str):
        raw = json.dumps(raw, ensure_ascii=True, default=str)
    return {"protocol": proto, "remote_ip": remote.split("%", 1)[0][:200], "raw_request": raw[:8000]}


def handle_oob_op(
    store: "HuntStore",
    config: "HackbotConfig",
    run: dict[str, Any],
    op: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    target_id = str(run["target_id"])
    if op == "oob_new":
        label = str(payload.get("label") or "")
        canary_host, _token = allocate_canary(config, label)
        probe_id = store.add_oob_probe(target_id=target_id, run_id=str(run["run_id"]), label=label, canary_host=canary_host)
        _oob_session_file(config, probe_id).parent.mkdir(parents=True, exist_ok=True)
        store.append_event("oob_new", {"target_id": target_id, "probe_id": probe_id, "canary_host": canary_host})
        return {
            "ok": True,
            "probe_id": probe_id,
            "canary_host": canary_host,
            "canary_url": f"http://{canary_host}",
            "hint": f"embed {canary_host} where the target may fetch it, then run: hb oob poll {probe_id}",
        }

    # oob_poll
    probe_id = payload.get("probe_id")
    if probe_id:
        probe = store.get_oob_probe(str(probe_id))
        probes = [probe] if probe is not None and str(probe["target_id"]) == target_id else []
        if not probes:
            return {"ok": False, "error": f"oob probe {probe_id!r} not found for this target"}
    else:
        probes = list(store.list_oob_probes(target_id))

    all_hits: list[dict[str, Any]] = []
    new_count = 0
    for probe in probes:
        pid = str(probe["probe_id"])
        existing = store.list_oob_hits(probe_id=pid)
        seen = {(str(h["protocol"]), str(h["remote_ip"]), str(h["raw_request"])) for h in existing}
        for raw in read_interactions(config, probe):
            hit = _normalize_hit(raw)
            key = (hit["protocol"], hit["remote_ip"], hit["raw_request"])
            if key in seen:
                continue
            seen.add(key)
            hit_id = store.add_oob_hit(
                probe_id=pid,
                target_id=target_id,
                protocol=hit["protocol"],
                remote_ip=hit["remote_ip"],
                raw_request=hit["raw_request"],
            )
            new_count += 1
            all_hits.append({"hit_id": hit_id, "probe_id": pid, "canary_host": str(probe["canary_host"]), **hit})
        for h in existing:
            all_hits.append(
                {
                    "hit_id": str(h["hit_id"]),
                    "probe_id": pid,
                    "canary_host": str(probe["canary_host"]),
                    "protocol": str(h["protocol"]),
                    "remote_ip": str(h["remote_ip"]),
                    "raw_request": str(h["raw_request"])[:2000],
                }
            )
    if new_count:
        store.append_event("oob_hits", {"target_id": target_id, "new": new_count})
    return {"ok": True, "hits": all_hits, "new": new_count, "probes_polled": len(probes)}
