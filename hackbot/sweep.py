"""Deterministic multi-actor hb sweep (sweep_id_swap) and batch hb replay --set."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from hackbot.store import HuntStore

HttpCallFn = Callable[[str, str, str, dict[str, Any] | None], dict[str, Any]]


@dataclass(slots=True)
class SweepFinding:
    target_id: str
    obj_id: str
    url: str
    actor_owner: str
    actor_probe: str
    status: int
    canary_hit: bool
    suspicious: bool = False
    flow_id: str | None = None
    error: str | None = None


class ParameterSweeper:
    """Runs deterministic cross-actor ID-swap checks and parameterized replays through Gateway."""

    def __init__(self, store: HuntStore) -> None:
        self.store = store

    def sweep_id_swap(
        self,
        target_id: str,
        endpoint_template: str,
        http_caller: HttpCallFn,
        *,
        method: str = "GET",
        actor_owner: str = "user_a",
        actor_probe: str = "user_b",
    ) -> list[SweepFinding]:
        """Hits are only reported: the scout decides whether one is worth `hb candidate add`."""
        objs = self.store.list_actor_objects(target_id, actor=actor_owner)
        results: list[SweepFinding] = []
        for row in objs:
            val = str(row["value"])
            field_name = str(row["field_name"])
            if f"{{{field_name}}}" not in endpoint_template and "{id}" not in endpoint_template:
                continue  # this object's field has no place in this URL
            url = endpoint_template.replace(f"{{{field_name}}}", val).replace("{id}", val)
            if re.search(r"\{[A-Za-z_]\w*\}", url):
                continue  # another placeholder is still unfilled: never send a literal {name}
            reply = http_caller(actor_probe, method, url, None)
            if reply.get("ok") is False:
                stop = str(reply.get("error", ""))
                results.append(SweepFinding(target_id=target_id, obj_id=str(row["obj_id"]), url=url, actor_owner=actor_owner, actor_probe=actor_probe, status=0, canary_hit=False, error=stop))
                if any(k in stop for k in ("waf_frozen", "rate_limit", "budget")):
                    break  # the gateway said stop: a sweep doesn't keep knocking
                continue
            status = int(reply.get("status", 0))
            body = str(reply.get("body", ""))
            canary = str(row["canary_token"] or "")
            canary_hit = bool(canary and canary in body)
            suspicious = (200 <= status < 300) and (canary_hit or len(body.strip()) > 2)
            results.append(
                SweepFinding(
                    target_id=target_id,
                    obj_id=str(row["obj_id"]),
                    url=url,
                    actor_owner=actor_owner,
                    actor_probe=actor_probe,
                    status=status,
                    canary_hit=canary_hit,
                    suspicious=suspicious,
                    flow_id=reply.get("flow_id"),
                )
            )
        return results

    def replay_set(
        self,
        base_url: str,
        method: str,
        actor: str,
        mutations: list[dict[str, Any]],
        http_caller: HttpCallFn,
        *,
        base_body: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Replay a batch of parameterized field mutations deterministically."""
        outcomes: list[dict[str, Any]] = []
        for idx, mut in enumerate(mutations):
            payload = dict(base_body or {})
            payload.update(mut)
            res = http_caller(actor, method, base_url, payload)
            if res.get("ok") is False:
                outcomes.append({"index": idx, "actor": actor, "mutation": mut, "error": res.get("error")})
                if any(k in str(res.get("error", "")) for k in ("waf_frozen", "rate_limit", "budget")):
                    break
                continue
            outcomes.append(
                {
                    "index": idx,
                    "actor": actor,
                    "mutation": mut,
                    "status": int(res.get("status", 0)),
                    "body_len": len(str(res.get("body", ""))),
                    "flow_id": res.get("flow_id"),
                    "body_excerpt": str(res.get("body", ""))[:240],
                }
            )
        return outcomes

    def diff_status_matrix(
        self,
        url: str,
        method: str,
        actors: tuple[str, ...],
        http_caller: HttpCallFn,
    ) -> dict[str, Any]:
        """Compare response status/length across multiple actors (user_a vs user_b vs admin)."""
        matrix: dict[str, dict[str, Any]] = {}
        for act in actors:
            rep = http_caller(act, method, url, None)
            if rep.get("ok") is False:
                matrix[act] = {"error": rep.get("error")}
                continue
            body = str(rep.get("body", ""))
            matrix[act] = {
                "status": int(rep.get("status", 0)),
                "body_len": len(body),
                "flow_id": rep.get("flow_id"),
            }
        return {"url": url, "method": method, "matrix": matrix}
