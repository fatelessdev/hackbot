"""Wire and data models for Hackbot.

All models are plain dataclasses with ``to_dict()`` / ``from_dict()`` helpers.
``from_dict`` ignores unknown keys so newer peers can add fields safely.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any, ClassVar, Literal

PointerEvent = Literal["CLAIM_SUBMITTED", "RUN_DONE", "STALL_DETECTED"]
POINTER_EVENTS: tuple[str, ...] = ("CLAIM_SUBMITTED", "RUN_DONE", "STALL_DETECTED")

ExecutiveKind = Literal["SCOPE_SIGNOFF", "TRIAGE_DISPATCH", "EXIT_AUDIT", "BRAKE2_SPLIT_ADJUDICATE"]
EXECUTIVE_KINDS: tuple[str, ...] = ("SCOPE_SIGNOFF", "TRIAGE_DISPATCH", "EXIT_AUDIT", "BRAKE2_SPLIT_ADJUDICATE")

WorkerAskIntent = Literal["pivot", "promote", "policy"]
WORKER_ASK_INTENTS: tuple[str, ...] = ("pivot", "promote", "policy")

ScopeStatus = Literal["in_scope", "denied", "unknown"]


class _Model:
    """Mixin providing dict round-tripping for dataclasses."""

    _nested: ClassVar[dict[str, type]] = {}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)  # type: ignore[call-overload]

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None):  # type: ignore[no-untyped-def]
        data = dict(data or {})
        known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        kwargs: dict[str, Any] = {}
        for k, v in data.items():
            if k not in known:
                continue
            nested = cls._nested.get(k)
            if nested is not None and isinstance(v, dict):
                v = nested.from_dict(v)  # type: ignore[attr-defined]
            elif nested is not None and isinstance(v, list):
                v = [nested.from_dict(x) if isinstance(x, dict) else x for x in v]  # type: ignore[attr-defined]
            kwargs[k] = v
        return cls(**kwargs)


# --------------------------------------------------------------------------- pointer
@dataclass
class PointerEnvelope(_Model):
    event: str
    target_id: str
    run_id: str | None = None
    artifact_refs: list[str] = field(default_factory=list)
    summary: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.event not in POINTER_EVENTS:
            raise ValueError(f"invalid pointer event {self.event!r}; expected one of {POINTER_EVENTS}")


# --------------------------------------------------------------------------- scope
@dataclass
class ScopeRule(_Model):
    """One scope rule. ``kind`` is host|wildcard|cidr|path|method."""

    kind: str
    value: str
    action: str = "allow"  # allow | deny
    note: str | None = None

    def label(self) -> str:
        return f"{self.action}:{self.kind}:{self.value}"


@dataclass
class ApprovedScope(_Model):
    program_id: str | None = None
    exact_hosts: list[str] = field(default_factory=list)
    wildcard_patterns: list[str] = field(default_factory=list)
    deny_hosts: list[str] = field(default_factory=list)
    deny_patterns: list[str] = field(default_factory=list)
    allowed_cidrs: list[str] = field(default_factory=list)
    deny_cidrs: list[str] = field(default_factory=list)
    allowed_schemes: list[str] = field(default_factory=lambda: ["http", "https"])
    allowed_methods: list[str] = field(default_factory=lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"])
    allowed_paths: list[str] = field(default_factory=list)  # glob patterns; empty = any
    deny_paths: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)  # empty = scheme default + 80/443
    required_headers: dict[str, str] = field(default_factory=dict)
    rate_limit_rps: float | None = None
    scope_hash: str | None = None

    def canonical(self) -> dict[str, Any]:
        """Canonical, order-independent representation (excludes scope_hash)."""
        return {
            "program_id": self.program_id,
            "exact_hosts": sorted({h.lower().rstrip(".") for h in self.exact_hosts}),
            "wildcard_patterns": sorted({p.lower().rstrip(".") for p in self.wildcard_patterns}),
            "deny_hosts": sorted({h.lower().rstrip(".") for h in self.deny_hosts}),
            "deny_patterns": sorted({p.lower().rstrip(".") for p in self.deny_patterns}),
            "allowed_cidrs": sorted(set(self.allowed_cidrs)),
            "deny_cidrs": sorted(set(self.deny_cidrs)),
            "allowed_schemes": sorted({s.lower() for s in self.allowed_schemes}),
            "allowed_methods": sorted({m.upper() for m in self.allowed_methods}),
            "allowed_paths": sorted(set(self.allowed_paths)),
            "deny_paths": sorted(set(self.deny_paths)),
            "allowed_ports": sorted({int(p) for p in self.allowed_ports}),
            "required_headers": {k: self.required_headers[k] for k in sorted(self.required_headers)},
            "rate_limit_rps": self.rate_limit_rps,
        }

    def compute_hash(self) -> str:
        blob = json.dumps(self.canonical(), sort_keys=True, separators=(",", ":")).encode()
        self.scope_hash = hashlib.sha256(blob).hexdigest()
        return self.scope_hash


@dataclass
class ScopeDecision(_Model):
    allowed: bool
    reason: str
    hook: str
    matched_rule: str | None = None
    status_code: int | None = None  # e.g. 421 for Host/SNI mismatch, 429 for rate breaker
    resolved_ips: list[str] = field(default_factory=list)

    @classmethod
    def allow(cls, reason: str, hook: str, matched_rule: str | None = None, **kw: Any) -> "ScopeDecision":
        return cls(True, reason, hook, matched_rule, **kw)

    @classmethod
    def deny(cls, reason: str, hook: str, matched_rule: str | None = None, **kw: Any) -> "ScopeDecision":
        return cls(False, reason, hook, matched_rule, **kw)


# --------------------------------------------------------------------------- fetch
@dataclass
class FetchRequest(_Model):
    url: str
    target_id: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    data: str | None = None
    json_body: Any = None
    actor_profile: str | None = None
    run_id: str | None = None
    timeout_s: float = 30.0
    follow_redirects: bool = False
    impersonate: str | None = None


@dataclass
class FetchResponse(_Model):
    flow_id: str
    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body_ref: str | None = None
    body_len: int = 0
    body_hash: str | None = None
    content_type: str | None = None
    elapsed_ms: float = 0.0
    scope_status: str = "in_scope"
    unreliable: bool = False
    error: str | None = None
    body_preview: str | None = None


# --------------------------------------------------------------------------- sessions
@dataclass
class SessionRecord(_Model):
    session_id: str
    target_id: str
    actor_profile: str
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    jwt_raw: str | None = None
    expires_at: str | None = None
    updated_at: str | None = None


# --------------------------------------------------------------------------- executive / worker
@dataclass
class ExecutiveRequest(_Model):
    kind: str
    target_id: str | None = None
    run_id: str | None = None
    claim_id: str | None = None
    summary: str = ""
    flow_refs: list[str] = field(default_factory=list)
    artifact_refs: list[str] = field(default_factory=list)
    payload: dict[str, Any] = field(default_factory=dict)
    type: str = "EXECUTIVE_REQUEST"

    def __post_init__(self) -> None:
        if self.kind not in EXECUTIVE_KINDS:
            raise ValueError(f"invalid executive kind {self.kind!r}; expected one of {EXECUTIVE_KINDS}")


@dataclass
class WorkerAskEvidence(_Model):
    flow_ids: list[str] = field(default_factory=list)
    code_refs: list[str] = field(default_factory=list)
    planned_action: str = ""


@dataclass
class WorkerAskRequest(_Model):
    intent: str
    target_id: str
    run_id: str | None = None
    question: str = ""
    evidence: WorkerAskEvidence = field(default_factory=WorkerAskEvidence)
    type: str = "WORKER_ASK_NEON"

    _nested: ClassVar[dict[str, type]] = {"evidence": WorkerAskEvidence}

    def __post_init__(self) -> None:
        if self.intent not in WORKER_ASK_INTENTS:
            raise ValueError(f"invalid ask intent {self.intent!r}; expected one of {WORKER_ASK_INTENTS}")
        if isinstance(self.evidence, dict):
            self.evidence = WorkerAskEvidence.from_dict(self.evidence)
        if self.type != "WORKER_ASK_NEON":
            raise ValueError("WorkerAskRequest.type must be WORKER_ASK_NEON")


# --------------------------------------------------------------------------- packaging
@dataclass
class PackResult(_Model):
    bundle_dir: str
    bundle_sha256: str
    files: dict[str, str] = field(default_factory=dict)  # relative path -> sha256
    redacted_count: int = 0
