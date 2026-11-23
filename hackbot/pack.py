"""Deterministic claim bundle packager + secret/path redactor.

``pack_claim`` produces::

    <bundle_dir>/
        report.md
        claim.json
        facts.json
        negative_controls.json
        repro.sh                      (if claims.repro_cmd)
        flows/<flow_id>.json          (observation + request/response meta)
        flows/<flow_id>.body.txt      (redacted body excerpt)
        manifest.json                 (sha256 of every file + bundle_sha256)

Every exported byte passes through :class:`Redactor` first. Output is
deterministic for identical store contents (no wall-clock timestamps; sorted keys).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from .config import HackbotConfig, ensure_private_dir
from .models import PackResult
from .store import HuntStore, NotFound

BODY_EXCERPT_BYTES = 16 * 1024
MIN_SECRET_LEN = 4
REDACTED = "[REDACTED]"

SENSITIVE_HEADER_RE = re.compile(
    r"^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token"
    r"|.*token.*|.*secret.*|.*session.*|.*auth.*|.*apikey.*|.*api_key.*|.*password.*)$",
    re.IGNORECASE,
)

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer " + REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"/run/hackbot/[^\s\"'<>)]*"), "<hackbot-runtime>"),
    (re.compile(r"/home/[^/\s\"'<>]+"), "/home/<user>"),
    (re.compile(r"/Users/[^/\s\"'<>]+"), "/Users/<user>"),
    (re.compile(r"(?i)[A-Z]:\\\\?Users\\\\?[^\\\s\"'<>]+"), r"C:\\Users\\<user>"),
    (re.compile(r"(?i)[A-Z]:/Users/[^/\s\"'<>]+"), "C:/Users/<user>"),
)


class Redactor:
    """Literal-secret + pattern redactor with an exact replacement counter."""

    def __init__(self, secrets: list[str] | None = None, extra_paths: list[str] | None = None) -> None:
        lits = {s for s in (secrets or []) if s and len(s) >= MIN_SECRET_LEN}
        # longest first so substrings don't pre-empt full secrets
        self._secrets = sorted(lits, key=lambda s: (-len(s), s))
        self._paths = sorted({p for p in (extra_paths or []) if p and len(p) > 3}, key=lambda s: (-len(s), s))
        self.count = 0

    @classmethod
    def for_target(cls, store: HuntStore, target_id: str, config: HackbotConfig | None = None) -> "Redactor":
        secrets: list[str] = []
        for s in store.list_sessions(target_id, limit=10_000):
            for v in (s.get("cookies_json") or {}).values():
                secrets.append(str(v))
            for k, v in (s.get("headers_json") or {}).items():
                if SENSITIVE_HEADER_RE.match(str(k)):
                    val = str(v)
                    secrets.append(val)
                    if val.lower().startswith("bearer "):
                        secrets.append(val[7:].strip())
            if s.get("jwt_raw"):
                secrets.append(str(s["jwt_raw"]))
        paths: list[str] = []
        if config is not None:
            for p in (config.data_dir, config.artifacts_dir, config.db_path):
                if p:
                    paths.append(str(p))
            paths.append(str(Path.home()))
        return cls(secrets, paths)

    def scrub(self, text: str) -> str:
        if not text:
            return text
        for s in self._secrets:
            n = text.count(s)
            if n:
                text = text.replace(s, REDACTED)
                self.count += n
        for p in self._paths:
            n = text.count(p)
            if n:
                text = text.replace(p, "<local-path>")
                self.count += n
        for rx, repl in _PATTERNS:
            text, n = rx.subn(repl, text)
            self.count += n
        return text

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub(obj)
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if isinstance(k, str) and SENSITIVE_HEADER_RE.match(k) and isinstance(v, (str, int, float)) and str(v):
                    out[k] = REDACTED
                    self.count += 1
                elif isinstance(k, str) and k.lower() == "cookies" and isinstance(v, dict):
                    out[k] = {ck: REDACTED for ck in v}
                    self.count += len(v)
                else:
                    out[k] = self.scrub_obj(v)
            return out
        if isinstance(obj, (list, tuple)):
            return [self.scrub_obj(x) for x in obj]
        return obj


def _dump(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False, default=str) + "\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _BundleWriter:
    def __init__(self, root: Path, redactor: Redactor) -> None:
        self.root = root
        self.redactor = redactor
        self.files: dict[str, str] = {}

    def write_text(self, rel: str, text: str, *, already_redacted: bool = False) -> None:
        if not already_redacted:
            text = self.redactor.scrub(text)
        data = text.encode("utf-8")
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        else:
            p.write_bytes(data)
        self.files[rel] = _sha(data)

    def write_json(self, rel: str, obj: Any) -> None:
        self.write_text(rel, _dump(self.redactor.scrub_obj(obj)), already_redacted=False)


def _flow_ids_for_claim(store: HuntStore, claim: dict[str, Any]) -> tuple[list[str], list[str]]:
    gate = claim.get("mech_gate_json") or {}
    primary = list(dict.fromkeys(gate.get("flow_ids") or []))
    negatives = list(dict.fromkeys(gate.get("negative_controls") or gate.get("negative_control_flow_ids") or []))
    if claim.get("hyp_id"):
        hyp = store.get_hypothesis(claim["hyp_id"])
        if hyp and hyp.get("proof_flow_id") and hyp["proof_flow_id"] not in primary:
            primary.append(hyp["proof_flow_id"])
    return primary, [f for f in negatives if f not in primary]


def _load_flow(config: HackbotConfig, obs: dict[str, Any]) -> tuple[dict[str, Any] | None, bytes | None]:
    art = Path(config.artifacts_dir)  # type: ignore[arg-type]
    meta = None
    mp = art / f"{obs.get('target_id') or '_none'}/{obs['flow_id']}.meta.json"
    if mp.is_file():
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
        except ValueError:
            meta = None
    body = None
    if obs.get("body_ref"):
        bp = art / obs["body_ref"]
        if bp.is_file():
            with bp.open("rb") as fh:
                body = fh.read(BODY_EXCERPT_BYTES)
    return meta, body


def _render_report(claim: dict[str, Any], target: dict[str, Any], program: dict[str, Any], flows: list[dict[str, Any]],
                   negatives: list[dict[str, Any]], facts: list[dict[str, Any]], hyp: dict[str, Any] | None) -> str:
    L: list[str] = []
    title = (hyp or {}).get("title") or f"Claim {claim['claim_id']}"
    L.append(f"# {title}")
    L.append("")
    L.append("| Field | Value |")
    L.append("|---|---|")
    for k in ("claim_id", "target_id", "severity_est", "cvss_vector", "cwe", "root_cause_hash", "builder_family",
              "mech_gate_status", "falsifier_verdict", "human_status", "created_at"):
        L.append(f"| {k} | {claim.get(k) if claim.get(k) is not None else '-'} |")
    L.append(f"| program | {program.get('platform', '?')}/{program.get('handle', '?')} ({target.get('program_id')}) |")
    L.append(f"| approved_scope_hash | {program.get('approved_scope_hash') or '-'} |")
    L.append("")
    if claim.get("precommitted_bar"):
        L += ["## Pre-committed bar", "", str(claim["precommitted_bar"]), ""]
    if hyp:
        L += ["## Hypothesis", "", f"- {hyp['hyp_id']}: {hyp['title']}",
              f"- boundary: {hyp.get('boundary') or '-'}; endpoint/commit: {hyp.get('endpoint_or_commit') or '-'}", ""]
    L += ["## Evidence flows", ""]
    if flows:
        L.append("| flow_id | ts | actor | method | path_shape | status | body_sha256 | unreliable |")
        L.append("|---|---|---|---|---|---|---|---|")
        for f in flows:
            L.append(f"| {f['flow_id']} | {f['ts']} | {f.get('actor_profile') or '-'} | {f['method']} | `{f['path_shape']}` | "
                     f"{f.get('status')} | {(f.get('body_hash') or '-')[:16]} | {bool(f.get('unreliable'))} |")
    else:
        L.append("_No linked flows._")
    L += ["", "## Negative controls", ""]
    if negatives:
        for f in negatives:
            L.append(f"- {f['flow_id']} {f['method']} `{f['path_shape']}` -> {f.get('status')} (actor {f.get('actor_profile') or '-'})")
    else:
        L.append("_None recorded._")
    L += ["", "## Reproduction", ""]
    if claim.get("repro_cmd"):
        L += ["See `repro.sh`.", "", "```sh", str(claim["repro_cmd"]).rstrip(), "```"]
    else:
        L.append("_No repro command recorded._")
    L += ["", "## Target facts", ""]
    for fc in facts:
        cite = []
        if fc.get("commit_sha"):
            cite.append(f"commit {fc['commit_sha']}")
        if fc.get("proof_flow_id"):
            cite.append(f"flow {fc['proof_flow_id']}")
        L.append(f"- {fc['created_at'][:10]} ({fc['fact_kind']}) {fc['summary']}" + (f" [{'; '.join(cite)}]" if cite else ""))
    if not facts:
        L.append("_None._")
    L += ["", "## Files", "", "Integrity hashes are in `manifest.json`.", ""]
    return "\n".join(L)


def pack_claim(store: HuntStore, config: HackbotConfig, claim_id: str, output_dir: str | os.PathLike[str] | None = None) -> PackResult:
    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")
    target_id = claim["target_id"]
    target = store.get_target(target_id) or {"target_id": target_id}
    program = store.get_program(target.get("program_id") or "") or {}
    hyp = store.get_hypothesis(claim["hyp_id"]) if claim.get("hyp_id") else None

    root = Path(output_dir).expanduser() if output_dir else Path(config.data_dir) / "bundles" / claim_id
    if root.exists():
        # Only wipe directories that look like our own bundles.
        if (root / "manifest.json").is_file() or not any(root.iterdir()):
            shutil.rmtree(root)
        else:
            raise FileExistsError(f"{root} exists and is not a hackbot bundle; refusing to overwrite")
    ensure_private_dir(root)

    redactor = Redactor.for_target(store, target_id, config)
    w = _BundleWriter(root, redactor)

    primary_ids, negative_ids = _flow_ids_for_claim(store, claim)
    flows: list[dict[str, Any]] = []
    negatives: list[dict[str, Any]] = []
    for group, ids in ((flows, primary_ids), (negatives, negative_ids)):
        for fid in ids:
            obs = store.get_observation(fid)
            if obs is None or obs.get("target_id") != target_id:
                continue
            group.append(obs)
            meta, body = _load_flow(config, obs)
            w.write_json(f"flows/{fid}.json", {"observation": obs, "meta": meta,
                                               "role": "negative_control" if group is negatives else "evidence"})
            if body is not None:
                w.write_text(f"flows/{fid}.body.txt", body.decode("utf-8", errors="replace"))

    facts = store.list_facts(target_id, limit=200)
    facts_sorted = sorted(facts, key=lambda f: (f["created_at"], f["fact_id"]))
    w.write_json("facts.json", facts_sorted)
    w.write_json("negative_controls.json", [{"flow_id": n["flow_id"], "method": n["method"], "path_shape": n["path_shape"],
                                             "status": n.get("status"), "actor_profile": n.get("actor_profile")} for n in negatives])
    claim_export = {k: v for k, v in claim.items() if k not in ("bundle_dir", "bundle_sha256")}
    w.write_json("claim.json", claim_export)
    if claim.get("repro_cmd"):
        w.write_text("repro.sh", "#!/bin/sh\n# Reproduction for " + claim_id + "\nset -eu\n" + str(claim["repro_cmd"]).rstrip() + "\n")
    w.write_text("report.md", _render_report(claim, target, program, flows, negatives, facts_sorted, hyp))

    files_sorted = {k: w.files[k] for k in sorted(w.files)}
    bundle_sha = _sha(json.dumps(files_sorted, sort_keys=True, separators=(",", ":")).encode())
    manifest = {
        "claim_id": claim_id,
        "target_id": target_id,
        "files": files_sorted,
        "bundle_sha256": bundle_sha,
        "redacted_count": redactor.count,
        "algorithm": "sha256(canonical_json(files))",
    }
    mbytes = _dump(manifest).encode("utf-8")
    (root / "manifest.json").write_bytes(mbytes)
    if os.name == "posix":
        os.chmod(root / "manifest.json", 0o600)

    store.update_claim(claim_id, bundle_dir=str(root), bundle_sha256=bundle_sha)
    return PackResult(bundle_dir=str(root), bundle_sha256=bundle_sha, files=files_sorted, redacted_count=redactor.count)


__all__ = ["pack_claim", "Redactor", "PackResult"]
