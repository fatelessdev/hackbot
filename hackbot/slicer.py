"""2-Tier hb slice v2 static context distiller, twin index extractor, and pattern matcher."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hackbot.config import HackbotConfig, get_config
from hackbot.models import Fact, Hypothesis, PatternRule, SliceArtifact, severity_floor
from hackbot.store import HuntStore
from hackbot.util import new_ulid, safe_json_dumps, utc_now_iso

_CODE_EXTS = {
    ".rs", ".go", ".py", ".sol", ".vy", ".move", ".cairo", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".php", ".rb", ".cs", ".swift", ".graphql", ".gql",
}
_SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    "vendor",
    ".cargo",
    ".pytest_cache",
}
_SHALLOW_CONFIG_RE = re.compile(
    r"(?i)(?:0\.0\.0\.0:\d+|127\.0\.0\.1:\d+|localhost:\d+|default_listen|bind_addr|log_level)"
)
# A function's name where it's defined: Rust, Go (receivers too), Python, Ruby, PHP, Solidity, JS/TS (exported,
# async, arrow consts, class methods), Kotlin; C, C++, Java and C# by their `type name(args) {` shape.
_FN_DEF_RE = re.compile(
    r"^[ \t]*(?:"
    r"(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)"
    r"|func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
    r"|(?:async\s+)?def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)"
    r"|(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?function\*?\s+([A-Za-z_$][\w$]*)"
    r"|(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
    r"|(?:(?:public|private|protected|internal|override|suspend|open)\s+)*fun\s+([A-Za-z_]\w*)"
    r"|(?:(?:public|private|protected|static|async|readonly|override)\s+)+([A-Za-z_$][\w$]*)\s*\([^;{]*\)\s*(?::\s*[^={;]+)?\{"
    r"|(?:[A-Za-z_][\w:<>,\s*&]*?[\s*&])([A-Za-z_]\w*)\s*\([^;{)]*\)\s*(?:const\s*)?(?:throws\s+[\w.,\s]+)?\{"
    r")",
    re.MULTILINE,
)
_NOT_A_FUNCTION = {"if", "for", "while", "switch", "catch", "return", "else", "do", "sizeof", "new"}
_GRAPHQL_RE = re.compile(r"(?:\b(?:type|extend\s+type)\s+(Query|Mutation|Subscription)\b|@(Query|Mutation|Subscription)\(|\b(query|mutation|subscription)\s+([A-Za-z_]\w*))")
_FLAG_RE = re.compile(
    r"""(?:feature[_-]?flag|is_?enabled|isFeatureEnabled|flag_enabled|unleash|launchdarkly|growthbook|toggle)\s*\(?\s*["']([A-Za-z0-9_.:-]{3,80})["']""",
    re.IGNORECASE,
)


def fn_names(text: str) -> list[tuple[int, str]]:
    """(line, name) of each function defined in *text*."""
    out: list[tuple[int, str]] = []
    for m in _FN_DEF_RE.finditer(text):
        name = next((g for g in m.groups() if g), "")
        if name and name not in _NOT_A_FUNCTION:
            out.append((text.count("\n", 0, m.start()) + 1, name))
    return out
def _verb_re(prefixed: tuple[str, ...], bare: tuple[str, ...], extra: str = "") -> re.Pattern[str]:
    """Names that check or change state, however the language writes them: `set_owner`, `setOwner`, `SetOwner`.

    A *prefixed* verb needs a name after it (`Settings` is not `Set` + `tings`); a *bare* one is a word stem."""
    alts = [f"{v}_[A-Za-z0-9_]*|{v}[A-Z][A-Za-z0-9_]*|{v.capitalize()}[A-Z_][A-Za-z0-9_]*" for v in prefixed]
    alts += [f"{v}[A-Za-z0-9_]*|{v.capitalize()}[A-Za-z0-9_]*" for v in bare]
    return re.compile(r"\b(" + "|".join(alts + ([extra] if extra else [])) + r")\b")


_GUARD_RE = _verb_re(("require", "check", "verify", "assert", "ensure", "validate"), ("authorize",), extra=r"only[A-Z][A-Za-z0-9_]*")
_MUTATE_RE = _verb_re(
    ("set", "update", "delete", "grant", "revoke", "clear", "reset", "execute"),
    ("debit", "credit", "transfer", "mint", "burn"),
)
_COMMENT_CLAIM_RE = re.compile(
    r"(?://|#)\s*.*?\b(already\s+validated|assumed|safe|trusted|impossible|guaranteed|caller\s+ensures|verified\s+above|cannot\s+happen|invariant)\b.*",
    re.IGNORECASE,
)


def _entry_points(defs: list[tuple[int, str]], rel: str, text: str) -> list[str]:
    """The functions that change state first, then the rest, at most 8."""
    lines = text.splitlines()
    bounds = [(start, (defs[i + 1][0] - 1) if i + 1 < len(defs) else len(lines), name) for i, (start, name) in enumerate(defs)]
    mutating = [n for s, e, n in bounds if _MUTATE_RE.search("\n".join(lines[s - 1 : e]))]
    rest = [n for _s, _e, n in bounds if n not in mutating]
    return [f"{rel}::{n}" for n in dict.fromkeys(mutating + rest)][:8]


def _function_ranges(rel: str, text: str, entries: list[str], cap: int) -> list[dict[str, Any]]:
    """Each entry point's own lines, not the whole file."""
    lines = text.splitlines()
    defs = fn_names(text)
    wanted = {e.split("::", 1)[1] for e in entries}
    out: list[dict[str, Any]] = []
    for i, (start, name) in enumerate(defs):
        if name in wanted:
            end = (defs[i + 1][0] - 1) if i + 1 < len(defs) else len(lines)
            out.append({"path": rel, "start_line": start, "end_line": max(start, min(end, start + cap))})
    return out or [{"path": rel, "start_line": 1, "end_line": min(len(lines), cap)}]


def _caller_of(text: str, sym_rx: re.Pattern[str]) -> str:
    """The function in *text* whose body first mentions a symbol."""
    defs = fn_names(text)
    at = text.count("\n", 0, m.start()) + 1 if (m := sym_rx.search(text)) else 0
    inside = [name for line, name in defs if line <= at]
    return inside[-1] if inside else ""


@dataclass(slots=True)
class RepoOwnerBrief:
    program_handle: str
    repo_root: Path
    manifests: list[str]
    upstream_pins: list[str]
    source_files_count: int
    total_loc: int
    excluded_config_files: list[str]
    twin_sinks_count: int
    summary_lines: list[str]


_PROJECT_MARKERS = (".git", "Cargo.toml", "go.mod", "package.json", "pyproject.toml", "setup.py", "foundry.toml", "pom.xml", "build.gradle", "composer.json", "Gemfile")


def _share_between_projects(candidates: list[Any], repo_root: Path) -> list[Any]:
    """A target folder holding several repositories gives each its turn, best file first, so the largest
    one can't take every slice (one hunter per repository is how S1 and M2 were first found)."""
    projects = {
        d.name for d in repo_root.iterdir() if d.is_dir() and any((d / m).exists() for m in _PROJECT_MARKERS)
    } if repo_root.is_dir() else set()
    if len(projects) < 2:
        return candidates
    groups: dict[str, list[Any]] = {}
    for c in candidates:
        top = c[2].split("/", 1)[0]
        groups.setdefault(top if top in projects else "", []).append(c)
    out: list[Any] = []
    queues = list(groups.values())
    while any(queues):
        for q in queues:
            if q:
                out.append(q.pop(0))
    return out


def _iter_source_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() in _CODE_EXTS:
                # Skip pure test files for slice entrypoints (tight loops still use tests/)
                rel_lower = p.relative_to(repo_root).as_posix().lower()
                if "/tests/" in rel_lower or rel_lower.startswith("tests/") or fn.endswith(("_test.go", "_test.py")):
                    continue
                files.append(p)
    return files


def _is_shallow_config_only(rel_path: str, text: str) -> bool:
    """Filter out trivial config/default bind files (e.g. 0.0.0.0:10340 toggle filler)."""
    lower = rel_path.lower()
    if any(k in lower for k in ("config", "defaults", "settings")) and not _MUTATE_RE.search(text):
        return True
    lines = [l for l in text.splitlines() if l.strip()]
    if lines and len(lines) <= 45 and _SHALLOW_CONFIG_RE.search(text) and not _GUARD_RE.search(text):
        return True
    return False


def _detect_upstream_pins(repo_root: Path) -> tuple[list[str], list[str]]:
    manifests: list[str] = []
    pins: list[str] = []
    for name in ("Cargo.toml", "go.mod", "foundry.toml", "package.json", "pyproject.toml"):
        for p in sorted(repo_root.glob(f"**/{name}")):
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            rel = p.relative_to(repo_root).as_posix()
            manifests.append(rel)
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(content.splitlines()[:120], 1):
                if any(tok in line for tok in ("git =", "rev =", "tag =", "branch =", "replace ", "remappings")):
                    pins.append(f"{rel}#L{idx}:{line.strip()[:90]}")
            if len(pins) >= 16:
                break
    return manifests[:20], pins[:20]


def _tight_loop_cmd_for(rel_path: str, manifests: list[str], surface_type: str) -> str:
    if surface_type == "web3" or rel_path.endswith(".sol"):
        return "forge test --offline -vvv"
    if rel_path.endswith(".rs") or any(m.endswith("Cargo.toml") for m in manifests):
        crate_parts = Path(rel_path).parts
        if "crates" in crate_parts:
            idx = crate_parts.index("crates")
            if idx + 1 < len(crate_parts):
                return f"cargo test --offline -p {crate_parts[idx + 1]} -- --nocapture"
        return "cargo test --offline -- --nocapture"
    if rel_path.endswith(".go") or any(m.endswith("go.mod") for m in manifests):
        pkg_dir = Path(rel_path).parent.as_posix()
        return f"go test -v ./{pkg_dir}/..."
    if rel_path.endswith(".py"):
        return "pytest -q"
    return "pytest -q"


class TargetSlicer:
    """Builds 2-Tier hb slice v2 artifacts, var/twins/ indexes, and queued hypotheses."""

    def __init__(self, store: HuntStore | None = None, config: HackbotConfig | None = None) -> None:
        self.store = store
        self.config = config or (store.config if store else get_config())

    def build_tier1_brief(self, program_handle: str, repo_root: Path) -> RepoOwnerBrief:
        manifests, pins = _detect_upstream_pins(repo_root)
        src_files = _iter_source_files(repo_root)
        total_loc = 0
        excluded: list[str] = []
        sinks: list[str] = []
        routes: list[str] = []
        graphql: list[str] = []
        flags: list[str] = []
        for p in src_files:
            rel = p.relative_to(repo_root).as_posix()
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = text.splitlines()
            total_loc += len(lines)
            if _is_shallow_config_only(rel, text):
                excluded.append(rel)
                continue
            for m in _MUTATE_RE.finditer(text):
                sinks.append(f"{rel}::{m.group(1)}")
            if p.suffix in (".graphql", ".gql") or "gql`" in text or "graphql(" in text or "@Query(" in text or "@Mutation(" in text:
                for m in _GRAPHQL_RE.finditer(text):
                    graphql.append(f"{rel}::{m.group(4) or m.group(1) or m.group(2) or m.group(3)}")
            for m in _FLAG_RE.finditer(text):
                flags.append(f"{rel}::{m.group(1)}")
            for _line, name in fn_names(text):
                if any(k in name.lower() for k in ("handle", "route", "rpc", "post", "transfer", "execute", "approve")):
                    routes.append(f"{rel}::{name}")

        if self.store is not None:
            self.store.write_twin_sidecar(program_handle, "sinks", sinks[:500])
            self.store.write_twin_sidecar(program_handle, "routes", routes[:500])
            self.store.write_twin_sidecar(program_handle, "graphql_ops", graphql[:500])
            self.store.write_twin_sidecar(program_handle, "flags", flags[:500])

        lines_out = [
            f"TIER1 BRIEF ({program_handle}): files={len(src_files)}, loc={total_loc}, manifests={len(manifests)}",
            f"EXCLUDED SHALLOW CONFIGS: {len(excluded)} files filtered",
            f"UPSTREAM PINS: {len(pins)} external pins detected",
            f"TWINS EXTRACTED: sinks={len(set(sinks))}, routes={len(set(routes))}, graphql_ops={len(set(graphql))}, flags={len(set(flags))}",
        ]
        return RepoOwnerBrief(
            program_handle=program_handle,
            repo_root=repo_root,
            manifests=manifests,
            upstream_pins=pins,
            source_files_count=len(src_files),
            total_loc=total_loc,
            excluded_config_files=excluded,
            twin_sinks_count=len(set(sinks)),
            summary_lines=lines_out,
        )

    def slice_repo(
        self,
        program_handle: str,
        repo_root: Path,
        *,
        surface_type: str = "code",
        patterns: list[PatternRule] | None = None,
        max_slices: int = 12,
        target_min_loc: int = 500,
        target_max_loc: int = 2500,
    ) -> tuple[RepoOwnerBrief, list[SliceArtifact]]:
        brief = self.build_tier1_brief(program_handle, repo_root)
        rules = patterns if patterns is not None else (self.store.load_patterns() if self.store else [])
        applicable_rules = [r for r in rules if not r.surface_types or surface_type in r.surface_types]

        src_files = _iter_source_files(repo_root)
        # Rank files by security-relevant boundary score (pattern hits + guards + mutations + skeptical comments)
        candidates: list[tuple[int, Path, str, list[str], list[str], list[str], list[str], list[str]]] = []
        all_texts: dict[Path, str] = {}
        for p in src_files:
            rel = p.relative_to(repo_root).as_posix()
            if rel in brief.excluded_config_files:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            all_texts[p] = text
            guards = sorted(set(_GUARD_RE.findall(text)))[:12]
            mutations = sorted(set(_MUTATE_RE.findall(text)))[:12]
            comments = [m.group(0).strip()[:140] for m in _COMMENT_CLAIM_RE.finditer(text)][:6]
            defs = fn_names(text)
            entries = [f"{rel}::{name}" for _line, name in defs]
            pat_hits: list[str] = []
            for r in applicable_rules:
                if any(rx.search(text) for rx in r.compiled_regexes):
                    pat_hits.append(f"var/patterns/{r.pattern_id}.yaml")
            score = len(pat_hits) * 4 + len(mutations) * 2 + len(guards) + len(comments) * 2
            if entries and (mutations or pat_hits):
                candidates.append((score, p, rel, _entry_points(defs, rel, text), guards, mutations, comments, pat_hits))

        candidates.sort(key=lambda item: (-item[0], item[2]))
        candidates = _share_between_projects(candidates, repo_root)
        slices: list[SliceArtifact] = []
        used_files: set[Path] = set()

        for idx, (_score, p, rel, entries, guards, mutations, comments, pat_hits) in enumerate(candidates, 1):
            if len(slices) >= max_slices:
                break
            if p in used_files:
                continue
            text = all_texts[p]
            lines = text.splitlines()
            loc_acc = len(lines)
            bounded_ranges = _function_ranges(rel, text, entries, target_max_loc)
            loc_acc = sum(r["end_line"] - r["start_line"] + 1 for r in bounded_ranges)
            used_files.add(p)

            # Expand slice up to 500-2500 LOC with cross-crate/consumer callers mentioning our symbols
            sym_names = [e.split("::", 1)[1] for e in entries[:4] if len(e.split("::", 1)[1]) >= 4]
            cross_consumers: list[str] = []
            if sym_names:
                sym_rx = re.compile(r"\b(" + "|".join(re.escape(s) for s in sym_names) + r")\b")
                # Consumers anywhere in the repository, not only files that mutate state themselves.
                for p2, t2 in all_texts.items():
                    rel2 = p2.relative_to(repo_root).as_posix()
                    if p2 == p:
                        continue
                    if sym_rx.search(t2):
                        caller = _caller_of(t2, sym_rx)
                        c_target = f"{rel2}::{caller}" if caller else rel2
                        if c_target not in cross_consumers:
                            cross_consumers.append(c_target)
                        if loc_acc < target_min_loc and p2 not in used_files:
                            n2 = len(t2.splitlines())
                            if loc_acc + n2 <= target_max_loc:
                                bounded_ranges.append({"path": rel2, "start_line": 1, "end_line": n2})
                                loc_acc += n2
                                used_files.add(p2)
                    if len(cross_consumers) >= 6 and loc_acc >= target_min_loc:
                        break

            twin_matches = [
                f"{c_rel}"
                for c_sc, _cp, c_rel, *_ in candidates
                if c_rel != rel and any(m in all_texts[_cp] for m in mutations[:2])
            ][:4]

            # A static index can't confirm a path: it names the one to confirm before any PoC.
            trace_note = (
                f"Confirm before a PoC: does {cross_consumers[0]} pass caller-controlled input into {mutations[0]} unchecked?"
                if cross_consumers and mutations
                else f"No caller of {entries[0]} found in the repository: confirm it is reachable before a PoC."
            )
            rule = next((r for r in applicable_rules if f"var/patterns/{r.pattern_id}.yaml" in pat_hits and (r.selector_provenance_q or r.guard_clearance_q)), None)
            slices.append(
                SliceArtifact(
                    slice_id=f"slice_{program_handle}_{idx:02d}",
                    tier=2,
                    surface_type=surface_type,
                    entry_points=entries,
                    auth_guards=guards,
                    state_mutations=mutations,
                    cross_crate_consumers=cross_consumers,
                    twin_matches=twin_matches,
                    pattern_refs=pat_hits or ["var/patterns/state-invariant-gap.yaml"],
                    selector_provenance_q=(rule.selector_provenance_q if rule and rule.selector_provenance_q else
                        "Where do selector, account, or authority IDs originate before write/wrap/init mutations?"
                    ),
                    guard_clearance_q=(rule.guard_clearance_q if rule and rule.guard_clearance_q else
                        "Do any error, retry, fallback, or restart branches clear or skip the primary invariant guard?"
                    ),
                    comment_claims_to_falsify=comments or ["Verify all inline trust assumptions around auth/state"],
                    upstream_pins=brief.upstream_pins[:6],
                    trace_the_consumer_check=trace_note,
                    tight_loop_cmd=_tight_loop_cmd_for(rel, brief.manifests, surface_type),
                    bounded_ranges=bounded_ranges,
                )
            )
        return brief, slices

    def slice_and_queue(
        self,
        target_id: str,
        repo_root: Path,
        *,
        max_slices: int = 12,
    ) -> tuple[RepoOwnerBrief, list[Hypothesis]]:
        if self.store is None:
            raise RuntimeError("HuntStore required to queue hypotheses")
        t = self.store.get_target(target_id)
        if not t:
            raise KeyError(f"target {target_id} not found")
        p = self.store.get_program(t["program_id"])
        handle = str(p["handle"]) if p else target_id
        brief, slices = self.slice_repo(
            handle,
            repo_root,
            surface_type=str(t["surface_type"]),
            max_slices=max_slices,
        )
        # Save Tier 1 brief summary as an architecture fact
        self.store.insert_fact(
            Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(t["program_id"]),
                target_id=target_id,
                fact_kind="architecture",
                summary=" | ".join(brief.summary_lines),
                created_at=utc_now_iso(),
            )
        )
        skill = "bb-hunt-web3" if t["surface_type"] == "web3" else "bb-hunt-code"
        hyps: list[Hypothesis] = []
        now = utc_now_iso()
        resolved_root = str(repo_root.resolve())
        floor = severity_floor(str(t["campaign_mode"]))
        for sl in slices:
            spec_with_root = {**sl.to_dict(), "repo_root": resolved_root}
            hyp = Hypothesis(
                hyp_id=new_ulid("hyp_"),
                target_id=target_id,
                source="slice",
                domain_skill=skill,
                endpoint_or_commit=sl.entry_points[0] if sl.entry_points else sl.slice_id,
                boundary=f"{', '.join(sl.state_mutations[:3]) or 'state_boundary'}",
                title=f"Boundary slice {sl.slice_id}: {sl.entry_points[0] if sl.entry_points else ''}".strip(),
                slice_spec_json=safe_json_dumps(spec_with_root),
                precommitted_bar=f"{floor} authorization or state-integrity impact with deterministic tight-loop repro + neg_control",
                attempt_hashes_json="[]",
                fast_pass_done=0,
                status="queued",
                code_ref=sl.bounded_ranges[0]["path"] if sl.bounded_ranges else None,
                updated_at=now,
            )
            self.store.insert_hypothesis(hyp)
            hyps.append(hyp)
        return brief, hyps
