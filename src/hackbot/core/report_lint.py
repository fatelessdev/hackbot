"""Surface-agnostic vulnerability report linter shared by verdict, filing, auto-submit, HQ, and CLI."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from hackbot.core import cvss as _cvss
from hackbot.core.redact import (
    ANTHROPIC_API_KEY_RE,
    AUTH_DIGEST_SECRET_RE,
    AWS_ACCESS_KEY_RE,
    GITHUB_TOKEN_RE,
    GOOGLE_API_KEY_RE,
    HB_TOKEN_RE,
    JWT_RE,
    MODERN_PROVIDER_KEY_RE,
    OPENAI_API_KEY_RE,
    PRIVATE_KEY_HEADER_RE,
    SLACK_TOKEN_RE,
    STRIPE_LIVE_KEY_RE,
    URL_CREDENTIALS_RE,
    is_extractable_session_secret,
)

FLOW_ID_REF_RE = re.compile(r"\bflow_[0-9A-Za-z]{10,}\b")

# Lint patterns reuse canonical secret regexes from hackbot.core.redact and exempt /home/operator
# (the safe redacted home path emitted by redact_text).
_LINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_path", re.compile(r"(?:/home/(?!operator(?![A-Za-z0-9_-]))[A-Za-z0-9_.-]+|/opt/hb-tools|/var/flows|/tmp/hb-)")),
    ("pseudo_header", re.compile(r"\bX-HB-(?:Actor|Flow-Id)\s*:", re.I)),
    ("raw_jwt", JWT_RE),
    ("raw_bearer", AUTH_DIGEST_SECRET_RE),
    (
        "raw_bearer",
        re.compile(
            r"\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+"
            r"(?!\[REDACTED\]|<[^>]+>|REDACTED\b)[A-Za-z0-9._~+/=-]{8,}",
            re.I,
        ),
    ),
    (
        "raw_cookie",
        re.compile(
            r"\b(?:Cookie|Set-Cookie)\s*:\s*[^\r\n]*?"
            r"(?:session|sid|token|auth|jwt|csrf)[A-Za-z0-9_.-]*="
            r"(?!\[REDACTED\]|<[^>]+>|REDACTED\b)[A-Za-z0-9._~+/=%-]{16,}",
            re.I,
        ),
    ),
    ("private_key", PRIVATE_KEY_HEADER_RE),
    ("raw_secret_token", HB_TOKEN_RE),
    ("raw_secret_token", AWS_ACCESS_KEY_RE),
    ("raw_secret_token", GITHUB_TOKEN_RE),
    ("raw_secret_token", STRIPE_LIVE_KEY_RE),
    ("raw_secret_token", ANTHROPIC_API_KEY_RE),
    ("raw_secret_token", OPENAI_API_KEY_RE),
    ("raw_secret_token", SLACK_TOKEN_RE),
    ("raw_secret_token", GOOGLE_API_KEY_RE),
    ("raw_secret_token", MODERN_PROVIDER_KEY_RE),
    ("url_credentials", URL_CREDENTIALS_RE),
    (
        "truncated_hex",
        re.compile(
            r"(?:\b(?:[0-9a-f]{4,}(?:\.\.\.|\u2026)[0-9a-f]{3,}\b|(?=[0-9a-f]*\d)[0-9a-f]{6,}(?:\.\.\.|\u2026)(?![A-Za-z0-9]))|(?<![A-Za-z0-9])(?:\.\.\.|\u2026)(?=[0-9a-f]*\d)[0-9a-f]{6,}\b)",
            re.I,
        ),
    ),
)

# Document-level CVSS extraction regexes (captures CVSS:3.1/, CVSS:3.0/, malformed vectors, etc.)
_CVSS_VEC_RE = re.compile(r"\bCVSS:\d+\.\d+/[A-Za-z0-9:/]+")
_CVSS_LINE_SCORE_RE = re.compile(
    r"\b(CVSS:\d+\.\d+/[A-Za-z0-9:/]+)`?\s*(?:[=:\-—,|]\s*(?:\*\*)?|\(\s*(?:\*\*)?)(\d{1,2}\.\d)(?:\*\*)?"
)
_CVSS_SCORE_BEFORE_VEC_RE = re.compile(
    r"(?i)(?<!\d)(\d{1,2}\.\d)(?:\*\*)?(?:\s*(?:[,|/\-—:\(\[]\s*)+|\s+)(?:`|\*\*)?(CVSS:\d+\.\d+/[A-Za-z0-9:/]+)"
)
_STANDALONE_SCORE_LINE_RE = re.compile(
    r"(?i)(?:\b(?:cvss(?:\s+v?\d+\.\d+)?\s*(?:base\s+)?score|base\s+score|cvss(?:\s+v?\d+\.\d+)?|score)\b|\|\s*(?:\*\*)?(?:cvss(?:\s+v?\d+\.\d+)?\s*(?:base\s+)?score|base\s+score|cvss(?:\s+v?\d+\.\d+)?|score)(?:\*\*)?\s*\|)"
)
_DECIMAL_SCORE_RE = re.compile(r"(?<![A-Za-z0-9.])(\d{1,2}\.\d)(?![A-Za-z0-9.])")
_DECLARED_SEV_RE = re.compile(
    r"(?im)^[\s>|*-]*(?:(?:\*\*)?severity(?:\*\*)?\s*(?:[:\-—]|\|)\s*(?:\*\*)?\s*(low|medium|high|critical)\b|(?:\*\*)?(low|medium|high|critical)\s*[\-—:(]\s*cvss\b)"
)
_HEADING_RE = re.compile(r"^\s*#{1,6}\s+")
_CVSS_VERSION_NUMBERS = frozenset({"2.0", "3.0", "3.1", "4.0"})


@dataclass(frozen=True)
class _ParsedVector:
    line: int
    raw: str
    normalized: str
    score: float
    band: str


def _is_cvss_version_label(line: str, score_start: int, score_str: str) -> bool:
    """Return True when *score_str* is a CVSS version label (e.g. `CVSS v3.1`, `CVSS 3.1`, `| CVSS | 3.1 |`),
    not a numeric CVSS base score."""
    if score_str not in _CVSS_VERSION_NUMBERS:
        return False
    prefix = line[:score_start]
    # Strip markdown formatting, table pipes, colons, dashes, and whitespace.
    cleaned = re.sub(r"[\s*`|:—\-]+$", "", prefix).lower()
    # Match `cvss`, `cvss v`, `cvss version` (but NOT `cvss score` or `base score`).
    return bool(re.search(r"\bcvss(?:\s+(?:v|version))?$", cleaned))


def _crosses_heading(lines: list[str], line_a: int, line_b: int) -> bool:
    lo, hi = (line_a, line_b) if line_a <= line_b else (line_b, line_a)
    for ln in range(lo + 1, hi):
        if _HEADING_RE.match(lines[ln - 1]):
            return True
    return False


def format_lint_errors(result: dict[str, Any]) -> str:
    """Format hard lint issues into a concise, actionable error message listing line, kind, and snippet."""
    issues = result.get("issues") or []
    parts = [f"line {i.get('line', 0)} [{i.get('kind', 'unknown')}]: {i.get('match', '')}" for i in issues]
    return f"report failed lint ({len(issues)} issue(s)): " + "; ".join(parts)


_SECRET_LINT_KINDS = frozenset({
    "raw_jwt",
    "raw_bearer",
    "raw_cookie",
    "private_key",
    "raw_secret_token",
    "url_credentials",
})


def _mask_lint_match(kind: str, raw: str) -> str:
    """Mask matched secret values so `draft_lint` / `evidence-N.json` never echo raw credentials."""
    if kind not in _SECRET_LINT_KINDS:
        return raw[:80]
    if len(raw) <= 12:
        return "[REDACTED_SECRET]"
    return f"{raw[:6]}...[REDACTED]...{raw[-4:]}"


def lint_report_text(
    markdown: str,
    *,
    existing_flow_ids: set[str] | None = None,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Check a vulnerability report for leaked paths/secrets, truncated hex digests, nonexistent flow IDs,
    document-level CVSS score/vector/severity consistency, and advisory §8 sections."""
    text = markdown or ""
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []
    clean_secrets = [s for s in (extra_secrets or []) if is_extractable_session_secret(s)]

    valid_vectors: list[_ParsedVector] = []
    declared_severities: list[tuple[int, str]] = []
    standalone_scores: list[tuple[int, str]] = []
    paired_vector_lines: set[int] = set()

    for lineno, line in enumerate(lines, 1):
        for kind, pat in _LINT_PATTERNS:
            for m in pat.finditer(line):
                findings.append({"line": lineno, "kind": kind, "match": _mask_lint_match(kind, m.group(0))})
        for sec in clean_secrets:
            if sec in line:
                findings.append({"line": lineno, "kind": "session_secret", "match": "[REDACTED_SESSION_SECRET]"})
                break

        if existing_flow_ids is not None:
            for fm in FLOW_ID_REF_RE.finditer(line):
                fid = fm.group(0)
                if fid not in existing_flow_ids:
                    findings.append({"line": lineno, "kind": "nonexistent_flow_id", "match": fid})

        sev_m = _DECLARED_SEV_RE.match(line)
        if sev_m:
            declared_severities.append((lineno, (sev_m.group(1) or sev_m.group(2) or "").lower()))

        # Extract every CVSS vector on this line and validate syntax/version explicitly.
        line_vec_matches = list(_CVSS_VEC_RE.finditer(line))
        line_valid_by_raw: dict[str, _ParsedVector] = {}
        for vm in line_vec_matches:
            raw_vec = vm.group(0).rstrip("/:")
            try:
                norm_vec = _cvss.normalize(raw_vec)
                expected = _cvss.base_score(norm_vec)
                pv = _ParsedVector(
                    line=lineno,
                    raw=raw_vec,
                    normalized=norm_vec,
                    score=expected,
                    band=_cvss.band(expected),
                )
                valid_vectors.append(pv)
                line_valid_by_raw[raw_vec] = pv
            except _cvss.UnsupportedCvssVersionError as exc:
                findings.append(
                    {
                        "line": lineno,
                        "kind": "unsupported_cvss_version",
                        "match": f"{raw_vec}: {exc}"[:160],
                    }
                )
            except _cvss.CvssError as exc:
                findings.append(
                    {
                        "line": lineno,
                        "kind": "invalid_cvss_vector",
                        "match": f"{raw_vec}: {exc}"[:160],
                    }
                )

        # Same-line score/vector pairs (vector-then-score and score-then-vector).
        seen_cvss_pairs: set[tuple[str, str]] = set()
        cvss_pairs: list[tuple[str, str]] = []
        for m in _CVSS_LINE_SCORE_RE.finditer(line):
            vec_s = m.group(1).rstrip("/:")
            score_s = m.group(2)
            if _is_cvss_version_label(line, m.start(2), score_s):
                continue
            cvss_pairs.append((vec_s, score_s))
        for m in _CVSS_SCORE_BEFORE_VEC_RE.finditer(line):
            score_s = m.group(1)
            vec_s = m.group(2).rstrip("/:")
            if _is_cvss_version_label(line, m.start(1), score_s):
                continue
            cvss_pairs.append((vec_s, score_s))

        for vec_s, score_s in cvss_pairs:
            if (vec_s, score_s) in seen_cvss_pairs:
                continue
            seen_cvss_pairs.add((vec_s, score_s))
            pv = line_valid_by_raw.get(vec_s)
            if pv is None:
                continue
            paired_vector_lines.add(lineno)
            written = float(score_s)
            if abs(written - pv.score) >= 0.05:
                findings.append(
                    {
                        "line": lineno,
                        "kind": "cvss_score_mismatch",
                        "match": f"prose score {written:.1f} != authoritative {pv.score:.1f} for {vec_s}",
                    }
                )

        # Standalone CVSS score line (no vector on this line) for adjacent-line pairing.
        if not line_vec_matches and _STANDALONE_SCORE_LINE_RE.search(line):
            for sm in _DECIMAL_SCORE_RE.finditer(line):
                score_s = sm.group(1)
                if _is_cvss_version_label(line, sm.start(1), score_s):
                    continue
                val = float(score_s)
                if 0.0 <= val <= 10.0:
                    standalone_scores.append((lineno, score_s))

    # Match standalone CVSS scores with adjacent valid vectors (within 3 lines, same section).
    for score_line, score_s in standalone_scores:
        nearby = [
            pv
            for pv in valid_vectors
            if abs(pv.line - score_line) <= 3 and not _crosses_heading(lines, score_line, pv.line)
        ]
        if not nearby:
            continue
        target_pv = min(nearby, key=lambda pv: (abs(pv.line - score_line), pv.line))
        written = float(score_s)
        if abs(written - target_pv.score) >= 0.05:
            findings.append(
                {
                    "line": score_line,
                    "kind": "cvss_score_mismatch",
                    "match": f"prose score {written:.1f} != authoritative {target_pv.score:.1f} for {target_pv.raw}",
                }
            )

    # Detect conflicting CVSS vectors within the same report.
    if valid_vectors:
        first_pv = valid_vectors[0]
        seen_conflicts: set[str] = set()
        for pv in valid_vectors[1:]:
            if pv.normalized != first_pv.normalized and pv.normalized not in seen_conflicts:
                seen_conflicts.add(pv.normalized)
                findings.append(
                    {
                        "line": pv.line,
                        "kind": "cvss_vector_conflict",
                        "match": (
                            f"conflicting CVSS vector {pv.raw} ({pv.score:.1f}) "
                            f"vs {first_pv.raw} ({first_pv.score:.1f} at line {first_pv.line})"
                        )[:160],
                    }
                )

    # Cross-check every valid CVSS vector against its nearest declared Severity label.
    if valid_vectors and declared_severities:
        for pv in valid_vectors:
            if len(declared_severities) == 1:
                declared_sev = declared_severities[0][1]
            else:
                same_sec = [
                    (sln, sev)
                    for sln, sev in declared_severities
                    if not _crosses_heading(lines, sln, pv.line)
                ]
                pool = same_sec or declared_severities
                declared_sev = min(pool, key=lambda item: (abs(item[0] - pv.line), item[0]))[1]
            why = _cvss.check(declared_sev, pv.raw)
            if why:
                findings.append({"line": pv.line, "kind": "cvss_severity_mismatch", "match": why[:160]})

    # Advisory §8 structure & CVSS flow-grounding warnings (non-blocking).
    low = text.lower()
    warnings: list[str] = []
    if valid_vectors and not FLOW_ID_REF_RE.search(text):
        v_parts = dict(seg.split(":", 1) for seg in valid_vectors[0].normalized.split("/")[1:] if ":" in seg)
        hi = [f"{k}:{v_parts[k]}" for k in ("C", "I", "A") if v_parts.get(k) == "H"]
        if v_parts.get("S") == "C":
            hi.append("S:C")
        if hi:
            warnings.append(f"high-impact CVSS metrics ({', '.join(hi)}) have no cited flow_id in report body")
    if len(lines) >= 6:
        for label, tokens in (
            ("Severity / CVSS / CWE", ("cvss:", "cwe-")),
            ("Steps to Reproduce", ("steps to reproduce", "reproduction")),
            ("Negative Control", ("negative control", "control:")),
            ("Impact", ("impact",)),
        ):
            if not any(tok in low for tok in tokens):
                warnings.append(f"missing recommended §8 section: {label}")

    return {
        "ok": len(findings) == 0,
        "clean": len(findings) == 0,
        "issue_count": len(findings),
        "issues": findings,
        **({"warnings": warnings} if warnings else {}),
    }
