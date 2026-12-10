"""CVSS 3.1 base scores (FIRST's specification, §7.1 and Appendix A) and the severity band a score falls in, so a
`proved` verdict's `--severity` can be checked against its own `--cvss` vector."""

from __future__ import annotations

import math

WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
OTHER = frozenset({"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"})
RUBRIC_MIN_CHARS = 20


class CvssError(ValueError):
    pass


class UnsupportedCvssVersionError(CvssError):
    """Raised when a vector uses a CVSS version prefix other than CVSS:3.1/ (e.g., CVSS:3.0/)."""


def parse(vector: str) -> dict[str, str]:
    """`CVSS:3.1/AV:N/...` -> its base metrics. Temporal and environmental metrics may follow and are ignored."""
    text = vector.strip()
    if not text.startswith("CVSS:3.1/"):
        if text.startswith("CVSS:"):
            prefix = text.split("/", 1)[0]
            raise UnsupportedCvssVersionError(f"{prefix} is unsupported; the vector must start with CVSS:3.1/")
        raise CvssError("the vector must start with CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in text.removeprefix("CVSS:3.1/").split("/"):
        key, sep, value = part.partition(":")
        if not sep or not value:
            raise CvssError(f"{part!r} isn't a metric:value pair")
        if key in metrics:
            raise CvssError(f"{key} appears twice")
        if key not in BASE and key not in OTHER:
            raise CvssError(f"{key} isn't a CVSS 3.1 metric")
        metrics[key] = value
    missing = [k for k in BASE if k not in metrics]
    if missing:
        raise CvssError(f"missing base metrics {', '.join(missing)}")
    if metrics["S"] not in ("U", "C"):
        raise CvssError(f"S:{metrics['S']} isn't a scope (U or C)")
    for key in ("AV", "AC", "UI", "C", "I", "A"):
        if metrics[key] not in WEIGHTS[key]:
            raise CvssError(f"{key}:{metrics[key]} isn't a value of {key} ({'/'.join(WEIGHTS[key])})")
    if metrics["PR"] not in PR["U"]:
        raise CvssError(f"PR:{metrics['PR']} isn't a value of PR (N/L/H)")
    return {k: metrics[k] for k in BASE}


def normalize(vector: str) -> str:
    """The vector's base metrics in the specification's order, so two agents' vectors compare by what they say."""
    m = parse(vector)
    return "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in BASE)


def roundup(value: float) -> float:
    """The specification's Roundup (Appendix A): the smallest one-decimal number >= value, free of float error."""
    whole = round(value * 100_000)
    if whole % 10_000 == 0:
        return whole / 100_000.0
    return (math.floor(whole / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - WEIGHTS["C"][m["C"]]) * (1 - WEIGHTS["I"][m["I"]]) * (1 - WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]] * PR[m["S"]][m["PR"]] * WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(1.08 * (impact + exploitability) if changed else impact + exploitability, 10))


def band(score: float) -> str:
    """none, low (0.1-3.9), medium (4.0-6.9), high (7.0-8.9) or critical (9.0-10.0)."""
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def check(severity: str, vector: str, *, rubric: str = "") -> str | None:
    """Why *severity* and *vector* can't both stand, or None when they agree. With *rubric* (the program's own rule
    for this severity, quoted, when it rates severity by its own table, not CVSS) the band need not agree, but the
    vector must still be valid and show some impact."""
    try:
        score = base_score(vector)
    except CvssError as exc:
        return f"--cvss: {exc}"
    got = band(score)
    if got == "none":
        return f"{vector} scores 0.0: a proof with no confidentiality, integrity or availability impact has no severity"
    if rubric and len(rubric.strip()) < RUBRIC_MIN_CHARS:
        return "--rubric: quote the program's own rule for this severity, word for word"
    if rubric:
        return None
    if got != severity:
        return (
            f"{vector} scores {score} ({got}), not {severity}: fix the vector or the severity so they agree, or, if the "
            "program rates severity by its own table, quote its rule with --rubric \"...\""
        )
    return None


def flags(vector: str | None) -> list[str]:
    """Scores that need the next agent's closest look."""
    try:
        m = parse(vector or "")
    except CvssError:
        return []
    out = []
    if m["A"] == "H" and m["C"] == "N" and m["I"] == "N":
        out.append("A:H with no C or I impact: check that the test measured real exhaustion, lag or a stall, not just counted calls")
    return out
