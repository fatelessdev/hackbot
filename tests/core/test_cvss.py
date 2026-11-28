"""CVSS 3.1 base scores against FIRST's calculator, the severity bands, and the flags agent 4 sees."""

from __future__ import annotations

import pytest

from hackbot.core import cvss

RULE = "High: a single message halts consensus for every validator"


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H", 4.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N", 9.6),
        ("CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N", 2.2),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L", 2.7),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_base_scores_match_firsts_calculator(vector: str, score: float) -> None:
    assert cvss.base_score(vector) == score


def test_severity_must_match_the_vectors_band() -> None:
    a_h = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"  # 4.9: the Arc candidate 4 vector
    assert cvss.check("medium", a_h) is None
    assert "4.9 (medium), not high" in (cvss.check("high", a_h) or "")
    assert cvss.check("high", a_h, rubric=RULE) is None  # the program's own table
    assert "--rubric: quote" in (cvss.check("high", a_h, rubric="x") or "")
    assert "scores 0.0" in (cvss.check("high", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", rubric=RULE) or "")
    assert "missing base metrics" in (cvss.check("high", "CVSS:3.1/AV:N", rubric=RULE) or "")
    assert "isn't a CVSS 3.1 metric" in (cvss.check("medium", a_h + "/ZZ:Q") or "")
    assert cvss.check("medium", a_h + "/E:P/RL:O") is None
    assert "scores 0.0" in (cvss.check("low", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") or "")
    assert "start with CVSS:3.1/" in (cvss.check("low", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") or "")
    assert "S:X" in (cvss.check("low", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:L/I:N/A:N") or "")


def test_availability_only_high_is_flagged() -> None:
    assert cvss.flags("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H")
    assert not cvss.flags("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L")
    assert not cvss.flags("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H")
    assert cvss.flags(None) == [] and cvss.flags("nonsense") == []


def test_vectors_are_compared_by_what_they_say() -> None:
    assert cvss.normalize(" CVSS:3.1/A:H/I:N/C:N/S:U/UI:N/PR:H/AC:L/AV:N/E:P ") == "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"
