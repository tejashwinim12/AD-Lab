import json
from pathlib import Path

from backend.services.risk_engine import (
    environment_score,
    risk_level,
    risk_summary,
    score_breakdown,
)


def finding(title, severity, obj):
    return {"title": title, "severity": severity, "affected_object": obj}


SAMPLE_LAB = [
    finding("Password Never Expires", "HIGH", "admin01"),
    finding("Privileged Account Password Never Expires", "CRITICAL", "admin01"),
    finding("Privileged User Account", "MEDIUM", "admin01"),
    finding("Inactive User Account", "MEDIUM", "admin01"),
    finding("Inactive User Account", "MEDIUM", "john.doe"),
    finding("Password Never Expires", "HIGH", "alice.smith"),
    finding("Inactive User Account", "MEDIUM", "alice.smith"),
    finding("Disabled Privileged Account", "HIGH", "old.user"),
    finding("Inactive User Account", "MEDIUM", "old.user"),
    finding("Empty Security Group", "LOW", "Empty Security Group"),
    finding("Stale Computer Account", "MEDIUM", "PC02"),
    finding("Stale Computer Account", "MEDIUM", "OLD-PC"),
    finding("Disabled Computer Account", "LOW", "OLD-PC"),
    finding("Stale Disabled Computer Account", "MEDIUM", "OLD-PC"),
    finding("User In Privileged Group", "HIGH", "admin01"),
]


def test_no_findings_is_100():
    assert environment_score([]) == 100


def test_sample_lab_is_not_stuck_at_zero():
    score = environment_score(SAMPLE_LAB)

    assert 20 < score < 70
    assert risk_level(score) in ("High", "Critical")


def test_every_single_fix_raises_the_score():
    before = environment_score(SAMPLE_LAB)

    for index in range(len(SAMPLE_LAB)):
        after = environment_score(SAMPLE_LAB[:index] + SAMPLE_LAB[index + 1:])
        assert after >= before, SAMPLE_LAB[index]["title"]


def test_fixing_a_whole_type_strictly_raises_the_score():
    before = environment_score(SAMPLE_LAB)
    without_critical = [f for f in SAMPLE_LAB if f["severity"] != "CRITICAL"]

    assert environment_score(without_critical) > before


def test_same_type_counts_once_with_extra_per_object():
    one = environment_score([finding("Inactive User Account", "MEDIUM", "a")])
    four = environment_score([finding("Inactive User Account", "MEDIUM", o) for o in "abcd"])
    four_types = environment_score([finding(f"Type {o}", "MEDIUM", o) for o in "abcd"])

    assert one > four > four_types


def test_breakdown_groups_by_type():
    rows = score_breakdown(SAMPLE_LAB)
    inactive = next(r for r in rows if r["title"] == "Inactive User Account")

    assert inactive["object_count"] == 4
    assert len(rows) == 10


def test_summary_reports_points_gained():
    summary = risk_summary(SAMPLE_LAB)
    top = summary["breakdown"][0]

    assert top["score_if_fixed"] > summary["score"]
    assert top["points_gained"] == top["score_if_fixed"] - summary["score"]
