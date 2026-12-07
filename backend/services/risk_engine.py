"""
Environment-level risk score, shared by the API, the AI report and the UI.

Why not "100 minus points per finding"?
That formula hits 0 quickly (15 findings in the sample lab already give 0),
and after that fixing things does not change the score.

This score:
  1. Counts each finding TYPE once (e.g. "Inactive User Account"), weighted
     by severity. Extra objects with the same problem add 20% each, so four
     inactive users count more than one, but not four times as much.
  2. Turns the total penalty into a score with a smooth curve:
         score = 100 * e^(-penalty / 150)
     It never reaches 0, and every fix raises it.

Examples:  one CRITICAL type -> 85,  one HIGH -> 90,  nothing -> 100.
"""

import math

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
TYPE_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 6, "LOW": 2}
EXTRA_OBJECT_FACTOR = 0.2
SCORE_SCALE = 150


def severity_rank(severity):
    return SEVERITY_RANK.get(str(severity or "").upper(), 0)


def count_by_severity(findings):
    counts = {severity: 0 for severity in SEVERITY_RANK}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def score_breakdown(findings):
    """Penalty per finding type, largest first."""
    by_title = {}
    for finding in findings:
        by_title.setdefault(finding.get("title") or "Unknown", []).append(finding)

    rows = []
    for title, items in by_title.items():
        severity = max(
            (str(f.get("severity", "")).upper() for f in items), key=severity_rank
        )
        objects = sorted({str(f.get("affected_object")) for f in items})
        weight = TYPE_WEIGHT.get(severity, 0)
        penalty = weight * (1 + EXTRA_OBJECT_FACTOR * (len(objects) - 1))
        rows.append({
            "title": title,
            "severity": severity,
            "objects": objects,
            "object_count": len(objects),
            "penalty": round(penalty, 1),
        })

    rows.sort(key=lambda row: row["penalty"], reverse=True)
    return rows


def environment_penalty(findings):
    return sum(row["penalty"] for row in score_breakdown(findings))


def environment_score(findings):
    return round(100 * math.exp(-environment_penalty(findings) / SCORE_SCALE))


def risk_level(score):
    if score >= 90:
        return "Low"
    if score >= 70:
        return "Moderate"
    if score >= 40:
        return "High"
    return "Critical"


def risk_summary(findings):
    score = environment_score(findings)
    breakdown = score_breakdown(findings)
    total_penalty = sum(row["penalty"] for row in breakdown)

    for row in breakdown:
        # points gained if only this finding type were fixed
        remaining = total_penalty - row["penalty"]
        row["score_if_fixed"] = round(100 * math.exp(-remaining / SCORE_SCALE))
        row["points_gained"] = row["score_if_fixed"] - score

    return {
        "score": score,
        "risk_level": risk_level(score),
        "severity_counts": count_by_severity(findings),
        "breakdown": breakdown,
    }
