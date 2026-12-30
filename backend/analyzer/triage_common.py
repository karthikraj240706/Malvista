"""Shared helpers for the non-PE triage analyzers (PDF, HTML, ZIP and file-type checks)."""
from backend import config

DISCLAIMER = (
    "This score is a heuristic built from a small set of simple static indicators. It is not a calibrated "
    "probability of infection, and a low score does not prove a file is safe."
)


def finding(group, label, points, evidence, explanation):
    return {
        "group": group,
        "label": label,
        "points": int(points),
        "evidence": [str(item) for item in evidence],
        "explanation": explanation,
    }


def band(score):
    for floor, name in config.RISK_BANDS:
        if score >= floor:
            return name
    return "Low"


def build_risk(findings, caps):
    """Group the findings, cap each group, and add the groups up to a 0-100 score."""
    factors = []
    for group, cap in caps.items():
        members = [f for f in findings if f["group"] == group and f["points"] > 0]
        factors.append({
            "key": group.lower().replace(" ", "_"),
            "label": group,
            "points": min(sum(f["points"] for f in members), cap),
            "max": cap,
            "evidence": [f"{f['label']} (+{f['points']})" for f in members],
            "explanation": "Points from this group are capped, so one kind of finding cannot decide the result.",
        })
    score = min(100, sum(f["points"] for f in factors))
    active = [f for f in factors if f["points"] > 0]
    if active:
        top = max(active, key=lambda f: f["points"])
        summary = (
            f"{len(active)} of {len(factors)} indicator groups added points. "
            f"The largest contribution was \"{top['label']}\" with {top['points']} points."
        )
    else:
        summary = "No indicator group added points to the score."
    biggest = max(f["max"] for f in factors)
    summary += f" No single group can add more than {biggest} points, so one finding on its own cannot decide the result."
    return {
        "score": score,
        "category": band(score),
        "factors": factors,
        "summary": summary,
        "disclaimer": DISCLAIMER,
    }