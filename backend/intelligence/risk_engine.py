"""Transparent weighted risk scoring (0-100).
Every point is traceable to evidence. The score is a heuristic, not a probability."""
from backend import config

W = config.RISK_WEIGHTS

DISCLAIMER = (
    "This score is a heuristic assessment built from static indicators. It is not a calibrated "
    "probability that the file is infected, and a low score does not prove a file is safe."
)


def _band(score: int) -> str:
    for floor, name in config.RISK_BANDS:
        if score >= floor:
            return name
    return "Low"


def _factor(key, label, points, cap, evidence, explanation):
    return {
        "key": key,
        "label": label,
        "points": min(points, cap),
        "max": cap,
        "evidence": evidence,
        "explanation": explanation,
    }


def _flagged(sections, flag_text):
    return [s for s in sections if any(f.get("text") == flag_text for f in s.get("flags", []))]


def _api_combinations(imports):
    points, evidence = 0, []
    for c in imports.get("combinations", []):
        level = str(c.get("confidence", "Low")).lower()
        pts = {"high": W["combo_high"], "medium": W["combo_medium"]}.get(level, W["combo_low"])
        points += pts
        evidence.append(f'{c["name"]} ({c.get("confidence", "Low")} confidence, +{pts})')
    return _factor(
        "api_combinations", "Suspicious API combinations", points, W["combo_cap"], evidence,
        "Several related APIs together are stronger evidence than any single API. "
        "Each pattern also has legitimate uses.",
    )


def _capabilities(imports):
    categories = sorted({c["category"] for c in imports.get("capabilities", [])})
    return _factor(
        "capabilities", "Capability hints (single APIs)",
        len(categories) * W["capability_per_category"], W["capability_cap"],
        [f"{name} APIs present" for name in categories],
        "Single APIs are weak hints. Normal programs import many of them, so each category "
        "earns only one point.",
    )


def _high_entropy(sections):
    hits = _flagged(sections, "High entropy")
    return _factor(
        "high_entropy", "High-entropy sections", len(hits) * W["high_entropy_per_section"],
        W["high_entropy_cap"],
        [f'{s["name"]} (entropy {s.get("entropy", 0):.2f})' for s in hits],
        "Very random data can mean packing or encryption, but compressed resources look the same.",
    )


def _wx_sections(sections):
    hits = _flagged(sections, "Writable + executable")
    return _factor(
        "wx_sections", "Writable + executable sections", len(hits) * W["wx_per_section"],
        W["wx_cap"], [s["name"] for s in hits],
        "Code that can be modified while it runs is used by packers and self-modifying code.",
    )


def _yara(yara):
    table = {
        "high": W["yara_high"], "medium": W["yara_medium"],
        "low": W["yara_low"], "info": W["yara_info"],
    }
    points, evidence = 0, []
    for m in yara.get("matches", []):
        pts = table.get(str(m.get("severity", "info")).lower(), 0)
        points += pts
        evidence.append(f'{m["rule"]} ({m.get("severity", "info")}, +{pts})')
    return _factor(
        "yara", "YARA rule matches", points, W["yara_cap"], evidence,
        "A rule match is evidence to review. Informational demo rules add no points.",
    )


def _strings(strings):
    counts = strings.get("category_counts", {})
    table = [
        ("PowerShell", W["string_powershell"]),
        ("CMD / script host", W["string_cmd"]),
        ("Persistence-related", W["string_persistence"]),
        ("IP address", W["string_ip"]),
        ("Suspicious keyword", W["string_keyword"]),
    ]
    points, evidence = 0, []
    for name, pts in table:
        n = counts.get(name, 0)
        if n:
            points += pts
            evidence.append(f"{name}: {n} string(s), +{pts}")
    return _factor(
        "strings", "Suspicious strings", points, W["string_cap"], evidence,
        "Each category counts once however many strings it has. URLs, file paths and executable "
        "names are shown for review but score nothing, because normal software contains them.",
    )


def _anomalies(pe, sections):
    points, evidence = 0, []
    if pe.get("number_of_sections", 1) == 0:
        points += W["anomaly_no_sections"]
        evidence.append("The file declares no sections")
    if pe.get("entry_point_rva") == "0x0" and "EXE" in str(pe.get("file_kind", "")):
        points += W["anomaly_zero_entry"]
        evidence.append("An EXE with an entry point of 0")
    names = [s["name"] for s in _flagged(sections, "Uncommon name")]
    if names:
        points += len(names) * W["anomaly_uncommon_name_each"]
        evidence.append("Uncommon section name(s): " + ", ".join(names))
    return _factor(
        "anomalies", "PE header anomalies", points, W["anomaly_cap"], evidence,
        "Structural oddities are leads. Many legitimate tools use unusual section names.",
    )


def _packing(imports, file_entropy):
    points, evidence = 0, []
    api_count = imports.get("api_count", 0)
    if api_count < W["packing_few_imports_below"]:
        points += W["packing_few_imports"]
        evidence.append(f"Only {api_count} imported function(s); packed files often import very few")
    if file_entropy >= W["packing_file_entropy_at"]:
        points += W["packing_high_file_entropy"]
        evidence.append(f"Whole-file entropy {file_entropy:.2f} is very high")
    return _factor(
        "packing", "Packing hints", points, W["packing_cap"], evidence,
        "Packing hides a program's real contents. Legitimate software is sometimes packed too.",
    )


def calculate_risk(pe, sections, imports, strings, yara, file_entropy):
    factors = [
        _api_combinations(imports),
        _capabilities(imports),
        _high_entropy(sections),
        _wx_sections(sections),
        _yara(yara),
        _strings(strings),
        _anomalies(pe, sections),
        _packing(imports, file_entropy),
    ]
    score = min(100, sum(f["points"] for f in factors))
    active = [f for f in factors if f["points"] > 0]
    biggest_cap = max(f["max"] for f in factors)

    if not active:
        summary = "No indicator group added points to the score."
    else:
        top = max(active, key=lambda f: f["points"])
        summary = (
            f"{len(active)} of {len(factors)} indicator groups added points. The largest "
            f'contribution was "{top["label"]}" with {top["points"]} points.'
        )
    summary += (
        f" No single group can add more than {biggest_cap} points, so one finding on its own "
        "cannot make a file High risk."
    )

    return {
        "score": score,
        "category": _band(score),
        "factors": factors,
        "summary": summary,
        "disclaimer": DISCLAIMER,
    }