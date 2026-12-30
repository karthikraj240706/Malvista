"""Compares two Digital DNA feature sets.
Similarity measures overlap in extracted static features. It is not proof of a shared origin."""
import math

FAMILY_WEIGHTS = {
    "apis": 0.30,
    "dlls": 0.15,
    "sections": 0.15,
    "strings": 0.10,
    "structure": 0.10,
    "entropy": 0.20,
}
FAMILY_LABELS = {
    "apis": "Imported APIs",
    "dlls": "DLL dependencies",
    "sections": "Section characteristics",
    "strings": "Flagged strings",
    "structure": "File metadata and PE structure",
    "entropy": "Entropy distribution",
}
SET_FAMILIES = ["apis", "dlls", "sections", "strings", "structure"]
EXAMPLES = 8

METHOD_NOTE = (
    "Imported APIs, DLLs, sections, flagged strings and structure use Jaccard similarity (shared features "
    "divided by all distinct features). The entropy distribution uses cosine similarity of the two "
    "histograms. The overall score is a weighted average of the families that have features, and the "
    "weights are shown in the table."
)
CAVEAT = (
    "Similarity only measures overlap in extracted static features. Programs built with the same compiler "
    "or that call the same Windows functions share many features without being related, so similarity "
    "alone does not show that two files belong to the same malware family."
)


def jaccard(a, b):
    a, b = set(a), set(b)
    union = a | b
    if not union:
        return None
    return 100.0 * len(a & b) / len(union)


def cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0 or norm_b == 0:
        return None
    return 100.0 * min(1.0, dot / (norm_a * norm_b))


def interpret(score: float) -> str:
    if score >= 90:
        return "Very high similarity"
    if score >= 70:
        return "High similarity"
    if score >= 40:
        return "Moderate similarity"
    return "Low similarity"


def compare_features(features_a, features_b, dna_id_a=None, dna_id_b=None):
    families = []
    for key in SET_FAMILIES:
        a, b = set(features_a.get(key, [])), set(features_b.get(key, []))
        families.append({
            "key": key,
            "label": FAMILY_LABELS[key],
            "method": "Jaccard",
            "weight": FAMILY_WEIGHTS[key],
            "similarity": jaccard(a, b),
            "shared_count": len(a & b),
            "only_a_count": len(a - b),
            "only_b_count": len(b - a),
            "shared_examples": sorted(a & b)[:EXAMPLES],
            "only_a_examples": sorted(a - b)[:EXAMPLES],
            "only_b_examples": sorted(b - a)[:EXAMPLES],
        })

    hist_a = list(features_a.get("entropy_histogram", []))
    hist_b = list(features_b.get("entropy_histogram", []))
    families.append({
        "key": "entropy",
        "label": FAMILY_LABELS["entropy"],
        "method": "Cosine",
        "weight": FAMILY_WEIGHTS["entropy"],
        "similarity": cosine(hist_a, hist_b),
        "shared_count": None,
        "only_a_count": None,
        "only_b_count": None,
        "shared_examples": [],
        "only_a_examples": [],
        "only_b_examples": [],
        "histogram_a": hist_a,
        "histogram_b": hist_b,
    })

    available = [f for f in families if f["similarity"] is not None]
    total_weight = sum(f["weight"] for f in available)
    overall = 0.0
    for f in families:
        if f["similarity"] is None or total_weight == 0:
            f["weight_share"] = 0.0
            f["contribution"] = 0.0
            continue
        share = f["weight"] / total_weight
        overall += share * f["similarity"]
        f["weight_share"] = round(100 * share, 2)
        f["contribution"] = round(share * f["similarity"], 2)
        f["similarity"] = round(f["similarity"], 2)
    overall = round(overall, 2)

    if available:
        top = max(available, key=lambda f: f["contribution"])
        lowest = min(available, key=lambda f: f["similarity"])
        summary = f'The largest contribution came from "{top["label"]}" ({top["contribution"]:.1f} points). '
        if lowest["similarity"] < 100:
            summary += f'The most different family was "{lowest["label"]}" ({lowest["similarity"]:.1f}% similar).'
        else:
            summary += "Every compared family was identical."
    else:
        summary = "No feature family had features to compare."

    return {
        "overall": overall,
        "interpretation": interpret(overall),
        "same_dna": bool(dna_id_a and dna_id_a == dna_id_b),
        "summary": summary,
        "families": families,
        "method_note": METHOD_NOTE,
        "caveat": CAVEAT,
    }