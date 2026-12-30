"""Digital DNA: a reproducible, structured fingerprint built from static features.
The same file under the same settings always produces the same fingerprint."""
import hashlib
import json

DNA_VERSION = "1"
DNA_CONFIG = {
    "version": DNA_VERSION,
    "cells": {"apis": 48, "dlls": 32, "sections": 24, "strings": 24, "structure": 24},
    "entropy_bands": 9,
    "string_scope": "flagged strings, excluding executable names",
    "excluded": "hashes and compile timestamp",
}
MAX_TOKEN_LENGTH = 100

FAMILIES = [
    ("apis", "Imported APIs"),
    ("dlls", "DLL dependencies"),
    ("sections", "Section characteristics"),
    ("strings", "Flagged strings"),
    ("structure", "File metadata and PE structure"),
]

NOTE = (
    "The same file with the same settings always produces the same fingerprint. Each row shows one family of "
    "features: every feature is hashed to a cell, and brighter cells hold more features. Two files with "
    "similar rows share many features, but similarity alone does not show that two files belong to the same "
    "malware family."
)


def _clean(text) -> str:
    return str(text).strip().lower()[:MAX_TOKEN_LENGTH]


def _band(value: float) -> int:
    return max(0, min(8, int(value)))


def extract_features(pe, sections, imports, strings, file_entropy, size_bytes):
    """Collect the features that make up the fingerprint. Features are sorted, so output is stable."""
    apis, dlls = set(), set()
    for dll in imports.get("dlls", []):
        dlls.add(_clean(dll["name"]))
        for api in dll.get("apis", []):
            apis.add(_clean(api))

    section_tokens = set()
    histogram = [0] * DNA_CONFIG["entropy_bands"]
    for s in sections:
        band = _band(s.get("entropy", 0))
        histogram[band] += 1
        section_tokens.add(f'{_clean(s["name"])}|{s["permissions"]}|e{band}')

    flagged = set()
    for item in strings.get("items", []):
        categories = set(item.get("categories", [])) - {"Executable name"}
        if categories:
            flagged.add(_clean(item["value"]))

    structure = {
        f"arch:{_clean(pe.get('architecture', ''))}",
        f"format:{_clean(pe.get('format', ''))}",
        f"kind:{_clean(pe.get('file_kind', ''))}",
        f"subsystem:{_clean(pe.get('subsystem', ''))}",
        f"sections:{len(sections)}",
        f"dll_bucket:{imports.get('dll_count', 0).bit_length()}",
        f"api_bucket:{imports.get('api_count', 0).bit_length()}",
        f"ordinal_bucket:{imports.get('ordinal_imports', 0).bit_length()}",
        f"size_bucket:{int(size_bytes).bit_length()}",
        f"file_entropy_band:{_band(file_entropy)}",
    }

    return {
        "apis": sorted(apis),
        "dlls": sorted(dlls),
        "sections": sorted(section_tokens),
        "strings": sorted(flagged),
        "structure": sorted(structure),
        "entropy_histogram": histogram,
    }


def _cell_index(token: str, cells: int) -> int:
    digest = hashlib.sha256(token.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % cells


def _level(count: int) -> int:
    """0 = empty, then 1 (one feature), 2 (2-3), 3 (4-7), 4 (8 or more)."""
    return min(4, count.bit_length())


def _row(tokens, cells: int):
    counts = [0] * cells
    for token in tokens:
        counts[_cell_index(token, cells)] += 1
    return [_level(c) for c in counts]


def build_digital_dna(features):
    canonical = json.dumps(
        {"config": DNA_CONFIG, "features": features},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    )
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    dna_id = f"MVD{DNA_VERSION}-{digest[:8]}-{digest[8:16]}-{digest[16:24]}".upper()

    rows = []
    for key, label in FAMILIES:
        tokens = features[key]
        rows.append({
            "key": key,
            "label": label,
            "cells": _row(tokens, DNA_CONFIG["cells"][key]),
            "token_count": len(tokens),
        })
    histogram = features["entropy_histogram"]
    rows.append({
        "key": "entropy",
        "label": "Entropy distribution (sections per entropy band, 0 to 8)",
        "cells": [_level(count) for count in histogram],
        "token_count": sum(histogram),
    })

    return {
        "id": dna_id,
        "version": DNA_VERSION,
        "sha256": digest,
        "config": DNA_CONFIG,
        "rows": rows,
        "note": NOTE,
    }