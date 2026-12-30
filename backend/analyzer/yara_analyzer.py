"""YARA rule matching. Files are only scanned as data, never executed.
Rules are compiled on every scan, so editing a .yar file takes effect immediately."""
import re

import yara

from backend import config

MAX_EVIDENCE = 5
MAX_EVIDENCE_BYTES = 60
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
RULE_DECLARATION = re.compile(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+\w+")


def _unavailable():
    return {"available": False, "rules_loaded": 0, "matches": []}


def _printable(data: bytes) -> str:
    data = data[:MAX_EVIDENCE_BYTES].replace(b"\x00", b"")  # wide strings contain null bytes
    return "".join(c if c.isprintable() else "." for c in data.decode("latin-1"))


def _count_rules(files: dict) -> int:
    total = 0
    for path in files.values():
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            total += len(RULE_DECLARATION.findall(f.read()))
    return total


def analyze_yara(path):
    """Scan the file's bytes with every rule. Never raises: problems show up in the result."""
    try:
        files = {p.stem: str(p) for p in sorted(config.YARA_RULES_DIR.glob("*.yar"))}
        if not files:
            return _unavailable()
        rules = yara.compile(filepaths=files)
        with open(path, "rb") as f:
            data = f.read()
        matches = rules.match(data=data, timeout=30)
        rules_loaded = _count_rules(files)
    except Exception as exc:
        print("YARA problem:", exc)  # shown only in the server terminal, never to the user
        return _unavailable()

    results = []
    for m in matches:
        evidence = []
        for s in m.strings:
            for instance in s.instances:
                if len(evidence) < MAX_EVIDENCE:
                    evidence.append({
                        "identifier": s.identifier,
                        "offset": f"0x{instance.offset:X}",
                        "data": _printable(instance.matched_data),
                    })
        results.append({
            "rule": m.rule,
            "description": str(m.meta.get("description", "")),
            "severity": str(m.meta.get("severity", "info")),
            "category": str(m.meta.get("category", "")),
            "reference": str(m.meta.get("reference", "")),
            "limitation": str(m.meta.get("limitation", "")),
            "evidence": evidence,
        })

    results.sort(key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))
    return {"available": True, "rules_loaded": rules_loaded, "matches": results}