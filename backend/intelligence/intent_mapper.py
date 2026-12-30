"""Groups static evidence into capability categories with transparent confidence levels.
Everything here is a hypothesis built from static evidence, never proof of behavior."""
import re

from backend import config

CONFIDENCE_RANK = {"None": 0, "Low": 1, "Medium": 2, "High": 3}
SEVERITY_POINTS = {"high": 2, "medium": 2, "low": 1, "info": 0}

INFO = {
    "Process Injection": {
        "title": "Process Injection Indicators",
        "meaning": "Ability to place code into, or take over, another running process.",
        "limitations": "Debuggers, security tools and some legitimate software use the same APIs. An import shows what a file can ask Windows to do, not that it did it.",
    },
    "Persistence": {
        "title": "Persistence Indicators",
        "meaning": "Ability to survive a reboot or logoff, for example through the registry or Windows services.",
        "limitations": "Installers, updaters and programs that save their settings all write to the registry and create services.",
    },
    "Network Communication": {
        "title": "Network Communication Indicators",
        "meaning": "Ability to talk to other machines or download data.",
        "limitations": "URLs appear in almost all modern software, for help links and updates. A string is only an address, not proof of contact.",
    },
    "Credential Access": {
        "title": "Credential Access Indicators",
        "meaning": "Ability to capture or read secrets such as passwords or keystrokes.",
        "limitations": "Accessibility tools, password managers and games use the same APIs, and words like 'password' appear in ordinary menus.",
    },
    "Anti-Analysis": {
        "title": "Anti-Analysis Indicators",
        "meaning": "Ability to notice analysis tools such as debuggers.",
        "limitations": "Many legitimate programs check for debuggers, for example for licensing or crash reporting.",
    },
    "File Manipulation": {
        "title": "File Manipulation Indicators",
        "meaning": "Ability to delete or change files.",
        "limitations": "Deleting and changing files is routine for almost any program.",
    },
    "Cryptographic / Ransomware": {
        "title": "Cryptographic / Ransomware Indicators",
        "meaning": "Ability to encrypt data and, combined with file searching and deleting, to encrypt many files.",
        "limitations": "Encryption APIs are used by browsers, backups and secure messaging. Only the combination with file walking and deleting resembles ransomware, and even that is a hypothesis.",
    },
    "Defense Evasion": {
        "title": "Defense Evasion Indicators",
        "meaning": "Ability to hide the file's contents or its activity from defenders.",
        "limitations": "Packing, scripting tools and privilege changes all have legitimate uses, for example software protection and system administration.",
    },
}

# Which API combination (from the imports analyzer) belongs to which category.
COMBO_CATEGORY = {
    "Classic process injection": "Process Injection",
    "Process hollowing pattern": "Process Injection",
    "Download and execute": "Network Communication",
    "Keystroke capture pattern": "Credential Access",
    "Service installation": "Persistence",
    "File-encryption pattern": "Cryptographic / Ransomware",
}

# Which string flags (from the strings analyzer) support which category.
STRING_CATEGORY_MAP = {
    "Persistence": ["Persistence-related", "Registry path"],
    "Network Communication": ["URL", "IP address"],
    "Defense Evasion": ["PowerShell", "CMD / script host"],
}
KEYWORD_MAP = {
    "Credential Access": re.compile(r"keylog|password|passwd|credential|mimikatz", re.I),
    "Cryptographic / Ransomware": re.compile(r"ransom|bitcoin|wallet", re.I),
}

# Which YARA rule categories support which intent category.
YARA_CATEGORY = {
    "Process Injection": "Process Injection",
    "Persistence": "Persistence",
    "Packing": "Defense Evasion",
    "Execution": "Defense Evasion",
}

# ATT&CK references, shown only when the category is Medium or High AND the trigger matches.
TECHNIQUES = [
    {"category": "Process Injection", "id": "T1055", "name": "Process Injection",
     "why": "The open, allocate, write and start API sequence is present.",
     "when": lambda c: "Classic process injection" in c["combos"]},
    {"category": "Process Injection", "id": "T1055.012", "name": "Process Hollowing",
     "why": "The create, unmap, write, set-context and resume API sequence is present.",
     "when": lambda c: "Process hollowing pattern" in c["combos"]},
    {"category": "Persistence", "id": "T1543.003", "name": "Windows Service",
     "why": "The open service manager, create service and start service APIs are all present.",
     "when": lambda c: "Service installation" in c["combos"]},
    {"category": "Persistence", "id": "T1547.001", "name": "Registry Run Keys / Startup Folder",
     "why": "A Run-key string, a registry-writing API and a matching YARA rule all appear.",
     "when": lambda c: "Persistence-related" in c["string_categories"]
     and any(a.startswith("RegSetValueEx") for a in c["apis"])
     and "MALVISTA_Run_Key_Persistence_String" in c["yara_rules"]},
    {"category": "Network Communication", "id": "T1105", "name": "Ingress Tool Transfer",
     "why": "APIs that download data and APIs that start programs are both present.",
     "when": lambda c: "Download and execute" in c["combos"]},
    {"category": "Credential Access", "id": "T1056.001", "name": "Keylogging",
     "why": "Hook-installing and key-state APIs are both present.",
     "when": lambda c: "Keystroke capture pattern" in c["combos"]},
    {"category": "Cryptographic / Ransomware", "id": "T1486", "name": "Data Encrypted for Impact",
     "why": "File walking, encryption and file deletion APIs are all present.",
     "when": lambda c: "File-encryption pattern" in c["combos"]},
    {"category": "Defense Evasion", "id": "T1027.002", "name": "Software Packing",
     "why": "Packer markers were matched by a YARA rule.",
     "when": lambda c: "MALVISTA_UPX_Packer_Markers" in c["yara_rules"]},
]

NOTE = (
    "These are capabilities inferred from static evidence, not observed behavior. Confidence reflects how "
    "much independent evidence was found, and ATT&CK references appear only when the evidence is specific "
    "and corroborated."
)


def _level(points: int) -> str:
    if points <= 0:
        return "None"
    if points <= 2:
        return "Low"
    if points <= 4:
        return "Medium"
    return "High"


def _strings_for(key, items):
    wanted = STRING_CATEGORY_MAP.get(key, [])
    keyword = KEYWORD_MAP.get(key)
    found = []
    for item in items:
        cats = item.get("categories", [])
        value = item.get("value", "")
        if any(c in wanted for c in cats) or (keyword and "Suspicious keyword" in cats and keyword.search(value)):
            if value not in found:
                found.append(value)
    return found


def _structural(key, sections, imports):
    if key != "Defense Evasion":
        return []
    found = []
    for s in sections:
        for f in s.get("flags", []):
            if f.get("text") == "High entropy":
                found.append(f'{s["name"]}: high entropy ({s.get("entropy", 0):.2f})')
            elif f.get("text") == "Writable + executable":
                found.append(f'{s["name"]}: writable and executable')
    api_count = imports.get("api_count", 0)
    if api_count < config.RISK_WEIGHTS["packing_few_imports_below"]:
        found.append(f"Only {api_count} imported function(s); packed files often import very few")
    return found


def _explain(info, confidence, apis, strs, rules, structural, combo_hits):
    if confidence == "None":
        return f"No {info['title'].lower()} were found in this file."
    parts = []
    if combo_hits:
        parts.append("a known API combination matched (" + ", ".join(c["name"] for c in combo_hits) + ")")
    if apis:
        parts.append(f"{len(apis)} related API(s) are imported")
    if strs:
        parts.append(f"{len(strs)} related string(s) were found")
    if rules:
        parts.append(f"{len(rules)} YARA rule(s) matched")
    if structural:
        parts.append("structural indicators were present")
    text = f"{info['meaning']} Evidence: " + "; ".join(parts) + "."
    if confidence == "Low":
        text += " On its own this is weak evidence."
    return text


def map_intent(sections, imports, strings, yara):
    caps = imports.get("capabilities", [])
    combos = imports.get("combinations", [])
    items = strings.get("items", [])
    yara_matches = yara.get("matches", [])

    ctx = {
        "combos": {c["name"] for c in combos},
        "apis": {c["api"] for c in caps} | {a for c in combos for a in c.get("apis_found", [])},
        "string_categories": {n for n, count in strings.get("category_counts", {}).items() if count},
        "yara_rules": {m["rule"] for m in yara_matches},
    }

    results = []
    for key, info in INFO.items():
        points = 0
        basis = []

        apis = {}
        for c in caps:
            if c["category"] == key:
                apis.setdefault(c["api"], c.get("dll", ""))
        combo_hits = [c for c in combos if COMBO_CATEGORY.get(c["name"]) == key]
        for c in combo_hits:
            for api in c.get("apis_found", []):
                apis.setdefault(api, "(part of a combination)")

        if apis:
            points += 1
            basis.append(f"{len(apis)} supporting API(s) found (+1)")
        if combo_hits:
            points += 2
            basis.append("API combination matched: " + ", ".join(c["name"] for c in combo_hits) + " (+2)")

        strs = _strings_for(key, items)
        if strs:
            points += 1
            basis.append(f"{len(strs)} related string(s) found (+1)")

        rules = [m for m in yara_matches if YARA_CATEGORY.get(m.get("category")) == key]
        rule_points = max((SEVERITY_POINTS.get(str(m.get("severity", "info")).lower(), 0) for m in rules), default=0)
        if rule_points:
            points += rule_points
            basis.append(f"YARA rule(s) matched (+{rule_points})")

        structural = _structural(key, sections, imports)
        if structural:
            points += 1
            basis.append("Structural indicator(s) found (+1)")

        confidence = _level(points)
        if confidence == "None":
            basis.append("No evidence found for this category")

        mitre = []
        if CONFIDENCE_RANK[confidence] >= CONFIDENCE_RANK["Medium"]:
            mitre = [
                {"id": t["id"], "name": t["name"], "why": t["why"]}
                for t in TECHNIQUES
                if t["category"] == key and t["when"](ctx)
            ]

        results.append({
            "key": key,
            "title": info["title"],
            "confidence": confidence,
            "points": points,
            "apis": [{"api": a, "dll": d} for a, d in sorted(apis.items())][:12],
            "strings": [s[:120] for s in strs[:8]],
            "strings_total": len(strs),
            "yara_rules": [{"rule": m["rule"], "severity": m.get("severity", "info")} for m in rules],
            "structural": structural,
            "combinations": [c["name"] for c in combo_hits],
            "mitre": mitre,
            "explanation": _explain(info, confidence, apis, strs, rules, structural, combo_hits),
            "limitations": info["limitations"],
            "basis": basis,
        })

    results.sort(key=lambda r: -CONFIDENCE_RANK[r["confidence"]])  # stable: strongest first
    active = [r for r in results if r["confidence"] != "None"]
    if not active:
        summary = "No capability category had supporting evidence."
    else:
        summary = (
            f"{len(active)} of {len(results)} categories have some supporting evidence. The strongest is "
            f'"{results[0]["title"]}" at {results[0]["confidence"]} confidence.'
        )
    return {"categories": results, "summary": summary, "note": NOTE}