"""Suspicion Timeline: a STATIC HYPOTHESIS built only from extracted evidence.
It is not an execution trace. The file was never run, and no event is created without evidence."""
from backend import config

LABEL = "Static hypothesis, not an execution trace. This file was never run."
NOTE = (
    "Events are listed in the order these capability types typically appear in an attack, to make the "
    "list easy to read. That order is a presentation choice, not evidence: because the file was never "
    "run, the real order of any behavior is unknown. Each event appears only because the evidence "
    "shown with it was extracted from the file."
)


def _clip(text: str, limit: int = 120) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _api_lines(apis):
    lines = []
    for a in apis:
        dll = a.get("dll", "")
        if dll and not dll.startswith("("):
            lines.append(f"Imported API: {a['api']} (from {dll})")
        else:
            lines.append(f"API: {a['api']}")
    return lines


def _event(key, title, description, evidence, support, confidence, explanation, limitation, mitre=None):
    return {
        "key": key,
        "title": title,
        "description": description,
        "evidence": evidence,
        "support": support,
        "confidence": confidence,
        "explanation": explanation,
        "limitation": limitation,
        "mitre": mitre or [],
    }


def _entry_event(pe):
    kind = pe.get("file_kind", "PE file")
    entry = pe.get("entry_point_rva", "unknown")
    return _event(
        "entry",
        "Program entry point",
        f"The file is a {kind} with its entry point at {entry}.",
        [
            f"Entry point RVA: {entry}",
            f"Subsystem: {pe.get('subsystem', 'unknown')}",
            f"Architecture: {pe.get('architecture', 'unknown')}",
        ],
        [entry],
        "Informational",
        "Every Windows program has an entry point where Windows begins running it. This describes the "
        "file's structure only and says nothing about intent.",
        "A valid entry point is expected in every executable.",
    )


def _unpack_event(sections, imports, matches):
    evidence = []
    kinds = 0

    hints = []
    for s in sections:
        for f in s.get("flags", []):
            if f.get("text") in ("High entropy", "Writable + executable"):
                hints.append(f"Section {s['name']}: {f['text'].lower()}")
    if hints:
        kinds += 1
        evidence += hints

    rules = [m for m in matches if m.get("category") == "Packing"]
    if rules:
        kinds += 1
        evidence += [f"YARA rule matched: {m['rule']} ({m.get('severity', 'info')})" for m in rules]

    api_count = imports.get("api_count", 0)
    if api_count < config.RISK_WEIGHTS["packing_few_imports_below"]:
        kinds += 1
        evidence.append(f"Only {api_count} imported function(s); packed files often import very few")

    if kinds == 0:
        return None
    confidence = {1: "Low", 2: "Medium"}.get(kinds, "High")
    return _event(
        "unpack",
        "Possible unpacking or code-hiding stage",
        "Structural signs in the file are consistent with code that is compressed or hidden and unpacked when the program starts.",
        evidence,
        evidence[:3],
        confidence,
        f"{kinds} independent kind(s) of structural evidence point to packing or hidden code. "
        "Packers compress or encrypt a program and unpack it at startup.",
        "Compressed resources, installers and legitimate software protection produce the same signs.",
    )


def _category_event(cats, cat_key, key, title, description):
    cat = cats.get(cat_key)
    if not cat or cat["confidence"] == "None":
        return None
    evidence = _api_lines(cat["apis"])
    evidence += [f"API combination matched: {name}" for name in cat["combinations"]]
    evidence += [f"String found: {_clip(s)}" for s in cat["strings"]]
    evidence += [f"YARA rule matched: {r['rule']} ({r['severity']})" for r in cat["yara_rules"]]
    if not evidence:
        return None  # no evidence, no event
    support = [a["api"] for a in cat["apis"][:4]] + [_clip(s, 60) for s in cat["strings"][:2]]
    return _event(
        key, title, description, evidence, support or evidence[:2],
        cat["confidence"], cat["explanation"], cat["limitations"],
        [f"{m['id']} {m['name']}" for m in cat["mitre"]],
    )


def _script_event(strings, matches):
    wanted = {"PowerShell", "CMD / script host"}
    found = [i["value"] for i in strings.get("items", []) if wanted & set(i.get("categories", []))]
    rules = [m for m in matches if m.get("category") == "Execution"]
    if not found and not rules:
        return None
    evidence = [f"String found: {_clip(s)}" for s in found[:5]]
    if len(found) > 5:
        evidence.append(f"...and {len(found) - 5} more matching string(s)")
    evidence += [f"YARA rule matched: {m['rule']} ({m.get('severity', 'info')})" for m in rules]
    confidence = "Medium" if (found and rules) else "Low"
    return _event(
        "script",
        "Possible command or script execution",
        "The file contains text that resembles command-line or script-host instructions.",
        evidence,
        [_clip(s, 60) for s in found[:3]] or [rules[0]["rule"]],
        confidence,
        "Strings and rules that look like shell or script commands can mean the file launches other tools. "
        "Confidence is higher only when strings and a YARA rule agree.",
        "Administration tools and installers legitimately contain command lines.",
    )


def _evasion_event(cats):
    cat = cats.get("Defense Evasion")
    apis = cat["apis"] if cat else []
    if not apis:
        return None
    evidence = _api_lines(apis)
    return _event(
        "evasion_apis",
        "Possible privilege or thread-hiding changes",
        "The file references APIs that can change the privileges of the process or make a thread harder to observe.",
        evidence,
        [a["api"] for a in apis[:4]],
        "Low",
        "Only imported APIs support this event, so the evidence is weak by itself.",
        cat["limitations"],
    )


def generate_timeline(pe, sections, imports, strings, yara, intent):
    cats = {c["key"]: c for c in intent.get("categories", [])}
    matches = yara.get("matches", [])

    ordered = [
        _entry_event(pe),
        _unpack_event(sections, imports, matches),
        _category_event(
            cats, "Anti-Analysis", "anti_analysis",
            "Possible environment or debugger inspection",
            "The file references APIs that can check whether it is running under a debugger or analysis tool.",
        ),
        _script_event(strings, matches),
        _evasion_event(cats),
        _category_event(
            cats, "Process Injection", "injection",
            "Possible memory manipulation of other processes",
            "The file references APIs used to place code into, or run code inside, other processes.",
        ),
        _category_event(
            cats, "Credential Access", "credentials",
            "Possible access to credentials or keystrokes",
            "The file references APIs or text associated with reading secrets or capturing keystrokes.",
        ),
        _category_event(
            cats, "Persistence", "persistence",
            "Possible persistence-related changes",
            "The file references registry or service functions that can make a program start again later.",
        ),
        _category_event(
            cats, "Network Communication", "network",
            "Possible network communication",
            "The file references network functions or contains web addresses.",
        ),
        _category_event(
            cats, "File Manipulation", "files",
            "Possible file changes or deletion",
            "The file references APIs that can delete or modify files.",
        ),
        _category_event(
            cats, "Cryptographic / Ransomware", "crypto",
            "Possible data encryption",
            "The file references cryptographic APIs, which can encrypt data.",
        ),
    ]
    events = [e for e in ordered if e]
    for number, event in enumerate(events, start=1):
        event["step"] = number

    notable = [e for e in events if e["key"] != "entry"]
    if notable:
        summary = (
            f"{len(notable)} possible capability event(s) were inferred from static evidence. "
            "Each one is listed with the evidence that supports it."
        )
    else:
        summary = (
            "No capability events were supported by the extracted evidence, so the timeline contains "
            "only the structural entry point."
        )
    return {"label": LABEL, "note": NOTE, "summary": summary, "events": events}