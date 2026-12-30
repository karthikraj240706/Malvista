"""Deterministic investigator: answers analyst questions using ONLY the saved analysis.
Every sentence is built from fields in the analysis, so nothing can be invented, and each answer lists the
evidence it used. No external AI service is used."""
import re

from backend.analyzer.section_analyzer import HIGH_ENTROPY, MIN_BYTES_FOR_ENTROPY

SUGGESTED_QUESTIONS = [
    "Why was this file marked suspicious?",
    "Which APIs are responsible for the risk score?",
    "Does the file contain potential process injection indicators?",
    "What are the suspicious strings?",
    "Why does this section have high entropy?",
    "What additional investigation should be performed?",
    "Explain this analysis like I'm a beginner.",
    "Is this file malicious?",
]

NOTE = (
    "Built only from the saved analysis by MALVISTA's local explanation engine. No external AI service was "
    "used, so nothing outside the analysis can be added."
)

# These string categories add points in the risk engine. The others are shown for review but score nothing.
SCORED_STRING_CATEGORIES = {"PowerShell", "CMD / script host", "Persistence-related", "IP address", "Suspicious keyword"}

BAND_MEANING = {
    "Low": "few or no warning signs were found",
    "Guarded": "a few minor warning signs were found",
    "Moderate": "several warning signs were found that deserve a closer look",
    "High": "many warning signs were found that deserve careful investigation",
    "Critical": "a large number of strong warning signs were found",
}

SECTION_ROLES = {
    ".text": "program code",
    ".rdata": "read-only data such as constants and import tables",
    ".data": "writable program data",
    ".rsrc": "resources such as icons, dialogs, images and version information",
    ".reloc": "relocation information used when the file is loaded at a different address",
    ".pdata": "exception-handling tables for 64-bit code",
}

ROUTES = [
    ("beginner", re.compile(r"beginner|simple terms|plain english|eli5|like i'?m|like im|new to (this|malware)|explain this analysis")),
    ("entropy", re.compile(r"entropy|\bpack(ed|ing|er)?\b|random")),
    ("injection", re.compile(r"inject|hollow")),
    ("strings", re.compile(r"\bstrings?\b|\burls?\b|ip address|\bregistry\b|powershell|command line")),
    ("yara", re.compile(r"\byara\b")),
    ("apis", re.compile(r"\bapis?\b|\bimports?\b|\bimported\b")),
    ("next_steps", re.compile(r"additional|next steps?|what should i do|further|recommend|what now|investigate")),
    ("verdict", re.compile(r"malicious|malware|\bsafe\b|virus|infected|dangerous|harmful|\btrust")),
    ("why_score", re.compile(r"\bwhy\b|suspicious|\brisk\b|\bscore\b|\bflag|\bmarked")),
]


def _get(data, *path, default=None):
    for key in path:
        if not isinstance(data, dict) or key not in data:
            return default
        data = data[key]
    return data


def _clip(text, limit=110):
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _reply(intent, title, answer, evidence=None, limitations=None, sources=None):
    return {
        "intent": intent,
        "title": title,
        "answer": answer,
        "evidence": evidence or [],
        "limitations": [text for text in (limitations or []) if text],
        "sources": sources or [],
        "answered_by": "MALVISTA local explanation engine",
        "note": NOTE,
    }


def _active_factors(a):
    return [f for f in _get(a, "risk", "factors", default=[]) if f.get("points", 0) > 0]


def _intent_category(a, key):
    return next((c for c in _get(a, "intent", "categories", default=[]) if c.get("key") == key), None)


def classify_question(question):
    q = " ".join(str(question).lower().replace("’", "'").split())
    for intent, pattern in ROUTES:
        if pattern.search(q):
            return intent
    return "unknown"


def _why(a):
    score = _get(a, "risk", "score", default=0)
    band = _get(a, "risk", "category", default="Low")
    active = _active_factors(a)
    if score < 20:
        opening = (
            f"This file was not marked as suspicious. Its heuristic risk score is {score} out of 100, "
            f"which is in the {band} band."
        )
    else:
        opening = f"The file was rated {band} risk, with a heuristic score of {score} out of 100."
    answer = [opening]
    evidence = []
    if active:
        answer.append("The score is the sum of points from independent indicator groups. These groups added points:")
        for f in active:
            text = f"{f.get('label', 'Indicator group')}: {f.get('points', 0)} of up to {f.get('max', 0)} points"
            if f.get("evidence"):
                text += ". Evidence: " + "; ".join(f["evidence"])
            evidence.append(text)
    else:
        answer.append("No indicator group added any points.")
    factors = _get(a, "risk", "factors", default=[])
    if factors:
        cap = max(f.get("max", 0) for f in factors)
        answer.append(f"No single group can add more than {cap} points, so one finding on its own cannot decide the result.")
    return _reply(
        "why_score",
        "Why this risk score?",
        answer,
        evidence,
        [
            "The score is a heuristic built from static indicators. It is not a calibrated probability of infection.",
            "A low score does not prove a file is safe, and a high score does not prove it is malicious.",
        ],
        ["Risk assessment"],
    )


def _apis(a):
    score = _get(a, "risk", "score", default=0)
    band = _get(a, "risk", "category", default="Low")
    combos = _get(a, "imports", "combinations", default=[])
    caps = _get(a, "imports", "capabilities", default=[])
    if band in ("High", "Critical"):
        answer = [f"The risk score is {score} ({band}). These imported APIs contributed to it:"]
    else:
        answer = [
            f"The risk score is {score} out of 100 ({band}), so no APIs are driving a high score. "
            "This is what the imported APIs contributed:"
        ]
    evidence = []
    if combos:
        for c in combos:
            evidence.append(
                f"API combination '{c.get('name')}' ({c.get('confidence', 'Low')} confidence): "
                + ", ".join(c.get("apis_found", []))
            )
    else:
        answer.append("No suspicious API combination was found, so no API combination added points.")

    by_category = {}
    for c in caps:
        by_category.setdefault(c.get("category", "Other"), []).append(c.get("api", ""))
    if by_category:
        factor = next((f for f in _get(a, "risk", "factors", default=[]) if f.get("key") == "capabilities"), None)
        total = f" Together they added {factor['points']} points." if factor else ""
        answer.append(
            "Individual capability-hint APIs are weak evidence, so each category earns only one point." + total
        )
        for category, names in sorted(by_category.items()):
            evidence.append(f"{category}: " + ", ".join(sorted(set(names))))
    else:
        answer.append("No individual capability-hint APIs were found.")
    return _reply(
        "apis",
        "APIs behind the risk score",
        answer,
        evidence,
        [
            "An import shows what a file can ask Windows to do, not that it did it.",
            "Many ordinary programs import these APIs, which is why single APIs are only weak hints.",
        ],
        ["Risk assessment", "Imported DLLs and APIs"],
    )


def _injection(a):
    cat = _intent_category(a, "Process Injection")
    if not cat or cat.get("confidence") in (None, "None"):
        return _reply(
            "injection",
            "Process injection indicators",
            [
                "No process injection indicators were found. None of the injection-related APIs that MALVISTA "
                "checks for were imported, no injection API combination matched, and no related YARA rule matched."
            ],
            [],
            [
                "Static analysis cannot see APIs that a program loads while running or hides by packing, so this "
                "does not prove the file cannot inject code."
            ],
            ["Malware intent mapping"],
        )
    answer = [
        f"Yes, some process injection indicators were found, at {cat.get('confidence')} confidence. "
        f"{cat.get('explanation', '')}"
    ]
    evidence = []
    for name in cat.get("combinations", []):
        evidence.append(f"API combination matched: {name}")
    for api in cat.get("apis", []):
        evidence.append(f"Imported API: {api.get('api')}")
    for rule in cat.get("yara_rules", []):
        evidence.append(f"YARA rule matched: {rule.get('rule')} ({rule.get('severity')})")
    for technique in cat.get("mitre", []):
        evidence.append(f"MITRE ATT&CK reference: {technique.get('id')} {technique.get('name')}")
    if cat.get("basis"):
        answer.append("How confidence was reached: " + "; ".join(cat["basis"]) + ".")
    return _reply(
        "injection",
        "Process injection indicators",
        answer,
        evidence,
        [cat.get("limitations", ""), "These are capabilities inferred from static evidence, not observed behavior."],
        ["Malware intent mapping"],
    )


def _strings(a):
    counts = _get(a, "strings", "category_counts", default={})
    items = _get(a, "strings", "items", default=[])
    flagged = {name: n for name, n in counts.items() if n}
    if not flagged:
        return _reply(
            "strings",
            "Flagged strings",
            ["No strings were flagged in any category."],
            [],
            ["Absence of flagged strings does not prove a file is safe."],
            ["Strings"],
        )
    answer = [
        f"{len(flagged)} flag categories matched: " + ", ".join(f"{name} ({n})" for name, n in flagged.items()) + ".",
        "Flags are leads, not verdicts. Normal programs contain URLs, file paths and executable names.",
    ]
    evidence = []
    for name in flagged:
        examples = [i.get("value", "") for i in items if name in i.get("categories", [])][:5]
        scored = "adds points to the risk score" if name in SCORED_STRING_CATEGORIES else "shown for review, adds no points"
        shown = "  |  ".join(_clip(e) for e in examples) if examples else "(examples not stored)"
        evidence.append(f"{name} ({scored}): {shown}")
    return _reply(
        "strings",
        "Flagged strings",
        answer,
        evidence,
        [
            "A string is only text found inside the file. It does not show that the file used it.",
            "The list keeps up to 100 strings per flag type, but the counts are exact.",
        ],
        ["Strings"],
    )


def _find_section(a, q):
    tokens = set(re.findall(r"[a-z0-9_]+", q))
    for section in a.get("sections", []):
        name = str(section.get("name", "")).lower()
        if not name or name == "(empty)":
            continue
        if name.startswith("."):
            if name in q:
                return section
        elif name in tokens:
            return section
    return None


def _entropy(a, q):
    sections = a.get("sections", [])
    explain = (
        "Entropy measures how unpredictable the bytes in a section are, on a scale from 0 to 8. Compressed or "
        "encrypted data looks random and scores close to 8, while ordinary code usually scores roughly 5 to 6.5 "
        "and plain data less."
    )
    section = _find_section(a, q)
    answer, evidence = [], []
    if section:
        name = section["name"]
        entropy = section.get("entropy", 0.0)
        raw = section.get("raw_size", 0)
        perms = section.get("permissions", "")
        answer.append(
            f"Section {name} has an entropy of {entropy:.2f} out of 8 (raw size {raw:,} bytes, permissions {perms})."
        )
        if raw < MIN_BYTES_FOR_ENTROPY:
            answer.append(
                f"It is smaller than {MIN_BYTES_FOR_ENTROPY} bytes, which is too small for entropy to mean much, "
                "so it is never flagged."
            )
        elif entropy >= HIGH_ENTROPY:
            answer.append(
                f"That is at or above MALVISTA's high-entropy threshold of {HIGH_ENTROPY:.1f}, so the section was flagged."
            )
        else:
            answer.append(
                f"That is below MALVISTA's high-entropy threshold of {HIGH_ENTROPY:.1f}, so the section was not "
                "flagged as high entropy."
            )
        answer.append(explain)
        role = SECTION_ROLES.get(name.lower())
        if role:
            answer.append(f"Sections named {name} normally hold {role}.")
        if name.lower() == ".rsrc":
            answer.append(
                "Resources such as images and icons are often stored compressed, which raises entropy without "
                "anything being hidden."
            )
        if entropy >= HIGH_ENTROPY and raw >= MIN_BYTES_FOR_ENTROPY:
            answer.append(
                "Possible explanations are compressed resources, packed or encrypted code, or embedded compressed "
                "data. Static analysis alone cannot tell which."
            )
        evidence.append(
            f"Section {name}: entropy {entropy:.2f}, virtual size {section.get('virtual_size', 0):,}, "
            f"raw size {raw:,}, permissions {perms}"
        )
        for flag in section.get("flags", []):
            evidence.append(f"Flag: {flag.get('text')}. {flag.get('explanation', '')}")
    elif not sections:
        answer.append("This analysis has no section data to explain.")
    else:
        ranked = sorted(sections, key=lambda s: s.get("entropy", 0), reverse=True)
        high = [s for s in ranked if s.get("entropy", 0) >= HIGH_ENTROPY and s.get("raw_size", 0) >= MIN_BYTES_FOR_ENTROPY]
        if high:
            answer.append(
                f"{len(high)} section(s) are at or above MALVISTA's high-entropy threshold of {HIGH_ENTROPY:.1f}: "
                + ", ".join(f"{s['name']} ({s.get('entropy', 0):.2f})" for s in high)
                + "."
            )
        else:
            answer.append(f"No section reaches MALVISTA's high-entropy threshold of {HIGH_ENTROPY:.1f}.")
        answer.append(explain)
        answer.append("Name a section (for example .rsrc) in your question to see details for that section.")
        for s in ranked[:3]:
            evidence.append(f"Section {s['name']}: entropy {s.get('entropy', 0):.2f}, permissions {s.get('permissions', '')}")
    return _reply(
        "entropy",
        "Section entropy",
        answer,
        evidence,
        ["High entropy is a lead, not proof of malware. Compressed images and resources look the same."],
        ["Section analysis"],
    )


def _yara(a):
    y = a.get("yara", {})
    if not y.get("available", False):
        return _reply(
            "yara", "YARA matches", ["YARA scanning was unavailable for this analysis."], [], [], ["YARA matches"]
        )
    matches = y.get("matches", [])
    if not matches:
        return _reply(
            "yara",
            "YARA matches",
            [f"{y.get('rules_loaded', 0)} rules were checked and none matched."],
            [],
            [
                "That does not prove the file is safe.",
                "These are simple demonstration rules written for this project, not a complete detection set.",
            ],
            ["YARA matches"],
        )
    evidence = []
    for m in matches:
        line = f"{m.get('rule')} ({m.get('severity')}): {m.get('description', '')}"
        for e in m.get("evidence", [])[:2]:
            line += f" | {e.get('identifier')} at {e.get('offset')}"
        evidence.append(line)
    return _reply(
        "yara",
        "YARA matches",
        [f"{len(matches)} of {y.get('rules_loaded', 0)} rules matched."],
        evidence,
        ["A rule match is evidence to review, not a verdict."],
        ["YARA matches"],
    )


def _next_steps(a):
    steps = []
    sha = a.get("sha256")
    steps.append(
        "Check the SHA-256 hash" + (f" ({sha})" if sha else "")
        + " against a public file-reputation service. MALVISTA does not look hashes up, so this is a manual step."
    )
    steps.append("Check whether the file has a valid digital signature and who signed it. MALVISTA does not analyze signatures.")
    combos = _get(a, "imports", "combinations", default=[])
    if combos:
        steps.append(
            "Review the matched API combinations (" + ", ".join(c.get("name", "") for c in combos)
            + ") in a disassembler to see whether the APIs are really used together."
        )
    matches = [m for m in _get(a, "yara", "matches", default=[]) if str(m.get("severity", "info")).lower() != "info"]
    if matches:
        steps.append(
            "Read the evidence for each matched YARA rule (" + ", ".join(m.get("rule", "") for m in matches)
            + ") and decide whether the matched bytes are meaningful."
        )
    if [f for f in _active_factors(a) if f.get("key") in ("high_entropy", "wx_sections", "packing")]:
        steps.append(
            "Look for a packer. If the file is packed, its static features are incomplete, so unpack it in an "
            "isolated analysis environment before judging its contents."
        )
    counts = _get(a, "strings", "category_counts", default={})
    categories = [name for name, n in counts.items() if n and name in SCORED_STRING_CATEGORIES]
    if categories:
        steps.append("Review the flagged strings (" + ", ".join(categories) + ") in context to see how they are used.")
    steps.append(
        "If you have a known-good copy of this program, compare the two on the Compare Samples page. "
        "A large difference is worth explaining."
    )
    steps.append(
        "If deeper analysis is needed, use an isolated virtual machine with no network access. "
        "Do not run the file on your normal computer."
    )
    return _reply(
        "next_steps",
        "Suggested next steps",
        [
            "Based on what was and was not found, these are sensible next steps. MALVISTA is a static analyzer: it "
            "did not check file reputation or digital signatures, and it never saw the file running."
        ],
        steps,
        [],
        ["Risk assessment", "Malware intent mapping", "YARA matches", "Strings"],
    )


def _beginner(a):
    pe = a.get("pe", {})
    name = a.get("file_name", "this file")
    size = a.get("size_bytes", 0)
    score = _get(a, "risk", "score", default=0)
    band = _get(a, "risk", "category", default="Low")
    answer = [
        f"The file '{name}' is a {pe.get('file_kind', 'program')} for {pe.get('architecture', 'Windows')}, "
        f"{size:,} bytes in size. MALVISTA examined it the way you would study a book on a shelf: it read the "
        "file's contents and structure, but it never ran the file.",
        "It looked at four things: the functions the file asks Windows to provide (imports), the parts the file is "
        "built from (sections), readable text hidden inside it (strings), and pattern rules (YARA).",
        f"The result is a risk score of {score} out of 100, in the {band} band, which means "
        f"{BAND_MEANING.get(band, 'the score should be read together with the evidence')}.",
    ]
    active = _active_factors(a)
    if active:
        answer.append("The points came from: " + "; ".join(f"{f.get('label')} ({f.get('points')})" for f in active) + ".")
    else:
        answer.append("Nothing added points to the score.")
    found = [c for c in _get(a, "intent", "categories", default=[]) if c.get("confidence") not in (None, "None")]
    if found:
        listed = ", ".join(f"{c.get('title')} ({c.get('confidence')} confidence)" for c in found)
        if all(c.get("confidence") == "Low" for c in found):
            answer.append(f"Weak hints of these abilities were found: {listed}. Hints like these are common in ordinary software.")
        else:
            answer.append(f"Evidence of these abilities was found, at the confidence shown: {listed}.")
    answer.append(
        "What this does not tell you: whether the file is safe or harmful. MALVISTA cannot see what the file does "
        "when it runs, many safe programs trigger a few indicators, and a harmful file can look quiet."
    )
    return _reply(
        "beginner",
        "The analysis in plain language",
        answer,
        [],
        ["This is a static, educational analysis. It is not an antivirus verdict."],
        ["File overview", "Risk assessment", "Malware intent mapping"],
    )


def _verdict(a):
    score = _get(a, "risk", "score", default=0)
    band = _get(a, "risk", "category", default="Low")
    answer = [
        "MALVISTA cannot determine whether this file is malicious. It is an educational static analyzer: it never "
        "runs the file, and its risk score is a heuristic, not a probability of infection.",
        f"What it can say is that the file's heuristic risk score is {score} out of 100 ({band}), built from the "
        "indicators listed on the risk assessment.",
    ]
    evidence = []
    for f in _active_factors(a):
        evidence.append(f"{f.get('label')}: {f.get('points')} points")
    return _reply(
        "verdict",
        "Is the file malicious?",
        answer,
        evidence,
        [
            "A low score does not prove a file is safe, and a high score does not prove it is malicious.",
            "Use the findings as leads for further investigation, not as a verdict.",
        ],
        ["Risk assessment"],
    )


def _fallback():
    return _reply(
        "unknown",
        "I can only answer from this analysis",
        [
            "I could not match that question to something this analysis contains, and I do not guess. You can ask "
            "about the risk score, the APIs, process injection indicators, strings, section entropy, YARA matches "
            "or next steps."
        ],
        list(SUGGESTED_QUESTIONS),
        [],
        [],
    )


def answer_question(analysis, question):
    q = " ".join(str(question).lower().replace("’", "'").split())
    intent = classify_question(q)
    try:
        if intent == "entropy":
            return _entropy(analysis, q)
        handlers = {
            "beginner": _beginner,
            "injection": _injection,
            "strings": _strings,
            "yara": _yara,
            "apis": _apis,
            "next_steps": _next_steps,
            "verdict": _verdict,
            "why_score": _why,
        }
        if intent in handlers:
            return handlers[intent](analysis)
        return _fallback()
    except (KeyError, TypeError, ValueError):
        return _reply(
            "error",
            "That answer could not be built",
            ["The saved analysis is missing data needed to answer that question."],
        )