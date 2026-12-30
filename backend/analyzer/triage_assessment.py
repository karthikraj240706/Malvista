"""Turns a triage result into plain-language findings: what was found, what was checked and found clear, and
notable facts. Every line is built from the saved analysis results, so nothing is invented."""

RESULT, CONCERN, CLEAR, INFO = "result", "concern", "clear", "info"
SCORED_STRING_CATEGORIES = ("PowerShell", "CMD / script host", "Persistence-related")
COMPRESSED_TYPES = {"pdf", "zip", "gzip", "rar", "7z", "png", "jpeg", "gif"}
HIGH_ENTROPY = 7.0


def _count(number, word, plural=None):
    return f"{number:,} {word if number == 1 else (plural or word + 's')}"


def _item(status, area, title, lines, points=0, why=""):
    return {
        "status": status,
        "area": area,
        "title": title,
        "evidence": [str(line) for line in lines],
        "points": int(points),
        "explanation": why,
    }


def _names(counts, *names):
    return ", ".join(f"/{name}: {counts.get(name, 0)}" for name in names)


def _risk_item(result):
    risk = result.get("risk", {})
    score = risk.get("score", 0)
    band = risk.get("category", "Low")
    active = [f for f in risk.get("factors", []) if f.get("points", 0) > 0]
    lines = [f"{f.get('label')}: {f.get('points')} of up to {f.get('max')} points" for f in active]
    if not lines:
        lines = ["No indicator group added any points."]
    return _item(RESULT, "Risk assessment", f"Risk score {score} out of 100 ({band})", lines, 0, risk.get("summary", ""))


def _file_type_item(result):
    detected = result.get("detected", {})
    extension = detected.get("extension", "(none)")
    lines = [f"Detected from the file's content: {detected.get('label', 'unknown')}."]
    if detected.get("extension_matches") is True:
        lines.append(f"The {extension} extension matches the content.")
        title = "File type matches its name"
    else:
        lines.append(
            "The file has no extension." if extension == "(none)"
            else "The extension was not compared with the content for this type."
        )
        title = "File type identified from its contents"
    return _item(
        CLEAR, "File type", title, lines,
        why="MALVISTA identifies a file by its contents, not its name, so a renamed file cannot hide its real type.",
    )


def _strings_items(result, groups):
    strings = result.get("strings", {})
    counts = {name: n for name, n in strings.get("category_counts", {}).items() if n}
    clear, info = [], []
    if "Strings" not in groups:
        clear.append(_item(
            CLEAR, "Strings", "No command or script text in the strings",
            [
                f"{strings.get('unique', 0):,} unique strings were found.",
                "None matched PowerShell, command or script-host, or persistence patterns.",
            ],
            why="Readable text that looks like commands can mean a file launches other tools.",
        ))
    other = [(name, n) for name, n in counts.items() if name not in SCORED_STRING_CATEGORIES]
    if other:
        info.append(_item(
            INFO, "Strings", "Other flagged strings (no points)", [f"{name}: {n}" for name, n in other],
            why="These categories are shown for review only, because normal files contain them.",
        ))
    return clear, info


def _entropy_item(result):
    entropy = result.get("file_entropy")
    if entropy is None:
        return None
    file_type = result.get("detected", {}).get("type")
    lines = ["Entropy measures how random a file's bytes are, from 0 (very regular) to 8 (looks random)."]
    if entropy >= HIGH_ENTROPY and file_type in COMPRESSED_TYPES:
        lines.append(
            "This is expected: PDFs, archives and images store their contents compressed, and compressed data looks random."
        )
    elif entropy >= HIGH_ENTROPY:
        lines.append(
            "This is very high. It can mean compression, encryption or packing, so it is worth knowing about, "
            "but it is not proof of anything."
        )
    else:
        lines.append("This is in the range of ordinary uncompressed content.")
    lines.append("Entropy is reported for context and adds no points in this score.")
    return _item(INFO, "Entropy", f"Whole-file entropy {entropy:.2f} out of 8", lines)


def _pdf_items(facts, groups):
    counts = facts.get("counts", {})
    functions = facts.get("script_functions", {})
    clear, info = [], []
    if "Active content" not in groups:
        shown = ", ".join(f"{name} x {count}" for name, count in functions.items()) or "none"
        clear.append(_item(
            CLEAR, "Active content", "No JavaScript, automatic actions or launch actions",
            [
                _names(counts, "JavaScript", "JS"),
                _names(counts, "OpenAction", "AA", "Launch"),
                f"Script functions often used to hide or run code: {shown}",
            ],
            why="JavaScript, actions that start by themselves and launch actions are the main ways a PDF runs code.",
        ))
    if "Embedded content" not in groups:
        clear.append(_item(
            CLEAR, "Embedded content", "No embedded files, rich media or form-submission actions",
            [
                _names(counts, "EmbeddedFile", "EmbeddedFiles"),
                _names(counts, "RichMedia", "XFA"),
                _names(counts, "SubmitForm", "ImportData"),
            ],
            why="A PDF can carry other files or rich content inside it, and attackers use that to deliver programs.",
        ))
    if "Obfuscation" not in groups:
        clear.append(_item(
            CLEAR, "Obfuscation", "No hidden or obfuscated keyword names",
            [
                "No keyword names are written with #xx hex escapes (like /J#61vaScript).",
                f"{facts.get('streams_decompressed', 0):,} of {facts.get('streams_found', 0):,} streams were "
                "decompressed and scanned for keywords, so content inside compressed streams was checked too.",
            ],
            why="Writing keywords with hex escapes hides them from simple scanners.",
        ))
    if "Structure" not in groups:
        clear.append(_item(
            CLEAR, "Structure", "Normal PDF structure",
            [
                f"PDF version {facts.get('version', 'unknown')}; {_count(facts.get('objects', 0), 'object')}; "
                f"{_count(facts.get('eof_markers', 0), 'end-of-file marker')}.",
                "The file ends with an end-of-file marker.",
            ],
            why="A real PDF is made of numbered objects and ends with a marker. Damaged or hand-made files often do not.",
        ))
    features = []
    if counts.get("ObjStm"):
        features.append(
            f"{_count(counts['ObjStm'], 'object stream')} (/ObjStm): modern PDF writers pack objects into "
            "compressed streams. This is normal, and MALVISTA scans inside them."
        )
    if counts.get("URI"):
        features.append(f"{_count(counts['URI'], 'link')} (/URI): links are normal in documents.")
    if counts.get("AcroForm"):
        features.append("The document contains form fields (/AcroForm).")
    if counts.get("Encrypt"):
        features.append("The document is encrypted (/Encrypt), so parts of it could not be inspected.")
    if features:
        info.append(_item(INFO, "Document features", "Document features", features))
    return clear, info


def _html_items(facts, groups):
    clear, info = [], []
    if "Scripting" not in groups:
        clear.append(_item(
            CLEAR, "Scripting", "No Windows scripting objects or dynamic code functions",
            [
                f"{_count(facts.get('script_tags', 0), 'script tag')} with "
                f"{facts.get('inline_script_chars', 0):,} characters of inline script.",
                f"External scripts: {len(facts.get('external_scripts', []))}.",
                "No eval, unescape, atob or similar functions, and no ActiveX or WScript objects, were found.",
            ],
            why="Scripts that decode or run text as code, or that use Windows scripting objects, are how pages hide what they do.",
        ))
    if "Hidden content" not in groups:
        clear.append(_item(
            CLEAR, "Hidden content", "No hidden iframes",
            [f"{_count(facts.get('iframes', 0), 'iframe')}, {facts.get('hidden_iframes', 0)} hidden."],
            why="An invisible frame can load another page without the visitor noticing.",
        ))
    if "Forms and redirects" not in groups:
        clear.append(_item(
            CLEAR, "Forms and redirects", "No suspicious forms or redirects",
            [
                "Password field: " + ("yes" if facts.get("password_fields") else "no") + ".",
                f"Forms posting to a full web address: {len(facts.get('form_actions', []))}.",
                f"Automatic redirects: {len(facts.get('redirects', []))}.",
            ],
            why="Phishing pages collect passwords and send them elsewhere, or push visitors to another site.",
        ))
    if "Obfuscation" not in groups:
        clear.append(_item(
            CLEAR, "Obfuscation", "No script obfuscation patterns",
            ["No hex-escaped script content, large encoded data blobs or very long script lines were found."],
            why="Heavy encoding makes script code hard to read, which is a common way to hide it.",
        ))
    if "Downloads" not in groups:
        clear.append(_item(
            CLEAR, "Downloads", "No embedded programs, smuggling pattern or program links",
            ["No embedded executable data, in-browser file building or links to downloadable programs were found."],
            why="Pages can carry a program inside their own code or link straight to one.",
        ))
    urls = facts.get("urls", [])
    if urls:
        info.append(_item(
            INFO, "Web addresses", "Web addresses in the page",
            [f"{_count(len(urls), 'web address')} found in the page."] + urls[:5],
        ))
    return clear, info


def _zip_items(facts, groups):
    clear, info = [], []
    total = facts.get("total_uncompressed", 0)
    if "Archive contents" not in groups:
        clear.append(_item(
            CLEAR, "Archive contents", "No dangerous contents",
            [
                f"{_count(facts.get('entry_count', 0), 'entry', 'entries')} were listed. None is an executable or "
                "script, uses a double extension or is an Office macro project.",
            ],
            why="Programs, scripts and macros inside an archive are common ways to deliver malware.",
        ))
    if "Evasion" not in groups:
        clear.append(_item(
            CLEAR, "Evasion", "No password-protected or nested archives",
            ["No password-protected entries or nested archives were found."],
            why="Encrypted and nested entries hide their contents from scanners.",
        ))
    if "Unsafe paths and size" not in groups:
        clear.append(_item(
            CLEAR, "Unsafe paths and size", "No unsafe paths or compression-bomb patterns",
            [
                "No entry path leaves the extraction folder and no entry has an extreme compression ratio.",
                f"{total:,} bytes when fully extracted.",
            ],
            why="Unsafe paths can overwrite files outside the extraction folder, and decompression bombs can exhaust the disk.",
        ))
    info.append(_item(
        INFO, "Archive type", "Archive type",
        [
            f"Looks like: {facts.get('container_hint', 'a ZIP archive')}.",
            "Only the archive's index was read. Nothing was extracted or opened.",
        ],
    ))
    return clear, info


def build_assessment(result):
    """Findings for a triage result: the result, what triggered, what was checked and clear, and notable facts."""
    findings = result.get("findings", [])
    groups = {f.get("group") for f in findings}
    facts = result.get("facts") or {}
    deep = bool(result.get("deep_analysis"))
    file_type = result.get("detected", {}).get("type")

    items = [_risk_item(result)]
    for f in findings:
        items.append(_item(
            CONCERN, f.get("group", ""), f.get("label", ""), f.get("evidence", []), f.get("points", 0),
            f.get("explanation", ""),
        ))

    clear, info = [], []
    if "File type" not in groups:
        clear.append(_file_type_item(result))
    if deep and facts:
        builder = {"pdf": _pdf_items, "html": _html_items, "zip": _zip_items}.get(file_type)
        if builder:
            format_clear, format_info = builder(facts, groups)
            clear.extend(format_clear)
            info.extend(format_info)
    string_clear, string_info = _strings_items(result, groups)
    clear.extend(string_clear)

    entropy = _entropy_item(result)
    if entropy:
        info.append(entropy)
    info.extend(string_info)
    if result.get("notes"):
        info.append(_item(INFO, "Coverage", "Coverage notes", result["notes"]))
    return items + clear + info