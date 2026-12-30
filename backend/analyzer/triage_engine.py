"""Basic static triage for files that are not Windows executables.
Files are only read as data: nothing is opened, rendered, extracted or executed."""
import hashlib
from pathlib import Path

from backend.analyzer import archive_analyzer, filetype, html_analyzer, pdf_analyzer
from backend.analyzer.entropy_analyzer import shannon_entropy
from backend.analyzer.strings_analyzer import extract_strings
from backend.analyzer.triage_assessment import build_assessment
from backend.analyzer.triage_common import build_risk, finding

BASE_CAPS = {"File type": 25, "Strings": 14}
STRING_POINTS = {
    "PowerShell": ("PowerShell text", 8),
    "CMD / script host": ("Command or script host text", 6),
    "Persistence-related": ("Persistence-related text", 6),
}

GENERAL_CHECKS = [
    ("File type", "Windows executable disguised under another extension"),
    ("File type", "File extension does not match its content"),
    ("File type", "Double file extension"),
    ("Strings", "PowerShell text"),
    ("Strings", "Command or script host text"),
    ("Strings", "Persistence-related text"),
]
FORMAT_CHECKS = {
    "pdf": [
        ("Active content", "JavaScript inside the document"),
        ("Active content", "Action that runs when the document opens"),
        ("Active content", "Script set to run automatically"),
        ("Active content", "Action that can launch a program"),
        ("Active content", "Script functions often used to hide or run code"),
        ("Embedded content", "Embedded file attachments"),
        ("Embedded content", "Rich media or XFA form content"),
        ("Embedded content", "Form data submission or import actions"),
        ("Obfuscation", "Keyword names written with hex escapes"),
        ("Structure", "No end-of-file marker"),
        ("Structure", "No PDF objects found"),
    ],
    "html": [
        ("Scripting", "Windows scripting objects"),
        ("Scripting", "Dynamic code functions (eval, unescape, atob and similar)"),
        ("Hidden content", "Hidden iframe"),
        ("Forms and redirects", "Password form that posts to another site"),
        ("Forms and redirects", "Automatic redirect to another site"),
        ("Obfuscation", "Hex-escaped script content"),
        ("Obfuscation", "Large encoded data blob in a script"),
        ("Obfuscation", "Very long script line"),
        ("Downloads", "Embedded data decodes to a Windows executable"),
        ("Downloads", "Builds a file in the browser (HTML smuggling pattern)"),
        ("Downloads", "Links to downloadable programs or scripts"),
    ],
    "zip": [
        ("Archive contents", "Executable or script files inside the archive"),
        ("Archive contents", "Double file extension inside the archive"),
        ("Archive contents", "Office macro project inside the archive"),
        ("Evasion", "Password-protected entries"),
        ("Evasion", "Nested archives"),
        ("Unsafe paths and size", "Entry path leaves the extraction folder"),
        ("Unsafe paths and size", "Extremely compressible entry (decompression bomb pattern)"),
        ("Unsafe paths and size", "Very large total uncompressed size"),
        ("Unsafe paths and size", "Very many entries"),
    ],
}
COMPRESSED_TYPES = {"pdf", "zip", "gzip", "rar", "7z", "png", "jpeg", "gif"}

GENERAL_LIMITATIONS = [
    "This is a basic static triage. The file was never opened, rendered or executed.",
    "The score is a heuristic built from a small set of simple indicators. It is not a calibrated probability of "
    "infection, and a low score does not prove a file is safe.",
    "Only the checks listed here were performed. Content that is encrypted, compressed in unusual ways or split "
    "across files is not visible to them.",
    "Many legitimate files contain scripts, links, embedded files or macros, so findings are leads to investigate, "
    "not verdicts.",
]
FORMAT_LIMITATIONS = {
    "pdf": ["Keywords are matched in the raw bytes and in streams that decompress under strict size limits. "
            "Content hidden any other way is not seen."],
    "html": ["Static pattern matching cannot see code that is built or downloaded while the page runs."],
    "zip": ["Only the archive's index was read. File contents were never extracted or opened."],
}
ARCHIVE_NOTE = (
    "Detected as {label}. This version only lists the contents of ZIP archives, so the contents were not inspected."
)
NO_DEEP_NOTES = {
    "gzip": ARCHIVE_NOTE,
    "rar": ARCHIVE_NOTE,
    "7z": ARCHIVE_NOTE,
    "ole": "Legacy Office documents can contain macros. This version does not analyze them, so only the general "
           "checks were performed.",
    "elf": "This is a Linux executable. MALVISTA's executable analysis supports Windows PE files only.",
    "mz_invalid": "The file starts with an MZ header but is not a valid Windows PE file.",
    "pe": "This is a Windows executable. Use Analyze File for the full PE analysis.",
}
DEFAULT_NOTE = (
    "No format-specific checks exist for this file type, so only the general checks (file type, entropy, hashes "
    "and strings) were performed."
)


def _run(function, argument, notes):
    try:
        return function(argument)
    except Exception:  # a damaged or unusual file must never crash the triage
        notes.append("The format-specific checks could not be completed for this file.")
        return None


def _zip_outcome(data, notes):
    entries, total = archive_analyzer.read_zip_entries(data)
    if entries is None:
        notes.append(
            "The ZIP structure could not be read, so its contents were not inspected. "
            "The file may be damaged or unusual."
        )
        return None
    try:
        return archive_analyzer.analyze_entries(entries, total)
    except Exception:
        notes.append("The format-specific checks could not be completed for this file.")
        return None


def _checks(file_type, findings, deep):
    """Every check that was run, and whether it triggered. This shows what a clean result actually covered."""
    by_label = {f["label"]: f for f in findings}
    catalog = (FORMAT_CHECKS.get(file_type, []) if deep else []) + GENERAL_CHECKS
    return [
        {
            "group": group,
            "label": label,
            "triggered": label in by_label,
            "points": by_label[label]["points"] if label in by_label else 0,
        }
        for group, label in catalog
    ]


def _observations(file_type, facts, entropy, deep, findings):
    """Plain facts about the file. These add no points to the score."""
    notes = []
    if file_type in COMPRESSED_TYPES and entropy >= 7.0:
        notes.append(
            f"The whole-file entropy is {entropy:.2f} out of 8. That is expected for this kind of file, because its "
            "contents are compressed. Entropy is not used in this score."
        )
    if deep and file_type == "pdf":
        counts = facts.get("counts", {})
        notes.append(
            f"PDF version {facts.get('version', 'unknown')} with {facts.get('objects', 0):,} objects and "
            f"{facts.get('streams_found', 0):,} streams. {facts.get('streams_decompressed', 0):,} streams were "
            "decompressed and scanned for keywords."
        )
        if counts.get("ObjStm"):
            notes.append(
                f"{counts['ObjStm']} object stream(s) (/ObjStm) were found. Modern PDF writers pack objects into "
                "compressed streams to save space, which is normal. MALVISTA scans inside them."
            )
        if counts.get("URI"):
            notes.append(f"The document contains {counts['URI']} link(s) (/URI). Links are normal in documents.")
        if counts.get("AcroForm"):
            notes.append("The document contains form fields (/AcroForm).")
        if counts.get("Encrypt"):
            notes.append("The document is encrypted (/Encrypt), so parts of it could not be inspected.")
    if deep and file_type == "html":
        notes.append(
            f"The page has {facts.get('script_tags', 0)} script tag(s), {facts.get('iframes', 0)} iframe(s) and "
            f"{len(facts.get('urls', []))} web address(es)."
        )
    if deep and file_type == "zip":
        notes.append(
            f"The archive looks like: {facts.get('container_hint', 'a ZIP archive')}. It holds "
            f"{facts.get('entry_count', 0):,} entr(y/ies) that would expand to "
            f"{facts.get('total_uncompressed', 0):,} bytes. Only the index was read, and nothing was extracted."
        )
    if deep and not findings:
        notes.append(
            "None of the checks triggered. That is consistent with an ordinary file of this type, but it does not "
            "prove the file is safe."
        )
    return notes


def triage_bytes(data, file_name):
    file_type = filetype.detect_type(data)
    label, family = filetype.describe(file_type)
    extension = Path(file_name).suffix.lower()
    matches = filetype.extension_matches(file_type, file_name)
    entropy = round(shannon_entropy(data), 4)

    caps = dict(BASE_CAPS)
    findings, notes, facts = [], [], {}
    deep = False

    if file_type == "pe" and matches is False:
        findings.append(finding(
            "File type", "Windows executable disguised under another extension", 25,
            [f"Detected from content: {label}", f"File extension: {extension}"],
            "A Windows program renamed to look like another kind of file is a common way to trick people into running it.",
        ))
    elif matches is False:
        findings.append(finding(
            "File type", "File extension does not match its content", 5,
            [f"Detected from content: {label}", f"File extension: {extension}"],
            "The name suggests one kind of file but the contents are another.",
        ))
    if filetype.DOUBLE_EXT_RE.search(file_name):
        findings.append(finding(
            "File type", "Double file extension", 10, [file_name],
            "A document-looking name followed by a program extension hides the real type of the file.",
        ))

    outcome = None
    if file_type == "pdf":
        caps.update(pdf_analyzer.GROUP_CAPS)
        outcome = _run(pdf_analyzer.analyze_pdf, data, notes)
    elif file_type == "html":
        caps.update(html_analyzer.GROUP_CAPS)
        outcome = _run(html_analyzer.analyze_html, data.decode("utf-8", "replace"), notes)
    elif file_type == "zip":
        caps.update(archive_analyzer.GROUP_CAPS)
        outcome = _zip_outcome(data, notes)
    else:
        notes.append(NO_DEEP_NOTES.get(file_type, DEFAULT_NOTE).format(label=label))

    if outcome:
        deep = True
        facts = outcome["facts"]
        findings.extend(outcome["findings"])

    strings = extract_strings(data)
    strings["items"] = strings["items"][:300]
    for category, (text_label, points) in STRING_POINTS.items():
        count = strings["category_counts"].get(category, 0)
        if count:
            findings.append(finding(
                "Strings", text_label, points, [f"{count} string(s) matched"],
                "Text that looks like commands or script-host calls can mean the file launches other tools.",
            ))

    result = {
        "kind": "triage",
        "file_name": file_name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "file_entropy": entropy,
        "detected": {
            "type": file_type,
            "label": label,
            "family": family,
            "extension": extension or "(none)",
            "extension_matches": matches,
        },
        "deep_analysis": deep,
        "facts": facts,
        "findings": findings,
        "checks": _checks(file_type, findings, deep),
        "observations": _observations(file_type, facts, entropy, deep, findings),
        "risk": build_risk(findings, caps),
        "strings": strings,
        "notes": notes,
        "limitations": GENERAL_LIMITATIONS + FORMAT_LIMITATIONS.get(file_type, []),
    }
    result["assessment"] = build_assessment(result)
    return result


def run_triage(path, info):
    """Triage a saved upload. The file is read as plain bytes and never executed."""
    return triage_bytes(Path(path).read_bytes(), info["file_name"])