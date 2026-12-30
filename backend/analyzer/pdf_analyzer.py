"""Static scan of a PDF's raw bytes. Nothing is rendered or executed.
Compressed streams are decompressed only under strict size limits, and only to look for keywords."""
import re
import zlib
from collections import Counter

from backend.analyzer.triage_common import finding

MAX_STREAMS = 300
MAX_STREAM_OUTPUT = 1_000_000
MAX_TOTAL_OUTPUT = 8_000_000

GROUP_CAPS = {"Active content": 30, "Embedded content": 10, "Obfuscation": 15, "Structure": 5}

KNOWN_NAMES = {
    "JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles", "URI",
    "SubmitForm", "ImportData", "RichMedia", "XFA", "ObjStm", "Encrypt", "AcroForm",
}
RISKY_SCRIPT_FUNCTIONS = [
    b"eval(", b"unescape(", b"String.fromCharCode", b"app.launchURL", b"exportDataObject",
    b"util.printf", b"this.submitForm",
]

NAME_RE = re.compile(rb"/[A-Za-z][A-Za-z0-9#_.\-]{1,40}")
HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
STREAM_RE = re.compile(rb"(?<!end)stream\r?\n(.*?)endstream", re.S)


def _unescape(match):
    return bytes([int(match.group(1), 16)])


def _scan(blob, counts, obfuscated, functions):
    """Count the interesting PDF names (decoding #xx escapes) and risky script functions in a blob of bytes."""
    for match in NAME_RE.finditer(blob):
        token = match.group()
        decoded = HEX_ESCAPE_RE.sub(_unescape, token) if b"#" in token else token
        name = decoded[1:].decode("latin-1")
        if name in KNOWN_NAMES:
            counts[name] += 1
            if decoded != token:
                obfuscated.add(name)
    for function in RISKY_SCRIPT_FUNCTIONS:
        found = blob.count(function)
        if found:
            functions[function.decode("ascii")] += found


def analyze_pdf(data):
    counts, obfuscated, functions = Counter(), set(), Counter()
    _scan(data, counts, obfuscated, functions)

    streams = decompressed = total_output = 0
    for match in STREAM_RE.finditer(data):
        if streams >= MAX_STREAMS or total_output >= MAX_TOTAL_OUTPUT:
            break
        streams += 1
        raw = match.group(1)
        if raw[:1] != b"\x78":  # only zlib-compressed streams are looked into
            continue
        try:
            output = zlib.decompressobj().decompress(raw, MAX_STREAM_OUTPUT)
        except zlib.error:
            continue
        decompressed += 1
        total_output += len(output)
        _scan(output, counts, obfuscated, functions)

    version = re.search(rb"%PDF-(\d\.\d)", data[:1024])
    objects = len(re.findall(rb"\bobj\b", data))
    facts = {
        "version": version.group(1).decode("ascii") if version else "unknown",
        "objects": objects,
        "eof_markers": data.count(b"%%EOF"),
        "streams_found": streams,
        "streams_decompressed": decompressed,
        "decompressed_bytes": total_output,
        "counts": dict(counts),
        "script_functions": dict(functions),
        "obfuscated_names": sorted(obfuscated),
    }

    findings = []
    javascript = counts.get("JavaScript", 0) + counts.get("JS", 0)
    auto_run = counts.get("OpenAction", 0) + counts.get("AA", 0)
    if javascript:
        findings.append(finding(
            "Active content", "JavaScript inside the document", 15,
            [f"/JavaScript: {counts.get('JavaScript', 0)}", f"/JS: {counts.get('JS', 0)}"],
            "PDF readers can run JavaScript. Some legitimate forms use it, but it is also a common way to run malicious code.",
        ))
    if auto_run:
        findings.append(finding(
            "Active content", "Action that runs when the document opens", 8,
            [f"/OpenAction: {counts.get('OpenAction', 0)}", f"/AA: {counts.get('AA', 0)}"],
            "Actions that start by themselves mean the document does something without being asked.",
        ))
    if javascript and auto_run:
        findings.append(finding(
            "Active content", "Script set to run automatically", 10,
            ["JavaScript and an automatic action are both present"],
            "Script code that starts when the document opens is a stronger warning sign than either feature alone.",
        ))
    if counts.get("Launch"):
        findings.append(finding(
            "Active content", "Action that can launch a program", 15,
            [f"/Launch: {counts['Launch']}"],
            "A launch action can ask the computer to start another program.",
        ))
    if functions:
        findings.append(finding(
            "Active content", "Script functions often used to hide or run code", 8,
            [f"{name}: {count}" for name, count in functions.items()],
            "Functions like eval and unescape are used to decode or run hidden code, though ordinary scripts use them too.",
        ))
    if counts.get("EmbeddedFile") or counts.get("EmbeddedFiles"):
        findings.append(finding(
            "Embedded content", "Embedded file attachments", 8,
            [f"/EmbeddedFile: {counts.get('EmbeddedFile', 0) + counts.get('EmbeddedFiles', 0)}"],
            "A PDF can carry other files inside it. Attackers use this to deliver programs.",
        ))
    if counts.get("RichMedia") or counts.get("XFA"):
        findings.append(finding(
            "Embedded content", "Rich media or XFA form content", 4,
            [f"/RichMedia: {counts.get('RichMedia', 0)}", f"/XFA: {counts.get('XFA', 0)}"],
            "Rich media and XFA forms enlarge what a PDF reader has to process, and have been abused before.",
        ))
    if counts.get("SubmitForm") or counts.get("ImportData"):
        findings.append(finding(
            "Embedded content", "Form data submission or import actions", 3,
            [f"/SubmitForm: {counts.get('SubmitForm', 0)}", f"/ImportData: {counts.get('ImportData', 0)}"],
            "These actions send form data out or pull data in.",
        ))
    if obfuscated:
        findings.append(finding(
            "Obfuscation", "Keyword names written with hex escapes", 12,
            [f"/{name} was written with #xx escapes" for name in sorted(obfuscated)],
            "PDF readers accept names such as /J#61vaScript. Writing keywords this way hides them from simple scanners.",
        ))
    if b"%%EOF" not in data[-1024:]:
        findings.append(finding(
            "Structure", "No end-of-file marker", 3,
            ["The last 1024 bytes contain no %%EOF"],
            "A missing end marker means the file is truncated or was not produced by a normal PDF tool.",
        ))
    if objects == 0:
        findings.append(finding(
            "Structure", "No PDF objects found", 5,
            ["The file has a PDF header but no objects"],
            "A real PDF is made of numbered objects.",
        ))
    return {"facts": facts, "findings": findings}