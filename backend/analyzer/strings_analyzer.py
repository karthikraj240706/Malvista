"""Extracts ASCII and UTF-16 strings and flags interesting ones.
Strings are treated as plain data: never executed, never rendered as HTML."""
import re

MAX_LENGTH = 200        # longer strings are cut for display
MAX_PER_CATEGORY = 100  # list size per category (counts are still exact)
MAX_GENERAL = 2000      # ordinary strings kept for searching
MAX_SCANNED = 500_000   # safety limit for very large or noisy files

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

PATTERNS = {
    "URL": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{3,150}", re.I),
    "Registry path": re.compile(
        r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\|CurrentVersion\\(?:Run|RunOnce|Policies|Winlogon)", re.I),
    "Persistence-related": re.compile(
        r"CurrentVersion\\Run|\\Startup\\|schtasks|\\Winlogon|Image File Execution Options", re.I),
    "PowerShell": re.compile(
        r"powershell|pwsh|-enc(?:odedcommand)?\b|invoke-expression|\biex\b|downloadstring"
        r"|frombase64string|-nop\b|-w(?:indowstyle)?\s+hidden", re.I),
    "CMD / script host": re.compile(
        r"cmd(?:\.exe)?\s+/[ck]\b|\bwscript|\bcscript|rundll32|regsvr32|mshta|certutil"
        r"|bitsadmin|\bnet\s+user|\bnetsh\b|\breg\s+add|\bwmic\b|vssadmin", re.I),
    "File path": re.compile(
        r"\b[A-Za-z]:\\[^\s\"'<>|*?]{3,}|%(?:APPDATA|TEMP|LOCALAPPDATA|USERPROFILE|PROGRAMDATA|WINDIR|SYSTEMROOT)%",
        re.I),
    "Executable name": re.compile(r"\b[\w\-]{1,60}\.(?:exe|dll|sys|scr|bat|cmd|ps1|vbs|jar|msi)\b", re.I),
    "Suspicious keyword": re.compile(
        r"keylog|password|passwd|credential|ransom|bitcoin|wallet|mimikatz|backdoor|payload|botnet|shellcode", re.I),
}

# Four numbers separated by dots, not part of a longer dotted number.
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")

CATEGORIES = ["URL", "IP address"] + [name for name in PATTERNS if name != "URL"]


def _has_ip(value: str) -> bool:
    for match in IP_RE.finditer(value):
        parts = match.group().split(".")
        if not all(int(p) <= 255 for p in parts) or parts[0] == "0":
            continue
        # Manifests write version="6.0.0.0": a version number, not an address.
        if re.search(r"version\W{0,3}$", value[: match.start()], re.I):
            continue
        return True
    return False


def classify(value: str) -> list:
    """Return the categories a string belongs to (may be empty)."""
    cats = [name for name, rx in PATTERNS.items() if rx.search(value)]
    if _has_ip(value):
        cats.append("IP address")
    return cats


def _iter_strings(data: bytes):
    for m in ASCII_RE.finditer(data):
        yield m.group()[:MAX_LENGTH].decode("ascii"), "ASCII"
    for m in UTF16_RE.finditer(data):
        yield m.group()[: MAX_LENGTH * 2].decode("utf-16-le", errors="replace"), "UTF-16"


def extract_strings(data: bytes) -> dict:
    seen = set()
    interesting = []
    general = []
    counts = {name: 0 for name in CATEGORIES}
    per_category_listed = {name: 0 for name in CATEGORIES}
    total = 0
    scan_truncated = False

    for value, encoding in _iter_strings(data):
        total += 1
        if total > MAX_SCANNED:
            scan_truncated = True
            break
        if value in seen:
            continue
        seen.add(value)

        cats = classify(value)
        if cats:
            for c in cats:
                counts[c] += 1
            if any(per_category_listed[c] < MAX_PER_CATEGORY for c in cats):
                for c in cats:
                    per_category_listed[c] += 1
                interesting.append({"value": value, "encoding": encoding, "categories": cats})
        elif len(general) < MAX_GENERAL:
            general.append({"value": value, "encoding": encoding, "categories": []})

    return {
        "total_found": min(total, MAX_SCANNED),
        "unique": len(seen),
        "category_counts": counts,
        "items": interesting + general,
        "scan_truncated": scan_truncated,
    }


def analyze_strings(path):
    """Read the file's bytes (never run it) and extract strings. Returns None on failure."""
    try:
        with open(path, "rb") as f:
            data = f.read()  # uploads are capped at 20 MB
        return extract_strings(data)
    except Exception:
        return None