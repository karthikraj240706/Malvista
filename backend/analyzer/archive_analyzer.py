"""Safe look at a ZIP archive's INDEX. Entries are never extracted, opened or decompressed."""
import io
import posixpath
import re
import zipfile

from backend.analyzer.filetype import DOUBLE_EXT_RE
from backend.analyzer.triage_common import finding

GROUP_CAPS = {"Archive contents": 30, "Evasion": 15, "Unsafe paths and size": 25}

EXEC_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".msi", ".jar", ".com", ".cpl", ".reg", ".pif",
}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".tgz", ".iso", ".img", ".cab"}
MAX_ENTRIES = 20000
MAX_LISTED = 200
BOMB_RATIO = 100
BOMB_MIN_SIZE = 10 * 1024 * 1024
HUGE_TOTAL = 1024 ** 3


def _clean(text, limit=150):
    text = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def read_zip_entries(data):
    """Return (entries, total_count) from the archive's index, or (None, 0) if it cannot be read."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            entries = [
                {
                    "name": info.filename,
                    "file_size": info.file_size,
                    "compress_size": info.compress_size,
                    "encrypted": bool(info.flag_bits & 0x1),
                    "is_dir": info.is_dir(),
                }
                for info in infos[:MAX_ENTRIES]
            ]
            return entries, len(infos)
    except Exception:  # damaged or unusual archives must never crash the triage
        return None, 0


def _classify(entry):
    name = str(entry.get("name", "")).replace("\\", "/")
    base = name.rstrip("/").split("/")[-1]
    extension = posixpath.splitext(base)[1].lower()
    flags = []
    if ".." in name.split("/") or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        flags.append("path traversal")
    if not entry.get("is_dir"):
        if extension in EXEC_EXTENSIONS:
            flags.append("executable or script")
        if DOUBLE_EXT_RE.search(base):
            flags.append("double extension")
        if extension in ARCHIVE_EXTENSIONS:
            flags.append("nested archive")
        if base.lower() == "vbaproject.bin":
            flags.append("macro project")
    if entry.get("encrypted"):
        flags.append("password-protected")
    size = int(entry.get("file_size", 0) or 0)
    packed = max(1, int(entry.get("compress_size", 0) or 0))
    ratio = size / packed
    if size >= BOMB_MIN_SIZE and ratio >= BOMB_RATIO:
        flags.append("extreme compression ratio")
    return flags, ratio


def _container_hint(names):
    if "[content_types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return "Word document (Office Open XML)"
        if any(n.startswith("xl/") for n in names):
            return "Excel workbook (Office Open XML)"
        if any(n.startswith("ppt/") for n in names):
            return "PowerPoint presentation (Office Open XML)"
        return "Office Open XML package"
    if "androidmanifest.xml" in names:
        return "Android package (APK)"
    if "meta-inf/manifest.mf" in names:
        return "Java archive (JAR)"
    return "Plain ZIP archive"


def analyze_entries(entries, total_count):
    names_lower = set()
    total_size = 0
    listed = []
    groups = {key: [] for key in (
        "executable or script", "double extension", "macro project", "password-protected",
        "nested archive", "path traversal", "extreme compression ratio",
    )}

    for entry in entries:
        name = str(entry.get("name", ""))
        flags, ratio = _classify(entry)
        names_lower.add(name.replace("\\", "/").lower())
        total_size += int(entry.get("file_size", 0) or 0)
        for flag in flags:
            groups[flag].append(_clean(name))
        if len(listed) < MAX_LISTED:
            listed.append({
                "name": _clean(name),
                "size": int(entry.get("file_size", 0) or 0),
                "packed": int(entry.get("compress_size", 0) or 0),
                "ratio": round(ratio, 1),
                "flags": flags,
            })

    facts = {
        "entry_count": total_count,
        "listed": listed,
        "listed_truncated": total_count > len(listed),
        "total_uncompressed": total_size,
        "container_hint": _container_hint(names_lower),
    }

    findings = []
    if groups["executable or script"]:
        findings.append(finding(
            "Archive contents", "Executable or script files inside the archive", 8, groups["executable or script"][:10],
            "Programs and scripts inside an archive are a common way to deliver malware. Many legitimate archives contain them too.",
        ))
    if groups["double extension"]:
        findings.append(finding(
            "Archive contents", "Double file extension inside the archive", 12, groups["double extension"][:10],
            "A name like invoice.pdf.exe hides the real program extension behind a document-looking name.",
        ))
    if groups["macro project"]:
        findings.append(finding(
            "Archive contents", "Office macro project inside the archive", 15, groups["macro project"][:5],
            "A vbaProject.bin file means the document contains macros, which can run code when it is opened.",
        ))
    if groups["password-protected"]:
        findings.append(finding(
            "Evasion", "Password-protected entries", 8, [f"{len(groups['password-protected'])} encrypted entries"],
            "Encrypted entries cannot be inspected, which is why attackers use them to get past scanners.",
        ))
    if groups["nested archive"]:
        findings.append(finding(
            "Evasion", "Nested archives", 4, groups["nested archive"][:10],
            "Archives inside archives hide their contents one level deeper.",
        ))
    if groups["path traversal"]:
        findings.append(finding(
            "Unsafe paths and size", "Entry path leaves the extraction folder", 15, groups["path traversal"][:10],
            "Paths that start with .. or / try to write files outside the folder an archive is extracted to.",
        ))
    if groups["extreme compression ratio"]:
        findings.append(finding(
            "Unsafe paths and size", "Extremely compressible entry (decompression bomb pattern)", 15,
            groups["extreme compression ratio"][:10],
            "A small entry that expands to a huge size can exhaust the disk or memory when extracted. Some real data compresses this well.",
        ))
    if total_size > HUGE_TOTAL:
        findings.append(finding(
            "Unsafe paths and size", "Very large total uncompressed size", 8,
            [f"{total_size:,} bytes when fully extracted"],
            "An archive that expands to more than 1 GiB is unusual.",
        ))
    if total_count > MAX_ENTRIES:
        findings.append(finding(
            "Unsafe paths and size", "Very many entries", 4,
            [f"{total_count:,} entries; only the first {MAX_ENTRIES:,} were checked"],
            "A huge number of entries can be used to slow down or overwhelm scanners.",
        ))
    return {"facts": facts, "findings": findings}