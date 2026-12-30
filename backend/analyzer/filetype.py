"""Identify a file by its CONTENT, not its name. Files are only read as data, never executed."""
import re
from pathlib import Path

LABELS = {
    "pe": ("Windows executable (PE)", "executable"),
    "mz_invalid": ("File with an MZ header but no valid PE structure", "executable"),
    "pdf": ("PDF document", "document"),
    "html": ("HTML page", "web"),
    "zip": ("ZIP archive (or ZIP-based document)", "archive"),
    "gzip": ("GZIP compressed data", "archive"),
    "rar": ("RAR archive", "archive"),
    "7z": ("7-Zip archive", "archive"),
    "ole": ("Legacy Office / OLE document", "document"),
    "elf": ("Linux executable (ELF)", "executable"),
    "rtf": ("Rich Text document", "document"),
    "png": ("PNG image", "image"),
    "jpeg": ("JPEG image", "image"),
    "gif": ("GIF image", "image"),
    "text": ("Plain text", "text"),
    "unknown": ("Unrecognized binary data", "unknown"),
}

EXPECTED_EXTENSIONS = {
    "pe": {".exe", ".dll", ".sys", ".scr", ".bin", ".ocx", ".cpl", ".efi", ".drv"},
    "pdf": {".pdf"},
    "zip": {
        ".zip", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp",
        ".jar", ".apk", ".war", ".epub", ".xpi", ".nupkg", ".vsix",
    },
    "gzip": {".gz", ".tgz", ".svgz"},
    "rar": {".rar"},
    "7z": {".7z"},
    "ole": {".doc", ".dot", ".xls", ".xlt", ".ppt", ".pps", ".msi", ".msg", ".mdb"},
    "elf": {".elf", ".so", ".o", ".out", ".bin"},
    "rtf": {".rtf", ".doc"},
    "png": {".png"},
    "jpeg": {".jpg", ".jpeg", ".jpe", ".jfif"},
    "gif": {".gif"},
    "html": {".html", ".htm", ".xhtml", ".shtml", ".hta"},
}

# A document-looking name followed by a program extension, such as invoice.pdf.exe
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rtf)\.(exe|scr|bat|cmd|com|js|jse|vbs|vbe|lnk|hta|ps1|pif)$",
    re.I,
)
HTML_TAGS = re.compile(r"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<iframe[\s>]")


def _is_pe(data):
    if len(data) < 68 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    return 64 <= offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00"


def _looks_like_html(head):
    text = head[:2048].decode("latin-1").lower().lstrip("\xef\xbb\xbf \t\r\n")
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / len(text) >= 0.9 and HTML_TAGS.search(text) is not None


def _mostly_text(head):
    if not head:
        return False
    plain = sum(1 for b in head if b in (9, 10, 13) or 32 <= b <= 126)
    return plain / len(head) >= 0.95


def detect_type(data):
    head = data[:4096]
    if head[:2] == b"MZ":
        return "pe" if _is_pe(data) else "mz_invalid"
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:6] == b"Rar!\x1a\x07":
        return "rar"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:5] == b"{\\rtf":
        return "rtf"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if head[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if _looks_like_html(head):
        return "html"
    if _mostly_text(head):
        return "text"
    return "unknown"


def describe(file_type):
    return LABELS.get(file_type, LABELS["unknown"])


def extension_matches(file_type, file_name):
    """True or False when the file's extension can be judged against its content, otherwise None."""
    expected = EXPECTED_EXTENSIONS.get(file_type)
    extension = Path(file_name).suffix.lower()
    if expected is None or not extension:
        return None
    return extension in expected