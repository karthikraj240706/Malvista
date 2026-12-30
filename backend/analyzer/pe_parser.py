"""Reads PE headers with pefile. The file is only parsed as data, never executed."""
from datetime import datetime, timezone

import pefile

MACHINE_NAMES = {
    0x14C: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0x1C0: "ARM (32-bit)",
    0xAA64: "ARM64",
}

SUBSYSTEM_NAMES = {
    1: "Native (drivers)",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    9: "Windows CE GUI",
    10: "EFI Application",
}

FORMAT_NAMES = {0x10B: "PE32", 0x20B: "PE32+ (64-bit)"}

IMAGE_FILE_DLL = 0x2000


def _compile_time(timestamp: int):
    """Return (UTC text, note). Compile timestamps can be faked or zeroed."""
    note = "Compile timestamps can be manipulated and should never be trusted on their own."
    if timestamp == 0:
        return "Not set (zero)", note
    try:
        when = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return when.strftime("%Y-%m-%d %H:%M:%S UTC"), note
    except (OverflowError, OSError, ValueError):
        return "Invalid timestamp", note


def parse_pe(path):
    """Return a dictionary of header facts, or None if the file cannot be parsed."""
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception:
        return None  # details are deliberately not exposed to the user

    try:
        file_header = pe.FILE_HEADER
        optional = pe.OPTIONAL_HEADER
        compile_text, compile_note = _compile_time(file_header.TimeDateStamp)

        return {
            "architecture": MACHINE_NAMES.get(file_header.Machine, f"Unknown (0x{file_header.Machine:X})"),
            "format": FORMAT_NAMES.get(optional.Magic, f"Unknown (0x{optional.Magic:X})"),
            "file_kind": "DLL (library)" if file_header.Characteristics & IMAGE_FILE_DLL else "EXE (program)",
            "subsystem": SUBSYSTEM_NAMES.get(optional.Subsystem, f"Other ({optional.Subsystem})"),
            "compile_time_utc": compile_text,
            "compile_time_note": compile_note,
            "entry_point_rva": f"0x{optional.AddressOfEntryPoint:X}",
            "image_base": f"0x{optional.ImageBase:X}",
            "size_of_image": optional.SizeOfImage,
            "number_of_sections": file_header.NumberOfSections,
        }
    finally:
        pe.close()