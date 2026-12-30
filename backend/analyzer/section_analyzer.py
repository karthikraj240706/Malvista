"""Inspects every PE section: sizes, entropy, permissions and simple flags."""
import pefile

from backend.analyzer.entropy_analyzer import shannon_entropy

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

HIGH_ENTROPY = 7.0
MIN_BYTES_FOR_ENTROPY = 512  # entropy of tiny sections is not meaningful

COMMON_NAMES = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".pdata", ".xdata", ".idata",
    ".edata", ".bss", ".tls", ".crt", ".didat", ".gfids", ".00cfg", ".fptable",
    ".mrdata", ".retplne", ".voltbl", ".code", "init", "page",
}


def _clean_name(raw: bytes) -> str:
    text = raw.rstrip(b"\x00").decode("ascii", errors="replace")
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text or "(empty)"


def _permissions(characteristics: int) -> str:
    return (
        ("R" if characteristics & IMAGE_SCN_MEM_READ else "-")
        + ("W" if characteristics & IMAGE_SCN_MEM_WRITE else "-")
        + ("X" if characteristics & IMAGE_SCN_MEM_EXECUTE else "-")
    )


def analyze_sections(path):
    """Return a list of section dictionaries, or None if the file cannot be parsed."""
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception:
        return None

    try:
        results = []
        for section in pe.sections:
            data = section.get_data()
            entropy = shannon_entropy(data)
            characteristics = section.Characteristics
            name = _clean_name(section.Name)
            flags = []

            if characteristics & IMAGE_SCN_MEM_WRITE and characteristics & IMAGE_SCN_MEM_EXECUTE:
                flags.append({
                    "level": "warn",
                    "text": "Writable + executable",
                    "explanation": "Code that can be modified while it runs. Packers and self-modifying code do this, but a few legitimate programs do too.",
                })
            if len(data) >= MIN_BYTES_FOR_ENTROPY and entropy >= HIGH_ENTROPY:
                flags.append({
                    "level": "warn",
                    "text": "High entropy",
                    "explanation": "Data looks very random. This can mean packing or encryption, but compressed images and resources look the same. It is not proof of malware.",
                })
            if name.lower() not in COMMON_NAMES:
                flags.append({
                    "level": "info",
                    "text": "Uncommon name",
                    "explanation": "This name is not in our list of common section names. Informational only: many legitimate tools use custom names.",
                })

            results.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": entropy,
                "permissions": _permissions(characteristics),
                "flags": flags,
            })
        return results
    finally:
        pe.close()