"""Secure upload handling. Uploaded files are untrusted and are NEVER executed."""
import hashlib
import secrets
from pathlib import Path

from fastapi import HTTPException, UploadFile

from backend import config

CHUNK_SIZE = 64 * 1024


def _has_pe_signature(path: Path) -> bool:
    """True only if the file starts with 'MZ' and the PE header signature is where it should be."""
    with open(path, "rb") as f:
        head = f.read(64)
        if len(head) < 64 or head[:2] != b"MZ":
            return False
        pe_offset = int.from_bytes(head[0x3C:0x40], "little")
        if pe_offset < 64 or pe_offset > config.MAX_UPLOAD_BYTES:
            return False
        f.seek(pe_offset)
        return f.read(4) == b"PE\x00\x00"


async def _write_limited(upload: UploadFile, destination: Path):
    """Copy an upload to disk with a hard size limit. Returns (size, sha256, md5)."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    size = 0
    with open(destination, "wb") as out:
        while True:
            chunk = await upload.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            if size > config.MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large. Maximum is {config.MAX_UPLOAD_MB} MB.",
                )
            sha256.update(chunk)
            md5.update(chunk)
            out.write(chunk)
    if size == 0:
        raise HTTPException(status_code=400, detail="The file is empty.")
    return size, sha256.hexdigest(), md5.hexdigest()


def _safe_name(original: str) -> str:
    return "".join(c for c in original if c.isalnum() or c in "._- ")[:100]


async def save_upload(upload: UploadFile):
    """Windows executables only: validate and store an upload under a random name. Returns (path, info)."""
    original = Path(upload.filename or "").name
    extension = Path(original).suffix.lower()
    if extension not in config.ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(config.ALLOWED_EXTENSIONS))
        raise HTTPException(status_code=400, detail=f"Unsupported file type. Allowed: {allowed}")

    # The user's file name is never used on disk, only a random one.
    destination = config.UPLOAD_DIR / f"{secrets.token_hex(16)}.upload"
    try:
        size, sha256, md5 = await _write_limited(upload, destination)
        if not _has_pe_signature(destination):
            raise HTTPException(status_code=400, detail="Not a valid Windows PE file.")
    except Exception:
        destination.unlink(missing_ok=True)  # never leave a rejected file behind
        raise

    info = {"file_name": _safe_name(original), "size_bytes": size, "sha256": sha256, "md5": md5}
    return destination, info


async def save_upload_any(upload: UploadFile):
    """Any file type, for basic triage. Same size limit and random on-disk name. Returns (path, info)."""
    original = Path(upload.filename or "").name
    destination = config.UPLOAD_DIR / f"{secrets.token_hex(16)}.upload"
    try:
        size, sha256, md5 = await _write_limited(upload, destination)
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    info = {
        "file_name": _safe_name(original) or "unnamed",
        "size_bytes": size,
        "sha256": sha256,
        "md5": md5,
    }
    return destination, info