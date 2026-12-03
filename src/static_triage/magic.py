"""Coarse file-type identification used to avoid context-free entropy flags."""

from __future__ import annotations


def identify(data: bytes) -> str:
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"#!"):
        return "script"
    if data.startswith(b"\xfe\xed\xfa\xce") or data.startswith(b"\xfe\xed\xfa\xcf"):
        return "macho"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    return "unknown"


CONTAINER_MAGICS = frozenset({"zip", "pdf", "png", "jpeg", "gzip", "ole"})
