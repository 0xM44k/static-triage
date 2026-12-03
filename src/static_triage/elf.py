"""Minimal ELF section reader. The file is never executed."""

from __future__ import annotations

import struct

from static_triage.entropy import shannon_entropy


def parse_elf(data: bytes) -> dict[str, object] | None:
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return None
    elf_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    if elf_class == 1:
        section_offset = struct.unpack_from(endian + "I", data, 32)[0]
        entry_size, section_count, name_index = struct.unpack_from(endian + "HHH", data, 46)
        file_off_format = endian + "II"
        file_off_at = 16
    elif elf_class == 2:
        section_offset = struct.unpack_from(endian + "Q", data, 40)[0]
        entry_size, section_count, name_index = struct.unpack_from(endian + "HHH", data, 58)
        file_off_format = endian + "QQ"
        file_off_at = 24
    else:
        return {"ok": False, "warnings": ["unknown_elf_class"], "sections": []}
    if entry_size < 40 or section_offset <= 0:
        return {"ok": False, "warnings": ["no_section_headers"], "sections": []}
    section_count = min(section_count, 64)
    headers: list[tuple[int, int, int]] = []
    for index in range(section_count):
        start = section_offset + index * entry_size
        if start + entry_size > len(data):
            break
        name_off = struct.unpack_from(endian + "I", data, start)[0]
        file_off, size = struct.unpack_from(file_off_format, data, start + file_off_at)
        headers.append((name_off, file_off, size))
    names = _names(data, headers, name_index)
    sections = []
    for index, (_name_off, file_off, size) in enumerate(headers):
        blob = b""
        if 0 <= file_off < len(data) and 0 < size <= 1_000_000:
            blob = data[file_off : file_off + size]
        sections.append(
            {
                "name": names[index] if index < len(names) and names[index] else f"section_{index}",
                "entropy": round(shannon_entropy(blob), 4),
                "size": int(size),
            }
        )
    return {"ok": bool(sections), "warnings": [], "sections": sections}


def _names(data: bytes, headers: list[tuple[int, int, int]], name_index: int) -> list[str]:
    if not headers or name_index >= len(headers):
        return []
    _name_off, table_off, table_size = headers[name_index]
    if table_off < 0 or table_off >= len(data):
        return []
    table = data[table_off : table_off + min(max(table_size, 0), 100_000)]
    names = []
    for name_off, _file_off, _size in headers:
        if name_off < 0 or name_off >= len(table):
            names.append("")
            continue
        end = table.find(b"\x00", name_off)
        if end < 0:
            end = min(len(table), name_off + 32)
        names.append(table[name_off:end].decode("ascii", "replace"))
    return names
