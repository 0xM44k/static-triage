import json
import struct

from static_triage.analyze import analyze_bytes
from static_triage.config import load_config
from static_triage.handoff import triage_handoff
from static_triage.pe_fixture import build_pe


def _elf_with_text() -> bytes:
    header = bytearray(52)
    header[0:4] = b"\x7fELF"
    header[4] = 1
    header[5] = 1
    struct.pack_into("<HHI", header, 16, 2, 3, 1)
    text = b"hello elf section" + b"\x00" * 32
    shoff = 52
    struct.pack_into("<I", header, 32, shoff)
    struct.pack_into("<HHH", header, 46, 40, 2, 1)
    string_table = b"\x00.text\x00"
    text_off = shoff + 80
    str_off = text_off + len(text)
    blob = bytearray(header) + bytearray(80) + bytearray(text) + bytearray(string_table)
    struct.pack_into("<IIIIIIIIII", blob, shoff, 1, 1, 0, 0, text_off, len(text), 0, 0, 1, 0)
    struct.pack_into("<IIIIIIIIII", blob, shoff + 40, 0, 3, 0, 0, str_off, len(string_table), 0, 0, 1, 0)
    return bytes(blob)


def test_elf_script_window_and_capability(tmp_path):
    config = load_config()
    elf = analyze_bytes(_elf_with_text(), config, name="sample.elf")
    assert elf["file"]["magic"] == "elf"
    assert elf["elf"]["sections"]
    assert elf["max_window_entropy"] >= 0
    script = analyze_bytes(b"#!/bin/sh\necho hi\n", config, name="run.sh")
    assert script["file"]["magic"] == "script"
    marked = build_pe([("KERNEL32.dll", ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"])])
    report = analyze_bytes(marked, config, name="marked.exe")
    assert "process_memory" in report["pe"]["capabilities"]
    sample = tmp_path / "note.bin"
    sample.write_bytes(b"hello handoff")
    handoff = tmp_path / "handoff.json"
    handoff.write_text(json.dumps({"files": [str(sample)]}), encoding="utf-8")
    result = triage_handoff(handoff, config)
    assert result["file_count"] == 1
    assert result["reports"][0]["hashes"]["sha256"]
