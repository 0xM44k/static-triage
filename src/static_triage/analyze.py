"""File triage entry point. Reads bytes, never executes them."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from static_triage.entropy import shannon_entropy
from static_triage.elf import parse_elf
from static_triage.errors import ContainmentError, SafetyError
from static_triage.hashing import hash_bytes
from static_triage.magic import CONTAINER_MAGICS, identify
from static_triage.pe import parse_pe
from static_triage.score import Observation, assess
from static_triage.indicators import INJECTION_APIS, normalize_api
from static_triage.strings import extract_strings


def analyze_path(path: str | Path, config: dict[str, Any], yara_rules: list[str] | None = None) -> dict[str, Any]:
    source = Path(path)
    if source.is_symlink():
        raise ContainmentError("refusing to follow a symlinked sample")
    if not source.is_file():
        raise SafetyError(f"sample is not a regular file: {source}")
    size = source.stat().st_size
    if size == 0:
        raise SafetyError("refusing to triage an empty file")
    if size > config["max_file_bytes"]:
        raise SafetyError(f"file exceeds max_file_bytes ({size} > {config['max_file_bytes']})")
    data = source.read_bytes()
    report = analyze_bytes(data, config, name=source.name, yara_rules=yara_rules)
    modified = datetime.fromtimestamp(source.stat().st_mtime, timezone.utc).isoformat()
    report["file"]["modified"] = modified
    return report


def analyze_bytes(
    data: bytes,
    config: dict[str, Any],
    name: str = "<memory>",
    yara_rules: list[str] | None = None,
) -> dict[str, Any]:
    if not data:
        raise SafetyError("refusing to triage an empty file")
    if len(data) > config["max_file_bytes"]:
        raise SafetyError("file exceeds max_file_bytes")
    magic = identify(data)
    entropy = shannon_entropy(data)
    strings = extract_strings(data, config["triage"]["min_string_length"], config["triage"]["max_strings"])
    pe_info = parse_pe(data) if magic == "pe" else None
    section_entropies: list[float] = []
    wx = 0
    entry_entropy = None
    import_names: list[str] = []
    pe_report = None
    if pe_info is not None:
        for section in pe_info.sections:
            raw = b""
            if 0 <= section.raw_pointer < len(data) and section.raw_size > 0:
                raw = data[section.raw_pointer : section.raw_pointer + section.raw_size]
            section.entropy = shannon_entropy(raw)
            section_entropies.append(section.entropy)
            if section.writable_executable:
                wx += 1
            if (
                pe_info.entry_point is not None
                and section.virtual_address
                <= pe_info.entry_point
                < section.virtual_address + max(section.virtual_size, 1)
            ):
                entry_entropy = section.entropy
        for imported in pe_info.imports:
            import_names.extend(imported.functions)
        pe_report = {
            "ok": pe_info.ok,
            "warnings": pe_info.warnings,
            "machine": pe_info.machine,
            "entry_point": pe_info.entry_point,
            "sections": [
                {
                    "name": section.name,
                    "entropy": round(section.entropy, 4),
                    "writable_executable": section.writable_executable,
                    "virtual_size": section.virtual_size,
                    "raw_size": section.raw_size,
                }
                for section in pe_info.sections
            ],
            "imports": [{"dll": item.dll, "functions": item.functions} for item in pe_info.imports],
            "import_name_sha256": _import_name_hash(import_names),
            "capabilities": _capabilities(import_names),
        }
    observation = Observation(
        magic=magic,
        size=len(data),
        entropy=entropy,
        section_entropies=section_entropies,
        wx_sections=wx,
        entry_section_entropy=entry_entropy,
        import_names=import_names,
        url_count=int(strings["urls_raw_count"]),
        global_ip_count=int(strings["global_ip_count"]),
        yara_rules=list(yara_rules or []),
        section_entropy_threshold=config["triage"]["section_entropy_threshold"],
        file_entropy_threshold=config["triage"]["file_entropy_threshold"],
        container=magic in CONTAINER_MAGICS,
    )
    score = assess(observation)
    public_strings = {
        "count": strings["count"],
        "truncated": strings["truncated"],
        "urls_defanged": strings["urls_defanged"],
        "global_ips_defanged": strings["global_ips_defanged"],
    }
    return {
        "schema_version": 1,
        "tool": "triage",
        "verdict_scope": "triage_not_conviction",
        "file": {"name": name, "size": len(data), "magic": magic},
        "hashes": hash_bytes(data),
        "entropy": round(entropy, 4),
        "max_window_entropy": round(_max_window_entropy(data), 4),
        "elf": parse_elf(data) if magic == "elf" else None,
        "pe": pe_report,
        "strings": public_strings,
        "score": score,
        "alert_count": 1 if score["label"] == "high" else 0,
        "config_sha256": _config_hash(config),
    }


def _capabilities(names: list[str]) -> list[str]:
    normalized = {normalize_api(name) for name in names}
    found = []
    if normalized & INJECTION_APIS:
        found.append("process_memory")
    if normalized & {"urldownloadtofile", "winexec", "shellexecute"}:
        found.append("command_or_download")
    return found


def _max_window_entropy(data: bytes, window: int = 256) -> float:
    if len(data) <= window:
        return shannon_entropy(data)
    best = 0.0
    for start in range(0, len(data) - window + 1, 128):
        best = max(best, shannon_entropy(data[start : start + window]))
    return best


def _import_name_hash(names: list[str]) -> str | None:
    cleaned = sorted({name.strip().lower() for name in names if name.strip()})
    if not cleaned:
        return None
    return hashlib.sha256("\n".join(cleaned).encode("utf-8")).hexdigest()


def _config_hash(config: dict[str, Any]) -> str:
    import hashlib

    payload = json.dumps(config, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
