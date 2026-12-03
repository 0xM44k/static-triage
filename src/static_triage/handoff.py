"""Read a network-tool handoff and triage the listed files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from static_triage.analyze import analyze_path
from static_triage.errors import SafetyError


def triage_handoff(path: str | Path, config: dict[str, Any]) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    files = payload.get("files")
    if not isinstance(files, list) or not files:
        raise SafetyError("handoff must list files")
    reports = [analyze_path(item, config) for item in files]
    return {
        "schema": "defense-handoff-v1",
        "tool": "static-triage",
        "file_count": len(reports),
        "reports": reports,
        "alert_count": sum(int(item["alert_count"]) for item in reports),
    }
