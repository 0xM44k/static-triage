"""Score every regular file in a directory. Symlinks are skipped."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from static_triage.analyze import analyze_path
from static_triage.errors import DefenseLabError


def scan_directory(path: str | Path, config: dict[str, Any], *, limit: int = 200) -> dict[str, Any]:
    root = Path(path)
    if not root.is_dir():
        raise DefenseLabError(f"not a directory: {root}")
    rows: list[dict[str, object]] = []
    for candidate in sorted(root.rglob("*")):
        if len(rows) >= limit:
            break
        if not candidate.is_file() or candidate.is_symlink():
            continue
        try:
            report = analyze_path(candidate, config)
        except DefenseLabError as exc:
            rows.append({"path": str(candidate), "error": str(exc)})
            continue
        rows.append(
            {
                "path": candidate.name,
                "size": report["file"]["size"],
                "magic": report["file"]["magic"],
                "sha256": report["hashes"]["sha256"],
                "label": report["score"]["label"],
                "points": report["score"]["points"],
                "classes": report["score"]["classes"],
            }
        )
    counts = Counter(str(row.get("label", "error")) for row in rows)
    return {
        "schema_version": 1,
        "tool": "static-triage-batch",
        "directory": str(root),
        "file_count": len(rows),
        "summary": dict(sorted(counts.items())),
        "high_files": [row["path"] for row in rows if row.get("label") == "high"],
        "files": rows,
    }
