"""Triage settings. Unknown keys are rejected."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from static_triage.errors import ConfigError

DEFAULTS: dict[str, Any] = {
    "schema_version": 1,
    "max_file_bytes": 32 * 1024 * 1024,
    "triage": {
        "min_string_length": 4,
        "max_strings": 5000,
        "section_entropy_threshold": 7.2,
        "file_entropy_threshold": 7.5,
    },
}


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    config = copy.deepcopy(DEFAULTS)
    if path is None:
        return config
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config is not JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("config root must be an object")
    unknown = set(raw) - set(config)
    if unknown:
        raise ConfigError("unknown config keys: " + ", ".join(sorted(unknown)))
    for key, value in raw.items():
        if isinstance(config[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{key} must be an object")
            extra = set(value) - set(config[key])
            if extra:
                raise ConfigError("unknown config keys: " + ", ".join(sorted(extra)))
            config[key].update(value)
        else:
            config[key] = value
    if config["max_file_bytes"] < 1:
        raise ConfigError("max_file_bytes must be positive")
    return config
