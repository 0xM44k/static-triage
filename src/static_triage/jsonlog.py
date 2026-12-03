"""One-JSON-object-per-line logs.

Records are a stable event envelope. Payloads and raw packet bytes are not
accepted here; callers pass identifiers, counts, and short reasons.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import IO, Any


class JsonLogger:
    def __init__(self, stream: IO[str] | None) -> None:
        self.stream = stream

    def event(self, level: str, component: str, event: str, **fields: Any) -> None:
        if self.stream is None:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "component": component,
            "event": event,
        }
        record.update(fields)
        self.stream.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        self.stream.flush()
