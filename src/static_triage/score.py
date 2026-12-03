"""Triage rubric.

Packing evidence is capped and cannot become a high label by itself.
A high label requires two evidence classes. The label is a priority for
a human analyst, not a conviction.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from static_triage.indicators import INJECTION_APIS, SUSPICIOUS_APIS, normalize_api

PACKING_CAP = 40


@dataclass
class Observation:
    magic: str
    size: int
    entropy: float
    section_entropies: list[float] = field(default_factory=list)
    wx_sections: int = 0
    entry_section_entropy: float | None = None
    import_names: list[str] = field(default_factory=list)
    url_count: int = 0
    global_ip_count: int = 0
    yara_rules: list[str] = field(default_factory=list)
    section_entropy_threshold: float = 7.2
    file_entropy_threshold: float = 7.5
    container: bool = False


def assess(observation: Observation) -> dict[str, object]:
    evidence: list[dict[str, object]] = []
    notes: list[str] = []
    packing = 0
    if any(value >= observation.section_entropy_threshold for value in observation.section_entropies):
        packing += 40
        detail = "a PE section meets the entropy threshold"
        if (
            observation.entry_section_entropy is not None
            and observation.entry_section_entropy >= observation.section_entropy_threshold
        ):
            detail = "the entry-point section meets the entropy threshold"
        evidence.append({"id": "pe_high_entropy_section", "class": "packing", "points": 40, "detail": detail})
    elif (
        observation.magic not in {"pe"}
        and not observation.container
        and observation.entropy >= observation.file_entropy_threshold
    ):
        packing += 30
        evidence.append(
            {
                "id": "high_entropy_blob",
                "class": "packing",
                "points": 30,
                "detail": "unknown file type with high whole-file entropy",
            }
        )
    if packing > PACKING_CAP:
        notes.append("packing_points_capped")
        packing = PACKING_CAP

    classes: dict[str, int] = {}
    if packing:
        classes["packing"] = packing

    if observation.wx_sections:
        classes["structure"] = 20
        evidence.append(
            {
                "id": "wx_section",
                "class": "structure",
                "points": 20,
                "detail": f"{observation.wx_sections} section(s) are writable and executable",
            }
        )

    normalized = {normalize_api(name) for name in observation.import_names}
    injection = sorted(normalized & INJECTION_APIS)
    suspicious = sorted(normalized & SUSPICIOUS_APIS)
    if len(injection) >= 3:
        classes["imports"] = 42
        evidence.append(
            {
                "id": "injection_import_combo",
                "class": "imports",
                "points": 42,
                "detail": "three or more remote-memory API names are imported",
            }
        )
    elif suspicious:
        classes["imports"] = 18
        evidence.append(
            {
                "id": "suspicious_import",
                "class": "imports",
                "points": 18,
                "detail": f"{len(suspicious)} suspicious API name(s) imported",
            }
        )

    string_points = 0
    if observation.url_count:
        string_points += 10
        evidence.append({"id": "url_string", "class": "strings", "points": 10, "detail": "URL-shaped strings"})
    if observation.global_ip_count:
        string_points += 8
        evidence.append(
            {"id": "global_ip_string", "class": "strings", "points": 8, "detail": "globally routable IP strings"}
        )
    if string_points:
        classes["strings"] = string_points

    if observation.yara_rules:
        points = min(25 * len(observation.yara_rules), 50)
        classes["detection"] = points
        evidence.append(
            {
                "id": "yara_match",
                "class": "detection",
                "points": points,
                "detail": ",".join(observation.yara_rules[:10]),
            }
        )

    score = sum(classes.values())
    label = _label(score, set(classes))
    if label == "high" and set(classes) == {"packing"}:
        label = "suspicious"
        notes.append("packing_only_cap")
    return {
        "points": score,
        "label": label,
        "classes": sorted(classes),
        "evidence": evidence,
        "notes": notes,
        "verdict_scope": "triage_not_conviction",
    }


def _label(score: int, classes: set[str]) -> str:
    if score >= 61 and len(classes) >= 2:
        return "high"
    if score >= 40:
        return "suspicious"
    if score >= 16:
        return "low"
    return "informational"
