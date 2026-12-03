"""Printable-string and defanged indicator extraction."""

from __future__ import annotations

import ipaddress
import re


def extract_strings(data: bytes, min_length: int, limit: int) -> dict[str, object]:
    ascii_pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode("ascii") + rb",}")
    utf16_pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_length).encode("ascii") + rb",}")
    found: list[str] = []
    for match in ascii_pattern.finditer(data):
        found.append(match.group().decode("ascii"))
        if len(found) >= limit:
            break
    if len(found) < limit:
        for match in utf16_pattern.finditer(data):
            found.append(match.group().decode("utf-16le"))
            if len(found) >= limit:
                break
    urls: list[str] = []
    ips: list[str] = []
    url_re = re.compile(r"https?://[^\s'\"<>]{1,200}", re.IGNORECASE)
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for item in found:
        for url in url_re.findall(item):
            urls.append(defang(url))
        for candidate in ip_re.findall(item):
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if address.is_global:
                ips.append(defang(candidate))
    return {
        "count": len(found),
        "truncated": len(found) >= limit,
        "urls_defanged": _unique(urls)[:100],
        "global_ips_defanged": _unique(ips)[:100],
        "urls_raw_count": len(_unique(urls)),
        "global_ip_count": len(_unique(ips)),
    }


def defang(value: str) -> str:
    text = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return text.replace(".", "[.]")


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered
