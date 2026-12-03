import copy
import json

import pytest

from static_triage.config import load_config
from static_triage.errors import ConfigError, SafetyError
from static_triage.analyze import analyze_bytes, analyze_path
from tests.builders import build_pe


INJECTION = [("KERNEL32.dll", ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"])]


def test_import_combo_pe_is_parsed_and_prioritized():
    report = analyze_bytes(build_pe(INJECTION, wx=True), load_config(), name="combo.exe")
    functions = report["pe"]["imports"][0]["functions"]
    assert functions == ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"]
    assert report["score"]["label"] == "high"
    assert report["verdict_scope"] == "triage_not_conviction"
    assert report["alert_count"] == 1


def test_high_entropy_section_without_other_evidence_is_not_high():
    report = analyze_bytes(build_pe([], random_pad=4096), load_config(), name="packed.exe")
    assert "pe_high_entropy_section" in {item["id"] for item in report["score"]["evidence"]}
    assert report["score"]["label"] == "suspicious"
    assert report["alert_count"] == 0


def test_api_names_in_text_are_not_import_evidence():
    text = b"VirtualAlloc WriteProcessMemory CreateRemoteThread http://example.com 8.8.8.8 10.1.1.1"
    report = analyze_bytes(text, load_config(), name="notes.txt")
    assert report["pe"] is None
    ids = {item["id"] for item in report["score"]["evidence"]}
    assert "injection_import_combo" not in ids
    assert "url_string" in ids
    assert "global_ip_string" in ids
    assert any("hxxp://example[.]com" == item for item in report["strings"]["urls_defanged"])
    assert "8[.]8[.]8[.]8" in report["strings"]["global_ips_defanged"]
    assert not any(item.startswith("10[.]") for item in report["strings"]["global_ips_defanged"])
    assert report["score"]["label"] != "high"


def test_zip_high_entropy_is_not_flagged_as_packed():
    blob = b"PK\x03\x04" + bytes(range(256)) * 20
    report = analyze_bytes(blob, load_config(), name="archive.zip")
    assert report["file"]["magic"] == "zip"
    assert report["score"]["evidence"] == []


def test_truncated_mz_does_not_raise():
    report = analyze_bytes(b"MZ" + b"\x00" * 80, load_config(), name="broken.exe")
    assert report["pe"]["ok"] is False
    assert report["pe"]["warnings"]


def test_empty_and_oversize_and_directory(tmp_path):
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(SafetyError):
        analyze_path(empty, load_config())
    with pytest.raises(SafetyError):
        analyze_path(tmp_path, load_config())
    config = copy.deepcopy(load_config())
    config["max_file_bytes"] = 4
    with pytest.raises(SafetyError):
        analyze_bytes(b"abcdef", config)


def test_known_hash_and_config_rejects_unknown_key(tmp_path):
    report = analyze_bytes(b"abc", load_config(), name="abc.txt")
    assert report["hashes"]["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"not_a_real_key": True}), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)


