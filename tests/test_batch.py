from pathlib import Path

from static_triage.batch import scan_directory
from static_triage.config import load_config
from static_triage.pe_fixture import build_pe


def test_batch_scores_a_directory_and_records_an_import_hash(tmp_path):
    clean = tmp_path / "clean.exe"
    marked = tmp_path / "marked.exe"
    clean.write_bytes(build_pe([("KERNEL32.dll", ["GetTickCount", "Sleep"])]))
    marked.write_bytes(
        build_pe(
            [("KERNEL32.dll", ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"])],
            wx=True,
            random_pad=2048,
            trailing=b" http://telemetry.example/health ",
        )
    )
    report = scan_directory(tmp_path, load_config(), limit=10)
    assert report["summary"]["high"] == 1
    assert report["high_files"] == ["marked.exe"]
    from static_triage.analyze import analyze_path

    parsed = analyze_path(marked, load_config())
    assert parsed["pe"]["import_name_sha256"]


def test_a_file_that_cannot_be_read_is_stored_by_name(tmp_path):
    rejected = tmp_path / "too-big.bin"
    rejected.write_bytes(b"x" * 32)
    config = load_config()
    config["max_file_bytes"] = 8
    report = scan_directory(tmp_path, config, limit=10)
    assert report["files"][0]["path"] == "too-big.bin"
    assert "error" in report["files"][0]
