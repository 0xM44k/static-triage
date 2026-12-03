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
