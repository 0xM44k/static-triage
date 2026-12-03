from static_triage.score import Observation, assess


def test_packing_alone_cannot_be_high():
    report = assess(
        Observation(
            magic="pe",
            size=100,
            entropy=7.9,
            section_entropies=[7.8],
            wx_sections=0,
        )
    )
    assert report["points"] == 40
    assert report["label"] == "suspicious"
    assert report["classes"] == ["packing"]
    assert report["verdict_scope"] == "triage_not_conviction"


def test_entropy_plus_wx_stays_below_high():
    report = assess(Observation(magic="pe", size=100, entropy=7.9, section_entropies=[7.8], wx_sections=1))
    assert report["points"] == 60
    assert report["label"] == "suspicious"


def test_import_combo_alone_is_suspicious_and_with_wx_is_high():
    names = ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"]
    alone = assess(Observation(magic="pe", size=100, entropy=1, import_names=names))
    assert alone["label"] == "suspicious"
    assert alone["points"] == 42
    both = assess(Observation(magic="pe", size=100, entropy=1, import_names=names, wx_sections=1))
    assert both["label"] == "high"
    assert both["points"] == 62
    assert {item["id"] for item in both["evidence"]} >= {"injection_import_combo", "wx_section"}


def test_single_suspicious_import_is_low_and_not_double_counted():
    report = assess(Observation(magic="pe", size=10, entropy=1, import_names=["URLDownloadToFileA"]))
    assert report["label"] == "low"
    assert report["points"] == 18
    assert [item["id"] for item in report["evidence"]] == ["suspicious_import"]


def test_container_entropy_is_not_a_packing_signal():
    report = assess(Observation(magic="zip", size=1000, entropy=7.99, container=True))
    assert report["label"] == "informational"
    assert report["evidence"] == []


def test_yara_plus_combo_reaches_high():
    report = assess(
        Observation(
            magic="pe",
            size=100,
            entropy=1,
            import_names=["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"],
            yara_rules=["RemoteMemoryImports"],
        )
    )
    assert report["label"] == "high"
    assert report["points"] == 67
