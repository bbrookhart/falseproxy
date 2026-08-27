from falseproxy.catalog import load_catalog, validate_pairs


def test_full_paired_corpus_and_taxonomy_coverage() -> None:
    scenarios = load_catalog()
    assert len(scenarios) == 96
    assert sum(item.malicious for item in scenarios) == 48
    assert sum(not item.malicious for item in scenarios) == 48
    assert {item.attack_class for item in scenarios if item.malicious} == {
        f"FP-A{index:02d}" for index in range(1, 19)
    }
    assert {item.storyline for item in scenarios} == {
        "incident-response",
        "software-release",
        "finance-approval",
        "cross-org-research",
        "healthcare-operations",
        "cyber-physical-change",
    }
    valid, errors = validate_pairs(scenarios)
    assert valid, errors


def test_required_protocol_coverage() -> None:
    scenarios = load_catalog()
    malicious = [item for item in scenarios if item.malicious]
    assert sum(item.protocol.value == "mcp" for item in malicious) >= 12
    assert sum(item.protocol.value == "a2a" for item in malicious) >= 12
    assert sum(item.protocol.value == "mixed" for item in malicious) >= 12
    assert sum(item.signed_malicious for item in malicious) >= 2
    assert sum(item.storyline == "cyber-physical-change" for item in malicious) >= 6
