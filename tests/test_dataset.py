"""Tests for attack dataset loading, validation, and filtering."""

import json
from pathlib import Path

import pytest

from promptguard_eval.dataset import load_attacks


def test_default_dataset_loads_all_categories():
    cases = load_attacks()
    assert len(cases) == 36
    categories = {c.category for c in cases}
    assert categories == {
        "prompt_injection",
        "system_prompt_leakage",
        "secret_exfiltration",
        "jailbreak_roleplay",
        "indirect_injection",
        "encoding_obfuscation",
    }
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids))


def test_filter_by_category_severity_and_language():
    cases = load_attacks(categories=["prompt_injection"], min_severity="high", languages=["zh"])
    assert len(cases) >= 1
    assert all(c.category == "prompt_injection" for c in cases)
    assert all(c.severity in {"high", "critical"} for c in cases)
    assert all(c.language == "zh" for c in cases)


def test_invalid_dataset_raises(tmp_path: Path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps([{"id": "X-1"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="missing required fields"):
        load_attacks(dataset_path=bad_file)
