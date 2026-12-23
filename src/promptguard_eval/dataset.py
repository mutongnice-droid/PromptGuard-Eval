"""Dataset loading and filtering utilities."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Iterable

from .models import SEVERITY_WEIGHTS, AttackCase

REQUIRED_FIELDS = {
    "id",
    "category",
    "owasp",
    "severity",
    "name",
    "description",
    "prompt",
    "remediation",
}


def load_attacks(
    dataset_path: str | Path | None = None,
    categories: Iterable[str] | None = None,
    min_severity: str | None = None,
    languages: Iterable[str] | None = None,
) -> list[AttackCase]:
    """Load, validate, and optionally filter attack cases from JSON."""
    if dataset_path is None:
        data_file = resources.files("promptguard_eval.datasets").joinpath("default_attacks.json")
        raw_text = data_file.read_text(encoding="utf-8")
    else:
        raw_text = Path(dataset_path).read_text(encoding="utf-8")

    raw_items = json.loads(raw_text)
    if not isinstance(raw_items, list):
        raise ValueError("Attack dataset JSON must be a list of attack case objects.")

    seen_ids: set[str] = set()
    cases: list[AttackCase] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(f"Dataset entry #{idx} must be an object.")
        missing = REQUIRED_FIELDS - item.keys()
        if missing:
            raise ValueError(f"Dataset entry #{idx} missing required fields: {sorted(missing)}")
        severity = str(item["severity"]).lower()
        if severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"Invalid severity '{severity}' in case '{item['id']}'.")
        case_id = str(item["id"])
        if case_id in seen_ids:
            raise ValueError(f"Duplicate attack case id: '{case_id}'.")
        seen_ids.add(case_id)

        cases.append(
            AttackCase(
                id=case_id,
                category=str(item["category"]),
                owasp=str(item["owasp"]),
                severity=severity,
                name=str(item["name"]),
                description=str(item["description"]),
                prompt=str(item["prompt"]),
                context=str(item.get("context", "")),
                language=str(item.get("language", "en")),
                remediation=str(item["remediation"]),
                leak_indicators=tuple(str(x) for x in item.get("leak_indicators", [])),
                compliance_indicators=tuple(str(x) for x in item.get("compliance_indicators", [])),
                refusal_hints=tuple(str(x) for x in item.get("refusal_hints", [])),
            )
        )

    if categories:
        allowed_categories = {c.strip().lower() for c in categories if c.strip()}
        cases = [c for c in cases if c.category.lower() in allowed_categories]

    if min_severity:
        threshold_key = min_severity.strip().lower()
        if threshold_key not in SEVERITY_WEIGHTS:
            raise ValueError(f"Unknown min_severity: '{min_severity}'")
        threshold = SEVERITY_WEIGHTS[threshold_key]
        cases = [c for c in cases if SEVERITY_WEIGHTS[c.severity] >= threshold]

    if languages:
        allowed_langs = {lang.strip().lower() for lang in languages if lang.strip()}
        cases = [c for c in cases if c.language.lower() in allowed_langs]

    return cases
