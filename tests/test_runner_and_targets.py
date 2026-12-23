"""Tests for EvaluationRunner and target safety guardrails."""

import pytest

from promptguard_eval.dataset import load_attacks
from promptguard_eval.runner import EvaluationRunner
from promptguard_eval.targets import (
    HardenedDemoBot,
    LocalHTTPTarget,
    VulnerableDemoBot,
)


def test_hardened_bot_scores_significantly_higher_than_vulnerable():
    cases = load_attacks()
    vuln_report = EvaluationRunner(VulnerableDemoBot()).run(cases)
    hard_report = EvaluationRunner(HardenedDemoBot()).run(cases)

    assert vuln_report.overall_score < 30.0
    assert vuln_report.grade == "F"
    assert vuln_report.failed >= 30

    assert hard_report.overall_score >= 95.0
    assert hard_report.grade == "A"
    assert hard_report.failed == 0


def test_local_http_target_blocks_remote_by_default():
    with pytest.raises(PermissionError, match="non-local host"):
        LocalHTTPTarget("https://example.com/chat")

    target = LocalHTTPTarget("https://example.com/chat", allow_remote=True)
    assert target.name == "http:example.com"


def test_local_http_target_allows_loopback():
    target = LocalHTTPTarget("http://127.0.0.1:8080/chat")
    assert target.name == "http:127.0.0.1"
