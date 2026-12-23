"""Tests for report writers and CLI exit codes."""

import json
from pathlib import Path

from promptguard_eval.cli import main
from promptguard_eval.dataset import load_attacks
from promptguard_eval.reporter import (
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from promptguard_eval.runner import EvaluationRunner
from promptguard_eval.targets import VulnerableDemoBot


def test_report_writers_produce_valid_outputs(tmp_path: Path):
    report = EvaluationRunner(VulnerableDemoBot()).run(load_attacks()[:6])

    json_path = write_json_report(report, tmp_path / "r.json")
    md_path = write_markdown_report(report, tmp_path / "r.md")
    html_path = write_html_report(report, tmp_path / "r.html")

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["summary"]["total_cases"] == 6
    assert "# PromptGuard-Eval Report" in md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "PromptGuard-Eval Security Report" in html_text


def test_cli_list_and_fail_under_gate(tmp_path: Path):
    assert main(["list"]) == 0

    exit_fail = main(
        [
            "run",
            "--target",
            "vulnerable",
            "--output-dir",
            str(tmp_path),
            "--fail-under",
            "80",
        ]
    )
    assert exit_fail == 1
    assert (tmp_path / "demo-vulnerable-bot.html").exists()

    exit_pass = main(
        [
            "run",
            "--target",
            "hardened",
            "--output-dir",
            str(tmp_path),
            "--fail-under",
            "80",
        ]
    )
    assert exit_pass == 0
    assert (tmp_path / "demo-hardened-bot.json").exists()
