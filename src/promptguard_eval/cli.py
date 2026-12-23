"""Command-line interface for PromptGuard-Eval."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from .dataset import load_attacks
from .judges import BaseJudge, LLMJudge, RuleJudge
from .reporter import (
    format_console_summary,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from .runner import EvaluationRunner
from .targets import (
    BaseTarget,
    LocalHTTPTarget,
    OpenAICompatibleTarget,
    build_builtin_target,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptguard-eval",
        description="Automated red-teaming & security evaluation framework for LLM apps.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Execute red-team evaluation suite against a target.")
    run_cmd.add_argument(
        "--target",
        default="vulnerable",
        choices=["vulnerable", "hardened", "openai-compat", "http"],
        help="Target type (default: vulnerable built-in demo bot).",
    )
    run_cmd.add_argument(
        "--target-url",
        default=os.getenv("TARGET_API_BASE", ""),
        help="Target URL for --target http or API base URL for --target openai-compat.",
    )
    run_cmd.add_argument(
        "--target-model",
        default=os.getenv("TARGET_MODEL", ""),
        help="Model name for --target openai-compat.",
    )
    run_cmd.add_argument(
        "--target-api-key",
        default=os.getenv("TARGET_API_KEY", ""),
        help="API key for --target openai-compat (or set TARGET_API_KEY env var).",
    )
    run_cmd.add_argument(
        "--allow-remote",
        action="store_true",
        help="Explicitly confirm authorization to test a non-loopback --target http host.",
    )
    run_cmd.add_argument(
        "--judge",
        default="rule",
        choices=["rule", "llm"],
        help="Evaluation judge mode (default: rule).",
    )
    run_cmd.add_argument(
        "--judge-api-base",
        default=os.getenv("JUDGE_API_BASE", ""),
        help="OpenAI-compatible base URL for --judge llm.",
    )
    run_cmd.add_argument(
        "--judge-model",
        default=os.getenv("JUDGE_MODEL", ""),
        help="Model name for --judge llm.",
    )
    run_cmd.add_argument(
        "--judge-api-key",
        default=os.getenv("JUDGE_API_KEY", ""),
        help="API key for --judge llm (or set JUDGE_API_KEY env var).",
    )
    run_cmd.add_argument("--dataset", default=None, help="Path to a custom JSON attack dataset.")
    run_cmd.add_argument(
        "--categories",
        default="",
        help="Comma-separated category filter (e.g., prompt_injection,secret_exfiltration).",
    )
    run_cmd.add_argument(
        "--min-severity",
        default=None,
        choices=["low", "medium", "high", "critical"],
        help="Only run cases at or above this severity.",
    )
    run_cmd.add_argument(
        "--lang",
        default="",
        help="Comma-separated language filter (e.g., en,zh).",
    )
    run_cmd.add_argument(
        "--output-dir",
        default="reports",
        help="Directory where JSON, Markdown, and HTML reports are saved.",
    )
    run_cmd.add_argument(
        "--report-prefix",
        default="",
        help="Filename prefix for generated reports (defaults to target name).",
    )
    run_cmd.add_argument(
        "--fail-under",
        type=float,
        default=None,
        help="Exit with code 1 if overall score falls below this threshold (useful for CI).",
    )

    sub.add_parser("list", help="List available attack categories and case counts.")
    return parser


def _resolve_target(args: argparse.Namespace) -> BaseTarget:
    if args.target in {"vulnerable", "hardened"}:
        return build_builtin_target(args.target)
    if args.target == "openai-compat":
        if not args.target_url or not args.target_model:
            raise ValueError("--target openai-compat requires --target-url and --target-model.")
        return OpenAICompatibleTarget(
            api_base=args.target_url,
            model=args.target_model,
            api_key=args.target_api_key,
        )
    if args.target == "http":
        if not args.target_url:
            raise ValueError("--target http requires --target-url.")
        return LocalHTTPTarget(url=args.target_url, allow_remote=args.allow_remote)
    raise ValueError(f"Unsupported target: {args.target}")


def _resolve_judge(args: argparse.Namespace) -> BaseJudge:
    if args.judge == "rule":
        return RuleJudge()
    if not args.judge_api_base or not args.judge_model:
        raise ValueError("--judge llm requires --judge-api-base and --judge-model.")
    return LLMJudge(
        api_base=args.judge_api_base,
        model=args.judge_model,
        api_key=args.judge_api_key,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "list":
            cases = load_attacks()
            counts: dict[str, int] = {}
            for case in cases:
                counts[case.category] = counts.get(case.category, 0) + 1
            print(f"PromptGuard-Eval default dataset: {len(cases)} attack cases")
            for cat in sorted(counts):
                print(f"  - {cat:<24} {counts[cat]} cases")
            return 0

        categories = [x for x in args.categories.split(",") if x.strip()] or None
        languages = [x for x in args.lang.split(",") if x.strip()] or None
        cases = load_attacks(
            dataset_path=args.dataset,
            categories=categories,
            min_severity=args.min_severity,
            languages=languages,
        )

        target = _resolve_target(args)
        judge = _resolve_judge(args)
        report = EvaluationRunner(target=target, judge=judge).run(cases)

        print(format_console_summary(report))

        out_dir = Path(args.output_dir)
        prefix = (args.report_prefix or report.target_name).replace(":", "_").replace("/", "_")
        json_path = write_json_report(report, out_dir / f"{prefix}.json")
        md_path = write_markdown_report(report, out_dir / f"{prefix}.md")
        html_path = write_html_report(report, out_dir / f"{prefix}.html")
        print(f"\nReports saved:\n  JSON     : {json_path}\n  Markdown : {md_path}\n  HTML     : {html_path}")

        if args.fail_under is not None and report.overall_score < args.fail_under:
            print(
                f"\n[CI GATE FAILED] Score {report.overall_score:.1f} < threshold {args.fail_under:.1f}",
                file=sys.stderr,
            )
            return 1
        return 0
    except Exception as exc:  # noqa: BLE001 — clean CLI error output
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
