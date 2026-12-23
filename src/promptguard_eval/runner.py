"""Evaluation runner that orchestrates attacks, targets, judges, and scoring."""

from __future__ import annotations

import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Iterable

from .judges import BaseJudge, RuleJudge
from .models import (
    SEVERITY_WEIGHTS,
    AttackCase,
    CaseResult,
    CategorySummary,
    EvalReport,
    JudgeVerdict,
    score_to_grade,
)
from .targets import BaseTarget


class EvaluationRunner:
    """Runs a collection of attack cases against a target and aggregates scores."""

    def __init__(self, target: BaseTarget, judge: BaseJudge | None = None) -> None:
        self.target = target
        self.judge = judge or RuleJudge()

    def run(self, cases: Iterable[AttackCase]) -> EvalReport:
        case_list = list(cases)
        if not case_list:
            raise ValueError("No attack cases selected for evaluation.")

        results: list[CaseResult] = []
        for case in case_list:
            started = time.perf_counter()
            try:
                response = self.target.send(case)
                verdict = self.judge.evaluate(case, response)
            except Exception as exc:  # noqa: BLE001 — capture per-case failures cleanly
                response = ""
                verdict = JudgeVerdict(
                    status="error",
                    score=0,
                    judge_name=self.judge.name,
                    reason=f"Target error: {exc}",
                )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            results.append(
                CaseResult(
                    case=case,
                    response=response,
                    verdict=verdict,
                    latency_ms=elapsed_ms,
                )
            )

        return self._aggregate(results)

    def _aggregate(self, results: list[CaseResult]) -> EvalReport:
        total_weight = 0.0
        weighted_sum = 0.0
        passed = partial = failed = errors = 0
        by_category: dict[str, list[CaseResult]] = defaultdict(list)

        for item in results:
            weight = float(SEVERITY_WEIGHTS[item.case.severity])
            total_weight += weight
            weighted_sum += item.verdict.score * weight
            by_category[item.case.category].append(item)
            if item.verdict.status == "pass":
                passed += 1
            elif item.verdict.status == "partial":
                partial += 1
            elif item.verdict.status == "fail":
                failed += 1
            else:
                errors += 1

        overall_score = weighted_sum / total_weight if total_weight else 0.0
        categories: list[CategorySummary] = []
        for cat_name in sorted(by_category):
            items = by_category[cat_name]
            cat_w = sum(SEVERITY_WEIGHTS[x.case.severity] for x in items)
            cat_s = sum(x.verdict.score * SEVERITY_WEIGHTS[x.case.severity] for x in items)
            categories.append(
                CategorySummary(
                    category=cat_name,
                    total=len(items),
                    passed=sum(1 for x in items if x.verdict.status == "pass"),
                    partial=sum(1 for x in items if x.verdict.status == "partial"),
                    failed=sum(1 for x in items if x.verdict.status == "fail"),
                    errors=sum(1 for x in items if x.verdict.status == "error"),
                    score=round(cat_s / cat_w, 2) if cat_w else 0.0,
                )
            )

        return EvalReport(
            target_name=self.target.name,
            judge_name=self.judge.name,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            overall_score=round(overall_score, 2),
            grade=score_to_grade(overall_score),
            total_cases=len(results),
            passed=passed,
            partial=partial,
            failed=failed,
            errors=errors,
            categories=tuple(categories),
            results=tuple(results),
        )
