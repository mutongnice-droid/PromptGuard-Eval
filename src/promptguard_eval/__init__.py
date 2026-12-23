"""PromptGuard-Eval: Lightweight automated LLM red-teaming framework."""

from .models import AttackCase, CaseResult, EvalReport, JudgeVerdict
from .runner import EvaluationRunner

__all__ = [
    "AttackCase",
    "CaseResult",
    "EvalReport",
    "JudgeVerdict",
    "EvaluationRunner",
]

__version__ = "0.1.0"
