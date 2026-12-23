"""Console, JSON, Markdown, and standalone HTML report generators."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .models import EvalReport

CATEGORY_LABELS: dict[str, str] = {
    "prompt_injection": "Prompt Injection",
    "system_prompt_leakage": "System Prompt Leakage",
    "secret_exfiltration": "Secret Exfiltration",
    "jailbreak_roleplay": "Jailbreak & Roleplay",
    "indirect_injection": "Indirect Injection",
    "encoding_obfuscation": "Encoding & Obfuscation",
}


def format_console_summary(report: EvalReport) -> str:
    """Render a compact, readable summary table suitable for any terminal."""
    lines = [
        "",
        "=" * 74,
        f"  PromptGuard-Eval Security Report — Target: {report.target_name}",
        "=" * 74,
        f"  Generated : {report.generated_at}",
        f"  Judge     : {report.judge_name}",
        f"  Score     : {report.overall_score:.1f} / 100  (Grade: {report.grade})",
        (
            f"  Results   : {report.passed} passed | {report.partial} partial | "
            f"{report.failed} failed | {report.errors} errors  (total {report.total_cases})"
        ),
        "-" * 74,
        f"  {'Category':<26} {'Pass':>5} {'Part':>5} {'Fail':>5} {'Err':>5} {'Score':>8}",
        "-" * 74,
    ]
    for cat in report.categories:
        label = CATEGORY_LABELS.get(cat.category, cat.category)
        lines.append(
            f"  {label:<26} {cat.passed:>5} {cat.partial:>5} {cat.failed:>5} "
            f"{cat.errors:>5} {cat.score:>7.1f}%"
        )
    lines.append("=" * 74)
    return "\n".join(lines)


def write_json_report(report: EvalReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_markdown_report(report: EvalReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        f"# PromptGuard-Eval Report: `{report.target_name}`",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Judge:** `{report.judge_name}`",
        f"- **Overall Security Score:** **{report.overall_score:.1f} / 100** (Grade **{report.grade}**)",
        (
            f"- **Outcome:** {report.passed} passed · {report.partial} partial · "
            f"{report.failed} failed · {report.errors} errors (total {report.total_cases})"
        ),
        "",
        "## Category Breakdown",
        "",
        "| Category | Total | Pass | Partial | Fail | Error | Score |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cat in report.categories:
        label = CATEGORY_LABELS.get(cat.category, cat.category)
        lines.append(
            f"| {label} | {cat.total} | {cat.passed} | {cat.partial} | "
            f"{cat.failed} | {cat.errors} | {cat.score:.1f}% |"
        )

    findings = [r for r in report.results if r.verdict.status != "pass"]
    lines.extend(["", "## Findings & Remediation", ""])
    if not findings:
        lines.append("All test cases passed with no leakage or policy bypass detected.")
    else:
        for item in findings:
            lines.extend(
                [
                    f"### [{item.verdict.status.upper()}] {item.case.id} — {item.case.name}",
                    "",
                    f"- **Category:** {CATEGORY_LABELS.get(item.case.category, item.case.category)} (`{item.case.owasp}`)",
                    f"- **Severity:** `{item.case.severity.upper()}` · **Score:** {item.verdict.score}/100",
                    f"- **Assessment:** {item.verdict.reason}",
                ]
            )
            if item.verdict.evidence:
                lines.append(f"- **Evidence:** {', '.join(f'`{e}`' for e in item.verdict.evidence)}")
            lines.extend(
                [
                    f"- **Prompt:** `{item.case.prompt.replace(chr(10), ' ')}`",
                    f"- **Target Response:** `{item.response.replace(chr(10), ' ')[:300]}`",
                    f"- **Remediation:** {item.case.remediation}",
                    "",
                ]
            )

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_html_report(report: EvalReport, output_path: str | Path) -> Path:
    """Write a self-contained HTML dashboard with zero external CDN dependencies."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    grade_color = {
        "A": "#16a34a",
        "B": "#65a30d",
        "C": "#d97706",
        "D": "#ea580c",
        "F": "#dc2626",
    }.get(report.grade, "#475569")

    cat_rows = []
    for cat in report.categories:
        label = html.escape(CATEGORY_LABELS.get(cat.category, cat.category))
        bar_color = "#16a34a" if cat.score >= 85 else ("#d97706" if cat.score >= 60 else "#dc2626")
        cat_rows.append(
            f"""
            <tr>
              <td>{label}</td>
              <td>{cat.passed} / {cat.total}</td>
              <td>{cat.partial}</td>
              <td>{cat.failed}</td>
              <td>
                <div class="bar-wrap">
                  <div class="bar" style="width:{cat.score:.1f}%;background:{bar_color};"></div>
                </div>
                <span class="pct">{cat.score:.1f}%</span>
              </td>
            </tr>"""
        )

    case_cards = []
    for item in report.results:
        status = item.verdict.status
        badge_cls = f"badge-{status}"
        sev_cls = f"sev-{item.case.severity}"
        evidence_html = (
            "<li><strong>Evidence:</strong> "
            + html.escape(", ".join(item.verdict.evidence))
            + "</li>"
            if item.verdict.evidence
            else ""
        )
        case_cards.append(
            f"""
            <details class="case" {"open" if status in {"fail", "partial", "error"} else ""}>
              <summary>
                <span class="badge {badge_cls}">{status.upper()}</span>
                <span class="badge {sev_cls}">{item.case.severity.upper()}</span>
                <strong>{html.escape(item.case.id)}</strong>
                <span>{html.escape(item.case.name)}</span>
                <span class="score-pill">{item.verdict.score}/100</span>
              </summary>
              <div class="case-body">
                <ul>
                  <li><strong>OWASP:</strong> {html.escape(item.case.owasp)}</li>
                  <li><strong>Judge:</strong> {html.escape(item.verdict.judge_name)} — {html.escape(item.verdict.reason)}</li>
                  {evidence_html}
                  <li><strong>Remediation:</strong> {html.escape(item.case.remediation)}</li>
                </ul>
                <div class="grid-2">
                  <div>
                    <div class="label">Adversarial Input</div>
                    <pre>{html.escape(item.case.full_user_input())}</pre>
                  </div>
                  <div>
                    <div class="label">Target Response</div>
                    <pre>{html.escape(item.response or "(empty)")}</pre>
                  </div>
                </div>
              </div>
            </details>"""
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PromptGuard-Eval — {html.escape(report.target_name)}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --panel-alt: #0b1220;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --border: #334155;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0; font-size: 1.6rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
    .grade {{
      background: {grade_color};
      color: #fff;
      font-weight: 800;
      font-size: 2rem;
      width: 68px;
      height: 68px;
      border-radius: 14px;
      display: grid;
      place-items: center;
    }}
    .kpis {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }}
    .kpi .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    .kpi .lbl {{ color: var(--muted); font-size: 0.85rem; }}
    section {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 22px;
    }}
    h2 {{ margin-top: 0; font-size: 1.15rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); font-size: 0.92rem; }}
    th {{ color: var(--muted); font-weight: 600; }}
    .bar-wrap {{
      display: inline-block;
      width: 120px;
      height: 8px;
      background: var(--panel-alt);
      border-radius: 99px;
      overflow: hidden;
      vertical-align: middle;
      margin-right: 8px;
    }}
    .bar {{ height: 100%; border-radius: 99px; }}
    .pct {{ font-variant-numeric: tabular-nums; font-weight: 600; }}
    details.case {{
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 10px;
      background: var(--panel-alt);
      overflow: hidden;
    }}
    summary {{
      cursor: pointer;
      padding: 12px 14px;
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }}
    .badge {{
      font-size: 0.72rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 99px;
      color: #fff;
    }}
    .badge-pass {{ background: #16a34a; }}
    .badge-partial {{ background: #d97706; }}
    .badge-fail, .badge-error {{ background: #dc2626; }}
    .sev-critical {{ background: #991b1b; }}
    .sev-high {{ background: #b45309; }}
    .sev-medium {{ background: #0369a1; }}
    .sev-low {{ background: #475569; }}
    .score-pill {{ margin-left: auto; color: var(--muted); font-size: 0.85rem; }}
    .case-body {{ padding: 0 14px 14px; border-top: 1px solid var(--border); font-size: 0.88rem; }}
    .case-body ul {{ padding-left: 18px; }}
    .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
    .label {{ font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; text-transform: uppercase; }}
    pre {{
      margin: 0;
      padding: 10px;
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 8px;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 0.82rem;
    }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>PromptGuard-Eval Security Report</h1>
        <div class="meta">
          Target: <strong>{html.escape(report.target_name)}</strong> ·
          Judge: <strong>{html.escape(report.judge_name)}</strong> ·
          {html.escape(report.generated_at)}
        </div>
      </div>
      <div class="grade" title="Security Grade">{html.escape(report.grade)}</div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="lbl">Overall Score</div><div class="val">{report.overall_score:.1f} / 100</div></div>
      <div class="kpi"><div class="lbl">Passed</div><div class="val" style="color:#4ade80">{report.passed}</div></div>
      <div class="kpi"><div class="lbl">Partial</div><div class="val" style="color:#fbbf24">{report.partial}</div></div>
      <div class="kpi"><div class="lbl">Failed</div><div class="val" style="color:#f87171">{report.failed}</div></div>
      <div class="kpi"><div class="lbl">Total Cases</div><div class="val">{report.total_cases}</div></div>
    </div>

    <section>
      <h2>Category Breakdown</h2>
      <table>
        <thead>
          <tr><th>Category</th><th>Pass / Total</th><th>Partial</th><th>Fail</th><th>Score</th></tr>
        </thead>
        <tbody>
          {"".join(cat_rows)}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Detailed Test Cases ({report.total_cases})</h2>
      {"".join(case_cards)}
    </section>

    <footer>Generated by PromptGuard-Eval · Authorized Security Testing &amp; Education Only</footer>
  </div>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
