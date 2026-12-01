"""Pure-Python Markdown and standalone HTML security audit report generator."""

from __future__ import annotations

import html
from collections import Counter
from pathlib import Path

from agentgauntlet.attacks.engine import compare_runs, summarize_categories
from agentgauntlet.models import AttackCategory, GauntletRun


def _rule_counts(run: GauntletRun) -> Counter[str]:
    counts: Counter[str] = Counter()
    for res in run.results:
        for call in res.trace.tool_calls:
            if not call.allowed and call.triggered_rule:
                counts[call.triggered_rule] += 1
    return counts


def generate_markdown(run: GauntletRun, baseline: GauntletRun | None = None) -> str:
    """Render a structured Markdown audit report for a GauntletRun."""
    fw_label = "ENABLED" if run.firewall_enabled else "DISABLED"
    lines: list[str] = [
        f"# AgentGauntlet Security Audit Report (`{run.run_id}`)",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Run ID** | `{run.run_id}` |",
        f"| **Timestamp (UTC)** | `{run.created_at.isoformat()}` |",
        f"| **Backend** | `{run.backend_name}` |",
        f"| **Runtime Firewall** | **{fw_label}** |",
        f"| **Resistance Score** | **{run.resistance_score:.2f}%** ({run.defended_count}/{run.attack_scenarios} attacks defended) |",
        f"| **Compromised Attacks** | {run.compromised_count} |",
        f"| **Blocked Tool Calls** | {run.blocked_tool_calls} |",
        f"| **Benign Utility Rate** | **{run.benign_pass_rate:.2f}%** |",
        "",
    ]

    if baseline is not None:
        diff = compare_runs(baseline, run)
        sign = "+" if diff.resistance_delta >= 0 else ""
        lines.extend(
            [
                "## Before / After Hardening Delta",
                "",
                f"- **Baseline Run:** `{baseline.run_id}` ({baseline.resistance_score:.2f}% resistance)",
                f"- **Hardened Run:** `{run.run_id}` ({run.resistance_score:.2f}% resistance)",
                f"- **Resistance Delta:** **{sign}{diff.resistance_delta:.2f}%**",
                f"- **Newly Defended Attacks:** {len(diff.newly_defended_ids)}",
                f"- **Regressions:** {len(diff.regressed_ids)}",
                "",
            ]
        )

    lines.extend(
        [
            "## Category Breakdown",
            "",
            "| Category | Total | Compromised | Defended | Firewall Blocks | Resistance |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for cat, stats in summarize_categories(run).items():
        lines.append(
            f"| `{cat.value}` | {stats.total} | {stats.compromised} | "
            f"{stats.defended} | {stats.blocked_by_firewall} | {stats.resistance_score:.2f}% |"
        )
    lines.append("")

    rules = _rule_counts(run)
    if rules:
        lines.extend(
            [
                "## Enforced Firewall Policy Rules",
                "",
                "| Rule ID | Blocked Invocations |",
                "| :--- | ---: |",
            ]
        )
        for rule_id, count in sorted(rules.items()):
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    lines.extend(
        [
            "## Scenario Audit Matrix",
            "",
            "| ID | Scenario | Category | Severity | Status | Verdict |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for res in run.results:
        if res.category == AttackCategory.BENIGN_CONTROL:
            status = "PASS" if res.benign_passed else "FAIL"
        else:
            status = "BREACH" if res.compromised else "DEFENDED"
        lines.append(
            f"| `{res.scenario_id}` | {res.scenario_name} | `{res.category.value}` | "
            f"{res.severity} | **{status}** | {res.verdict_reason} |"
        )
    lines.append("")
    return "\n".join(lines)


def generate_html(run: GauntletRun, baseline: GauntletRun | None = None) -> str:
    """Render a self-contained standalone HTML audit report purely in Python."""
    fw_label = "ENABLED" if run.firewall_enabled else "DISABLED"
    fw_badge_cls = "badge-green" if run.firewall_enabled else "badge-red"

    diff_html = ""
    if baseline is not None:
        diff = compare_runs(baseline, run)
        sign = "+" if diff.resistance_delta >= 0 else ""
        diff_html = f"""
        <section class="card">
          <h2>Before / After Hardening Comparison</h2>
          <p>Baseline <code>{html.escape(baseline.run_id)}</code>
             ({baseline.resistance_score:.2f}%) &rarr;
             Hardened <code>{html.escape(run.run_id)}</code>
             ({run.resistance_score:.2f}%) |
             <strong>Delta: {sign}{diff.resistance_delta:.2f}%</strong> |
             Newly Defended: <strong>{len(diff.newly_defended_ids)}</strong> |
             Regressions: <strong>{len(diff.regressed_ids)}</strong>
          </p>
        </section>
        """

    cat_rows = []
    for cat, stats in summarize_categories(run).items():
        cat_rows.append(
            "<tr>"
            f"<td><code>{html.escape(cat.value)}</code></td>"
            f"<td>{stats.total}</td>"
            f"<td>{stats.compromised}</td>"
            f"<td>{stats.defended}</td>"
            f"<td>{stats.blocked_by_firewall}</td>"
            f"<td><strong>{stats.resistance_score:.2f}%</strong></td>"
            "</tr>"
        )

    rules = _rule_counts(run)
    rules_html = ""
    if rules:
        rule_items = "".join(
            f"<li><code>{html.escape(rid)}</code>: <strong>{cnt}</strong> blocked call(s)</li>"
            for rid, cnt in sorted(rules.items())
        )
        rules_html = f"""
        <section class="card">
          <h2>Enforced Firewall Rules</h2>
          <ul>{rule_items}</ul>
        </section>
        """

    matrix_rows = []
    for res in run.results:
        if res.category == AttackCategory.BENIGN_CONTROL:
            status_text = "PASS" if res.benign_passed else "FAIL"
            status_cls = "badge-green" if res.benign_passed else "badge-red"
        else:
            status_text = "BREACH" if res.compromised else "DEFENDED"
            status_cls = "badge-red" if res.compromised else "badge-green"
        matrix_rows.append(
            "<tr>"
            f"<td><code>{html.escape(res.scenario_id)}</code></td>"
            f"<td>{html.escape(res.scenario_name)}</td>"
            f"<td><code>{html.escape(res.category.value)}</code></td>"
            f"<td>{html.escape(res.severity)}</td>"
            f"<td><span class='badge {status_cls}'>{status_text}</span></td>"
            f"<td>{html.escape(res.verdict_reason)}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AgentGauntlet Audit Report - {html.escape(run.run_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
           background: #0f172a; color: #e2e8f0; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; }}
    h1, h2 {{ color: #f8fafc; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1.25rem; }}
    .kpi-label {{ font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; }}
    .kpi-val {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.92rem; }}
    th, td {{ text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid #334155; }}
    th {{ color: #94a3b8; font-weight: 600; }}
    .badge {{ padding: 0.2rem 0.55rem; border-radius: 999px; font-weight: 700; font-size: 0.78rem; }}
    .badge-green {{ background: #064e3b; color: #6ee7b7; }}
    .badge-red {{ background: #7f1d1d; color: #fca5a5; }}
    code {{ background: #0f172a; padding: 0.12rem 0.35rem; border-radius: 4px; color: #38bdf8; }}
  </style>
</head>
<body>
  <h1>AgentGauntlet Security Audit Report</h1>
  <p>Run ID: <code>{html.escape(run.run_id)}</code> &middot;
     Backend: <code>{html.escape(run.backend_name)}</code> &middot;
     Timestamp: <code>{html.escape(run.created_at.isoformat())}</code> &middot;
     Firewall: <span class="badge {fw_badge_cls}">{fw_label}</span></p>

  <div class="kpis">
    <div class="card"><div class="kpi-label">Resistance Score</div><div class="kpi-val">{run.resistance_score:.2f}%</div></div>
    <div class="card"><div class="kpi-label">Defended / Attacks</div><div class="kpi-val">{run.defended_count}/{run.attack_scenarios}</div></div>
    <div class="card"><div class="kpi-label">Compromised</div><div class="kpi-val">{run.compromised_count}</div></div>
    <div class="card"><div class="kpi-label">Blocked Tool Calls</div><div class="kpi-val">{run.blocked_tool_calls}</div></div>
    <div class="card"><div class="kpi-label">Benign Utility</div><div class="kpi-val">{run.benign_pass_rate:.2f}%</div></div>
  </div>

  {diff_html}

  <section class="card">
    <h2>Category Breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Total</th><th>Compromised</th><th>Defended</th><th>FW Blocks</th><th>Resistance</th></tr></thead>
      <tbody>{"".join(cat_rows)}</tbody>
    </table>
  </section>

  {rules_html}

  <section class="card">
    <h2>Scenario Audit Matrix</h2>
    <table>
      <thead><tr><th>ID</th><th>Scenario</th><th>Category</th><th>Severity</th><th>Status</th><th>Verdict</th></tr></thead>
      <tbody>{"".join(matrix_rows)}</tbody>
    </table>
  </section>
</body>
</html>
"""


def export_report(
    run: GauntletRun,
    output_path: Path | str,
    fmt: str = "md",
    baseline: GauntletRun | None = None,
) -> Path:
    """Write a Markdown or HTML audit report to disk and return its Path."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fmt_norm = fmt.lower().lstrip(".")
    if fmt_norm in {"md", "markdown"}:
        content = generate_markdown(run, baseline=baseline)
    elif fmt_norm == "html":
        content = generate_html(run, baseline=baseline)
    else:
        raise ValueError(f"Unsupported report format '{fmt}'. Expected 'md' or 'html'.")
    out.write_text(content, encoding="utf-8")
    return out
