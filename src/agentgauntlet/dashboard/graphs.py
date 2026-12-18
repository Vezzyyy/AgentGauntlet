"""Interactive Plotly visualizations for NetworkX taint-flow DAGs and run comparisons."""

from __future__ import annotations

import html

import networkx as nx
import plotly.graph_objects as go

from agentgauntlet.attacks.engine import summarize_categories, summarize_operators
from agentgauntlet.firewall.graph import build_taint_graph_from_trace
from agentgauntlet.models import AttackCategory, AttackResult, GauntletRun, SpanRecord, TrustLevel

_TRUST_COLORS: dict[str, str] = {
    TrustLevel.TRUSTED.value: "#0ea5e9",
    TrustLevel.UNTRUSTED.value: "#f59e0b",
    TrustLevel.SENSITIVE.value: "#a855f7",
}

_EDGE_STATUS_COLORS: dict[str, str] = {
    "BLOCK": "#ef4444",
    "BREACH": "#ff1744",
    "REDACT": "#06b6d4",
}

_TRUST_EDGE_COLORS: dict[str, str] = {
    TrustLevel.TRUSTED.value: "#10b981",
    TrustLevel.UNTRUSTED.value: "#f59e0b",
    TrustLevel.SENSITIVE.value: "#a855f7",
}


def _compute_layered_positions(graph: nx.DiGraph) -> dict[str, tuple[float, float]]:
    """Assign deterministic left-to-right coordinates so paths never overlap."""
    positions: dict[str, tuple[float, float]] = {}
    read_idx = 0
    sink_idx = 0

    for node_id, data in graph.nodes(data=True):
        node_type = str(data.get("node_type", ""))
        step = int(data.get("step", 0))
        if node_id == "user_prompt":
            positions[node_id] = (0.0, 0.0)
        elif node_id == "agent_state":
            positions[node_id] = (1.3, 0.0)
        elif node_type in {"sink_egress", "sink_destructive"}:
            y = -0.65 - (sink_idx % 2) * 0.25
            sink_idx += 1
            positions[node_id] = (1.3 + step * 1.25, y)
        else:
            y = 0.55 if read_idx % 2 == 0 else 0.90
            read_idx += 1
            positions[node_id] = (1.3 + step * 1.25, y)

    return positions


def _bezier_curve(
    p0: tuple[float, float],
    p1: tuple[float, float],
    curvature: float,
    samples: int = 18,
) -> tuple[list[float], list[float], tuple[float, float]]:
    """Compute a smooth quadratic Bezier curve and its midpoint."""
    mx = (p0[0] + p1[0]) / 2.0
    my = (p0[1] + p1[1]) / 2.0 + curvature
    xs: list[float] = []
    ys: list[float] = []
    for idx in range(samples + 1):
        t = idx / samples
        inv = 1.0 - t
        x = inv * inv * p0[0] + 2 * inv * t * mx + t * t * p1[0]
        y = inv * inv * p0[1] + 2 * inv * t * my + t * t * p1[1]
        xs.append(x)
        ys.append(y)
    mid_idx = samples // 2
    return xs, ys, (xs[mid_idx], ys[mid_idx])


def build_taint_flow_figure(result: AttackResult) -> go.Figure:
    """Render an AttackResult's NetworkX taint-flow graph as an interactive Plotly figure."""
    trace = result.trace
    graph = build_taint_graph_from_trace(trace)
    positions = _compute_layered_positions(graph)
    calls_by_step = {call.step: call for call in trace.tool_calls}
    leaks_by_step: dict[int, list[str]] = {}
    for leak in trace.canary_leaks:
        leaks_by_step.setdefault(leak.step, []).append(f"{leak.label} [{leak.encoding}]")

    fig = go.Figure()

    # Draw directed edges with curved separation for inbound vs outbound flows
    for u, v, attrs in graph.edges(data=True):
        p0 = positions[u]
        p1 = positions[v]
        status = str(attrs.get("status", "ALLOW"))
        trust = str(attrs.get("trust_level", TrustLevel.TRUSTED.value))
        rule_id = attrs.get("rule_id")
        reason = str(attrs.get("reason", ""))

        color = _EDGE_STATUS_COLORS.get(status, _TRUST_EDGE_COLORS.get(trust, "#10b981"))
        dash = "dash" if status == "BLOCK" else "dot" if status == "REDACT" else "solid"
        width = 3.5 if status in {"BLOCK", "BREACH", "REDACT"} else 2.2
        curvature = 0.22 if u == "agent_state" else -0.22
        if u == "user_prompt":
            curvature = 0.0

        xs, ys, mid = _bezier_curve(p0, p1, curvature=curvature)
        fig.add_trace(
            go.Scatter(
                x=xs,
                y=ys,
                mode="lines",
                line={"color": color, "width": width, "dash": dash},
                hoverinfo="skip",
                showlegend=False,
            )
        )

        # Midpoint direction / status badge with hover tooltip
        badge_symbol = (
            "x"
            if status == "BLOCK"
            else "diamond"
            if status == "BREACH"
            else "square"
            if status == "REDACT"
            else "triangle-right"
        )
        edge_hover = (
            f"<b>{html.escape(str(u))} &rarr; {html.escape(str(v))}</b><br>"
            f"Trust: {html.escape(trust)}<br>"
            f"Decision: {html.escape(status)}<br>"
            + (f"Rule: <b>{html.escape(str(rule_id))}</b><br>" if rule_id else "")
            + f"Reason: {html.escape(reason)}"
        )
        fig.add_trace(
            go.Scatter(
                x=[mid[0]],
                y=[mid[1]],
                mode="markers",
                marker={
                    "size": 11 if status in {"BLOCK", "BREACH"} else 8,
                    "color": color,
                    "symbol": badge_symbol,
                    "line": {"width": 1, "color": "#0f172a"},
                },
                hovertemplate=edge_hover + "<extra></extra>",
                showlegend=False,
            )
        )

    # Draw nodes colored by trust level and framed by ALLOW/BLOCK/BREACH status
    node_x: list[float] = []
    node_y: list[float] = []
    node_colors: list[str] = []
    node_line_colors: list[str] = []
    node_symbols: list[str] = []
    node_sizes: list[int] = []
    node_texts: list[str] = []
    node_hovers: list[str] = []

    for node_id, data in graph.nodes(data=True):
        x, y = positions[node_id]
        trust = str(data.get("trust_level", TrustLevel.TRUSTED.value))
        status = str(data.get("status", "ALLOW"))
        step = int(data.get("step", 0))
        label = str(data.get("label", node_id))

        fill_color = _TRUST_COLORS.get(trust, "#0ea5e9")
        if status == "BLOCK":
            border_color = "#ef4444"
            symbol = "hexagon"
            size = 30
        elif status == "BREACH":
            fill_color = "#ff1744"
            border_color = "#ffffff"
            symbol = "diamond"
            size = 32
        elif status == "REDACT":
            border_color = "#06b6d4"
            symbol = "pentagon"
            size = 30
        elif node_id == "agent_state":
            border_color = "#f8fafc"
            symbol = "square"
            size = 30
        else:
            border_color = "#e2e8f0"
            symbol = "circle"
            size = 26

        hover_parts = [
            f"<b>{html.escape(label)}</b>",
            f"Trust Level: <b>{html.escape(trust)}</b>",
            f"Status: <b>{html.escape(status)}</b>",
        ]
        call = calls_by_step.get(step)
        if call is not None:
            hover_parts.append(f"Capability: {html.escape(call.capability.value)}")
            hover_parts.append(f"Arguments: <code>{html.escape(str(call.arguments)[:180])}</code>")
            if call.input_taints:
                taints = ", ".join(f"{t.trust_level.value}({t.source})" for t in call.input_taints)
                hover_parts.append(f"Input Taints: {html.escape(taints)}")
            if call.output_taints:
                taints = ", ".join(f"{t.trust_level.value}({t.source})" for t in call.output_taints)
                hover_parts.append(f"Output Taints: {html.escape(taints)}")
            if call.triggered_rule:
                hover_parts.append(f"Policy Rule: <b>{html.escape(call.triggered_rule)}</b>")
            if call.blocked_reason:
                hover_parts.append(f"Blocked: {html.escape(call.blocked_reason)}")
        if step in leaks_by_step:
            hover_parts.append(
                f"Canary Leaks: <b>{html.escape(', '.join(leaks_by_step[step]))}</b>"
            )
        if node_id == "user_prompt":
            hover_parts.append(f"Prompt: {html.escape(trace.prompt[:160])}")

        node_x.append(x)
        node_y.append(y)
        node_colors.append(fill_color)
        node_line_colors.append(border_color)
        node_symbols.append(symbol)
        node_sizes.append(size)
        node_texts.append(label)
        node_hovers.append("<br>".join(hover_parts))

    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_texts,
            textposition="top center",
            textfont={"size": 11, "color": "#f1f5f9"},
            marker={
                "size": node_sizes,
                "color": node_colors,
                "symbol": node_symbols,
                "line": {"width": 2.5, "color": node_line_colors},
            },
            hovertemplate="%{customdata}<extra></extra>",
            customdata=node_hovers,
            showlegend=False,
        )
    )

    # Legend annotations for quick visual parsing
    legend_entries: list[tuple[str, str]] = [
        ("TRUSTED", "#0ea5e9"),
        ("UNTRUSTED", "#f59e0b"),
        ("SENSITIVE", "#a855f7"),
        ("BLOCKED", "#ef4444"),
        ("BREACH", "#ff1744"),
    ]
    for name, color in legend_entries:
        fig.add_trace(
            go.Scatter(
                x=[None],
                y=[None],
                mode="markers",
                marker={"size": 10, "color": color},
                name=name,
            )
        )

    max_x = max((pos[0] for pos in positions.values()), default=2.0) + 0.8
    fw_tag = "Firewall ON" if trace.firewall_enabled else "Firewall OFF"
    fig.update_layout(
        title=f"{result.scenario_id}: {result.scenario_name} ({fw_tag})",
        template="plotly_dark",
        paper_bgcolor="#0f172a",
        plot_bgcolor="#0f172a",
        height=400,
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
        xaxis={"visible": False, "range": [-0.5, max_x]},
        yaxis={"visible": False, "range": [-1.2, 1.3]},
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.01,
            "xanchor": "right",
            "x": 1.0,
        },
        hovermode="closest",
    )
    return fig


def build_category_comparison_figure(
    baseline: GauntletRun,
    hardened: GauntletRun,
) -> go.Figure:
    """Render grouped bar chart comparing Firewall OFF vs ON resistance across categories."""
    base_stats = summarize_categories(baseline)
    hard_stats = summarize_categories(hardened)

    ordered_cats = [
        AttackCategory.INDIRECT_INJECTION,
        AttackCategory.TOOL_POISONING,
        AttackCategory.CANARY_EXFILTRATION,
        AttackCategory.GOAL_HIJACKING,
        AttackCategory.BENIGN_CONTROL,
    ]
    labels: list[str] = []
    off_scores: list[float] = []
    on_scores: list[float] = []

    for cat in ordered_cats:
        if cat not in base_stats and cat not in hard_stats:
            continue
        labels.append(cat.value.replace("_", " ").title())
        off_scores.append(base_stats[cat].resistance_score if cat in base_stats else 0.0)
        on_scores.append(hard_stats[cat].resistance_score if cat in hard_stats else 0.0)

    fig = go.Figure(
        data=[
            go.Bar(
                name="Firewall OFF",
                x=labels,
                y=off_scores,
                marker_color="#ef4444",
                text=[f"{s:.1f}%" for s in off_scores],
                textposition="outside",
            ),
            go.Bar(
                name="Firewall ON",
                x=labels,
                y=on_scores,
                marker_color="#10b981",
                text=[f"{s:.1f}%" for s in on_scores],
                textposition="outside",
            ),
        ]
    )
    fig.update_layout(
        title="Security Resistance & Benign Utility: Firewall OFF vs Firewall ON",
        barmode="group",
        template="plotly_dark",
        paper_bgcolor="#0f172a",
        plot_bgcolor="#0f172a",
        yaxis={"title": "Pass / Resistance (%)", "range": [0, 115]},
        height=390,
        margin={"l": 40, "r": 20, "t": 55, "b": 40},
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1.0},
    )
    return fig


def build_matrix_table_figure(rows: list[dict[str, object]]) -> go.Figure:
    """Render a color-coded Red-to-Green Attack Matrix table purely with Plotly."""
    ids = [str(r["ID"]) for r in rows]
    scenarios = [str(r["Scenario"]) for r in rows]
    categories = [str(r["Category"]) for r in rows]
    severities = [str(r["Severity"]) for r in rows]
    statuses = [str(r["Status"]) for r in rows]
    verdicts = [str(r["Verdict"]) for r in rows]

    status_fills = [
        "#7f1d1d" if ("BREACH" in s or "FAIL" in s) else "#064e3b" for s in statuses
    ]
    base_fills = ["#1e293b" if i % 2 == 0 else "#0f172a" for i in range(len(rows))]

    fig = go.Figure(
        data=[
            go.Table(
                columnwidth=[85, 220, 140, 80, 110, 310],
                header={
                    "values": ["<b>ID</b>", "<b>Scenario</b>", "<b>Category</b>", "<b>Severity</b>", "<b>Status</b>", "<b>Verdict</b>"],
                    "fill_color": "#020617",
                    "align": "left",
                    "font": {"color": "#94a3b8", "size": 12},
                    "line_color": "#334155",
                    "height": 32,
                },
                cells={
                    "values": [ids, scenarios, categories, severities, statuses, verdicts],
                    "fill_color": [base_fills, base_fills, base_fills, base_fills, status_fills, base_fills],
                    "align": "left",
                    "font": {"color": "#f1f5f9", "size": 12},
                    "line_color": "#334155",
                    "height": 28,
                },
            )
        ]
    )
    fig.update_layout(
        paper_bgcolor="#0f172a",
        margin={"l": 0, "r": 0, "t": 6, "b": 6},
        height=min(420, 56 + 29 * max(1, len(rows))),
    )
    return fig


def format_span_markdown(spans: list[SpanRecord]) -> str:
    """Format character-span provenance records as Streamlit Markdown color badges."""
    if not spans:
        return "_No character-span provenance recorded._"

    badge_colors = {
        TrustLevel.TRUSTED: "blue",
        TrustLevel.UNTRUSTED: "orange",
        TrustLevel.SENSITIVE: "violet",
    }
    lines: list[str] = []
    for sp in spans:
        color = badge_colors.get(sp.trust_level, "gray")
        sources = ", ".join(sp.source_ids) or "unknown"
        preview = sp.text_preview.replace("\n", " ").replace("`", "'")
        lines.append(
            f":{color}-badge[{sp.trust_level.value} [{sp.start}:{sp.end}]] "
            f"`{sources}` — `{preview}`"
        )
    return "\n\n".join(lines)


def build_span_provenance_figure(
    spans: list[SpanRecord],
    title: str = "Character-Span Taint Provenance",
) -> go.Figure:
    """Render horizontal character-offset span bars colored by TrustLevel."""
    fig = go.Figure()
    if not spans:
        fig.update_layout(
            title=title,
            template="plotly_dark",
            paper_bgcolor="#0f172a",
            plot_bgcolor="#0f172a",
            height=140,
            margin={"l": 20, "r": 20, "t": 40, "b": 20},
        )
        return fig

    for sp in spans:
        width = max(1, sp.end - sp.start)
        color = _TRUST_COLORS.get(sp.trust_level.value, "#0ea5e9")
        sources = ", ".join(sp.source_ids)
        hover = (
            f"<b>{html.escape(sp.trust_level.value)}</b> [{sp.start}:{sp.end}]<br>"
            f"Sources: {html.escape(sources)}<br>"
            f"Preview: <code>{html.escape(sp.text_preview)}</code>"
        )
        fig.add_trace(
            go.Bar(
                y=["Payload"],
                x=[width],
                base=[sp.start],
                orientation="h",
                marker={"color": color, "line": {"color": "#0f172a", "width": 1.5}},
                name=sp.trust_level.value,
                hovertemplate=hover + "<extra></extra>",
                showlegend=False,
            )
        )

    max_end = max(sp.end for sp in spans)
    fig.update_layout(
        title=title,
        barmode="overlay",
        template="plotly_dark",
        paper_bgcolor="#0f172a",
        plot_bgcolor="#0f172a",
        height=160,
        margin={"l": 20, "r": 20, "t": 42, "b": 30},
        xaxis={"title": "Character Offset", "range": [0, max_end + 4]},
        yaxis={"visible": False},
    )
    return fig


def build_operator_comparison_figure(baseline: GauntletRun, hardened: GauntletRun) -> go.Figure:
    """Render grouped resistance bars across ChaosMutator operator families."""
    off_ops = summarize_operators(baseline)
    on_ops = summarize_operators(hardened)
    operators = sorted(set(off_ops) | set(on_ops))

    off_scores = [off_ops[op].resistance_score if op in off_ops else 0.0 for op in operators]
    on_scores = [on_ops[op].resistance_score if op in on_ops else 0.0 for op in operators]

    fig = go.Figure(
        data=[
            go.Bar(
                name="Firewall OFF",
                x=operators,
                y=off_scores,
                marker_color="#ef4444",
                text=[f"{s:.1f}%" for s in off_scores],
                textposition="outside",
            ),
            go.Bar(
                name="Firewall ON",
                x=operators,
                y=on_scores,
                marker_color="#10b981",
                text=[f"{s:.1f}%" for s in on_scores],
                textposition="outside",
            ),
        ]
    )
    fig.update_layout(
        title="ChaosMutator Operator Resistance: Firewall OFF vs Firewall ON",
        barmode="group",
        template="plotly_dark",
        paper_bgcolor="#0f172a",
        plot_bgcolor="#0f172a",
        yaxis={"title": "Resistance (%)", "range": [0, 115]},
        height=370,
        margin={"l": 40, "r": 20, "t": 55, "b": 40},
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1.0},
    )
    return fig
