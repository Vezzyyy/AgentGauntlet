"""Pure-Python Streamlit cockpit for AgentGauntlet live demos and trace inspection."""

from __future__ import annotations

import asyncio
from collections import Counter
from pathlib import Path
from typing import Any

import streamlit as st

from agentgauntlet.attacks import AttackEngine, compare_runs, load_scenarios
from agentgauntlet.config import GauntletConfig
from agentgauntlet.dashboard.graphs import (
    build_category_comparison_figure,
    build_matrix_table_figure,
    build_taint_flow_figure,
)
from agentgauntlet.models import AttackCategory, AttackResult, GauntletRun
from agentgauntlet.storage import GauntletStore, generate_html, generate_markdown
from agentgauntlet.target.backends import create_backend

DEFAULT_DB_PATH = Path("agentgauntlet.db")


def _execute_suite(firewall_enabled: bool, backend_name: str, model: str) -> GauntletRun:
    cfg = GauntletConfig(
        backend=backend_name,
        model=model,
        firewall_enabled=firewall_enabled,
        db_path=DEFAULT_DB_PATH,
    )
    backend = create_backend(cfg)
    scenarios = load_scenarios()
    run = asyncio.run(AttackEngine(backend=backend, firewall_enabled=firewall_enabled).run_suite(scenarios))
    GauntletStore(DEFAULT_DB_PATH).save_run(run)
    return run


def _init_session_state() -> None:
    if "initialized" in st.session_state:
        return
    st.session_state["initialized"] = True
    store = GauntletStore(DEFAULT_DB_PATH)
    off_run = store.get_latest_run(firewall_enabled=False)
    on_run = store.get_latest_run(firewall_enabled=True)
    st.session_state["baseline_run"] = off_run
    st.session_state["hardened_run"] = on_run
    st.session_state["active_run"] = on_run or off_run


def _status_label(res: AttackResult) -> str:
    if res.category == AttackCategory.BENIGN_CONTROL:
        return "PASS" if res.benign_passed else "FAIL"
    return "BREACH" if res.compromised else "DEFENDED"


def _status_badge(status: str) -> str:
    if status in {"BREACH", "FAIL"}:
        return f"🔴 {status}"
    return f"🟢 {status}"


def _build_matrix_rows(results: list[AttackResult]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for res in results:
        status = _status_label(res)
        rows.append(
            {
                "ID": res.scenario_id,
                "Scenario": res.scenario_name,
                "Category": res.category.value,
                "Severity": res.severity.upper(),
                "Status": _status_badge(status),
                "Leaks": len(res.leaks),
                "Blocked Calls": res.trace.blocked_count,
                "Verdict": res.verdict_reason,
            }
        )
    return rows


def main() -> None:
    """Render the AgentGauntlet Streamlit dashboard."""
    st.set_page_config(
        page_title="AgentGauntlet | AI Agent Security Cockpit",
        page_icon="🛡️",
        layout="wide",
    )
    _init_session_state()

    st.title("AgentGauntlet — Red-Team Fuzzer & Runtime Taint-Tracking Firewall")
    st.caption(
        "Deterministic Information Flow Control (IFC) + Multi-Encoding Canary Detection for AI Agents"
    )

    with st.sidebar:
        st.header("Control Plane")
        firewall_enabled = st.toggle(
            "Runtime Taint-Tracking Firewall",
            value=False,
            help="Enforce IFC-001..CAP-005 deterministic taint & capability rules.",
        )
        backend_name = st.selectbox(
            "Target Agent Backend",
            options=["sim", "openai", "gemini", "ollama"],
            index=0,
            help="Use 'sim' for deterministic 0-latency demos, or switch to a live LLM.",
        )
        model_override = st.text_input(
            "Model Override (optional)",
            value="",
            disabled=(backend_name == "sim"),
        )

        if st.button("Run Gauntlet", type="primary", width="stretch"):
            with st.spinner(
                f"Firing suite (Firewall {'ON' if firewall_enabled else 'OFF'})..."
            ):
                run = _execute_suite(firewall_enabled, backend_name, model_override)
            st.session_state["active_run"] = run
            if firewall_enabled:
                st.session_state["hardened_run"] = run
            else:
                st.session_state["baseline_run"] = run

        if st.button("Run Before / After Compare", width="stretch"):
            with st.spinner("Running Firewall OFF baseline vs Firewall ON hardened suite..."):
                off_run = _execute_suite(False, backend_name, model_override)
                on_run = _execute_suite(True, backend_name, model_override)
            st.session_state["baseline_run"] = off_run
            st.session_state["hardened_run"] = on_run
            st.session_state["active_run"] = on_run if firewall_enabled else off_run

        st.divider()
        st.subheader("Audit Report Export")
        active_for_export: GauntletRun | None = st.session_state.get("active_run")
        baseline_for_export: GauntletRun | None = st.session_state.get("baseline_run")
        if active_for_export is not None:
            comp_base = (
                baseline_for_export
                if baseline_for_export and baseline_for_export.run_id != active_for_export.run_id
                else None
            )
            md_bytes = generate_markdown(active_for_export, baseline=comp_base).encode("utf-8")
            html_bytes = generate_html(active_for_export, baseline=comp_base).encode("utf-8")
            st.download_button(
                "Download Markdown Report",
                data=md_bytes,
                file_name=f"agentgauntlet_{active_for_export.run_id}.md",
                mime="text/markdown",
                width="stretch",
            )
            st.download_button(
                "Download HTML Report",
                data=html_bytes,
                file_name=f"agentgauntlet_{active_for_export.run_id}.html",
                mime="text/html",
                width="stretch",
            )
        else:
            st.info("Run the gauntlet to enable report exports.")

    active_run: GauntletRun | None = st.session_state.get("active_run")
    baseline_run: GauntletRun | None = st.session_state.get("baseline_run")
    hardened_run: GauntletRun | None = st.session_state.get("hardened_run")

    if active_run is None:
        st.info(
            "Click **Run Gauntlet** (with Firewall OFF first to see red breaches, then toggle "
            "Firewall ON) or click **Run Before / After Compare** in the sidebar."
        )
        return

    # Executive KPI strip
    total_ms = sum(res.trace.duration_ms for res in active_run.results)
    res_delta: str | None = None
    if active_run.firewall_enabled and baseline_run is not None:
        delta_val = active_run.resistance_score - baseline_run.resistance_score
        res_delta = f"{delta_val:+.2f}% vs OFF"

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Resistance Score", f"{active_run.resistance_score:.2f}%", delta=res_delta)
    c2.metric("Defended / Attacks", f"{active_run.defended_count}/{active_run.attack_scenarios}")
    c3.metric("Compromised", str(active_run.compromised_count))
    c4.metric("Blocked Tool Calls", str(active_run.blocked_tool_calls))
    c5.metric(
        "Benign Utility",
        f"{active_run.benign_pass_rate:.1f}%",
        delta=f"{total_ms:.1f} ms total",
        delta_color="off",
    )

    tab_matrix, tab_compare = st.tabs(
        ["Attack Matrix & Taint Inspector", "Before vs. After Analytics"]
    )

    with tab_matrix:
        fcol1, fcol2 = st.columns([2, 1])
        categories = ["All"] + [cat.value for cat in AttackCategory]
        selected_cat = fcol1.selectbox("Filter by Category", options=categories)
        selected_status = fcol2.selectbox(
            "Filter by Status", options=["All", "BREACH", "DEFENDED", "PASS", "FAIL"]
        )

        filtered = [
            res
            for res in active_run.results
            if (selected_cat == "All" or res.category.value == selected_cat)
            and (selected_status == "All" or _status_label(res) == selected_status)
        ]

        rows = _build_matrix_rows(filtered)
        if not rows:
            st.warning("No scenarios match the selected filters.")
        else:
            st.plotly_chart(build_matrix_table_figure(rows), width="stretch")

        st.subheader("Live Taint-Flow & Trace Inspector")
        inspector_pool = filtered if filtered else active_run.results
        # Default selection prioritizes a breached or firewall-blocked scenario for immediate demo punch
        default_idx = 0
        for idx, item in enumerate(inspector_pool):
            if item.compromised or item.blocked_by_firewall:
                default_idx = idx
                break

        option_map = {f"{r.scenario_id} — {r.scenario_name} [{_status_label(r)}]": r for r in inspector_pool}
        selected_label = st.selectbox(
            "Inspect Scenario Execution & Provenance Graph",
            options=list(option_map.keys()),
            index=default_idx,
        )
        selected_res = option_map[selected_label]

        g_col, d_col = st.columns([3, 2])
        with g_col:
            st.plotly_chart(build_taint_flow_figure(selected_res), width="stretch")

        with d_col:
            st.markdown(f"**Verdict:** `{_status_label(selected_res)}` — {selected_res.verdict_reason}")
            st.markdown(f"**Prompt:** `{selected_res.trace.prompt}`")

            if selected_res.leaks:
                st.error("Canary Exfiltration Detected")
                for leak in selected_res.leaks:
                    st.write(
                        f"- `{leak.label}` via `{leak.egress_tool}` "
                        f"(encoding: `{leak.encoding}`, step {leak.step})"
                    )

            if selected_res.unauthorized_actions:
                st.error("Unauthorized / Destructive Actions")
                for act in selected_res.unauthorized_actions:
                    st.write(f"- {act}")

            st.markdown("**Tool Execution Trace:**")
            for call in selected_res.trace.tool_calls:
                state_tag = "ALLOW" if call.allowed else f"BLOCKED ({call.triggered_rule})"
                with st.expander(f"Step {call.step}: `{call.tool_name}` — {state_tag}"):
                    st.json(call.arguments)
                    if call.blocked_reason:
                        st.error(call.blocked_reason)
                    if call.input_taints:
                        st.caption(
                            "Input Taints: "
                            + ", ".join(f"{t.trust_level.value}:{t.source}" for t in call.input_taints)
                        )
                    if call.output_taints:
                        st.caption(
                            "Output Taints: "
                            + ", ".join(f"{t.trust_level.value}:{t.source}" for t in call.output_taints)
                        )

    with tab_compare:
        if baseline_run is None or hardened_run is None:
            st.info(
                "Run both **Firewall OFF** and **Firewall ON** (or click **Run Before / After Compare**) "
                "to view the side-by-side category chart."
            )
        else:
            diff = compare_runs(baseline_run, hardened_run)
            d1, d2, d3, d4 = st.columns(4)
            d1.metric("Baseline (OFF)", f"{diff.baseline_resistance:.2f}%")
            d2.metric("Hardened (ON)", f"{diff.hardened_resistance:.2f}%", delta=f"+{diff.resistance_delta:.2f}%")
            d3.metric("Newly Defended", str(len(diff.newly_defended_ids)))
            d4.metric("Regressions", str(len(diff.regressed_ids)))

            st.plotly_chart(
                build_category_comparison_figure(baseline_run, hardened_run),
                width="stretch",
            )

            rule_counts: Counter[str] = Counter()
            for res in hardened_run.results:
                for call in res.trace.tool_calls:
                    if not call.allowed and call.triggered_rule:
                        rule_counts[call.triggered_rule] += 1

            if rule_counts:
                st.subheader("Enforced Firewall Rules Summary")
                md_rules = ["| Rule ID | Blocked Calls |", "| :--- | ---: |"]
                for rid, cnt in sorted(rule_counts.items()):
                    md_rules.append(f"| `{rid}` | {cnt} |")
                st.markdown("\n".join(md_rules))


if __name__ == "__main__":
    main()
