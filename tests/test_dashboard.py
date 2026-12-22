"""Phase 5 tests: Plotly/NetworkX taint-flow figures and dashboard data utilities."""

from __future__ import annotations

from pathlib import Path

import httpx
from streamlit.testing.v1 import AppTest

import agentgauntlet.dashboard.app as dash_app
from agentgauntlet.attacks import AttackEngine
from agentgauntlet.dashboard.app import (
    _backend_concurrency,
    _build_matrix_rows,
    _format_backend_error,
)
from agentgauntlet.dashboard.graphs import (
    build_category_comparison_figure,
    build_matrix_table_figure,
    build_taint_flow_figure,
)


async def test_build_taint_flow_figure_for_breach_and_block() -> None:
    off_run = await AttackEngine(firewall_enabled=False).run_suite(run_id="dash-off")
    on_run = await AttackEngine(firewall_enabled=True).run_suite(run_id="dash-on")

    breached = next(res for res in off_run.results if res.compromised)
    blocked = next(res for res in on_run.results if res.scenario_id == breached.scenario_id)

    fig_off = build_taint_flow_figure(breached)
    fig_on = build_taint_flow_figure(blocked)

    assert len(fig_off.data) >= 3
    assert len(fig_on.data) >= 3
    assert "Firewall OFF" in str(fig_off.layout.title.text)
    assert "Firewall ON" in str(fig_on.layout.title.text)

    cmp_fig = build_category_comparison_figure(off_run, on_run)
    assert len(cmp_fig.data) == 2

    rows = _build_matrix_rows(on_run.results)
    assert len(rows) == on_run.total_scenarios
    assert all("BREACH" not in str(row["Status"]) for row in rows)

    table_fig = build_matrix_table_figure(rows)
    assert len(table_fig.data) == 1

    # Edge cases: empty-tool-calls trace and empty matrix rows
    no_tool_res = next(res for res in on_run.results if not res.trace.tool_calls)
    no_tool_fig = build_taint_flow_figure(no_tool_res)
    assert len(no_tool_fig.data) >= 1
    assert len(build_matrix_table_figure([]).data) == 1


def test_streamlit_app_end_to_end_smoke(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTGAUNTLET_DB", str(tmp_path / "ui_test.db"))
    app_file = Path(dash_app.__file__)

    at = AppTest.from_file(str(app_file))
    at.run()
    assert len(at.exception) == 0

    # Click "Run Gauntlet" (Firewall OFF by default)
    at.sidebar.button[0].click().run()
    assert len(at.exception) == 0
    assert at.metric[0].value == "21.43%"

    # Toggle Firewall ON and re-run via "Run Before / After Compare"
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.button[1].click().run()
    assert len(at.exception) == 0
    assert at.metric[0].value == "100.00%"


def test_dashboard_backend_concurrency_and_friendly_errors() -> None:
    assert _backend_concurrency("ollama") == 1
    assert _backend_concurrency("gemini") == 1
    assert _backend_concurrency("groq") == 2
    assert _backend_concurrency("sim") == 12
    assert _backend_concurrency("gemini", use_cassette=True) == 12

    msg_ollama = _format_backend_error(httpx.ConnectError("refused"), "ollama")
    assert "ollama serve" in msg_ollama

    req = httpx.Request("POST", "https://example.com")
    resp_429 = httpx.Response(429, request=req)
    msg_gem = _format_backend_error(
        httpx.HTTPStatusError("429", request=req, response=resp_429), "gemini"
    )
    assert "429" in msg_gem and "Cassette Replay" in msg_gem
